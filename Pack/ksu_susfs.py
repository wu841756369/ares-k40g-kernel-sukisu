#!/usr/bin/env python3
"""Wire the susfs4ksu kernel patch into SukiSU-Nova on 4.14.

The workflow already:
  * copies susfs4ksu kernel_patches/fs/{susfs.c} and include/linux/susfs.h,
  * applies 50_add_susfs_in_kernel-4.14.patch (plus the ares fixup),
  * appends CONFIG_KSU_SUSFS* to the defconfig when SUSFS_ENABLE=true.

What is missing for Nova:
  1. the Kconfig symbols themselves - without them kbuild drops the unknown
     CONFIG_* lines and fs/susfs.o is never built;
  2. susfs_init() is never called (the stock KernelSU patch calls it from
     kernel/ksu.c, which Nova no longer has);
  3. Nova's susfs extension handler is a stub that answers -EOPNOTSUPP, so
     `ksud susfs status` reports "unsupported".  Log whatever userspace sends
     so the payload protocol can be implemented next.

Usage: ksu_susfs.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_SUSFS_WIRE"

KCONFIG = '''
menu "KernelSU - SUSFS (ares 4.14)"

config KSU_SUSFS
	bool "KernelSU addon - SUSFS"
	depends on KSU
	default y

config KSU_SUSFS_HAS_MAGIC_MOUNT
	bool "Say yes if KernelSU has magic mount"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SUS_PATH
	bool "Hide suspicious paths"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SUS_MOUNT
	bool "Hide suspicious mounts"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT
	bool "Auto add sus ksu default mount"
	depends on KSU_SUSFS_SUS_MOUNT
	default y

config KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT
	bool "Auto add sus bind mount"
	depends on KSU_SUSFS_SUS_MOUNT
	default y

config KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT
	bool "Auto add try umount for bind mount"
	depends on KSU_SUSFS_TRY_UMOUNT
	default y

config KSU_SUSFS_SUS_KSTAT
	bool "Spoof kstat"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SUS_OVERLAYFS
	bool "Sus overlayfs"
	depends on KSU_SUSFS
	default n

config KSU_SUSFS_TRY_UMOUNT
	bool "Try umount"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SPOOF_UNAME
	bool "Spoof uname"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_ENABLE_LOG
	bool "Enable susfs log"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
	bool "Hide ksu/susfs symbols"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	bool "Spoof cmdline or bootconfig"
	depends on KSU_SUSFS
	default y

config KSU_SUSFS_OPEN_REDIRECT
	bool "Open redirect"
	depends on KSU_SUSFS
	default y

endmenu
'''

DEFS_BLOCK = '''/* ==== KSU_SUSFS_WIRE ==== */
/*
 * Symbols fs/susfs.c and the patched fs/namespace.c expect from KernelSU.
 * Stock KernelSU provides them from core_hook.c, which Nova does not have.
 */
#ifdef CONFIG_KSU_SUSFS
extern int path_umount(struct path *path, int flags);

bool susfs_is_current_ksu_domain(void);
bool susfs_is_current_zygote_domain(void);
void susfs_try_umount_all(uid_t uid);
void ksu_try_umount(const char *mnt, bool check_mnt, uid_t uid);

bool susfs_is_current_ksu_domain(void)
{
	return is_ksu_domain();
}

bool susfs_is_current_zygote_domain(void)
{
	return is_zygote(current_cred());
}

void ksu_try_umount(const char *mnt, bool check_mnt, uid_t uid)
{
	struct path path;

	(void)uid;
	if (!mnt || !mnt[0])
		return;
	if (kern_path(mnt, 0, &path))
		return;
	if (check_mnt && path.dentry != path.mnt->mnt_root) {
		path_put(&path);
		return;
	}
	path_umount(&path, 0);
}

void susfs_try_umount_all(uid_t uid)
{
	static const char *const paths[] = {
		"/system", "/system_ext", "/vendor", "/product", "/odm",
		"/data/adb/modules", "/debug_ramdisk",
	};
	int i;

	for (i = 0; i < (int)ARRAY_SIZE(paths); i++)
		ksu_try_umount(paths[i], false, uid);
}
#endif
/* ==== end KSU_SUSFS_WIRE ==== */

'''

INIT_BLOCK = '''	/* ==== KSU_SUSFS_WIRE ==== */
#ifdef CONFIG_KSU_SUSFS
	susfs_init();
	pr_emerg("ksu: susfs_init done\\n");
#else
	pr_emerg("ksu: built without CONFIG_KSU_SUSFS\\n");
#endif
	/* ==== end KSU_SUSFS_WIRE ==== */
'''

IO_OLD = '''int ksu_extension_susfs_io(u32 extension_id, void __user *arg)
{
    return -EOPNOTSUPP;
}'''

IO_NEW = '''int ksu_extension_susfs_io(u32 extension_id, void __user *arg)
{
    /* ==== KSU_SUSFS_WIRE ==== */
    /*
     * Diagnostics only: dump what userspace actually sends so the susfs
     * supercall protocol can be implemented.  Handled payloads come later.
     */
    static atomic_t ksu_susfs_io_n = ATOMIC_INIT(0);
    u8 buf[64];
    int i, n = 0;
    char line[200];

    if (atomic_inc_return(&ksu_susfs_io_n) <= 6 && arg) {
        memset(buf, 0, sizeof(buf));
        if (copy_from_user(buf, arg, sizeof(buf)) == 0) {
            for (i = 0; i < 32; i++)
                n += scnprintf(line + n, sizeof(line) - n, "%02x", buf[i]);
            pr_emerg("SUSFSIO| id=%u %s\\n", extension_id, line);
            pr_emerg("SUSFSIO| str=%s\\n", (char *)buf);
        }
    }
    /* ==== end KSU_SUSFS_WIRE ==== */
    return -EOPNOTSUPP;
}'''


def patch_kconfig(base):
    p = os.path.join(base, "Kconfig")
    s = open(p, encoding="utf-8").read()
    if "KSU_SUSFS" in s:
        print("Kconfig already has KSU_SUSFS")
        return
    if not s.endswith("\n"):
        s += "\n"
    open(p, "w", encoding="utf-8").write(s + KCONFIG)
    print("Kconfig: susfs menu added")


def patch_defs(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if "susfs_is_current_ksu_domain" in s:
        print("ksud_integration.c already has susfs glue")
        return
    anchor = "void __init ksu_ksud_init()"
    i = s.find(anchor)
    if i < 0:
        print("FATAL: ksu_ksud_init anchor missing")
        sys.exit(1)
    s = s[:i] + DEFS_BLOCK + s[i:]
    for inc in ("#include <linux/kernel.h>", "#include <linux/mount.h>",
                "#include <linux/namei.h>", "#include <linux/fs.h>"):
        if inc not in s:
            s = s.replace('#include "runtime/ksud.h"\n',
                          inc + '\n#include "runtime/ksud.h"\n', 1)
    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c: susfs glue symbols added")


def patch_init(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if "susfs_init();" in s:
        print("ksud_integration.c already has susfs init")
        return
    inc = "#include <linux/susfs.h>"
    if inc not in s:
        anchor = '#include "runtime/ksud.h"\n'
        s = s.replace(anchor, inc + "\n" + anchor, 1)
    anchor = "    pr_info(\"ksu su: exec seccomp-clear kprobe: %d\\n\", ret);\n"
    i = s.find(anchor)
    if i < 0:
        print("FATAL: susfs init anchor missing")
        sys.exit(1)
    j = i + len(anchor)
    s = s[:j] + INIT_BLOCK + s[j:]
    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c: susfs_init wired")


def patch_extension(base):
    p = os.path.join(base, "extension", "susfs_extension.c")
    if not os.path.exists(p):
        print("susfs_extension.c missing, skipped")
        return
    s = open(p, encoding="utf-8").read()
    if "SUSFSIO|" in s:
        print("susfs_extension.c already instrumented")
        return
    if IO_OLD not in s:
        print("FATAL: ksu_extension_susfs_io anchor missing")
        sys.exit(1)
    s = s.replace(IO_OLD, IO_NEW, 1)
    for inc in ("#include <linux/atomic.h>", "#include <linux/uaccess.h>",
                "#include <linux/kernel.h>"):
        if inc not in s:
            anchor = '#include "klog.h" // IWYU pragma: keep\n'
            s = s.replace(anchor, inc + "\n" + anchor, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("susfs_extension.c: io probe instrumented")


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    patch_kconfig(base)
    patch_defs(base)
    patch_init(base)
    patch_extension(base)


if __name__ == "__main__":
    main()
