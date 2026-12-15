#!/usr/bin/env python3
"""Bridge Nova's SuSFS reboot(2) ABI to the v1.5.5 in-kernel susfs code.

Nova's ksud issues every SuSFS command as:

    reboot(KSU_INSTALL_MAGIC1=0xDEADBEEF, SUSFS_MAGIC=0xFAFAFAFA, cmd, payload)

with a trailing i32 `err` inside the payload struct.  The kernel patch we
build with (susfs4ksu kernel-4.14, v1.5.5) has no reboot hook and uses the
older prctl() ABI with different struct layouts (no trailing `err`, extra
`target_ino` fields, reordered kstat members).

This script:
  1. adds a `SUSFS_MAGIC` branch to Nova's reboot kprobe in
     supercall/supercall.c (uid 0 only) that defers to task_work;
  2. implements the dispatcher in extension/susfs_extension.c, converting
     each Nova UAPI struct into the v1.5.5 layout and writing `err` back.

Usage: ksu_fix52.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_SUSFS_ABI52"

SUSFS_EXTRA_INCLUDES = '''#include <linux/susfs.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
'''

SUSFS_HANDLER = r'''
/* ==== KSU_SUSFS_ABI52 ==== */
#ifdef CONFIG_KSU_SUSFS
#define SUSFS_UAPI_CMD_ADD_SUS_PATH             0x00055550u
#define SUSFS_UAPI_CMD_ADD_SUS_PATH_LOOP        0x00055553u
#define SUSFS_UAPI_CMD_ADD_SUS_KSTAT            0x00055570u
#define SUSFS_UAPI_CMD_UPDATE_SUS_KSTAT         0x00055571u
#define SUSFS_UAPI_CMD_ADD_SUS_KSTAT_STATICALLY 0x00055572u
#define SUSFS_UAPI_CMD_SET_UNAME                0x00055590u
#define SUSFS_UAPI_CMD_ENABLE_LOG               0x000555a0u
#define SUSFS_UAPI_CMD_SET_CMDLINE_OR_BOOTCONFIG 0x000555b0u
#define SUSFS_UAPI_CMD_ADD_OPEN_REDIRECT        0x000555c0u
#define SUSFS_UAPI_CMD_SHOW_VERSION             0x000555e1u
#define SUSFS_UAPI_CMD_SHOW_ENABLED_FEATURES    0x000555e2u
#define SUSFS_UAPI_CMD_SHOW_VARIANT             0x000555e3u

#define SUSFS_UAPI_ERR_UNSUPPORTED 126

/* nova UAPI layout (repr(C)) of susfs_kstat; `err` sits at offset 372 */
struct susfs_uapi_kstat {
	u32 is_statically;
	u32 pad0;
	u64 target_ino;
	char target_pathname[256];
	u64 spoofed_ino;
	u64 spoofed_dev;
	u32 spoofed_nlink;
	u32 pad1;
	u64 spoofed_size;
	s64 spoofed_atime_tv_sec;
	u64 spoofed_atime_tv_nsec;
	s64 spoofed_mtime_tv_sec;
	u64 spoofed_mtime_tv_nsec;
	s64 spoofed_ctime_tv_sec;
	u64 spoofed_ctime_tv_nsec;
	u64 spoofed_blocks;
	s64 spoofed_blksize;
	u32 flags;
	s32 err;
};

static void susfs_uapi_put_err(void __user *arg, unsigned int off, int err)
{
	int e = err;

	if (copy_to_user((char __user *)arg + off, &e, sizeof(e)))
		pr_err("susfs: failed to write err\n");
}

static void susfs_uapi_put_str(int cmd, void __user *arg)
{
	char buf[16];

	memset(buf, 0, sizeof(buf));
	if (cmd == SUSFS_UAPI_CMD_SHOW_VERSION)
		strncpy(buf, SUSFS_VERSION, sizeof(buf) - 1);
	else
		strncpy(buf, SUSFS_VARIANT, sizeof(buf) - 1);
	if (copy_to_user(arg, buf, sizeof(buf)))
		pr_err("susfs: failed to write string\n");
	susfs_uapi_put_err(arg, 16, 0);
}

static int susfs_uapi_show_features(void __user *arg)
{
	char *buf;
	int n = 0;

	buf = kzalloc(8192, GFP_KERNEL);
	if (!buf)
		return 1;
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_SUS_PATH\n");
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_SUS_MOUNT\n");
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_SUS_KSTAT\n");
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_SPOOF_UNAME\n");
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_ENABLE_LOG\n");
#endif
#ifdef CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS\n");
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n");
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_OPEN_REDIRECT\n");
#endif
#ifdef CONFIG_KSU_SUSFS_TRY_UMOUNT
	n += scnprintf(buf + n, 8192 - n, "CONFIG_KSU_SUSFS_TRY_UMOUNT\n");
#endif
	if (copy_to_user(arg, buf, 8192))
		pr_err("susfs: failed to write features\n");
	kfree(buf);
	susfs_uapi_put_err(arg, 8192, 0);
	return 0;
}

#ifdef CONFIG_KSU_SUSFS_SUS_PATH
static int susfs_uapi_add_sus_path(void __user *arg)
{
	struct st_susfs_sus_path k;
	struct path p;
	mm_segment_t old_fs;
	int ret;

	memset(&k, 0, sizeof(k));
	if (copy_from_user(k.target_pathname, arg, 256))
		return 1;
	k.target_pathname[255] = '\0';
	if (kern_path(k.target_pathname, LOOKUP_FOLLOW, &p))
		return 1;
	k.target_ino = d_inode(p.dentry)->i_ino;
	path_put(&p);
	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = susfs_add_sus_path((struct st_susfs_sus_path __user *)&k);
	set_fs(old_fs);
	return ret ? 1 : 0;
}
#endif

#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
static int susfs_uapi_kstat(u32 cmd, void __user *arg)
{
	struct susfs_uapi_kstat u;
	struct st_susfs_sus_kstat k;
	mm_segment_t old_fs;
	int ret;

	if (copy_from_user(&u, arg, sizeof(u)))
		return 1;
	memset(&k, 0, sizeof(k));
	k.is_statically = u.is_statically ? 1 : 0;
	k.target_ino = u.target_ino;
	memcpy(k.target_pathname, u.target_pathname, 256);
	k.target_pathname[255] = '\0';
	k.spoofed_ino = u.spoofed_ino;
	k.spoofed_dev = u.spoofed_dev;
	k.spoofed_nlink = u.spoofed_nlink;
	k.spoofed_size = u.spoofed_size;
	k.spoofed_atime_tv_sec = u.spoofed_atime_tv_sec;
	k.spoofed_atime_tv_nsec = u.spoofed_atime_tv_nsec;
	k.spoofed_mtime_tv_sec = u.spoofed_mtime_tv_sec;
	k.spoofed_mtime_tv_nsec = u.spoofed_mtime_tv_nsec;
	k.spoofed_ctime_tv_sec = u.spoofed_ctime_tv_sec;
	k.spoofed_ctime_tv_nsec = u.spoofed_ctime_tv_nsec;
	k.spoofed_blksize = u.spoofed_blksize;
	k.spoofed_blocks = u.spoofed_blocks;
	old_fs = get_fs();
	set_fs(KERNEL_DS);
	if (cmd == SUSFS_UAPI_CMD_UPDATE_SUS_KSTAT)
		ret = susfs_update_sus_kstat((struct st_susfs_sus_kstat __user *)&k);
	else
		ret = susfs_add_sus_kstat((struct st_susfs_sus_kstat __user *)&k);
	set_fs(old_fs);
	return ret ? 1 : 0;
}
#endif

#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
static int susfs_uapi_set_uname(void __user *arg)
{
	struct st_susfs_uname k;
	mm_segment_t old_fs;
	int ret;

	memset(&k, 0, sizeof(k));
	if (copy_from_user(k.release, arg, 65))
		return 1;
	if (copy_from_user(k.version, (char __user *)arg + 65, 65))
		return 1;
	k.release[64] = '\0';
	k.version[64] = '\0';
	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = susfs_set_uname((struct st_susfs_uname __user *)&k);
	set_fs(old_fs);
	return ret ? 1 : 0;
}
#endif

#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
static int susfs_uapi_enable_log(void __user *arg)
{
	u32 enabled = 0;

	if (copy_from_user(&enabled, arg, sizeof(enabled)))
		return 1;
	susfs_set_log(enabled != 0);
	return 0;
}
#endif

#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
static int susfs_uapi_set_cmdline(void __user *arg)
{
	int r = susfs_set_cmdline_or_bootconfig((char __user *)arg);

	return r ? 1 : 0;
}
#endif

#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
static int susfs_uapi_add_open_redirect(void __user *arg)
{
	struct st_susfs_open_redirect k;
	struct path p;
	mm_segment_t old_fs;
	int ret;

	memset(&k, 0, sizeof(k));
	if (copy_from_user(k.target_pathname, arg, 256))
		return 1;
	k.target_pathname[255] = '\0';
	if (kern_path(k.target_pathname, LOOKUP_FOLLOW, &p))
		return 1;
	k.target_ino = d_inode(p.dentry)->i_ino;
	path_put(&p);
	if (copy_from_user(k.redirected_pathname, (char __user *)arg + 256, 256))
		return 1;
	k.redirected_pathname[255] = '\0';
	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = susfs_add_open_redirect((struct st_susfs_open_redirect __user *)&k);
	set_fs(old_fs);
	return ret ? 1 : 0;
}
#endif

void ksu_susfs_dispatch(u32 cmd, void __user *arg)
{
	int ret = SUSFS_UAPI_ERR_UNSUPPORTED;

	if (!arg)
		return;

	switch (cmd) {
	case SUSFS_UAPI_CMD_SHOW_VERSION:
	case SUSFS_UAPI_CMD_SHOW_VARIANT:
		susfs_uapi_put_str(cmd, arg);
		ret = 0;
		break;
	case SUSFS_UAPI_CMD_SHOW_ENABLED_FEATURES:
		ret = susfs_uapi_show_features(arg);
		break;
	case SUSFS_UAPI_CMD_ADD_SUS_PATH:
	case SUSFS_UAPI_CMD_ADD_SUS_PATH_LOOP:
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
		ret = susfs_uapi_add_sus_path(arg);
#endif
		susfs_uapi_put_err(arg, 256, ret);
		break;
	case SUSFS_UAPI_CMD_ADD_SUS_KSTAT:
	case SUSFS_UAPI_CMD_UPDATE_SUS_KSTAT:
	case SUSFS_UAPI_CMD_ADD_SUS_KSTAT_STATICALLY:
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
		ret = susfs_uapi_kstat(cmd, arg);
#endif
		susfs_uapi_put_err(arg, 372, ret);
		break;
	case SUSFS_UAPI_CMD_SET_UNAME:
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
		ret = susfs_uapi_set_uname(arg);
#endif
		susfs_uapi_put_err(arg, 132, ret);
		break;
	case SUSFS_UAPI_CMD_ENABLE_LOG:
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
		ret = susfs_uapi_enable_log(arg);
#endif
		susfs_uapi_put_err(arg, 4, ret);
		break;
	case SUSFS_UAPI_CMD_SET_CMDLINE_OR_BOOTCONFIG:
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
		ret = susfs_uapi_set_cmdline(arg);
#endif
		susfs_uapi_put_err(arg, 8192, ret);
		break;
	case SUSFS_UAPI_CMD_ADD_OPEN_REDIRECT:
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
		ret = susfs_uapi_add_open_redirect(arg);
#endif
		susfs_uapi_put_err(arg, 516, ret);
		break;
	default:
		break;
	}
	pr_info("susfs: uapi cmd=0x%x ret=%d\n", cmd, ret);
}
#endif /* CONFIG_KSU_SUSFS */
/* ==== end KSU_SUSFS_ABI52 ==== */
'''

HEADER_ADD = '''
#ifdef CONFIG_KSU_SUSFS
void ksu_susfs_dispatch(u32 cmd, void __user *arg);
#else
static inline void ksu_susfs_dispatch(u32 cmd, void __user *arg)
{
	(void)cmd;
	(void)arg;
}
#endif
'''

SUPERCALL_HELPER = r'''
/* ==== KSU_SUSFS_ABI52 ==== */
#define KSU_SUSFS_MAGIC 0xFAFAFAFAu

struct ksu_susfs_tw {
	struct callback_head cb;
	u32 cmd;
	void __user *arg;
};

static void ksu_susfs_tw_func(struct callback_head *cb)
{
	struct ksu_susfs_tw *tw = container_of(cb, struct ksu_susfs_tw, cb);

	ksu_susfs_dispatch(tw->cmd, tw->arg);
	kfree(tw);
}
/* ==== end KSU_SUSFS_ABI52 ==== */

'''

OLD_RETURN = '''        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("install fd add task_work failed\\n");
        }
    }

    return 0;
}
'''

NEW_RETURN = '''        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("install fd add task_work failed\\n");
        }
    }

    /* ==== KSU_SUSFS_ABI52 ==== */
    if (magic1 == KSU_INSTALL_MAGIC1 && magic2 == KSU_SUSFS_MAGIC) {
        struct ksu_susfs_tw *stw;

        if (current_uid().val != 0)
            return 0;
        stw = kzalloc(sizeof(*stw), GFP_ATOMIC);
        if (!stw)
            return 0;
        stw->cmd = (u32)PT_REGS_PARM3(real_regs);
        stw->arg = (void __user *)PT_REGS_SYSCALL_PARM4(real_regs);
        stw->cb.func = ksu_susfs_tw_func;
        if (task_work_add(current, &stw->cb, TWA_RESUME)) {
            kfree(stw);
            pr_warn("susfs: task_work_add failed\\n");
        }
    }
    /* ==== end KSU_SUSFS_ABI52 ==== */

    return 0;
}
'''


def patch_extension_c(base):
    p = os.path.join(base, "extension", "susfs_extension.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("susfs_extension.c already patched")
        return
    anchor = '#include "susfs_extension.h"\n'
    if anchor not in s:
        print("FATAL: susfs_extension.c include anchor missing")
        sys.exit(1)
    s = s.replace(anchor, anchor + SUSFS_EXTRA_INCLUDES, 1)
    if not s.endswith("\n"):
        s += "\n"
    s += SUSFS_HANDLER
    open(p, "w", encoding="utf-8").write(s)
    print("susfs_extension.c: uapi dispatcher added")


def patch_extension_h(base):
    p = os.path.join(base, "extension", "susfs_extension.h")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("susfs_extension.h already patched")
        return
    idx = s.rfind("#endif")
    if idx < 0:
        print("FATAL: susfs_extension.h endif missing")
        sys.exit(1)
    s = s[:idx] + "/* ==== KSU_SUSFS_ABI52 ==== */" + HEADER_ADD + s[idx:]
    open(p, "w", encoding="utf-8").write(s)
    print("susfs_extension.h: dispatcher declared")


def patch_supercall(base):
    p = os.path.join(base, "supercall", "supercall.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("supercall.c already patched")
        return
    inc_anchor = '#include "extension/extension.h"\n'
    if inc_anchor not in s:
        print("FATAL: supercall.c include anchor missing")
        sys.exit(1)
    s = s.replace(inc_anchor,
                  inc_anchor + '#include "extension/susfs_extension.h"\n#include <linux/cred.h>\n',
                  1)
    kp_anchor = "static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)\n"
    if kp_anchor not in s:
        print("FATAL: reboot_handler_pre anchor missing")
        sys.exit(1)
    s = s.replace(kp_anchor, SUPERCALL_HELPER + kp_anchor, 1)
    if OLD_RETURN not in s:
        print("FATAL: reboot_handler_pre return block not found")
        sys.exit(1)
    s = s.replace(OLD_RETURN, NEW_RETURN, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("supercall.c: SUSFS_MAGIC reboot branch added")


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    patch_extension_h(base)
    patch_extension_c(base)
    patch_supercall(base)


if __name__ == "__main__":
    main()
