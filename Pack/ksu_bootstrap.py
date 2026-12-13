#!/usr/bin/env python3
"""Bootstrap the KSU manager on 4.14 builtin kernels without preinit/ksud.

Why this is needed
------------------
On a pre-4.17 arm64 tree Nova expects the manager to obtain the KSU driver fd
before it can answer any ioctl.  The fd is installed by the kernel when a
process setresuid()s to the *manager* uid, but the manager uid itself is only
learned from ``track_throne()`` -- which upstream runs from the ksud boot
chain (preinit runner -> ksud -> ioctl).  On this device that chain either
panics (preinit runner swapped into PID 1) or never runs (preinit disabled),
so ``ksu_manager_appid`` stays KSU_INVALID_APPID forever:

  * is_uid_manager() is always false        -> no fd is ever installed
  * the app scans /proc/self/fd, finds no   -> manager shows "not installed"

This script closes the loop inside the kernel:

1. ``ksu_try_bootstrap_manager()`` lazily runs ``track_throne(false)`` from the
   setresuid path once /data is mounted (it opens /data/system/packages.list as
   a readiness probe).  That reads the manager package + its signing cert and
   calls ksu_set_manager_appid().
2. ``__NR_setresuid`` is patched in sys_call_table to a native-argument
   trampoline so the check also works when the sys_enter tracepoint /
   dispatcher path is unavailable on 4.14.

Both parts are idempotent.

Usage: ksu_bootstrap.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_MANAGER_BOOTSTRAP"

HELPER = '''/* ==== {mark} ==== */
/*
 * 4.14 builtin: learn the manager uid from /data/system/packages.list as soon
 * as /data is visible, so setresuid() can install the KSU fd afterwards.
 * Without this the fd is never installed and the app reports "not installed".
 */
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include "ksu.h"
#include "manager/throne_tracker.h"

#define KSU_BOOT_PKGS "/data/system/packages.list"

static unsigned long ksu_bootstrap_last_jiffy;

/*
 * Fallback for when track_throne() cannot crown the package (signing hash
 * mismatch on a locally rebuilt manager APK).  Match the package name in
 * packages.list directly -- this device is single-user and self-built.
 */
static void ksu_bootstrap_by_package(void)
{{
	struct file *fp;
	char *buf;
	loff_t off = 0;
	ssize_t n;
	size_t len = 0;
	char *p;
	const size_t cap = 1 << 20;

	buf = vmalloc(cap);
	if (!buf)
		return;

	fp = filp_open(KSU_BOOT_PKGS, O_RDONLY, 0);
	if (IS_ERR(fp)) {{
		vfree(buf);
		return;
	}}

	while (len < cap - 1) {{
		n = kernel_read(fp, buf + len, cap - 1 - len, &off);
		if (n <= 0)
			break;
		len += n;
	}}
	filp_close(fp, NULL);
	if (!len) {{
		vfree(buf);
		return;
	}}
	buf[len] = 0;

	p = buf;
	while (p && *p) {{
		char *nl = strchr(p, '\\n');
		char *sp;

		if (nl)
			*nl = 0;
		sp = strchr(p, ' ');
		if (sp) {{
			u32 uid;

			*sp = 0;
			if (!strcmp(p, KSU_PACKAGE_NAME) && !kstrtou32(sp + 1, 10, &uid)) {{
				ksu_set_manager_appid(uid);
				pr_info("ksu bootstrap: appid=%u by package name\\n", uid);
				break;
			}}
		}}
		if (!nl)
			break;
		p = nl + 1;
	}}
	vfree(buf);
}}

static void ksu_try_bootstrap_manager(void)
{{
	struct file *probe;

	if (unlikely(ksu_is_manager_appid_valid()))
		return;
	if (time_before(jiffies, ksu_bootstrap_last_jiffy + HZ / 5))
		return;
	ksu_bootstrap_last_jiffy = jiffies;

	if (!ksu_cred)
		return;

	/* /data must be mounted (post-fs-data or later) before this can work. */
	probe = filp_open("/data/system/packages.list", O_RDONLY, 0);
	if (IS_ERR(probe))
		return;
	filp_close(probe, NULL);

	track_throne(false);

	if (!ksu_is_manager_appid_valid())
		ksu_bootstrap_by_package();

	pr_info("ksu bootstrap: manager appid=%d (%s)\\n", ksu_get_manager_appid(),
		ksu_is_manager_appid_valid() ? "ok" : "invalid");
}}
/* ==== end {mark} ==== */

'''

CALL = '''	ksu_try_bootstrap_manager();

'''

HOOK = '''/* ==== {mark} ==== */
/*
 * Native setresuid trampoline.  Reached either directly from sys_call_table
 * (installed by ksu_ksud_init) or through ksu_call_orig_syscall() when the
 * dispatcher already routed the call, so native argument order is guaranteed.
 */
static long (*ksu_orig_setresuid_native)(uid_t, uid_t, uid_t);

static long __nocfi ksu_sys_setresuid_414(uid_t ruid, uid_t euid, uid_t suid)
{{
	uid_t old_uid = current_uid().val;
	long ret;

	if (!ksu_orig_setresuid_native)
		return -ENOSYS;

	ret = ksu_orig_setresuid_native(ruid, euid, suid);
	if (ret < 0)
		return ret;

	ksu_handle_setresuid(old_uid, current_uid().val);
	return ret;
}}
/* ==== end {mark} ==== */

'''

INSTALL = '''    ksu_syscall_table_hook(__NR_setresuid, (syscall_fn_t)ksu_sys_setresuid_414,
                           (syscall_fn_t *)&ksu_orig_setresuid_native);
    pr_info("ksu bootstrap: setresuid native hook installed\\n");
'''

INCLUDE = '#include "hook/setuid_hook.h"\n'


def patch_setuid(base):
    p = os.path.join(base, "hook", "setuid_hook.c")
    if not os.path.exists(p):
        return "setuid_hook.c not found"
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "setuid_hook.c already patched"

    m = re.search(r"int ksu_handle_setresuid\(uid_t old_uid, uid_t new_uid\)\s*\{\s*\n", s)
    if not m:
        return "setuid_hook.c: ksu_handle_setresuid anchor missing"

    s = s[:m.start()] + HELPER.format(mark=MARK) + s[m.start():]
    m = re.search(r"int ksu_handle_setresuid\(uid_t old_uid, uid_t new_uid\)\s*\{\s*\n", s)
    s = s[:m.end()] + CALL + s[m.end():]

    open(p, "w", encoding="utf-8").write(s)
    return "setuid_hook.c patched"


def patch_ksud(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    if not os.path.exists(p):
        return "ksud_integration.c not found"
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "ksud_integration.c already patched"

    if '#include "hook/setuid_hook.h"' not in s:
        m = re.search(r'#include "hook/syscall_hook\.h"\n', s)
        if m:
            s = s[:m.end()] + INCLUDE + s[m.end():]

    m = re.search(r"void __init ksu_ksud_init\(\)\s*\{\s*int ret;\s*\n", s)
    if not m:
        return "ksud_integration.c: ksu_ksud_init anchor missing"
    s = s[:m.start()] + HOOK.format(mark=MARK) + s[m.start():]

    m2 = re.search(r"\n[ \t]*INIT_WORK\(&stop_input_hook_work, do_stop_input_hook\);\n[ \t]*\}\n", s)
    if not m2:
        return "ksud_integration.c: ksu_ksud_init tail anchor missing"
    s = s[:m2.start()] + "\n    INIT_WORK(&stop_input_hook_work, do_stop_input_hook);\n" + INSTALL + "}\n" + s[m2.end():]

    open(p, "w", encoding="utf-8").write(s)
    return "ksud_integration.c patched"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    print(patch_setuid(base))
    print(patch_ksud(base))


if __name__ == "__main__":
    main()
