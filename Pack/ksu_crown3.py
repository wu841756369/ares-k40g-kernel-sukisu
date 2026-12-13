#!/usr/bin/env python3
"""Hook openat so the manager can be crowned after setArgV0().

Zygote calls setresuid() *before* setArgV0(), so at setresuid time argv[0] is
still the zygote command line -- crowning there can never see the package
name.  The read()/fstat() hooks are gone by then too: stop_init_rc_hook()
restores them at t=3.35s, long before any app starts.

openat() is the first thing a freshly specialised app does and the syscall
entry stays patched for the whole uptime, so crown there: the check is a single
global load once the manager is known.

Idempotent.  Run after ksu_crown2.py.

Usage: ksu_crown3.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_CROWN3"

BLOCK = '''/* ==== KSU_414_CROWN3 ==== */
/*
 * openat is called by every freshly forked app after setArgV0() rewrote
 * argv[0]; the setresuid path runs before that, and read/fstat are restored
 * once init.rc has been parsed.  So this is the only reliable place to learn
 * which uid is the manager at boot.
 */
static long (*ksu_orig_openat_native)(int dfd, const char __user *filename, int flags, int mode);

static long __nocfi ksu_sys_openat_414(int dfd, const char __user *filename, int flags, int mode)
{
	long ret;

	if (!ksu_orig_openat_native)
		return -ENOSYS;

	ret = ksu_orig_openat_native(dfd, filename, flags, mode);

	/* Crown only: write the manager appid and return.  Touching seccomp or
	 * the fd table from inside the open path rebooted the device, and Nova's
	 * own setresuid branch installs the fd anyway once the appid is known. */
	if (unlikely(!ksu_is_manager_appid_valid()) && ksu_crown_by_pkg()) {
		/* The app already passed setresuid() before its argv[0] became the
		 * package name, so Nova's setuid branch will never fire for this
		 * process -- hand it the fd from task_work (after openat returns). */
		ksu_schedule_fd_install();
	}

	return ret;
}
/* ==== end KSU_414_CROWN3 ==== */

'''

INSTALL = '''    ksu_syscall_table_hook(__NR_openat, (syscall_fn_t)ksu_sys_openat_414,
                           (syscall_fn_t *)&ksu_orig_openat_native);
    pr_info("ksu crown3: openat hook installed\\n");
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    m = re.search(r"void __init ksu_ksud_init\(\)\s*\{\s*int ret;\s*\n", s)
    if not m:
        print("ksud_integration.c: ksu_ksud_init anchor missing")
        return
    s = s[:m.start()] + BLOCK + s[m.start():]

    m2 = re.search(r"\n[ \t]*pr_info\(\"ksu bootstrap: setresuid native hook installed", s)
    if not m2:
        print("ksud_integration.c: install anchor missing")
        return
    ins = s.find('\n', m2.start() + 1)
    # insert right after the pr_info(...) statement line
    m3 = re.search(r"pr_info\(\"ksu bootstrap: setresuid native hook installed[^\n]*\);\n", s)
    if not m3:
        print("ksud_integration.c: pr_info line not closed")
        return
    s = s[:m3.end()] + INSTALL + s[m3.end():]

    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c patched")


if __name__ == "__main__":
    main()
