#!/usr/bin/env python3
"""Crown the manager from /proc/self/cmdline, not from comm.

The KSUCD| trace on the device shows the setresuid trampoline firing 41 times
with real app uids, but every line reads ``comm=main`` -- Android sets every
app process' task name to "main", so matching on comm can never identify the
manager.

Android *does* rewrite argv[0] to the package name (setArgV0), which lives at
mm->arg_start and is what /proc/self/cmdline returns.  So:

  * ksu_proc_cmdline() copies it out of mm->arg_start;
  * ksu_crown_by_pkg() crowns the uid when it contains "sukisu";
  * the read() trampoline calls it -- read is the first thing an app does and
    by then argv[0] is already the package name.  On a fresh crown we disable
    seccomp and install the driver fd right there, so the manager finds
    [ksu_driver] the next time it scans its fd table.

Idempotent.  Run after ksu_manager_hard.py.

Usage: ksu_cmdline.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_CMDLINE"

HELPER = '''/* ==== KSU_414_CMDLINE ==== */
/*
 * comm is useless on Android ("main" for every app), so read argv[0], which
 * setArgV0() rewrites to the package name -- exactly what /proc/self/cmdline
 * shows.
 */
static int ksu_proc_cmdline(char *buf, int size)
{{
	struct mm_struct *mm = current->mm;
	unsigned long len;
	char *p;

	if (!mm || !mm->arg_start || size < 2)
		return -EINVAL;

	/* arg_end is the end of argv+envp, usually several KB -- take the head */
	len = mm->arg_end - mm->arg_start;
	if (!len)
		return -EINVAL;
	if (len > (unsigned long)size - 1)
		len = (unsigned long)size - 1;

	/*
	 * Do NOT take mm->mmap_sem here: copy_from_user may fault on an unmapped
	 * stack page and fault handling takes the write lock itself -- holding
	 * the read lock deadlocks the process (watchdog rebooted the device).
	 * strndup_user faults safely on its own.
	 */
	p = strndup_user((const char __user *)mm->arg_start, len);
	if (IS_ERR(p))
		return PTR_ERR(p);
	strscpy(buf, p, size);
	kfree(p);
	return 0;
}}

bool ksu_crown_by_pkg(void)
{{
	static unsigned long ksu_crown_last;
	char cmd[64];

	if (ksu_is_manager_appid_valid())
		return false;
	/* openat is hot: probe at most 5 times a second */
	if (time_before(jiffies, ksu_crown_last + HZ / 5))
		return false;
	ksu_crown_last = jiffies;
	if (ksu_proc_cmdline(cmd, sizeof(cmd)))
		return false;
	if (!strstr(cmd, "sukisu"))
		return false;

	ksu_set_manager_appid(current_uid().val % KSU_PER_USER_RANGE);
	pr_info("ksu: crowned uid=%d cmdline=%s appid=%d\\n", current_uid().val, cmd,
		ksu_get_manager_appid());
	return true;
}}
/* ==== end KSU_414_CMDLINE ==== */

'''


def patch_setuid(base):
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "setuid_hook.c already patched"

    m = re.search(r"int ksu_handle_setresuid\(uid_t old_uid, uid_t new_uid\)\s*\{\s*\n", s)
    if not m:
        return "setuid_hook.c: anchor missing"
    s = s[:m.start()] + HELPER.format(mark=MARK) + s[m.start():]

    if "#include <linux/mm.h>" not in s:
        s = s.replace('#include <linux/sched.h>\n', '#include <linux/sched.h>\n#include <linux/mm.h>\n', 1)

    open(p, "w", encoding="utf-8").write(s)

    h = os.path.join(base, "hook", "setuid_hook.h")
    hs = open(h, encoding="utf-8").read()
    if "ksu_crown_by_pkg" not in hs:
        anchor = "void ksu_seccomp_disable_current(void);\n"
        if anchor not in hs:
            return "setuid_hook.h anchor missing"
        hs = hs.replace(anchor, anchor + "bool ksu_crown_by_pkg(void);\n", 1)
        if "#include <linux/types.h>" in hs and "stdbool" not in hs:
            pass
        open(h, "w", encoding="utf-8").write(hs)
    return "setuid_hook.c/h patched"


def patch_read(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "ksud_integration.c already patched"

    m = re.search(r"static long ksu_sys_read_414\(unsigned int fd, char __user \*buf, size_t count\)\s*\{\s*\n", s)
    if not m:
        return "ksud_integration.c: read trampoline missing"

    # keep declarations ahead of statements (-std=gnu89)
    m2 = re.search(r"struct pt_regs r;\s*\n", s[m.end():])
    if not m2:
        return "ksud_integration.c: read trampoline body anchor missing"
    ins = m.end() + m2.end()

    s = s[:ins] + (
        '\n\t/* KSU_414_CMDLINE: first read of an app is a safe place to learn\n'
        '\t * who the manager is; arm it the moment we crown it. */\n'
        '\tif (ksu_crown_by_pkg()) {\n'
        '\t\tksu_seccomp_disable_current();\n'
        '\t\tksu_install_fd();\n'
        '\t}\n'
    ) + s[ins:]

    open(p, "w", encoding="utf-8").write(s)
    return "ksud_integration.c patched"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    print(patch_setuid(base))
    print(patch_read(base))


if __name__ == "__main__":
    main()
