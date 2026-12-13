#!/usr/bin/env python3
"""Give ksud its fd from the openat path by process name.

The execve-based preinstall never fires on this device even though
patch syscall 221/281 succeed and no KSUEXEC line appears -- so the execve
hook is installed but its body is not seeing these launches.  Stop relying on
it.

ksud always runs with task name "ksud" (exec sets comm from the basename), and
it issues plenty of openat() calls immediately after starting.  openat is
already patched by us and is proven safe for the task_work fd install (that is
how the manager itself got fd 84).  So: on openat, if comm contains "ksud",
queue the fd install -- ratelimited to one per 500 ms so a long-running ksud
does not leak fds.

Idempotent.  Run after ksu_ksud_fd2.py.

Usage: ksu_ksud_fd3.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_KSUD_FD3"

HELPER = '''/* ==== KSU_414_KSUD_FD3 ==== */
/*
 * ksud's comm is "ksud"; it opens files right after being exec'd.  Hand it the
 * driver fd here instead of relying on the (never-firing) execve hook.
 */
void ksu_maybe_fd_for_ksud(void)
{
	static unsigned long ksu_ksud_last;

	if (!strstr(current->comm, "ksud"))
		return;
	if (time_before(jiffies, ksu_ksud_last + HZ / 2))
		return;
	ksu_ksud_last = jiffies;

	pr_info("ksu: ksud openat, preinstall fd for pid %d\\n", current->pid);
	ksu_schedule_fd_install();
}
/* ==== end KSU_414_KSUD_FD3 ==== */

'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"

    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK not in s:
        i = s.find("int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)")
        if i < 0:
            print("setuid_hook.c: anchor missing")
            return
        s = s[:i] + HELPER + s[i:]
        open(p, "w", encoding="utf-8").write(s)
        print("setuid_hook.c patched")
    else:
        print("setuid_hook.c already patched")

    h = os.path.join(base, "hook", "setuid_hook.h")
    hs = open(h, encoding="utf-8").read()
    if "ksu_maybe_fd_for_ksud" not in hs:
        anchor = "bool ksu_crown_by_pkg(void);\n"
        if anchor not in hs:
            print("setuid_hook.h: anchor missing")
            return
        hs = hs.replace(anchor, anchor + "void ksu_maybe_fd_for_ksud(void);\n", 1)
        open(h, "w", encoding="utf-8").write(hs)

    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if "KSU_414_KSUD_FD3" in s:
        print("ksud_integration.c already patched")
        return
    old = '''	if (unlikely(!ksu_is_manager_appid_valid()) && ksu_crown_by_pkg()) {'''
    if old not in s:
        print("ksud_integration.c: openat crown anchor missing")
        return
    s = s.replace(old, "\tksu_maybe_fd_for_ksud();\n\n" + old, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c patched")


if __name__ == "__main__":
    main()
