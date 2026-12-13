#!/usr/bin/env python3
"""Hand ksud its driver fd even after the ksud execve hook is switched off.

`ksu_stop_ksud_execve_hook()` is called the moment the first zygote is exec'd
(ksud_integration.c), i.e. right after /data is prepared.  Every later ksud
launch -- exactly the ones the manager triggers when you tap "su" -- therefore
skips ksu_execve_hook_ksud(), so the fd preinstall placed there never runs and
ksud falls back to the reboot(2)-magic install, which seccomp blocks:

    ksud::ksucalls: KernelSU driver install syscall was blocked by seccomp

Fix: do the check in ksu_hook_execve_common(), which is driven by our own
execve table hook and is *not* gated by that static key.  Any execve whose
path contains "ksud" queues a task_work that installs the driver fd; ksud then
finds it by scanning /proc/self/fd and never calls the blocked syscall.

Idempotent.  Run after ksu_su_414.py.

Usage: ksu_ksud_fd2.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_KSUD_FD2"

BLOCK = '''/* ==== KSU_414_KSUD_FD2 ==== */
	/*
	 * Not gated by ksud_execve_key: that key is disabled as soon as zygote
	 * starts, and the manager launches ksud long after that.
	 *
	 * The path buffer must be generous: the manager's own ksud lives in its
	 * private dir (/data/data/com.sukisu.nova/files/ksud, 39 chars), and a
	 * 32-byte read truncated it before the "ksud" part -- the hook silently
	 * matched nothing.
	 */
	if (filename_user && *filename_user && current_uid().val >= 10000) {
		char kp[160];
		long klen = strncpy_from_user(kp, (const char __user *)untagged_addr((unsigned long)*filename_user),
					      sizeof(kp) - 1);

		if (klen > 0) {
			kp[klen] = 0;
			if (ksu_fd2_trace < 30) {
				ksu_fd2_trace++;
				pr_info("KSUEXEC uid=%d comm=%s path=%s\\n", current_uid().val, current->comm, kp);
			}
			if (strstr(kp, "ksu")) {
				pr_info("ksu: ksud execve %s, preinstall fd\\n", kp);
				ksu_schedule_fd_install();
			}
		}
	}
/* ==== end KSU_414_KSUD_FD2 ==== */

'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "hook", "syscall_event_bridge.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("syscall_event_bridge.c already patched")
        return

    if "ksu_schedule_fd_install" not in s:
        s = s.replace('#include "hook/syscall_hook.h"\n',
                      '#include "hook/syscall_hook.h"\n'
                      '/* KSU_414_KSUD_FD2 */\n'
                      'extern void ksu_schedule_fd_install(void);\n'
                      'static int ksu_fd2_trace;\n', 1)
    if "#include <linux/uaccess.h>" not in s:
        s = s.replace('#include <linux/ptrace.h>\n',
                      '#include <linux/ptrace.h>\n#include <linux/uaccess.h>\n', 1)

    fn = "ksu_hook_execve_common(int orig_nr, const struct pt_regs *regs, bool execveat)"
    i = s.find(fn)
    if i < 0:
        print("syscall_event_bridge.c: function not found")
        return
    brace = s.find("{", i)
    if brace < 0:
        print("syscall_event_bridge.c: brace not found")
        return
    j = s.find("long ret;", brace)
    if j < 0:
        print("syscall_event_bridge.c: long ret not found")
        return
    j = s.find("\n", j) + 1

    s = s[:j] + BLOCK + s[j:]
    open(p, "w", encoding="utf-8").write(s)
    print("syscall_event_bridge.c patched")


if __name__ == "__main__":
    main()
