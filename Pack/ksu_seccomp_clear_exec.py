#!/usr/bin/env python3
"""Clear TIF_SECCOMP on the ksud process as it is exec'd.

Crowning the manager clears the flag on the app's threads, but ksud is a fresh
exec: it inherits the flag of the thread that forked it, and the manager's
binder pool spawns it from an arbitrary thread.  Clearing it in the execve
pre-handler guarantees the ksud image starts without a filter, which is the
only way its reboot(0xDEADBEEF, 0xCAFEBABE) reaches the reboot kprobe and hands
back a driver fd.

Only the flag is touched -- never seccomp.mode, whose DISABLED value is what
triggered `BUG: 0` at __secure_computing+0xbc in the previous image.

Idempotent.  Run after ksu_execve_kprobe.py.

Usage: ksu_seccomp_clear_exec.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_SECCOMP_CLEAR_EXEC"
MANAGER_UID = "10220"

BLOCK = '''/* ==== KSU_414_SECCOMP_CLEAR_EXEC ==== */
/*
 * ksud inherits TIF_SECCOMP from whichever manager thread forked it, and a
 * filtered ksud cannot call reboot(2), so Nova can never hand it a driver fd.
 * Clear the flag in the execve pre-handler: from the new image onwards the
 * process takes syscalls straight into the kernel.
 */
static int ksu_exec_sec_pre(struct kprobe *p, struct pt_regs *regs)
{
	if ((int)(current_uid().val % 100000) != __UID__)
		return 0;
	if (test_tsk_thread_flag(current, TIF_SECCOMP)) {
		clear_tsk_thread_flag(current, TIF_SECCOMP);
		pr_emerg("ksu: TIF_SECCOMP cleared for exec pid=%d\\n", current->pid);
	}
	return 0;
}

static struct kprobe ksu_exec_sec_kp = {
	.symbol_name = SYS_EXECVE_SYMBOL,
	.pre_handler = ksu_exec_sec_pre,
};
/* ==== end KSU_414_SECCOMP_CLEAR_EXEC ==== */

'''.replace("__UID__", MANAGER_UID)

INSTALL = '''    ret = register_kprobe(&ksu_exec_sec_kp);
    pr_info("ksu su: exec seccomp-clear kprobe: %d\\n", ret);
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    if "#include <linux/thread_info.h>" not in s:
        s = s.replace('#include <linux/kprobes.h>\n',
                      '#include <linux/kprobes.h>\n'
                      '#include <linux/thread_info.h>\n'
                      '#include <linux/sched/signal.h>\n', 1)

    i = s.find("void __init ksu_ksud_init()")
    if i < 0:
        print("ksud_integration.c: ksu_ksud_init not found")
        return
    s = s[:i] + BLOCK + s[i:]

    anchor = 'pr_info("ksu su: sys_execve kprobe: %d\\n", ret);'
    j = s.find(anchor)
    if j < 0:
        anchor = 'pr_info("ksu su: selinux rules applied\\n");'
        j = s.find(anchor)
    if j < 0:
        print("ksud_integration.c: install anchor missing")
        return
    j = s.find("\n", j) + 1
    s = s[:j] + INSTALL + s[j:]

    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c: exec-time seccomp clear installed")


if __name__ == "__main__":
    main()
