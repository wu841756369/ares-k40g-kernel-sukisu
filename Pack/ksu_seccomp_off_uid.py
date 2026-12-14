#!/usr/bin/env python3
"""Switch seccomp off for the manager process (all of its threads) the moment
it is crowned.

Root cause chain, straight from a bugreport:

  10220 6721 I KernelSU: ksud::cli: command: Debug { command: Su ... }
  10220 6721 E KernelSU: ksucalls: KernelSU driver install syscall was blocked
                          by seccomp
  10220 6721 E KernelSU: ksud::cli: Error: could not retrieve kernelsu driver fd

Nova installs its driver fd from a kprobe on reboot(2): ksud calls
reboot(0xDEADBEEF, 0xCAFEBABE, 0, &fd).  Android's app seccomp policy traps
reboot(2) before the syscall reaches the kernel's do_syscall path, so the probe
never runs and ksud aborts with "could not retrieve kernelsu driver fd".  This
happens *after* crowning, which is why the manager can show "working" while
every root request fails.

The filter has to go, because nothing about the filter can be negotiated from
inside the syscall it is blocking.  Two details matter:

  * Pin it to uid 10220 at crown time.  Doing this in the openat hook for
    arbitrary processes is what rebooted the device twice before.
  * Patch *every thread* of the process, not just -current.  Android apps are
    multithreaded; ksud is forked by whichever thread runs the command, and a
    child only inherits the mode of the thread that forked it.  A single-thread
    patch would still leave most forks filtered.

Idempotent.  Run after ksu_uid_fallback.py.

Usage: ksu_seccomp_off_uid.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_SECCOMP_OFF_UID"

OLD = "\tksu_set_manager_appid(KSU_MANAGER_UID_FALLBACK);\n"

NEW = (
    "\tksu_set_manager_appid(KSU_MANAGER_UID_FALLBACK);\n"
    "\t/* ==== KSU_414_SECCOMP_OFF_UID ==== */\n"
    "\t/*\n"
    "\t * Android's app seccomp policy traps reboot(2), which is exactly how\n"
    "\t * Nova installs the driver fd, so ksud can never connect.  Clear\n"
    "\t * TIF_SECCOMP instead of writing SECCOMP_MODE_DISABLED: 4.14 reaches\n"
    "\t * BUG() in __secure_computing()'s default branch on the next syscall\n"
    "\t * of that thread, which panics the device (pc : __secure_computing).\n"
    "\t * The filter stays allocated and is still freed at task exit.\n"
    "\t * Every thread is patched: a forked child only inherits the flag of\n"
    "\t * the thread that forked it.\n"
    "\t */\n"
    "#ifdef CONFIG_SECCOMP\n"
    "\t{\n"
    "\t\tstruct task_struct *t;\n"
    "\t\tint off = 0;\n"
    "\t\trcu_read_lock();\n"
    "\t\tfor_each_thread(current, t) {\n"
    "\t\t\tif (test_tsk_thread_flag(t, TIF_SECCOMP)) {\n"
    "\t\t\t\tclear_tsk_thread_flag(t, TIF_SECCOMP);\n"
    "\t\t\t\toff++;\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t\trcu_read_unlock();\n"
    "\t\tif (off)\n"
    "\t\t\tpr_emerg(\"ksu: TIF_SECCOMP cleared, tgid=%d threads=%d uid=%d\\n\",\n"
    "\t\t\t\t current->tgid, off, current_uid().val);\n"
    "\t}\n"
    "#endif\n"
    "\t/* ==== end KSU_414_SECCOMP_OFF_UID ==== */\n"
)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("setuid_hook.c already patched")
        return

    if "#include <linux/seccomp.h>" not in s:
        anchor = '#include <linux/kprobes.h>\n'
        if anchor in s:
            s = s.replace(anchor, anchor + '#include <linux/seccomp.h>\n', 1)
        else:
            s = s.replace('#include <linux/sched.h>\n',
                          '#include <linux/sched.h>\n#include <linux/seccomp.h>\n', 1)

    if OLD not in s:
        print("setuid_hook.c: uid fallback anchor missing")
        return
    s = s.replace(OLD, NEW, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("setuid_hook.c: seccomp-off (all threads) at manager crown installed")


if __name__ == "__main__":
    main()
