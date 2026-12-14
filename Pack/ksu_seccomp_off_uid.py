#!/usr/bin/env python3
"""Switch seccomp off for the manager task only, at the exact moment it is
crowned.

Root cause chain now fully visible in a bugreport:

  10220 6721 I KernelSU: ksud::cli: command: Debug { command: Su ... }
  10220 6721 E KernelSU: ksud::ksucalls: KernelSU driver install syscall
                          was blocked by seccomp
  10220 6721 E KernelSU: ksud::cli: Error: could not retrieve kernelsu driver fd

Nova installs its driver fd from a kprobe on reboot(2) -- ksud calls
reboot(0xDEADBEEF, 0xCAFEBABE, 0, &fd).  Android's app seccomp policy traps
reboot(2) before the syscall ever reaches the kernel's do_syscall path, so the
kprobe never runs and ksud dies with "could not retrieve kernelsu driver fd".
That happens after crowning, which is why the manager can report "working"
while every root request fails.

Disabling the filter is the only lever that does not need the syscall to get
through first.  The earlier attempt at this rebooted the device because it ran
in the openat hook for arbitrary processes; here it is pinned to the crowned
manager task (uid 10220) and executes at most once per task, since the mode is
already DISABLED afterwards.  Child processes (ksud) inherit the mode through
copy_seccomp(), so ksud's reboot(2) reaches the kprobe.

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
    "\t * Nova installs the driver fd.  Turn the filter off for this task\n"
    "\t * (and its children) so ksud's reboot(2) reaches the kprobe.\n"
    "\t */\n"
    "#ifdef CONFIG_SECCOMP\n"
    "\tif (current->seccomp.mode == SECCOMP_MODE_FILTER) {\n"
    "\t\tcurrent->seccomp.mode = SECCOMP_MODE_DISABLED;\n"
    "\t\tpr_emerg(\"ksu: seccomp off for manager pid=%d uid=%d\\n\",\n"
    "\t\t\t current->pid, current_uid().val);\n"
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
    print("setuid_hook.c: seccomp-off at manager crown installed")


if __name__ == "__main__":
    main()
