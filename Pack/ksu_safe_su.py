#!/usr/bin/env python3
"""ARES_SAFE_SU: keep only the syscall-table hooks needed for `su`.

S53 (stop_stage=53, i.e. before ksu_ksud_init) is the only build that boots.
S54+ runs ksu_ksud_init(), which installs 3 kprobes, 1 kretprobe on
security_load_policy (4.14 policydb surgery) and a 100ms delayed work.
pstore shows the device actually reaches framework (400s) but ends in a
hang_detect reboot with unmapped SELinux contexts -> those late hooks are the
cause, not the Zygisk flag.

This patch removes those late hooks while keeping:
  * read / fstat / setresuid / openat / execve / execveat syscall hooks (su + manager)
  * all earlier init stages (1..53)

Idempotent. Run after ksu_fix58.py.

Usage: ksu_safe_su.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "ARES_SAFE_SU"


def edit(path, pairs):
    s = open(path, encoding="utf-8").read()
    if MARK in s:
        print("%s already patched" % os.path.basename(path))
        return
    for old, new in pairs:
        if old not in s:
            print("FATAL: anchor missing in %s:\n%s" % (path, old))
            sys.exit(1)
        if s.count(old) != 1:
            print("FATAL: anchor not unique in %s (%d)" % (path, s.count(old)))
            sys.exit(1)
        s = s.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(s)
    print("%s patched" % os.path.basename(path))


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    pairs = [
        # input_event kprobe
        (
            '    ret = register_kprobe(&input_event_kp);\n'
            '    pr_info("ksud: input_event_kp: %d\\n", ret);\n',
            '    /* ARES_SAFE_SU: input_event_kp disabled (late kprobe) */\n'
            '    ret = 0;\n',
        ),
        # sys_execve kprobe
        (
            '    ret = register_kprobe(&ksu_su_kp);\n'
            '    pr_info("ksu su: sys_execve kprobe: %d\\n", ret);\n',
            '    /* ARES_SAFE_SU: ksu_su_kp disabled (execve covered by syscall hook) */\n'
            '    ret = 0;\n',
        ),
        # late sel work
        (
            '    schedule_work(&ksu_late_sel_work);\n',
            '    /* ARES_SAFE_SU: ksu_late_sel_work disabled */\n',
        ),
        # exec seccomp-clear kprobe
        (
            '    ret = register_kprobe(&ksu_exec_sec_kp);\n'
            '    pr_info("ksu su: exec seccomp-clear kprobe: %d\\n", ret);\n',
            '    /* ARES_SAFE_SU: ksu_exec_sec_kp disabled (late kprobe) */\n'
            '    ret = 0;\n',
        ),
        # security_load_policy kretprobe
        (
            '    ret = register_kretprobe(&ksu_414_policy_krp);\n'
            '    if (ret == 0)\n'
            '        ksu_414_policy_ret_hooked = 1;\n'
            '    pr_info("ksu 56: security_load_policy kretprobe: %d\\n", ret);\n',
            '    /* ARES_SAFE_SU: 414 policy kretprobe disabled (4.14 policydb surgery) */\n'
            '    ret = 0;\n'
            '    ksu_414_policy_ret_hooked = 0;\n',
        ),
        # delayed work (policydb + susfs init)
        (
            '\tschedule_delayed_work(&ksu_late_init_work, HZ / 10);\n',
            '\t/* ARES_SAFE_SU: ksu_late_init_work disabled (no policydb surgery, no susfs_init) */\n',
        ),
    ]
    edit(p, pairs)
    s = open(p, encoding="utf-8").read()
    for k in ("ARES_SAFE_SU: input_event", "ARES_SAFE_SU: ksu_su_kp",
              "ARES_SAFE_SU: ksu_late_sel_work", "ARES_SAFE_SU: ksu_exec_sec_kp",
              "ARES_SAFE_SU: 414 policy", "ARES_SAFE_SU: ksu_late_init_work"):
        if k not in s:
            print("VERIFY FAIL:", k)
            sys.exit(1)
    # ensure syscall hooks retained
    for k in ("ksu_syscall_table_hook(__NR_execve", "ksu_syscall_table_hook(__NR_setresuid"):
        if k not in s:
            print("VERIFY FAIL (missing su hook):", k)
            sys.exit(1)
    print("ksu_safe_su: verified 6 hooks removed, su syscall hooks kept")


if __name__ == "__main__":
    main()
