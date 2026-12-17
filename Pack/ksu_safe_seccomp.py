#!/usr/bin/env python3
"""ARES_SAFE_SECCOMP: remove the 4.14 kernel-panic trigger on manager launch.

Root cause (confirmed from source + sys.boot.reason=kernel_panic):
  ksu_sys_read_414() -> ksu_crown_by_pkg() succeeds on the manager's first
  read -> ksu_seccomp_disable_current() writes SECCOMP_MODE_DISABLED.
  On kernel 4.14 the next syscall hits BUG() in __secure_computing() default
  branch -> instant kernel panic. That is why the device boots fine until the
  SukiSU-Nova manager is opened.

The manager's seccomp is ALREADY neutralised safely at crown time by
KSU_414_SECCOMP_OFF_UID (clear TIF_SECCOMP for all threads, no policy write).
So the SECCOMP_MODE_DISABLED call is both redundant and fatal. Neutralise it.

This patch does NOT touch sepolicy, policydb, cred, allowlist or any of the
6 hooks disabled by ksu_safe_su.py.

Idempotent. Run after ksu_safe_su.py.

Usage: ksu_safe_seccomp.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "ARES_SAFE_SECCOMP"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("%s already patched" % os.path.basename(p))
        return

    old = (
        "\tif (ksu_crown_by_pkg()) {\n"
        "\t\tksu_seccomp_disable_current();\n"
        "\t\tksu_install_fd();\n"
        "\t}"
    )
    new = (
        "\tif (ksu_crown_by_pkg()) {\n"
        "\t\t/* ARES_SAFE_SECCOMP: SECCOMP_MODE_DISABLED panics 4.14 in\n"
        "\t\t * __secure_computing(); TIF_SECCOMP was already cleared at\n"
        "\t\t * crown time by KSU_414_SECCOMP_OFF_UID. */\n"
        "\t\tschedule_work(&stop_input_hook_work);\n"
        "\t\tksu_install_fd();\n"
        "\t}"
    )
    if old not in s:
        print("FATAL: crown/seccomp anchor missing")
        sys.exit(1)
    if s.count(old) > 1:
        print("FATAL: crown/seccomp anchor not unique (%d)" % s.count(old))
        sys.exit(1)
    s = s.replace(old, new, 1)
    open(p, "w", encoding="utf-8").write(s)

    s = open(p, encoding="utf-8").read()
    if MARK not in s:
        print("VERIFY FAIL: marker missing")
        sys.exit(1)
    # ensure no remaining call site of the fatal helper
    if "\t\tksu_seccomp_disable_current();" in s:
        print("VERIFY FAIL: fatal seccomp call still present")
        sys.exit(1)
    print("ksu_safe_seccomp: neutralised SECCOMP_MODE_DISABLED call site")


if __name__ == "__main__":
    main()
