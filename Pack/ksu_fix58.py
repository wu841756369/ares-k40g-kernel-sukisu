#!/usr/bin/env python3
"""Build 58: restore ksud init.rc execs (post-fs-data / services / boot-completed).

Built-in zygisk is now disabled (ksud zygisk off) so post-fs-data will no
longer launch zygiskd/zygisk-ptrace64 and the zygote boot loop cannot trigger.
Modules' post-fs-data.sh / service.sh need these init.rc entries.

Reverses ksu_fix57.py. Idempotent. Run after ksu_fix57.py.

Usage: ksu_fix58.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_FIX58"

OLD_RC = (
    "// clang-format off\n"
    "/* KSU_414_FIX57: do not let init launch ksud post-fs-data/services.\n"
    " * With built-in zygisk enabled in /data/adb, post-fs-data starts\n"
    " * zygiskd/zygisk-ptrace64, whose injection breaks zygote on this 4.14\n"
    " * kernel and boot-loops the system.  Rescue build: no init.rc execs.\n"
    " */\n"
    "static const char KERNEL_SU_RC[] = \"\\n\";\n"
    "// clang-format on\n"
)

NEW_RC = (
    "// clang-format off\n"
    "/* KSU_414_FIX58: restore ksud init.rc execs (post-fs-data / services /\n"
    " * boot-completed).  Built-in zygisk is kept disabled in /data/adb so\n"
    " * post-fs-data no longer starts zygiskd (KSU_414_FIX57 rescue removed).\n"
    " */\n"
    "static const char KERNEL_SU_RC[] =\n"
    "    \"\\n\"\n"
    "    \"on post-fs-data\\n\"\n"
    "    \"    start logd\\n\"\n"
    "    // We should wait for the post-fs-data finish\n"
    "    \"    exec u:r:\" KERNEL_SU_DOMAIN \":s0 root -- \" KSUD_PATH \" post-fs-data\\n\"\n"
    "    \"\\n\"\n"
    "    \"on nonencrypted\\n\"\n"
    "    \"    exec u:r:\" KERNEL_SU_DOMAIN \":s0 root -- \" KSUD_PATH \" services\\n\"\n"
    "    \"\\n\"\n"
    "    \"on property:vold.decrypt=trigger_restart_framework\\n\"\n"
    "    \"    exec u:r:\" KERNEL_SU_DOMAIN \":s0 root -- \" KSUD_PATH \" services\\n\"\n"
    "    \"\\n\"\n"
    "    \"on property:sys.boot_completed=1\\n\"\n"
    "    \"    exec u:r:\" KERNEL_SU_DOMAIN \":s0 root -- \" KSUD_PATH \" boot-completed\\n\"\n"
    "    \"\\n\"\n"
    "    \"\\n\";\n"
    "// clang-format on\n"
)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c: already patched")
        return
    if s.count(OLD_RC) != 1:
        print("FATAL: KERNEL_SU_RC anchor count=%d" % s.count(OLD_RC))
        sys.exit(1)
    s = s.replace(OLD_RC, NEW_RC, 1)
    open(p, "w", encoding="utf-8", newline="").write(s)
    print("ksud_integration.c: KERNEL_SU_RC restored (fix58)")


if __name__ == "__main__":
    main()
