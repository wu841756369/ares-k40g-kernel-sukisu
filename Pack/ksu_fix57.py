#!/usr/bin/env python3
"""Build 57: rescue boot by disabling ksud init.rc execs (built-in zygisk loop).

Diagnosis of the Build 53 boot loop (23:18, device zh):
  * zygote keeps being restarted every ~5s; logcat shows
        zygisk-ptrace64 / zygiskd64 (root, PPID 1) intercepting zygote
        "zygisk-core64: HookContext::hook_plt failed"
        "zygiskd64: Zygote restarted, dropping companions..."
    so system_server crashes and init restarts zygote forever.
  * The built-in zygisk was enabled earlier from the manager (persisted in
    /data/adb).  The init.rc snippet injected by the kernel runs
    `ksud post-fs-data` as root as soon as the ksu type exists, and ksud
    then launches the NyaZygisk monitor/daemon.  Injection fails on this
    4.14 zygote -> boot loop (also the real reason fix55/fix56 "hung at
    the logo", not the policy timing).
  * No root is available while looping, so the flag cannot be turned off.

Fix: strip every `exec ... KSUD_PATH ...` line from KERNEL_SU_RC so init
never launches ksud post-fs-data/services.  Manager root does not depend
on it (manager execs ksud directly; allowlist is loaded by the workqueue
from fix50+).  Once booted with root, built-in zygisk can be switched off
from the manager, then a normal build can be restored.

Idempotent. Run after ksu_fix56.py.

Usage: ksu_fix57.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_FIX57"

OLD_RC = (
    "// clang-format off\n"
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

NEW_RC = (
    "// clang-format off\n"
    "/* KSU_414_FIX57: do not let init launch ksud post-fs-data/services.\n"
    " * With built-in zygisk enabled in /data/adb, post-fs-data starts\n"
    " * zygiskd/zygisk-ptrace64, whose injection breaks zygote on this 4.14\n"
    " * kernel and boot-loops the system.  Rescue build: no init.rc execs.\n"
    " */\n"
    "static const char KERNEL_SU_RC[] = \"\\n\";\n"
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
    print("ksud_integration.c: KERNEL_SU_RC execs disabled (fix57)")


if __name__ == "__main__":
    main()
