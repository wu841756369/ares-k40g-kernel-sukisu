#!/usr/bin/env python3
"""Fix the kprobe symbol names for pre-4.17 kernels.

Nova's arch.h hardcodes the 4.17+ names:

    #define REBOOT_SYMBOL     "__arm64_sys_reboot"
    #define SYS_READ_SYMBOL   "__arm64_sys_read"
    #define SYS_EXECVE_SYMBOL "__arm64_sys_execve"
    #define SYS_FSTAT_SYMBOL  "__arm64_sys_newfstat"

On 4.14 arm64 the SYSCALL_DEFINE helpers still expand to the plain names
(`sys_reboot`, `sys_read`, `sys_execve`, `sys_newfstat`); the `__arm64_`
prefix only appears after the 4.17 rework.  register_kprobe() therefore failed
with -ENOENT for every one of them, which is why:

  * "reboot kprobe registered successfully" never showed up in kmsg,
  * ksud never received a driver fd from reboot(0xDEADBEEF, 0xCAFEBABE),
  * our execve kprobe ("ksu su: sys_execve kprobe") never fired either.

The reference image you supplied has these probes working, so its kernel was
built with the correct 4.14 spelling.  Do the same.

Idempotent.  Run first, before any other Nova patch.

Usage: ksu_414_symbols.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_SYMBOLS"

NEW = '''/* ==== KSU_414_SYMBOLS ==== */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
/* 4.14 arm64: plain names, and fstat is spelled "newfstat". */
#define REBOOT_SYMBOL "sys_reboot"
#define SYS_READ_SYMBOL "sys_read"
#define SYS_EXECVE_SYMBOL "sys_execve"
#define SYS_FSTAT_SYMBOL "sys_newfstat"
#else
#define REBOOT_SYMBOL "__arm64_sys_reboot"
#define SYS_READ_SYMBOL "__arm64_sys_read"
#define SYS_EXECVE_SYMBOL "__arm64_sys_execve"
#define SYS_FSTAT_SYMBOL "__arm64_sys_newfstat"
#endif
/* ==== end KSU_414_SYMBOLS ==== */'''

PAT = re.compile(
    r'#define\s+REBOOT_SYMBOL\s+"__arm64_sys_reboot".*?'
    r'#define\s+SYS_FSTAT_SYMBOL\s+"__arm64_sys_newfstat"',
    re.S,
)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "include", "arch.h")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("arch.h already patched")
        return
    m = PAT.search(s)
    if not m:
        print("arch.h: arm64 symbol block not found")
        return
    s = s[:m.start()] + NEW + s[m.end():]
    open(p, "w", encoding="utf-8").write(s)
    print("arch.h: 4.14 kprobe symbols installed")


if __name__ == "__main__":
    main()
