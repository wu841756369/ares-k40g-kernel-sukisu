#!/usr/bin/env python3
"""4.14: reboot kprobe pre_handler must use regs as-is.

supercall.c is written for the syscall-tracepoint convention, where the
callback's `regs` is a fake frame whose regs[0] holds the pointer to the real
pt_regs.  When the same handler is invoked as a kprobe pre_handler we already
have the real pt_regs, so PT_REAL_REGS() casts x0 (== KSU_INSTALL_MAGIC1 ==
0xdeadbeef) into a pointer and the very first dereference faults:

    Unable to handle kernel paging request at virtual address deadbeef
    pc : reboot_handler_pre+0x18

Patch the kprobe body to read the argument registers directly.
"""
import os
import sys

MARK = "KSU_414_REBOOT_KP_REGS"

OLD = "    struct pt_regs *real_regs = PT_REAL_REGS(regs);\n"

NEW = (
    "    /* " + MARK + ": kprobe pre_handler already receives the real pt_regs.\n"
    "     * PT_REAL_REGS() would treat magic1 (0xdeadbeef) as a pointer.\n"
    "     */\n"
    "    struct pt_regs *real_regs = regs;\n"
)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "supercall", "supercall.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("supercall.c already patched")
        return
    if OLD not in s:
        print("FATAL: anchor not found in supercall.c")
        sys.exit(1)
    s = s.replace(OLD, NEW, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("patched reboot kprobe regs")


if __name__ == "__main__":
    main()
