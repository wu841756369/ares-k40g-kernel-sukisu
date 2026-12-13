#!/usr/bin/env python3
"""Instrument KernelSU 4.14 init for staged bisection.

Adds a `kernelsu.stop_stage=N` module parameter and early-returns from
kernelsu_init() once stage N is reached.  Lets us find the exact init step
that kills the boot with ONE kernel build and several boot.img cmdlines.

Usage: ksu_stage.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MACRO = """
/* ==== KSU 4.14 staged bisection (diagnostic) ==== */
static int ksu_stop_stage = 99;
module_param_named(stop_stage, ksu_stop_stage, int, 0);
#define KSU_STAGE(n) do { \\
    if (ksu_stop_stage <= (n)) { \\
        pr_info("ksu-stage: stop_stage=%d reached stage %d, aborting init\\n", \\
                ksu_stop_stage, (n)); \\
        return 0; \\
    } \\
} while (0)
/* ==== end KSU 4.14 staged bisection ==== */
"""

# (anchor, insert_before, stage)
PLAN = [
    ('pr_info("initializing symbol resolver\\n");', True, 1),
    ("ksu_syscall_hook_init();", False, 2),
    ("ksu_shell_su_adb_only_init();", False, 3),
    ("ksu_extension_register_all();", False, 4),
    ("ksu_preinit_init();", False, 5),
]

FILE_WRAPPER_ANCHOR = "        ksu_file_wrapper_init();\n    }"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "core", "init.c")
    if not os.path.exists(p):
        raise SystemExit("init.c not found: " + p)
    s = open(p, encoding="utf-8").read()
    if "KSU_STAGE(" in s:
        print("init.c: already instrumented")
        return

    start = s.find("int __init kernelsu_init(void)")
    if start < 0:
        raise SystemExit("kernelsu_init() not found")
    s = s[:start] + MACRO + "\n" + s[start:]

    total = 0
    for anchor, before, stage in PLAN:
        if anchor not in s:
            print("WARN anchor missing (stage %d): %s" % (stage, anchor))
            continue
        if before:
            s = s.replace(anchor, "    KSU_STAGE(%d);\n%s" % (stage, anchor), 1)
        else:
            s = s.replace(anchor, "%s\n    KSU_STAGE(%d);" % (anchor, stage), 1)
        total += 1

    if FILE_WRAPPER_ANCHOR in s:
        s = s.replace(FILE_WRAPPER_ANCHOR,
                      "        ksu_file_wrapper_init();\n        KSU_STAGE(6);\n    }", 1)
        total += 1
    else:
        print("WARN file_wrapper anchor missing (stage 6)")

    open(p, "w", encoding="utf-8").write(s)
    print("init.c instrumented: %d stages" % total)
    for line in s.splitlines():
        if "KSU_STAGE(" in line and "define" not in line:
            print("  ", line.strip())


if __name__ == "__main__":
    main()
