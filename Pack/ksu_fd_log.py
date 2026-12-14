#!/usr/bin/env python3
"""Log whether Nova's own ksu_install_fd() actually hands the manager its fd.

W build crowned the manager (crowned by uid fallback uid=10220) yet ksud still
reported no driver fd, so either the install failed or it never ran.  Print the
return value right at the call site -- this does not touch seccomp.

Usage: ksu_fd_log.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_FD_LOG"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("setuid_hook.c already patched")
        return

    m = re.search(r"if \(unlikely\(is_uid_manager\(new_uid\)\)\) \{\s*\n", s)
    if not m:
        print("setuid_hook.c: manager branch not found")
        return
    i = s.find("ksu_install_fd();", m.end())
    if i < 0:
        print("setuid_hook.c: ksu_install_fd() not found in branch")
        return

    repl = ("{ /* %s */\n"
            "\t\tint kfd = ksu_install_fd();\n"
            "\t\tpr_emerg(\"KSUFD| pid=%%d uid=%%d fd=%%d\\n\", current->pid, (int)new_uid, kfd);\n"
            "\t}" % MARK)
    s = s[:i] + repl + s[i + len("ksu_install_fd();"):]
    open(p, "w", encoding="utf-8").write(s)
    print("setuid_hook.c patched")


if __name__ == "__main__":
    main()
