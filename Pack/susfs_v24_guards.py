#!/usr/bin/env python3
"""Post-inline-hook compile guards / fixes for the ares 4.14 tree.

Run after applying SUSFS v2.4.0 patch + susfs_inline_hook_patches.sh.
Idempotent; prints what it changes.
"""
import os
import sys


def rd(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def wr(p, s):
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "."

    # fs/read_write.c: the inline script declares ksu_handle_sys_read() as int,
    # builtin-new defines it as void.  Align the prototype (link-safe either
    # way, but keeps clang quiet).
    p = os.path.join(base, "fs/read_write.c")
    if os.path.exists(p):
        s = rd(p)
        old = "extern __attribute__((cold)) int ksu_handle_sys_read(unsigned int fd);"
        new = "extern __attribute__((cold)) void ksu_handle_sys_read(unsigned int fd);"
        if old in s:
            wr(p, s.replace(old, new, 1))
            print("read_write.c: ksu_handle_sys_read prototype -> void")

    # fdinfo.c: 4.14 has no inotify_mark_user_mask(); the local function uses
    # (mark->mask & IN_ALL_EVENTS) directly.
    p = os.path.join(base, "fs/notify/fdinfo.c")
    if os.path.exists(p):
        s = rd(p)
        if "inotify_mark_user_mask(mark)" in s:
            s = s.replace("inotify_mark_user_mask(mark)", "(mark->mask & IN_ALL_EVENTS)")
            wr(p, s)
            print("fdinfo.c: inotify_mark_user_mask -> (mark->mask & IN_ALL_EVENTS)")

    # Sanity: the four inline-hook anchors must exist.
    checks = [
        ("fs/exec.c", "ksu_handle_execveat_sucompat"),
        ("fs/open.c", "ksu_handle_faccessat"),
        ("fs/stat.c", "ksu_handle_vfs_fstat"),
        ("fs/read_write.c", "ksu_handle_sys_read"),
        ("drivers/input/input.c", "ksu_handle_input_handle_event"),
        ("kernel/reboot.c", "ksu_handle_sys_reboot"),
        ("kernel/sys.c", "ksu_handle_setresuid"),
    ]
    for rel, sym in checks:
        p = os.path.join(base, rel)
        if not os.path.exists(p) or sym not in rd(p):
            print("FATAL: missing hook %s in %s" % (sym, rel))
            return 1
    print("guards ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
