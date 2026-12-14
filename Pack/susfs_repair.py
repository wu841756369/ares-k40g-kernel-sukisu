#!/usr/bin/env python3
"""Repair the fallout of 50_add_susfs_in_kernel-4.14.patch on this MTK tree.

The 4.14 susfs patch assumes a vanilla fs/ tree.  On ares:
  * fs/notify/fdinfo.c ends up with "out_seq_printf:" directly in front of
    "u32 mask = ..."  -> clang: "expected expression" (a label may not precede
    a declaration);
  * fs/proc/task_mmu.c misses "#include <linux/susfs_def.h>" (the fixup hunk
    was rejected).

Run: susfs_repair.py <kernel-dir>
"""
import os
import sys


def rd(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def wr(p, s):
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)


def fix_fdinfo(base):
    p = os.path.join(base, "fs/notify/fdinfo.c")
    if not os.path.exists(p):
        return
    s = rd(p)
    if "u32 mask = mark->mask & IN_ALL_EVENTS;" not in s:
        return
    if s.count("u32 mask = mark->mask & IN_ALL_EVENTS;") >= 1:
        moved = False
        old_open = "\tif (inode) {\n#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT"
        new_open = ("\tif (inode) {\n\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n"
                    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT")
        if old_open in s:
            s = s.replace(old_open, new_open, 1)
            moved = True
        # drop the original declaration that now sits after the label
        old_decl = ("\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n"
                    "\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x \",")
        new_decl = ("\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x \",")
        if old_decl in s:
            s = s.replace(old_decl, new_decl, 1)
            moved = True
        if moved:
            wr(p, s)
            print("fdinfo.c: mask declaration hoisted")


def fix_includes(base):
    for rel, anchor, guard in (
        ("fs/proc/task_mmu.c", "#include <linux/mm_inline.h>\n",
         "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n#include <linux/susfs_def.h>\n#endif\n"),
        ("fs/readdir.c", "#include <linux/syscalls.h>\n",
         "#include <linux/susfs_def.h>\n"),
    ):
        p = os.path.join(base, rel)
        if not os.path.exists(p):
            continue
        s = rd(p)
        if "linux/susfs_def.h" in s:
            continue
        if anchor not in s:
            print("%s: include anchor missing" % rel)
            continue
        s = s.replace(anchor, anchor + guard, 1)
        wr(p, s)
        print("%s: susfs_def.h include added" % rel)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "."
    fix_fdinfo(base)
    fix_includes(base)


if __name__ == "__main__":
    main()
