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

    # task_mmu.c: the patch's show_smap SUS_MAP hunk fuzz-applies into the
    # void helper smap_gather_stats() on this vendor tree.  Fix the return
    # type there and add the early-out to show_smap() itself.
    p = os.path.join(base, "fs/proc/task_mmu.c")
    if os.path.exists(p):
        s = rd(p)
        changed = False
        wrong = ("#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
                 "\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
                 "\t\treturn 0;\n"
                 "#endif\n")
        void_ret = wrong.replace("return 0;", "return;")
        # only the one inside smap_gather_stats() sits right before smaps_walk.private
        wrong_fn = wrong + "\n\tsmaps_walk.private = mss;"
        if wrong_fn in s:
            s = s.replace(wrong_fn, void_ret + "\n\tsmaps_walk.private = mss;", 1)
            changed = True
            print("task_mmu.c: smap_gather_stats SUS_MAP early return -> void")
        anchor = ("static int show_smap(struct seq_file *m, void *v)\n"
                  "{\n"
                  "\tstruct vm_area_struct *vma = v;\n"
                  "\tstruct mem_size_stats mss;\n")
        idx = s.find(anchor)
        if idx >= 0:
            pos = idx + len(anchor)
            tail = s[pos:pos + 200]
            if "SUSFS_IS_INODE_SUS_MAP" not in tail:
                s = s[:pos] + "\n" + wrong + s[pos:]
                changed = True
                print("task_mmu.c: show_smap SUS_MAP early-out inserted")
        if changed:
            wr(p, s)

    # security/selinux/hooks.c: builtin-new with CONFIG_KSU_LSM_SECURITY_HOOKS
    # (default y) intercepts setprocattr via its LSM hook list and does NOT
    # compile hook/lsm_hooks_manual.c, so ksu_hide_setprocattr() is undefined.
    # Drop the inline-script Part II call; Part I (su transition SID check)
    # stays.
    p = os.path.join(base, "security/selinux/hooks.c")
    if os.path.exists(p):
        s = rd(p)
        changed = False
        decl = ("#ifdef CONFIG_KSU\n"
                "extern int ksu_hide_setprocattr(const char *name, void *value, size_t size);\n"
                "#endif\n")
        call = ("#ifdef CONFIG_KSU\n"
                "\tksu_hide_setprocattr(name, value, size);\n"
                "#endif\n")
        if decl in s:
            s = s.replace(decl, "", 1)
            changed = True
            print("selinux/hooks.c: dropped ksu_hide_setprocattr extern")
        if "ksu_hide_setprocattr(" in s:
            # remove the single call plus wrapping ifdef if present
            c2 = ("#ifdef CONFIG_KSU\n\tksu_hide_setprocattr(name, value, size);\n#endif\n")
            if c2 in s:
                s = s.replace(c2, "", 1)
            else:
                s = s.replace("\tksu_hide_setprocattr(name, value, size);\n", "", 1)
            changed = True
            print("selinux/hooks.c: dropped ksu_hide_setprocattr call (LSM-list mode)")
        if changed:
            wr(p, s)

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
