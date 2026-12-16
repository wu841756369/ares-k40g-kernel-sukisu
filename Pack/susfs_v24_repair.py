#!/usr/bin/env python3
"""Repair SUSFS v2.4 4.14 patch fallout on the ares (MTK 4.14.186) kernel.

Only two files reject on this tree:
  * fs/notify/fdinfo.c  hunk #4 (SUS_KSTAT / SUS_MOUNT spoofing inside
    inotify_fdinfo) -- the local function keeps the explanatory comment and
    declares `u32 mask` before seq_printf.  We insert the spoof blocks right
    after `if (inode) {` and hoist the `u32 mask` declaration above them so
    the `orig_flow:` label is not followed by a declaration.
  * fs/proc/task_mmu.c  hunk #1 (the susfs_def.h include); hunks #5/#6 are
    whitespace-only and intentionally skipped.

Run: susfs_v24_repair.py <kernel-dir>
"""
import os
import sys


def rd(p):
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def wr(p, s):
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)


FDINFO_BLOCK = '''#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
\t\tif (susfs_is_current_app_uid()) {
\t\t\tbool is_fuse = false;
\t\t\tif (susfs_is_inode_sus_kstat(inode, &is_fuse)) {
\t\t\t\tunsigned long ino = inode->i_ino;
\t\t\t\tdev_t dev = inode->i_sb->s_dev;
\t\t\t\tsusfs_sus_kstat_spoof_inotify_fdinfo(&ino, &dev);
\t\t\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 ",
\t\t\t\t\t\tinode_mark->wd, ino, dev,
\t\t\t\t\t\tinotify_mark_user_mask(mark));
\t\t\t\tshow_mark_fhandle(m, inode);
\t\t\t\tseq_putc(m, '\\n');
\t\t\t\tiput(inode);
\t\t\t\treturn;
\t\t\t}
\t\t}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
\t\tif (likely(susfs_is_current_proc_umounted())) {
\t\t\tstruct mount *mnt = real_mount(file->f_path.mnt);
\t\t\tif (mnt->mnt_id >= DEFAULT_KSU_MNT_ID) {
\t\t\t\tstruct path path;
\t\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);
\t\t\t\tchar *dpath;
\t\t\t\tif (!pathname) {
\t\t\t\t\tgoto orig_flow;
\t\t\t\t}
\t\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);
\t\t\t\tif (!dpath) {
\t\t\t\t\tgoto out_kfree;
\t\t\t\t}
\t\t\t\tif (kern_path(dpath, 0, &path)) {
\t\t\t\t\tgoto out_kfree;
\t\t\t\t}
\t\t\t\tif (!d_backing_inode(path.dentry)) {
\t\t\t\t\tgoto out_path_put;
\t\t\t\t}
\t\t\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 ",
\t\t\t\t\t\tinode_mark->wd, d_backing_inode(path.dentry)->i_ino, d_backing_inode(path.dentry)->i_sb->s_dev,
\t\t\t\t\t\tinotify_mark_user_mask(mark));
\t\t\t\tshow_mark_fhandle(m, d_backing_inode(path.dentry));
\t\t\t\tseq_putc(m, '\\n');
\t\t\t\tpath_put(&path);
\t\t\t\tkfree(pathname);
\t\t\t\tiput(inode);
\t\t\t\treturn;
out_path_put:
\t\t\t\tpath_put(&path);
out_kfree:
\t\t\t\tkfree(pathname);
\t\t\t}
\t\t}
orig_flow:
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
'''


def fix_fdinfo(base):
    p = os.path.join(base, "fs/notify/fdinfo.c")
    if not os.path.exists(p):
        print("fdinfo.c: missing")
        return
    s = rd(p)
    if "susfs_sus_kstat_spoof_inotify_fdinfo(&ino, &dev)" in s:
        print("fdinfo.c: spoof block already present")
        return
    anchor = "\tinode = igrab(mark->connector->inode);\n\tif (inode) {\n"
    idx = s.find(anchor)
    if idx < 0:
        print("fdinfo.c: anchor not found")
        return
    # hoist the mask declaration above the spoof blocks (label safety)
    decl = "\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n"
    if s.count(decl) != 1:
        print("fdinfo.c: unexpected mask decl count %d" % s.count(decl))
        return
    s = s.replace(decl, "", 1)
    insert_at = idx + len(anchor)
    s = s[:insert_at] + decl + FDINFO_BLOCK + s[insert_at:]
    wr(p, s)
    print("fdinfo.c: inotify spoof blocks inserted, mask hoisted")


def fix_includes(base):
    p = os.path.join(base, "fs/proc/task_mmu.c")
    if not os.path.exists(p):
        print("task_mmu.c: missing")
        return
    s = rd(p)
    if "linux/susfs_def.h" in s:
        print("task_mmu.c: include already present")
        return
    anchor = "#include <linux/mm_inline.h>\n"
    if anchor not in s:
        print("task_mmu.c: anchor missing")
        return
    guard = ("#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MAP) "
             "|| defined(CONFIG_KSU_SUSFS_OPEN_REDIRECT)\n"
             "#include <linux/susfs_def.h>\n"
             "#endif\n")
    s = s.replace(anchor, anchor + guard, 1)
    wr(p, s)
    print("task_mmu.c: susfs_def.h include added")


def drop_rejs(base):
    for root, _dirs, files in os.walk(base):
        for fn in files:
            if fn.endswith(".rej"):
                os.remove(os.path.join(root, fn))


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "."
    fix_fdinfo(base)
    fix_includes(base)
    drop_rejs(base)


if __name__ == "__main__":
    main()
