#!/usr/bin/env python3
"""Add the 4.14 kernel-side hooks that SukiSU-Nova expects.

Only fs/namespace.c needs a shim: 4.14 has no path_umount(), which Nova's
kernel_umount / SUSFS integration calls. Nova handles execve/faccessat/stat
through the syscall-table dispatcher, so no fs/exec.c or fs/open.c hooks are
needed (and older KSU hook symbols do not exist in Nova).

Usage: apply_414_hooks.py <kernel-source-root>
Idempotent.
"""
import os
import sys

BLOCK = '''/* KSU_414_PATH_UMOUNT: 5.9+ helper backported for kernel_umount/SUSFS */
static bool may_mount(void);

static int can_umount(const struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);

\tif (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))
\t\treturn -EINVAL;
\tif (!may_mount())
\t\treturn -EPERM;
\tif (path->dentry != path->mnt->mnt_root)
\t\treturn -EINVAL;
\tif (!check_mnt(mnt))
\t\treturn -EINVAL;
\tif (mnt->mnt.mnt_flags & MNT_LOCKED)
\t\treturn -EINVAL;
\tif (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))
\t\treturn -EPERM;
\treturn 0;
}

int path_umount(struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);
\tint ret;

\tret = can_umount(path, flags);
\tif (!ret)
\t\tret = do_umount(mnt, flags);

\t/* we mustn't call path_put() as that would clear mnt_expiry_mark */
\tdput(path->dentry);
\tmntput_no_expire(mnt);
\treturn ret;
}

'''

ANCHOR = ("/*\n"
          " * Now umount can handle mount points as well as block devices.\n")


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    p = os.path.join(root, "fs", "namespace.c")
    if not os.path.exists(p):
        print("namespace.c not found:", p)
        return 1
    s = open(p, encoding="utf-8", errors="replace").read()
    if "KSU_414_PATH_UMOUNT" in s:
        print("namespace.c: path_umount already present")
        return 0
    idx = s.find(ANCHOR)
    if idx < 0:
        print("namespace.c: anchor missing")
        return 1
    s = s[:idx] + BLOCK + s[idx:]
    open(p, "w", encoding="utf-8").write(s)
    print("namespace.c: path_umount + may_mount decl inserted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
