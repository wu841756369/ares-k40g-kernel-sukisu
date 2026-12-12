#!/usr/bin/env python3
"""Patch SukiSU-Nova kernel sources for Linux 4.14 (non-GKI) compile.

Usage: nova_compat.py <path-to-kernelsu-dir>   (e.g. drivers/kernelsu)
Idempotent: safe to run multiple times.
"""
import os
import sys

MARK_14 = "KSU_SYSCALL_FN_T_4_14"


def patch_syscall_header(base):
    p = os.path.join(base, "hook", "syscall_hook.h")
    s = open(p, encoding="utf-8").read()
    if MARK_14 in s:
        print("syscall_hook.h: already patched")
        return
    anchor = "extern syscall_fn_t *ksu_syscall_table;"
    if anchor not in s:
        print("syscall_hook.h: anchor missing, skip")
        return
    block = (
        "/* Linux < 4.17 does not provide syscall_fn_t for arm64 */\n"
        "#include <linux/version.h>\n"
        "#if defined(__aarch64__) && (LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0))\n"
        "#ifndef " + MARK_14 + "\n"
        "#define " + MARK_14 + "\n"
        "typedef long (*syscall_fn_t)(const struct pt_regs *regs);\n"
        "#endif\n"
        "#endif\n\n"
    )
    s = s.replace(anchor, block + anchor, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("syscall_hook.h: arm64 syscall_fn_t typedef inserted before extern decl")


def patch_module_import_ns(base):
    p = os.path.join(base, "core", "init.c")
    s = open(p, encoding="utf-8").read()
    if "MODULE_IMPORT_NS" not in s:
        print("init.c: no MODULE_IMPORT_NS, skip")
        return
    old = (
        "#else\n"
        "MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);\n"
        "#endif"
    )
    new = (
        "#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)\n"
        "MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);\n"
        "#endif"
    )
    if old in s:
        open(p, "w", encoding="utf-8").write(s.replace(old, new, 1))
        print("init.c: MODULE_IMPORT_NS guarded for < 5.4")
        return
    if "LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)\nMODULE_IMPORT_NS" in s:
        print("init.c: already patched")
        return
    # fallback: comment out every MODULE_IMPORT_NS line
    out = []
    for line in s.splitlines(True):
        if line.lstrip().startswith("MODULE_IMPORT_NS"):
            out.append("/* " + line.rstrip("\n") + " (unsupported on 4.14) */\n")
            print("init.c: commented:", line.strip())
        else:
            out.append(line)
    open(p, "w", encoding="utf-8").write("".join(out))


SHIMS = {
    "linux/pgtable.h": (
        "/* 4.14 shim: no include/linux/pgtable.h yet */\n"
        "#ifndef __LINUX_PGTABLE_SHIM_4_14\n"
        "#define __LINUX_PGTABLE_SHIM_4_14\n"
        "#include <asm/pgtable.h>\n"
        "#include <asm-generic/pgtable.h>\n"
        "#endif\n"
    ),
    "linux/minmax.h": (
        "/* 4.14 shim: min/max/clamp live in linux/kernel.h */\n"
        "#ifndef __LINUX_MINMAX_SHIM_4_14\n"
        "#define __LINUX_MINMAX_SHIM_4_14\n"
        "#include <linux/kernel.h>\n"
        "#endif\n"
    ),
    "linux/hex.h": (
        "/* 4.14 shim: hex helpers declared in linux/kernel.h */\n"
        "#ifndef __LINUX_HEX_SHIM_4_14\n"
        "#define __LINUX_HEX_SHIM_4_14\n"
        "#include <linux/kernel.h>\n"
        "#endif\n"
    ),
}


def find_kernel_root(base):
    d = os.path.abspath(base)
    while d and d != os.path.dirname(d):
        if os.path.isdir(os.path.join(d, "include", "linux")):
            return d
        d = os.path.dirname(d)
    return None


def ensure_shims(base):
    root = find_kernel_root(base)
    if not root:
        print("shims: kernel root not found, skip")
        return
    for rel, body in SHIMS.items():
        dst = os.path.join(root, rel)
        if os.path.exists(dst):
            print("shim exists:", rel)
            continue
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, "w", encoding="utf-8").write(body)
        print("shim created:", rel)


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: nova_compat.py <kernelsu-dir>")
    base = sys.argv[1]
    for fn in (patch_syscall_header, patch_module_import_ns, ensure_shims):
        try:
            fn(base)
        except FileNotFoundError as e:
            print("skip:", e)


if __name__ == "__main__":
    main()
