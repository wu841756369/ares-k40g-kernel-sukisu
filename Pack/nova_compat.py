#!/usr/bin/env python3
"""Patch SukiSU-Nova kernel sources for Linux 4.14 (non-GKI) compile.

Usage: nova_compat.py <path-to-kernelsu-dir>   (e.g. drivers/kernelsu)
Idempotent: safe to run multiple times.
"""
import os
import re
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
    "include/linux/pgtable.h": (
        "/* 4.14 shim: no include/linux/pgtable.h yet */\n"
        "#ifndef __LINUX_PGTABLE_SHIM_4_14\n"
        "#define __LINUX_PGTABLE_SHIM_4_14\n"
        "#include <asm/pgtable.h>\n"
        "#include <asm-generic/pgtable.h>\n"
        "#endif\n"
    ),
    "include/linux/minmax.h": (
        "/* 4.14 shim: min/max/clamp live in linux/kernel.h */\n"
        "#ifndef __LINUX_MINMAX_SHIM_4_14\n"
        "#define __LINUX_MINMAX_SHIM_4_14\n"
        "#include <linux/kernel.h>\n"
        "#endif\n"
    ),
    "include/linux/hex.h": (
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


def patch_patch_memory(base):
    p = os.path.join(base, "hook", "arm64", "patch_memory.c")
    if not os.path.exists(p):
        print("patch_memory.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    changed = False

    if "KSU_PHYS_FROM_VIRT_4_14" not in s:
        start = s.find("    struct mm_struct *mm = &init_mm;")
        end = s.find("    return __pte_to_phys(*pte) + ((addr & ~PAGE_MASK));")
        if start < 0 or end < 0:
            print("patch_memory.c: phys_from_virt anchor missing, skip")
        else:
            end += len("    return __pte_to_phys(*pte) + ((addr & ~PAGE_MASK));")
            body = """    struct mm_struct *mm = &init_mm; /* KSU_PHYS_FROM_VIRT_4_14 */
    pgd_t *pgd;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *pte;

    *err = 0;

    pgd = pgd_offset(mm, addr);
    if (pgd_none(*pgd) || pgd_bad(*pgd))
        goto fail;

    pud = pud_offset(pgd, addr);
    if (pud_none(*pud) || pud_bad(*pud))
        goto fail;
#if defined(pud_sect)
    if (pud_sect(*pud))
        return (pud_val(*pud) & PUD_MASK) + (addr & ~PUD_MASK);
#endif

    pmd = pmd_offset(pud, addr);
#if defined(pmd_sect)
    if (pmd_sect(*pmd))
        return (pmd_val(*pmd) & PMD_MASK) + (addr & ~PMD_MASK);
#endif
    if (pmd_none(*pmd) || pmd_bad(*pmd))
        goto fail;

    pte = pte_offset_kernel(pmd, addr);
    if (!pte)
        goto fail;
    if (!pte_present(*pte))
        goto fail;

    return (pte_val(*pte) & PAGE_MASK) + (addr & ~PAGE_MASK);"""
            s = s[:start] + body + s[end:]
            changed = True
            print("patch_memory.c: phys_from_virt rewritten for 4.14 (4-level walk)")

    if "copy_to_kernel_nofault" in s:
        s = s.replace("copy_to_kernel_nofault(", "probe_kernel_write(")
        changed = True
        print("patch_memory.c: copy_to_kernel_nofault -> probe_kernel_write")

    if changed:
        open(p, "w", encoding="utf-8").write(s)


def patch_kvcalloc(base):
    """kvcalloc() is 4.18+; rewrite to kvzalloc() for 4.14."""
    p = os.path.join(base, "supercall", "dispatch.c")
    if not os.path.exists(p):
        print("supercall/dispatch.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "kvcalloc" not in s:
        print("dispatch.c: no kvcalloc")
        return
    new, n = re.subn(r"kvcalloc\(\s*([^,]+?)\s*,\s*([^,]+?)\s*,\s*([^)]+?)\s*\)",
                     r"kvzalloc((\1) * (\2), \3)", s)
    open(p, "w", encoding="utf-8").write(new)
    print("dispatch.c: kvcalloc -> kvzalloc x%d" % n)


REWRITES = [
    ("copy_to_kernel_nofault(", "probe_kernel_write("),
    ("copy_from_kernel_nofault(", "probe_kernel_read("),
    ("strncpy_from_user_nofault(", "strncpy_from_unsafe("),
    ("__flush_icache_range(", "flush_icache_range("),
    ("#include <uapi/linux/mount.h>", "#include <linux/mount.h>"),
    ("path_mount(", "do_mount("),
]

UNTAGGED_MARK = "KSU_UNTAGGED_ADDR_4_14"


def patch_nofault_apis(base):
    """Rewrite 5.x probe/nofault helpers to their 4.14 counterparts."""
    touched = 0
    for root, _dirs, files in os.walk(base):
        for name in files:
            if not name.endswith((".c", ".h")):
                continue
            p = os.path.join(root, name)
            try:
                s = open(p, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                continue
            orig = s
            for old, new in REWRITES:
                s = s.replace(old, new)
            if "__poll_t" in s:
                s = s.replace("__poll_t", "unsigned int")
            if "EPOLL" in s:
                s = re.sub(r"\bEPOLL([A-Z]+)\b", r"POLL\1", s)
            needs_uaccess = ("strncpy_from_unsafe(" in s or "strncpy_from_user(" in s)
            if needs_uaccess and "#include <linux/uaccess.h>" not in s and "asm/uaccess.h" not in s:
                lines = s.splitlines(True)
                idx = 0
                for i, line in enumerate(lines):
                    if line.startswith("#include"):
                        idx = i
                lines.insert(idx + 1, "#include <linux/uaccess.h>\n")
                s = "".join(lines)
            if "untagged_addr(" in s and UNTAGGED_MARK not in s:
                lines = s.splitlines(True)
                idx = 0
                for i, line in enumerate(lines):
                    if line.startswith("#include"):
                        idx = i
                block = (
                    "\n/* " + UNTAGGED_MARK + " */\n"
                    "#ifndef untagged_addr\n"
                    "#define untagged_addr(addr) (addr)\n"
                    "#endif\n"
                )
                lines.insert(idx + 1, block)
                s = "".join(lines)
            if s != orig:
                open(p, "w", encoding="utf-8").write(s)
                touched += 1
    print("nofault/untagged compat: %d file(s) touched" % touched)


LSM_STUB = """#else /* LINUX_VERSION_CODE < 4.20: security_hook_heads are list_head, not hlist */

int ksu_lsm_hook(struct ksu_lsm_hook *hook)
{
    pr_info("lsm_hook: runtime LSM patching unsupported on this kernel");
    return -EOPNOTSUPP;
}

void ksu_lsm_unhook(struct ksu_lsm_hook *hook)
{
}

int ksu_register_lsm_hook(struct ksu_lsm_hook *hook)
{
    return -EOPNOTSUPP;
}

void ksu_unregister_lsm_hook(struct ksu_lsm_hook *hook)
{
}

void ksu_lsm_hook_init(void)
{
}

void ksu_lsm_hook_exit(void)
{
}
#endif
"""


def patch_lsm_hook(base):
    """4.14 keeps security_hook_heads as list_head; hlist based code cannot build."""
    p = os.path.join(base, "hook", "lsm_hook.c")
    if not os.path.exists(p):
        print("lsm_hook.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_LSM_4_14_GUARD" in s:
        print("lsm_hook.c: already guarded")
        return
    lines = s.splitlines(True)
    idx = 0
    for i, line in enumerate(lines):
        if line.startswith("#include"):
            idx = i
    guard = ("\n/* KSU_LSM_4_14_GUARD: hlist-era LSM patching only builds on >= 4.20 */\n"
             "#include <linux/version.h>\n"
             "#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)\n")
    lines.insert(idx + 1, guard)
    s = "".join(lines) + LSM_STUB
    open(p, "w", encoding="utf-8").write(s)
    print("lsm_hook.c: wrapped in >=4.20 guard with 4.14 stubs")


FILE_WRAPPER_STUB = """#else /* LINUX_VERSION_CODE < 4.20: needs iopoll/fadvise/remap_file_range fops */

int ksu_install_file_wrapper(int fd)
{
    return -EOPNOTSUPP;
}

void ksu_file_wrapper_init(void)
{
}
#endif
"""


def patch_file_wrapper(base):
    p = os.path.join(base, "infra", "file_wrapper.c")
    if not os.path.exists(p):
        print("file_wrapper.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_FILE_WRAPPER_4_14_GUARD" in s:
        print("file_wrapper.c: already guarded")
        return
    body = s
    idx = body.rfind("#endif")
    lines = body.splitlines(True)
    last_inc = 0
    for i, line in enumerate(lines):
        if line.startswith("#include"):
            last_inc = i
    lines.insert(last_inc + 1,
                 "\n/* KSU_FILE_WRAPPER_4_14_GUARD: modern file_operations fields only */\n"
                 "#include <linux/version.h>\n"
                 "#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)\n")
    body = "".join(lines)
    if body.endswith("#endif\n"):
        body = body[: -len("#endif\n")]
    body += FILE_WRAPPER_STUB
    open(p, "w", encoding="utf-8").write(body)
    print("file_wrapper.c: wrapped in >=4.20 guard with 4.14 stubs")


def patch_seccomp_cache(base):
    """SECCOMP_ARCH_NATIVE_NR exists only with CONFIG_SECCOMP_CACHE_DEBUG (4.19+)."""
    p = os.path.join(base, "infra", "seccomp_cache.c")
    if not os.path.exists(p):
        print("seccomp_cache.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_SECCOMP_CACHE_4_14_GUARD" in s:
        print("seccomp_cache.c: already guarded")
        return
    marker = "#include <linux/version.h>"
    guard = (marker + "\n"
             "/* KSU_SECCOMP_CACHE_4_14_GUARD: no action cache before 4.19 */\n"
             "#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 19, 0)\n")
    s = s.replace(marker, guard, 1)
    s += ("\n#else /* 4.14: struct seccomp_filter has no action cache */\n"
          "void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)\n"
          "{\n}\n"
          "void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)\n"
          "{\n}\n"
          "#endif\n")
    open(p, "w", encoding="utf-8").write(s)
    print("seccomp_cache.c: guarded with 4.14 no-op stubs")


PKG_OBS = """static int ksu_handle_event(struct fsnotify_group *group, struct inode *inode,
                            struct fsnotify_mark *inode_mark, struct fsnotify_mark *vfsmount_mark,
                            u32 mask, const void *data, int data_type,
                            const unsigned char *file_name, u32 cookie,
                            struct fsnotify_iter_info *iter_info)
{
    if (!file_name || !*file_name)
        return 0;
    if (mask & FS_ISDIR)
        return 0;
    if (!strcmp((const char *)file_name, "packages.list")) {
        pr_info("packages.list detected");
        ksu_defer_track_throne();
    }
    return 0;
}

static const struct fsnotify_ops ksu_ops = {
    .handle_event = ksu_handle_event,
};"""


def patch_pkg_observer(base):
    """4.14 uses fsnotify_ops.handle_event and fsnotify_add_mark()."""
    p = os.path.join(base, "manager", "pkg_observer.c")
    if not os.path.exists(p):
        print("pkg_observer.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_PKG_OBSERVER_4_14" in s:
        print("pkg_observer.c: already patched")
        return
    start = s.find("static int ksu_handle_inode_event")
    ops = s.find("static const struct fsnotify_ops ksu_ops = {")
    if start < 0 or ops < 0:
        print("pkg_observer.c: anchors missing, skip")
        return
    end = s.find("};", ops) + 2
    block = "/* KSU_PKG_OBSERVER_4_14 */\n" + PKG_OBS
    s = s[:start] + block + s[end:]
    s = s.replace("fsnotify_add_inode_mark(m, inode, 0)",
                  "fsnotify_add_mark(m, inode, NULL, 0)")
    open(p, "w", encoding="utf-8").write(s)
    print("pkg_observer.c: rewritten for 4.14 fsnotify API")


def patch_su_mount_ns(base):
    """4.14 has no path_mount(); do_mount() takes a user path string instead."""
    p = os.path.join(base, "infra", "su_mount_ns.c")
    if not os.path.exists(p):
        print("su_mount_ns.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_MNT_NS_4_14" in s:
        print("su_mount_ns.c: already patched")
        return
    s, n1 = re.subn(r"extern int (?:path_mount|do_mount)\([^;]*;", "", s)
    s, n2 = re.subn(r"int pm_ret = (?:path_mount|do_mount)\([^;]*;",
                    "int pm_ret = 0; /* KSU_MNT_NS_4_14: no path_mount() on 4.14 */", s)
    open(p, "w", encoding="utf-8").write(s)
    print("su_mount_ns.c: extern removed (%d), pm_ret call neutralised (%d)" % (n1, n2))


COMPAT_HDR = """/* Auto-generated by nova_compat.py: kernel 4.14 compatibility shims */
#ifndef _KSU_4_14_COMPAT_H
#define _KSU_4_14_COMPAT_H

#include <linux/version.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#ifndef TWA_NONE
#define TWA_NONE false
#endif
#endif

#ifndef fallthrough
#define fallthrough __attribute__((fallthrough))
#endif

#ifndef untagged_addr
#define untagged_addr(addr) (addr)
#endif

#endif /* _KSU_4_14_COMPAT_H */
"""


def install_compat_header(base):
    root = find_kernel_root(base)
    if not root:
        print("compat header: kernel root not found, skip")
        return
    hdr = os.path.join(root, "include", "linux", "ksu_4_14_compat.h")
    open(hdr, "w", encoding="utf-8").write(COMPAT_HDR)
    print("compat header written:", hdr)

    kbuild = os.path.join(base, "Kbuild")
    if not os.path.exists(kbuild):
        print("Kbuild: missing, skip")
        return
    s = open(kbuild, encoding="utf-8").read()
    if "ksu_4_14_compat.h" in s:
        print("Kbuild: -include already present")
        return
    s += ("\n# 4.14 compatibility forced include\n"
          "ccflags-y += -include $(srctree)/include/linux/ksu_4_14_compat.h\n")
    open(kbuild, "w", encoding="utf-8").write(s)
    print("Kbuild: -include ksu_4_14_compat.h added")


def patch_app_profile(base):
    """4.14 struct seccomp has no filter_count (added in 5.9)."""
    p = os.path.join(base, "policy", "app_profile.c")
    if not os.path.exists(p):
        print("app_profile.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_SECCOMP_NO_FILTER_COUNT" in s:
        print("app_profile.c: already patched")
        return
    old = "    atomic_set(&current->seccomp.filter_count, 0);"
    if old not in s:
        print("app_profile.c: anchor missing, skip")
        return
    s = s.replace(old, "    /* KSU_SECCOMP_NO_FILTER_COUNT: struct seccomp lacks filter_count on 4.14 */", 1)
    open(p, "w", encoding="utf-8").write(s)
    print("app_profile.c: filter_count reset dropped for 4.14")


def patch_cpu_spoof(base):
    """4.14: no <vdso/datapage.h>, no vdso_clock_mode; drop vDSO spoofing."""
    p = os.path.join(base, "extension", "cpu_spoof.c")
    if not os.path.exists(p):
        print("cpu_spoof.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_CPU_SPOOF_4_14" in s:
        print("cpu_spoof.c: already patched")
        return
    inc_old = "#include <vdso/datapage.h>\n#include <vdso/clocksource.h>\n"
    inc_new = ("/* KSU_CPU_SPOOF_4_14: vdso/datapage.h does not exist before 5.10 */\n"
               "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n"
               "#include <vdso/datapage.h>\n"
               "#include <vdso/clocksource.h>\n"
               "#endif\n")
    if inc_old in s:
        s = s.replace(inc_old, inc_new, 1)
    else:
        s = s.replace("#include <vdso/datapage.h>", inc_new + "#include <vdso/datapage.h>", 1)

    i1 = s.find("#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)")
    caps = s.find("unsigned long *caps =")
    i2 = s.rfind("                {\n", i1, caps)
    if i1 < 0 or caps < 0 or i2 < 0:
        print("cpu_spoof.c: vDSO block anchors missing, includes only")
    else:
        head = s[:i1]
        body = s[i1:i2]
        tail = s[i2:]
        guard = ("#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n"
                 + body +
                 "#else\n"
                 "                pr_info(\"ksu: vDSO clock_mode spoof skipped on 4.14\\n\");\n"
                 "#endif\n\n")
        s = head + guard + tail
    open(p, "w", encoding="utf-8").write(s)
    print("cpu_spoof.c: vDSO spoof gated to >= 5.10")


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: nova_compat.py <kernelsu-dir>")
    base = sys.argv[1]
    for fn in (patch_syscall_header, patch_module_import_ns, patch_patch_memory,
               patch_kvcalloc, patch_nofault_apis, patch_lsm_hook,
               patch_file_wrapper, patch_seccomp_cache, patch_pkg_observer,
               patch_su_mount_ns, patch_app_profile, patch_cpu_spoof, ensure_shims,
               install_compat_header):
        try:
            fn(base)
        except FileNotFoundError as e:
            print("skip:", e)


if __name__ == "__main__":
    main()
