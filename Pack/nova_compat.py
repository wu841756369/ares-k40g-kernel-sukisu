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
    ("copy_from_user_nofault(", "__copy_from_user("),
    ("copy_to_user_nofault(", "__copy_to_user("),
    ("strncpy_from_user_nofault(", "strncpy_from_unsafe("),
    ("access_ok(u64_to_user_ptr(", "ksu_access_ok(u64_to_user_ptr("),
    ("pr_info_ratelimited(", "pr_info("),
    ("pr_warn_ratelimited(", "pr_warn("),
    ("pr_err_ratelimited(", "pr_err("),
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

/* 4.14 access_ok() takes (type, addr, size) */
#ifndef ksu_access_ok
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)
#define ksu_access_ok(addr, size) access_ok(VERIFY_WRITE, (addr), (size))
#else
#define ksu_access_ok(addr, size) access_ok((addr), (size))
#endif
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


SELINUX_POLICY_STRUCT = """
/* KSU_SEPOLICY_4_14: struct selinux_policy only exists from 5.7 on */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)
#include <linux/version.h>
#include "ss/sidtab.h"
struct selinux_policy {
    struct policydb policydb;
    struct sidtab *sidtab;
    u32 latest_granting;
};
#endif
"""


def patch_selinux_policy_struct(base):
    p = os.path.join(base, "selinux", "sepolicy.h")
    if not os.path.exists(p):
        print("sepolicy.h: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_SEPOLICY_4_14" in s:
        print("sepolicy.h: already patched")
        return
    idx = s.rfind("#endif")
    if idx < 0:
        s = s.rstrip() + "\n" + SELINUX_POLICY_STRUCT
    else:
        s = s[:idx] + SELINUX_POLICY_STRUCT + "\n" + s[idx:]
    open(p, "w", encoding="utf-8").write(s)
    print("sepolicy.h: struct selinux_policy defined for < 5.7")


RULES_HELPERS = """
/* KSU_RULES_4_14: 4.14 keeps a single global policydb inside selinux_state.ss */
#include <linux/mutex.h>
#include <linux/rcupdate.h>

DEFINE_MUTEX(ksu_4_14_policy_mutex);
static struct selinux_policy ksu_4_14_shell;

struct selinux_policy *ksu_4_14_old_policy(void)
{
    return &ksu_4_14_shell;
}

void ksu_4_14_destroy_old(struct selinux_policy *old_pol)
{
    (void)old_pol;
}

void ksu_4_14_commit_policy(struct selinux_policy *pol)
{
    struct policydb *live;
    struct policydb old;

    if (!pol || !selinux_state.ss)
        return;
    live = &selinux_state.ss->policydb;
    old = *live;
    *live = pol->policydb;
    memset(&pol->policydb, 0, sizeof(pol->policydb));
    ksu_4_14_shell.latest_granting = pol->latest_granting;
    synchronize_rcu();
    policydb_destroy(&old);
}

"""


def patch_rules_4_14(base):
    p = os.path.join(base, "selinux", "rules.c")
    if not os.path.exists(p):
        print("selinux/rules.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_RULES_4_14" in s:
        print("selinux/rules.c: already patched")
        return
    anchor = "struct selinux_policy *backup_sepolicy;"
    if anchor not in s:
        print("selinux/rules.c: anchor missing, skip")
        return
    s = s.replace(anchor, RULES_HELPERS + anchor, 1)
    pairs = [
        ("mutex_lock(&selinux_state.policy_mutex);", "mutex_lock(&ksu_4_14_policy_mutex);"),
        ("mutex_unlock(&selinux_state.policy_mutex);", "mutex_unlock(&ksu_4_14_policy_mutex);"),
        ("old_pol = rcu_dereference_protected(selinux_state.policy, lockdep_is_held(&selinux_state.policy_mutex));",
         "old_pol = ksu_4_14_old_policy();"),
        ("rcu_assign_pointer(selinux_state.policy, pol);", "ksu_4_14_commit_policy(pol);"),
        ("ksu_destroy_sepolicy(old_pol);", "ksu_4_14_destroy_old(old_pol);"),
    ]
    for old, new in pairs:
        if old not in s:
            print("rules.c: pattern not found:", old[:48])
        s = s.replace(old, new)
    open(p, "w", encoding="utf-8").write(s)
    print("selinux/rules.c: rewritten for 4.14 in-place policy edits")


SEPOLICY_HELPERS = """
/* KSU_SEPOLICY_4_14 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)
#include <linux/flex_array.h>
#include "security.h"
#define ksu_4_14_live_db (&selinux_state.ss->policydb)

static struct flex_array *ksu_4_14_grow_flex_array(struct flex_array *old, int elem_size,
                                                   unsigned int new_total, bool pointers)
{
    struct flex_array *n;
    unsigned int i;

    n = flex_array_alloc(elem_size, new_total, GFP_KERNEL);
    if (!n)
        return NULL;
    if (flex_array_prealloc(n, 0, new_total, GFP_KERNEL)) {
        flex_array_free(n);
        return NULL;
    }
    if (old) {
        for (i = 0; i < old->total_nr_elements && i < new_total; i++) {
            if (pointers) {
                void *ptr = flex_array_get_ptr(old, i);
                if (ptr)
                    flex_array_put_ptr(n, i, ptr, GFP_KERNEL);
            } else {
                void *elem = flex_array_get(old, i);
                if (elem)
                    flex_array_put(n, i, elem, GFP_KERNEL);
            }
        }
        flex_array_free(old);
    }
    return n;
}
#endif
"""

FILENAME_TRANS_4_14 = '''static bool add_filename_trans(struct policydb *db, const char *s, const char *t, const char *c, const char *d,
                               const char *o)
{
    struct type_datum *src, *tgt, *def;
    struct class_datum *cls;
    struct filename_trans key;
    struct filename_trans *new_key;
    struct filename_trans_datum *trans;
    int rc;

    src = symtab_search(&db->p_types, s);
    if (src == NULL) {
        pr_warn("source type %s does not exist\\n", s);
        return false;
    }
    tgt = symtab_search(&db->p_types, t);
    if (tgt == NULL) {
        pr_warn("target type %s does not exist\\n", t);
        return false;
    }
    cls = symtab_search(&db->p_classes, c);
    if (cls == NULL) {
        pr_warn("class %s does not exist\\n", c);
        return false;
    }
    def = symtab_search(&db->p_types, d);
    if (def == NULL) {
        pr_warn("default type %s does not exist\\n", d);
        return false;
    }

    /* KSU_SEPOLICY_4_14: 4.14 keys filename_trans on stype, datum has only otype */
    key.stype = src->value;
    key.ttype = tgt->value;
    key.tclass = cls->value;
    key.name = o;

    trans = hashtab_search(db->filename_trans, &key);
    if (trans) {
        trans->otype = def->value;
        return true;
    }

    new_key = kzalloc(sizeof(*new_key), GFP_KERNEL);
    if (!new_key) {
        pr_err("add_filename_trans: alloc filename_trans_key failed\\n");
        return false;
    }
    *new_key = key;
    new_key->name = kstrdup(o, GFP_KERNEL);
    if (!new_key->name) {
        pr_err("add_filename_trans: kstrdup name failed\\n");
        kfree(new_key);
        return false;
    }

    trans = kzalloc(sizeof(*trans), GFP_KERNEL);
    if (!trans) {
        pr_err("add_filename_trans: alloc filename_trans_datum failed\\n");
        kfree((void *)new_key->name);
        kfree(new_key);
        return false;
    }
    trans->otype = def->value;

    rc = hashtab_insert(db->filename_trans, new_key, trans);
    if (rc) {
        pr_err("add_filename_trans: hashtab_insert failed: %d\\n", rc);
        kfree((void *)new_key->name);
        kfree(new_key);
        kfree(trans);
        return false;
    }

    ebitmap_set_bit(&db->filename_trans_ttypes, tgt->value, 1);
    return true;
}

'''


def patch_sepolicy_4_14(base):
    p = os.path.join(base, "selinux", "sepolicy.c")
    if not os.path.exists(p):
        print("selinux/sepolicy.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_SEPOLICY_4_14" in s:
        print("selinux/sepolicy.c: already patched")
        return

    anchor = '#define KSU_SUPPORT_ADD_TYPE'
    if anchor in s:
        s = s.replace(anchor, SEPOLICY_HELPERS + "\n" + anchor, 1)
    else:
        s = SEPOLICY_HELPERS + s
        print("sepolicy.c: helper anchored at file head")

    # ksu_dup_sepolicy() must serialize the live 4.14 policydb
    s = s.replace("old_pol->policydb", "(*ksu_4_14_live_db)")

    # the android_netlink_* config fixups need 5.4+
    marker = "android-review.googlesource.com/c/kernel/common/+/3009995"
    pos = s.find(marker)
    if pos > 0:
        guard = "#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)"
        gpos = s.rfind(guard, 0, pos)
        if gpos > 0:
            s = (s[:gpos]
                 + "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)"
                 + s[gpos + len(guard):])
            print("sepolicy.c: android_netlink config fixup gated to >= 5.4")
        else:
            print("sepolicy.c: netlink guard anchor missing")
    else:
        print("sepolicy.c: netlink marker missing")

    # 4.14 avtab keeps its slots in a flex_array
    avtab_pairs = [
        ("        for (n = db->te_avtab.htable[i]; n; prev = n, n = n->next) {",
         "        for (n = flex_array_get_ptr(db->te_avtab.htable, i); n; prev = n, n = n->next) {"),
        ("                db->te_avtab.htable[i] = n->next;",
         "                {\n"
         "                    struct avtab_node *next_node = n->next;\n"
         "                    flex_array_put_ptr(db->te_avtab.htable, i, next_node, GFP_ATOMIC);\n"
         "                }"),
        ("            removed.htable[0] = n;",
         "            flex_array_put_ptr(removed.htable, 0, n, GFP_ATOMIC);"),
    ]
    for old, new in avtab_pairs:
        if old not in s:
            print("sepolicy.c: avtab pattern not found:", old.strip()[:50])
        s = s.replace(old, new, 1)

    flex_pairs = [
        ("    struct ebitmap *new_type_attr_map_array =\n"
         "        ksu_kvrealloc(db->type_attr_map_array, value * sizeof(struct ebitmap), (value - 1) * sizeof(struct ebitmap));",
         "    struct flex_array *new_type_attr_map_array =\n"
         "        ksu_4_14_grow_flex_array(db->type_attr_map_array, sizeof(struct ebitmap), value, false);"),
        ("    struct type_datum **new_type_val_to_struct = ksu_kvrealloc(\n"
         "        db->type_val_to_struct, sizeof(*db->type_val_to_struct) * value, sizeof(*db->type_val_to_struct) * (value - 1));",
         "    struct flex_array *new_type_val_to_struct =\n"
         "        ksu_4_14_grow_flex_array(db->type_val_to_struct_array, sizeof(struct type_datum *), value, true);"),
        ("    char **new_val_to_name_types =\n"
         "        ksu_kvrealloc(db->sym_val_to_name[SYM_TYPES], sizeof(char *) * value, sizeof(char *) * (value - 1));",
         "    struct flex_array *new_val_to_name_types =\n"
         "        ksu_4_14_grow_flex_array(db->sym_val_to_name[SYM_TYPES], sizeof(char *), value, true);"),
        ("    db->type_attr_map_array = new_type_attr_map_array;\n"
         "    ebitmap_init(&db->type_attr_map_array[value - 1]);\n"
         "    ebitmap_set_bit(&db->type_attr_map_array[value - 1], value - 1, 1);\n"
         "\n"
         "    db->type_val_to_struct = new_type_val_to_struct;\n"
         "    db->type_val_to_struct[value - 1] = type;\n"
         "\n"
         "    db->sym_val_to_name[SYM_TYPES] = new_val_to_name_types;\n"
         "    db->sym_val_to_name[SYM_TYPES][value - 1] = key;",
         "    db->type_attr_map_array = new_type_attr_map_array;\n"
         "    {\n"
         "        struct ebitmap *e = flex_array_get_ptr(db->type_attr_map_array, value - 1);\n"
         "        if (!e) {\n"
         "            pr_err(\"add_type: type_attr_map slot missing\\n\");\n"
         "            return false;\n"
         "        }\n"
         "        ebitmap_init(e);\n"
         "        ebitmap_set_bit(e, value - 1, 1);\n"
         "    }\n"
         "\n"
         "    db->type_val_to_struct_array = new_type_val_to_struct;\n"
         "    flex_array_put_ptr(db->type_val_to_struct_array, value - 1, type, GFP_KERNEL);\n"
         "\n"
         "    db->sym_val_to_name[SYM_TYPES] = new_val_to_name_types;\n"
         "    flex_array_put_ptr(db->sym_val_to_name[SYM_TYPES], value - 1, key, GFP_KERNEL);"),
        ("    struct ebitmap *sattr = &db->type_attr_map_array[type->value - 1];",
         "    struct ebitmap *sattr = flex_array_get_ptr(db->type_attr_map_array, type->value - 1);"),
    ]
    for old, new in flex_pairs:
        if old not in s:
            print("sepolicy.c: flex pattern not found:", old[:60].replace("\n", " "))
        s = s.replace(old, new, 1)

    m = re.search(r"static bool add_filename_trans\([^)]*\)\s*\n\{", s)
    start = m.start() if m else -1
    end = s.find("static bool add_genfscon(", start) if start > 0 else -1
    if start > 0 and end > start:
        s = s[:start] + FILENAME_TRANS_4_14 + s[end:]
        print("sepolicy.c: add_filename_trans rewritten for 4.14")
    else:
        print("sepolicy.c: add_filename_trans anchors missing")

    open(p, "w", encoding="utf-8").write(s)
    print("selinux/sepolicy.c: 4.14 policydb (flex_array) compat applied")


SELINUX_HIDE_STUB = """#include <linux/version.h>
#include <linux/init.h>
#include <linux/kernel.h>

/* KSU_SELINUX_HIDE_4_14: upstream needs 5.7+ policy internals (struct selinux_policy) */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)

void ksu_selinux_hide_handle_second_stage()
{
}

void ksu_selinux_hide_handle_post_fs_data()
{
}

void __init ksu_selinux_hide_init()
{
    pr_info("selinux_hide: not supported on this kernel\\n");
}

void __exit ksu_selinux_hide_exit()
{
}

void ksu_selinux_hide_drop_backup_if_unused()
{
}

#else
"""


def patch_selinux_hide_4_14(base):
    p = os.path.join(base, "feature", "selinux_hide.c")
    if not os.path.exists(p):
        print("selinux_hide.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_SELINUX_HIDE_4_14" in s:
        print("selinux_hide.c: already patched")
        return
    lines = s.splitlines(True)
    inc_end = 0
    for i, line in enumerate(lines):
        if line.startswith("#include"):
            inc_end = i
    s = "".join(lines[: inc_end + 1]) + "\n" + SELINUX_HIDE_STUB + "".join(lines[inc_end + 1 :])
    if not s.endswith("\n"):
        s += "\n"
    s += "#endif /* KSU_SELINUX_HIDE_4_14 */\n"
    open(p, "w", encoding="utf-8").write(s)
    print("selinux_hide.c: stubbed out for < 5.7")


def patch_selinux_objsec_4_14(base):
    """4.14 objsec.h has no selinux_cred()/selinux_inode() accessors (vendor variant)."""
    cred_re = re.compile(r"selinux_cred\((\w+)\)")
    touched = []
    for rel in ("selinux/selinux.c", "selinux/inode.c", "selinux/rules.c",
                "feature/selinux_hide.c", "hook/setuid_hook.c", "infra/file_wrapper.c"):
        p = os.path.join(base, *rel.split("/"))
        if not os.path.exists(p):
            continue
        s = open(p, encoding="utf-8").read()
        if "KSU_OBJSEC_4_14" in s:
            continue
        orig = s
        if "selinux_cred(" in s:
            s = cred_re.sub(r"((struct task_security_struct *)(\1)->security)", s)
        for old, new in (
            ("selinux_inode(inode)", "((struct inode_security_struct *)(inode)->i_security)"),
            ("selinux_superblock(sb)", "((struct superblock_security_struct *)(sb)->s_security)"),
        ):
            s = s.replace(old, new)
        if s != orig:
            lines = s.splitlines(True)
            idx = 0
            for i, line in enumerate(lines):
                if line.startswith("#include"):
                    idx = i
            lines.insert(idx + 1, "\n/* KSU_OBJSEC_4_14: objsec accessors inlined for 4.14 */\n")
            open(p, "w", encoding="utf-8").write("".join(lines))
            touched.append(rel)
    print("objsec 4.14 inlining: %s" % (", ".join(touched) if touched else "nothing to do"))



def patch_ksyscall_4_14(base):
    """4.14 arm64 names syscalls sys_*, not __arm64_sys_*; use ksys_* wrappers."""
    p = os.path.join(base, "include", "util.h")
    s = open(p, encoding="utf-8").read()
    if "KSU_KSYSCALL_4_14" not in s:
        old = "#define ksu_close_fd(fd) ({ ksyscall(close, fd); })"
        new = ("/* KSU_KSYSCALL_4_14: no __arm64_sys_* wrappers before 4.17 */\n"
               "#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)\n"
               "#define ksu_close_fd(fd) ({ ksys_close(fd); })\n"
               "#else\n"
               "#define ksu_close_fd(fd) ({ ksyscall(close, fd); })\n"
               "#endif")
        if old in s:
            s = s.replace(old, new, 1)
            open(p, "w", encoding="utf-8").write(s)
            print("util.h: ksu_close_fd switched to ksys_close for 4.14")
        else:
            print("util.h: ksu_close_fd anchor missing")

    p = os.path.join(base, "infra", "su_mount_ns.c")
    s = open(p, encoding="utf-8").read()
    if "KSU_KSYSCALL_4_14" not in s:
        n1 = s.count("ksyscall(setns, ")
        n2 = s.count("ksyscall(unshare, ")
        s = s.replace("ksyscall(setns, fd, CLONE_NEWNS)", "ksys_setns(fd, CLONE_NEWNS)")
        s = s.replace("ksyscall(unshare, CLONE_NEWNS)", "ksys_unshare(CLONE_NEWNS)")
        s = s.replace("#include", "/* KSU_KSYSCALL_4_14: ksys_* wrappers instead of __arm64_sys_* */\n#include", 1)
        open(p, "w", encoding="utf-8").write(s)
        print("su_mount_ns.c: setns x%d, unshare x%d rewritten" % (n1, n2))


def patch_seccomp_release_4_14(base):
    p = os.path.join(base, "policy", "app_profile.c")
    if not os.path.exists(p):
        print("app_profile.c: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if "KSU_SECCOMP_RELEASE_4_14" in s:
        print("app_profile.c: seccomp release already guarded")
        return
    old = "    seccomp_filter_release(fake);"
    new = ("    /* KSU_SECCOMP_RELEASE_4_14: seccomp_filter_release() is 5.9+ */\n"
           "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n"
           "    seccomp_filter_release(fake);\n"
           "#endif")
    if old not in s:
        print("app_profile.c: seccomp_filter_release anchor missing")
        return
    s = s.replace(old, new, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("app_profile.c: seccomp_filter_release gated to >= 5.9")


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: nova_compat.py <kernelsu-dir>")
    base = sys.argv[1]
    for fn in (patch_syscall_header, patch_module_import_ns, patch_patch_memory,
               patch_kvcalloc, patch_nofault_apis, patch_lsm_hook,
               patch_file_wrapper, patch_seccomp_cache, patch_pkg_observer,
               patch_su_mount_ns, patch_app_profile, patch_cpu_spoof,
               patch_selinux_policy_struct, patch_rules_4_14, patch_sepolicy_4_14,
               patch_selinux_hide_4_14, patch_selinux_objsec_4_14,
               patch_ksyscall_4_14, patch_seccomp_release_4_14, ensure_shims, install_compat_header):
        try:
            fn(base)
        except FileNotFoundError as e:
            print("skip:", e)


if __name__ == "__main__":
    main()
