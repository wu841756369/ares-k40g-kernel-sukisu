#!/usr/bin/env python3
"""Make SukiSU-Nova's arm64 syscall hooks work on a pre-4.17 kernel.

Why this is needed
------------------
arm64 only gained the generic syscall-wrapper convention
(syscall_fn_t == long (*)(const struct pt_regs *)) in 4.17/5.x.  On 4.14
(and every other pre-4.17 arm64 tree) arch/arm64/kernel/entry.S does

	el0_svc:  mov wscno, w8 ; ldr x16, [stbl, xscno, lsl #3] ; blr x16
	__sys_trace: ... ldp x0,x1,[sp] ... blr x16

i.e. sys_call_table[] entries are plain asmlinkage functions that take the
real syscall arguments in x0-x7 - NOT a struct pt_regs.

Nova assumes the post-4.17 convention everywhere, which on 4.14 leads to:

  * ksu_ksud_init() patches sys_call_table[__NR_read] / [__NR_fstat] with
    pt_regs-style handlers.  The very next read() then dereferences the fd
    value as a pointer -> kernel page fault -> panic_on_oops -> reboot.
  * the dispatcher slot is never installed, because Nova looks up
    "__arm64_sys_ni_syscall" while 4.14 only has "sys_ni_syscall".
  * every hook that forwards to the original syscall passes pt_regs where
    native arguments are expected.

What this script does (idempotent)
----------------------------------
1. Adds ksu_invoke_native()/ksu_call_orig_syscall(): pt_regs -> x0..x5.
2. Adds a naked entry shim for the dispatcher slot: at syscall entry sp still
   points at the live pt_regs, so "mov x0, sp" recovers it.
3. Falls back to "sys_ni_syscall" when "__arm64_sys_ni_syscall" is missing.
4. Rewrites ksu_syscall_table[nr](regs) into ksu_call_orig_syscall(nr, regs).
5. Gives __NR_read / __NR_fstat native trampolines that rebuild a pt_regs.

Usage: nova_414_arm64calls.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_NATIVE_CALL"

HELPERS = '''/* ==== {mark} ==== */
/*
 * arm64 < 4.17 has no syscall wrappers: sys_call_table[] entries receive the
 * real syscall arguments in x0-x7 instead of a struct pt_regs.  Call the
 * original handler with native arguments pulled back out of pt_regs.
 */
typedef long (*ksu_native_syscall_fn)(unsigned long, unsigned long, unsigned long, unsigned long, unsigned long,
				      unsigned long);

long __nocfi ksu_invoke_native(syscall_fn_t fn, const struct pt_regs *regs)
{{
	if (!fn)
		return -ENOSYS;
	return ((ksu_native_syscall_fn)fn)(regs->regs[0], regs->regs[1], regs->regs[2], regs->regs[3],
					   regs->regs[4], regs->regs[5]);
}}

long __nocfi ksu_call_orig_syscall(int nr, const struct pt_regs *regs)
{{
	if (!ksu_syscall_table || nr < 0 || nr >= __NR_syscalls)
		return -ENOSYS;
	return ksu_invoke_native(READ_ONCE(ksu_syscall_table[nr]), regs);
}}
/* ==== end {mark} ==== */
'''.format(mark=MARK)

HEADER_DECL = '''/* ==== {mark} ==== */
/* pre-4.17 arm64: convert a pt_regs back into native syscall arguments */
long ksu_invoke_native(syscall_fn_t fn, const struct pt_regs *regs);
long ksu_call_orig_syscall(int nr, const struct pt_regs *regs);
/* ==== end {mark} ==== */
'''.format(mark=MARK)

DISPATCHER_ENTRY = '''/*
 * The dispatcher slot lives in sys_call_table, so it is entered with native
 * syscall arguments in x0-x7 while sp still points at the live pt_regs frame
 * pushed by kernel_entry.  Recover the pt_regs pointer and tail-call the body.
 */
static void __attribute__((naked)) ksu_dispatcher_entry(void)
{
	__asm__ __volatile__("mov x0, sp\\n\\tb ksu_syscall_dispatcher_body\\n\\t");
}

'''

KSUD_TRAMPOLINES = '''/* ==== {mark} ==== */
/*
 * Native entry points for the directly hooked syscalls: rebuild a pt_regs so
 * the existing handlers (and their pt_regs fixups) keep working unchanged.
 */
static long ksu_sys_read_414(unsigned int fd, char __user *buf, size_t count)
{{
	struct pt_regs r;

	memset(&r, 0, sizeof(r));
	r.regs[0] = fd;
	r.regs[1] = (unsigned long)buf;
	r.regs[2] = count;
	r.regs[8] = __NR_read;
	r.syscallno = __NR_read;
	return ksu_sys_read(&r);
}}

static long ksu_sys_fstat_414(unsigned int fd, void __user *statbuf)
{{
	struct pt_regs r;

	memset(&r, 0, sizeof(r));
	r.regs[0] = fd;
	r.regs[1] = (unsigned long)statbuf;
	r.regs[8] = __NR_fstat;
	r.syscallno = __NR_fstat;
	return ksu_sys_fstat(&r);
}}
/* ==== end {mark} ==== */
'''.format(mark=MARK)

CALL_RE = re.compile(r"ksu_syscall_table\[(\w+)\]\(regs\)")

CALLSITE_FILES = (
    "hook/syscall_event_bridge.c",
    "feature/sucompat.c",
    "preinit/preinit.c",
)

# kprobe targets are resolved by name; 4.14 has no __arm64_sys_* stubs.
ARCH_SYMBOLS = (
    ('#define REBOOT_SYMBOL "__arm64_sys_reboot"',
     '#define REBOOT_SYMBOL "sys_reboot" /* 4.14: pre-syscall-wrapper symbol */'),
    ('#define SYS_READ_SYMBOL "__arm64_sys_read"',
     '#define SYS_READ_SYMBOL "sys_read"'),
    ('#define SYS_EXECVE_SYMBOL "__arm64_sys_execve"',
     '#define SYS_EXECVE_SYMBOL "sys_execve"'),
    ('#define SYS_FSTAT_SYMBOL "__arm64_sys_newfstat"',
     '#define SYS_FSTAT_SYMBOL "sys_newfstat"'),
)


def patch_arch_symbols(base):
    p = os.path.join(base, "include", "arch.h")
    if not os.path.exists(p):
        print("include/arch.h: missing, skip")
        return
    s = open(p, encoding="utf-8").read()
    if '#define REBOOT_SYMBOL "sys_reboot"' in s:
        print("include/arch.h: already patched")
        return
    n = 0
    for old, new in ARCH_SYMBOLS:
        if old in s:
            s = s.replace(old, new, 1)
            n += 1
    open(p, "w", encoding="utf-8").write(s)
    print("include/arch.h: %d symbol name(s) rewritten for 4.14" % n)


def patch_header(base):
    p = os.path.join(base, "hook", "syscall_hook.h")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("syscall_hook.h: already patched")
        return
    anchor = "extern int ksu_dispatcher_nr;"
    if anchor not in s:
        print("syscall_hook.h: anchor missing, skip")
        return
    s = s.replace(anchor, anchor + "\n\n" + HEADER_DECL, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("syscall_hook.h: native-call helpers declared")


def patch_arm64_hook(base):
    p = os.path.join(base, "hook", "arm64", "syscall_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("arm64/syscall_hook.c: already patched")
        return
    changed = []

    anchor = "int ksu_dispatcher_nr = -1;\n"
    if anchor in s:
        s = s.replace(anchor, anchor + "\n" + HELPERS, 1)
        changed.append("helpers")

    old = "static long __nocfi ksu_syscall_dispatcher(const struct pt_regs *regs)\n"
    new = "long __nocfi ksu_syscall_dispatcher_body(const struct pt_regs *regs)\n"
    if old in s:
        s = s.replace(old, new, 1)
        changed.append("dispatcher renamed")

    anchor = "// Register a handler into the dispatcher's routing table.\n"
    if anchor in s:
        s = s.replace(anchor, DISPATCHER_ENTRY + anchor, 1)
        changed.append("naked entry")

    old = ('    ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook('
           '"__arm64_sys_ni_syscall");\n')
    new = (old + '\n    if (!ni_syscall) /* 4.14 has no syscall wrappers */\n'
           '        ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook("sys_ni_syscall");\n')
    if old in s:
        s = s.replace(old, new, 1)
        changed.append("ni_syscall fallback")

    old = "ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_syscall_dispatcher, NULL);"
    new = "ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_dispatcher_entry, NULL);"
    if old in s:
        s = s.replace(old, new, 1)
        changed.append("entry installed")

    open(p, "w", encoding="utf-8").write(s)
    print("arm64/syscall_hook.c: " + (", ".join(changed) if changed else "nothing matched"))


def patch_callsites(base):
    total = 0
    for rel in CALLSITE_FILES:
        p = os.path.join(base, rel)
        if not os.path.exists(p):
            print("%s: missing, skip" % rel)
            continue
        s = open(p, encoding="utf-8").read()
        s2, n = CALL_RE.subn(r"ksu_call_orig_syscall(\1, regs)", s)
        if n:
            open(p, "w", encoding="utf-8").write(s2)
            total += n
            print("%s: %d call site(s) converted" % (rel, n))
    return total


def patch_ksud(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("runtime/ksud_integration.c: already patched")
        return
    changed = []

    old = "    return orig_sys_read(regs);"
    new = "    return ksu_invoke_native((syscall_fn_t)orig_sys_read, regs);"
    if old in s:
        s = s.replace(old, new, 1)
        changed.append("read original")

    old = "    ret = orig_sys_fstat(regs);"
    new = "    ret = ksu_invoke_native((syscall_fn_t)orig_sys_fstat, regs);"
    if old in s:
        s = s.replace(old, new, 1)
        changed.append("fstat original")

    anchor = "// ksud: module support\nvoid __init ksu_ksud_init()"
    if anchor in s:
        s = s.replace(anchor, KSUD_TRAMPOLINES + anchor, 1)
        changed.append("trampolines")

    old = "    ksu_syscall_table_hook(__NR_read, ksu_sys_read, &orig_sys_read);\n"
    new = "    ksu_syscall_table_hook(__NR_read, (syscall_fn_t)ksu_sys_read_414, &orig_sys_read);\n"
    if old in s:
        s = s.replace(old, new, 1)
        changed.append("read hook")

    old = "    ksu_syscall_table_hook(__NR_fstat, ksu_sys_fstat, &orig_sys_fstat);\n"
    new = "    ksu_syscall_table_hook(__NR_fstat, (syscall_fn_t)ksu_sys_fstat_414, &orig_sys_fstat);\n"
    if old in s:
        s = s.replace(old, new, 1)
        changed.append("fstat hook")

    open(p, "w", encoding="utf-8").write(s)
    print("runtime/ksud_integration.c: " + (", ".join(changed) if changed else "nothing matched"))


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    if not os.path.isdir(base):
        raise SystemExit("kernelsu source not found: " + base)
    print("== nova 4.14 arm64 syscall-calling-convention fixups")
    patch_arch_symbols(base)
    patch_header(base)
    patch_arm64_hook(base)
    patch_ksud(base)
    n = patch_callsites(base)
    print("total call sites converted: %d" % n)


if __name__ == "__main__":
    main()
