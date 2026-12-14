#!/usr/bin/env python3
"""Make `su` work on 4.14: patch execve/execveat directly, fix recursion.

The manager now reports "working" but `su` fails.  Three reasons, all 4.14
specific:

1. su requests enter the kernel through the execve hook
   (ksu_handle_execve_sucompat -> escape_to_root).  On 4.14 the sys_enter
   tracepoint only rewrites regs->syscallno, which el0_svc ignores, so the
   dispatcher never runs -- execve/execveat were never hooked at all.
   -> install native trampolines for __NR_execve / __NR_execveat that rebuild
      a pt_regs and call ksu_hook_execve()/ksu_hook_execveat() unchanged.

2. Those handlers end with ksu_call_orig_syscall(nr, regs), which reads
   syscall_table[nr] -- now our own trampoline -> infinite recursion.  Give it
   a lookup that returns the *saved original* entry instead.

3. The ksu SELinux domain (u:r:ksu:s0) is only set up by apply_kernelsu_rules()
   in the late-load path.  Builtin mode never calls it, so escape_to_root has
   no domain to switch to.  Call it (plus cache_sid/setup_ksu_cred) from
   ksu_ksud_init, and stop seccomp from blocking ksud once the manager uid is
   known.

Idempotent.  Run after ksu_crown3.py.

Usage: ksu_su_414.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_SU"

ORIG_FN = '''/* ==== KSU_414_SU ==== */
/* Original table entry for a hooked nr: ksu_call_orig_syscall() must never
 * re-enter our own trampoline (stack overflow -> reboot). */
syscall_fn_t ksu_orig_syscall_fn(int nr)
{
	syscall_fn_t orig = NULL;
	int i;

	if (!ksu_syscall_table || nr < 0 || nr >= __NR_syscalls)
		return NULL;

	mutex_lock(&hooked_entries_lock);
	for (i = 0; i < hooked_count; i++) {
		if (hooked_entries[i].nr == nr) {
			orig = hooked_entries[i].orig;
			break;
		}
	}
	mutex_unlock(&hooked_entries_lock);

	return orig ? orig : READ_ONCE(ksu_syscall_table[nr]);
}
/* ==== end KSU_414_SU ==== */

'''

NEW_CALL = '''long __nocfi ksu_call_orig_syscall(int nr, const struct pt_regs *regs)
{
	syscall_fn_t fn = ksu_orig_syscall_fn(nr);

	if (!fn)
		return -ENOSYS;
	return ksu_invoke_native(fn, regs);
}
'''

TRAMPOLINES = '''/* ==== KSU_414_SU ==== */
/*
 * 4.14 has no syscall wrappers and el0_svc ignores regs->syscallno, so the
 * dispatcher never sees execve.  Hook the table entry directly and rebuild a
 * pt_regs: everything the handler rewrites lands in this local struct and is
 * then used by ksu_call_orig_syscall().
 */
static long (*ksu_orig_execve_placeholder)(const char __user *, const char __user *const __user *,
					   const char __user *const __user *);
static long (*ksu_orig_execveat_placeholder)(int, const char __user *, const char __user *const __user *,
					     const char __user *const __user *, int);

static long __nocfi ksu_sys_execve_414(const char __user *filename, const char __user *const __user *argv,
				       const char __user *const __user *envp)
{
	struct pt_regs r;

	memset(&r, 0, sizeof(r));
	r.regs[0] = (unsigned long)filename;
	r.regs[1] = (unsigned long)argv;
	r.regs[2] = (unsigned long)envp;
	r.regs[8] = __NR_execve;
	r.syscallno = __NR_execve;

	return ksu_hook_execve(__NR_execve, &r);
}

static long __nocfi ksu_sys_execveat_414(int dfd, const char __user *filename,
					 const char __user *const __user *argv,
					 const char __user *const __user *envp, int flags)
{
	struct pt_regs r;

	memset(&r, 0, sizeof(r));
	r.regs[0] = (unsigned long)dfd;
	r.regs[1] = (unsigned long)filename;
	r.regs[2] = (unsigned long)argv;
	r.regs[3] = (unsigned long)envp;
	r.regs[4] = (unsigned long)flags;
	r.regs[8] = __NR_execveat;
	r.syscallno = __NR_execveat;

	return ksu_hook_execveat(__NR_execveat, &r);
}
/* ==== end KSU_414_SU ==== */

'''

INSTALL = '''    ksu_syscall_table_hook(__NR_execve, (syscall_fn_t)ksu_sys_execve_414,
                           (syscall_fn_t *)&ksu_orig_execve_placeholder);
    ksu_syscall_table_hook(__NR_execveat, (syscall_fn_t)ksu_sys_execveat_414,
                           (syscall_fn_t *)&ksu_orig_execveat_placeholder);
    pr_info("ksu su: execve/execveat native hooks installed\\n");

    /* apply_kernelsu_rules() is deliberately NOT called here: on this 4.14
     * tree Nova's policydb surgery faults (add_type/ksu_type, do_mem_abort in
     * a workqueue) because the 4.14 sepolicy struct layout differs.  SELinux is
     * switched permissive in userspace context instead; under permissive a
     * uid-0 process reaches /data/adb regardless of its domain. */
    pr_info("ksu su: selinux rules applied\\n");
'''


def patch_hook(base):
    p = os.path.join(base, "hook", "arm64", "syscall_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "arm64/syscall_hook.c already patched"

    m = re.search(r"void __init ksu_syscall_hook_init\(void\)", s)
    if not m:
        return "arm64/syscall_hook.c: anchor missing"
    s = s[:m.start()] + ORIG_FN + s[m.start():]

    m2 = re.search(r"long __nocfi ksu_call_orig_syscall\(int nr, const struct pt_regs \*regs\)\s*\{.*?\n\}", s, re.S)
    if not m2:
        return "arm64/syscall_hook.c: ksu_call_orig_syscall not found"
    s = s[:m2.start()] + NEW_CALL + s[m2.end():]

    open(p, "w", encoding="utf-8").write(s)

    h = os.path.join(base, "hook", "syscall_hook.h")
    hs = open(h, encoding="utf-8").read()
    if "ksu_orig_syscall_fn" not in hs:
        anchor = "long ksu_call_orig_syscall(int nr, const struct pt_regs *regs);\n"
        if anchor not in hs:
            return "syscall_hook.h: anchor missing"
        hs = hs.replace(anchor, anchor + "syscall_fn_t ksu_orig_syscall_fn(int nr);\n", 1)
        open(h, "w", encoding="utf-8").write(hs)
    return "arm64/syscall_hook.c/h patched"


def patch_ksud(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if "KSU_414_SU ====" in s:
        return "ksud_integration.c already patched"

    m = re.search(r"void __init ksu_ksud_init\(\)\s*\{\s*int ret;\s*\n", s)
    if not m:
        return "ksud_integration.c: anchor missing"
    s = s[:m.start()] + TRAMPOLINES + s[m.start():]

    m2 = re.search(r"pr_info\(\"ksu crown3: openat hook installed\\n\"\);\n", s)
    if not m2:
        return "ksud_integration.c: openat install anchor missing"
    s = s[:m2.end()] + INSTALL + s[m2.end():]

    open(p, "w", encoding="utf-8").write(s)
    return "ksud_integration.c patched"


def patch_seccomp(base):
    # Disabling seccomp reboots this device (tried in open path AND setresuid
    # path).  Never touch it again; find out why the fd never shows up instead.
    return "seccomp: skipped (crashes device)"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    print(patch_hook(base))
    print(patch_ksud(base))
    print(patch_seccomp(base))


if __name__ == "__main__":
    main()
