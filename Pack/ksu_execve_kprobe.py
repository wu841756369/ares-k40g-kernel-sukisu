#!/usr/bin/env python3
"""Hook sys_execve with kprobe instead of the syscall table (the reference way).

The reference image you supplied (s963kisu_ares_susfs_kpm) contains exactly two
strings that give away its mechanism:

    KernelSU: do_execveat_common su found
    KernelSU: sys_execve su found

i.e. it never relies on rewriting sys_call_table for execve -- it kprobes the
real execve implementation.  That explains why our patch syscall 221/281
"success" produced nothing: on this kernel the table entry we replace is not the
one the CPU dispatches through, while a kprobe on the function itself always
fires.

So do the same: kprobe sys_execve(), whose x0 is the userspace filename pointer.
ksu_handle_execve_sucompat() takes &regs->regs[0], rewrites the path onto the
userspace stack (userspace_stack_buffer) and calls escape_to_root() -- the whole
su path then works without touching the syscall table.

Idempotent.  Run after ksu_execve_probe.py.

Usage: ksu_execve_kprobe.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_EXECVE_KP"

BLOCK = '''/* ==== KSU_414_EXECVE_KP ==== */
/*
 * Reference-image mechanism: kprobe the execve implementation itself.  x0 holds
 * the userspace filename pointer, so &regs->regs[0] is exactly the
 * (const char __user **) that sucompat rewrites, and escape_to_root() runs for
 * su requests.
 */
static struct kprobe ksu_su_kp = {
	.symbol_name = "sys_execve",
};

static int ksu_su_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	ksu_handle_execve_sucompat((const char __user **)&regs->regs[0], __NR_execve, regs);
	return 0;
}
/* ==== end KSU_414_EXECVE_KP ==== */

'''

INSTALL = '''    ret = register_kprobe(&ksu_su_kp);
    pr_info("ksu su: sys_execve kprobe: %d\\n", ret);
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    if '#include "feature/sucompat.h"' not in s:
        anchor = '#include "hook/syscall_hook.h"\n'
        if anchor not in s:
            print("ksud_integration.c: include anchor missing")
            return
        s = s.replace(anchor, anchor + '#include "feature/sucompat.h"\n', 1)

    i = s.find("void __init ksu_ksud_init()")
    if i < 0:
        print("ksud_integration.c: ksu_ksud_init not found")
        return
    s = s[:i] + BLOCK + s[i:]

    j = s.find('pr_info("ksu su: selinux rules applied\\n");')
    if j < 0:
        print("ksud_integration.c: install anchor missing")
        return
    j = s.find("\n", j) + 1
    s = s[:j] + INSTALL + s[j:]

    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c patched")


if __name__ == "__main__":
    main()
