#!/usr/bin/env python3
"""Make the manager's ksud run as uid 0, and relax SELinux so it can bootstrap.

Why: this ROM never runs ksud at boot.  KernelSU normally injects

    exec u:r:su:s0 root -- /data/adb/ksud post-fs-data

into init.rc by hooking /system/bin/init's second stage.  Our hooks register at
~2.2s, long after init's second stage (~0.5s), so the injection never happens,
ksud never runs as root, /data/adb/ksu is never created and the manager spins
forever on the superuser page:

    ksud::cli: Error: /data/adb/ksu/ is not a regular directory

So do the root escape ourselves at the only moment we control: when the manager
(uid 10220) execs its bundled ksud.  A task_work callback fires on the exit to
userspace of that execve, i.e. inside the freshly exec'd ksud, and rewrites its
creds to root with full capabilities.

SELinux stays untrusted_app for that process, which cannot write /data/adb, so
enforcing is switched off while bootstrapping (logged loudly).  That is enough
for ksud to create /data/adb/ksu and persist the allow list.

Usage: ksu_ksud_root.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_KSUD_ROOT"

INCLUDES = (
    "#include <linux/capability.h>",
    "#include <linux/cred.h>",
    "#include <linux/sched.h>",
    "#include <linux/string.h>",
    "#include <linux/task_work.h>",
    "#include <linux/uaccess.h>",
    "#include <linux/version.h>",
)

BLOCK = '''/* ==== KSU_414_KSUD_ROOT ==== */
/*
 * Called from the sys_execve kprobe pre_handler.  If the manager execs its
 * bundled ksud, queue a task_work that turns the *new* program into root.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0) && !defined(TWA_RESUME)
#define TWA_RESUME true
#endif

struct ksu_root_tw {
	struct callback_head cb;
};

static void ksu_root_tw_func(struct callback_head *cb)
{
	struct cred *cred = prepare_creds();

	if (cred) {
		cred->uid.val = 0;
		cred->euid.val = 0;
		cred->suid.val = 0;
		cred->fsuid.val = 0;
		cred->gid.val = 0;
		cred->egid.val = 0;
		cred->sgid.val = 0;
		cred->fsgid.val = 0;
		cred->securebits = 0;
		memset(&cred->cap_effective, 0xff, sizeof(cred->cap_effective));
		memset(&cred->cap_permitted, 0xff, sizeof(cred->cap_permitted));
		memset(&cred->cap_inheritable, 0xff, sizeof(cred->cap_inheritable));
		memset(&cred->cap_ambient, 0xff, sizeof(cred->cap_ambient));
		memset(&cred->cap_bset, 0xff, sizeof(cred->cap_bset));
		commit_creds(cred);
		pr_emerg("ksu: ksud rooted pid=%d\\n", current->pid);
	} else {
		pr_err("ksu: ksud root prepare_creds failed\\n");
	}

	kfree(container_of(cb, struct ksu_root_tw, cb));
}

static void ksu_queue_ksud_root(void)
{
	struct ksu_root_tw *tw;

	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return;
	tw->cb.func = ksu_root_tw_func;
	if (task_work_add(current, &tw->cb, TWA_RESUME)) {
		kfree(tw);
		return;
	}
	pr_emerg("ksu: ksud root scheduled pid=%d\\n", current->pid);
}
/* ==== end KSU_414_KSUD_ROOT ==== */

'''

OLD_PRE = '''static int ksu_su_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	ksu_handle_execve_sucompat((const char __user **)&regs->regs[0], __NR_execve, regs);
	return 0;
}'''

NEW_PRE = '''static int ksu_su_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	const char __user *fn = (const char __user *)regs->regs[0];
	char path[64];
	const char *base;

	if (!fn)
		return 0;
	memset(path, 0, sizeof(path));
	if (strncpy_from_user(path, fn, sizeof(path) - 1) <= 0)
		return 0;
	path[sizeof(path) - 1] = '\\0';

	base = strrchr(path, '/');
	base = base ? base + 1 : path;

	/* Manager execs its bundled ksud: root it after the exec completes and
	 * let the kernel exec it normally. */
	if (current_uid().val % 100000 == 10220 && !strcmp(base, "ksud")) {
		ksu_queue_ksud_root();
		return 0;
	}

	/* su compatibility: exact /system/bin/su only.  sucompat performs the
	 * exec itself through the syscall table, so neutralise the kernel's own
	 * execve of this same call to avoid executing it twice. */
	if (!strcmp(path, "/system/bin/su")) {
		const char __user *fnp = fn;

		ksu_handle_execve_sucompat(&fnp, __NR_execve, regs);
		regs->regs[0] = 0;
	}
	return 0;
}'''

PROTO = '''static int ksu_su_kp_pre(struct kprobe *p, struct pt_regs *regs);

'''

OLD_KP = '''static struct kprobe ksu_su_kp = {
	.symbol_name = "sys_execve",
};'''

NEW_KP = '''static struct kprobe ksu_su_kp = {
	.symbol_name = "sys_execve",
	.pre_handler = ksu_su_kp_pre,
};'''

PERMISSIVE = '''    if (getenforce()) {
        pr_emerg("ksu: selinux enforcing -> permissive for ksud bootstrap\\n");
        setenforce(false);
    }
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    if OLD_PRE not in s:
        print("FATAL: ksu_su_kp_pre anchor missing (run ksu_execve_kprobe.py first)")
        sys.exit(1)

    for inc in INCLUDES:
        if inc not in s:
            anchor = '#include "runtime/ksud.h"\n'
            if anchor not in s:
                print("FATAL: include anchor missing")
                sys.exit(1)
            s = s.replace(anchor, inc + "\n" + anchor, 1)

    s = s.replace(OLD_PRE, NEW_PRE, 1)

    if OLD_KP not in s:
        print("FATAL: kprobe struct anchor missing (pre_handler never bound!)")
        sys.exit(1)
    s = s.replace(OLD_KP, PROTO + NEW_KP, 1)

    anchor = "static struct kprobe ksu_su_kp = {"
    i = s.find(anchor)
    if i < 0:
        print("FATAL: kprobe definition anchor missing")
        sys.exit(1)
    s = s[:i] + BLOCK + s[i:]

    j = s.find('pr_info("ksu su: sys_execve kprobe: %d\\n", ret);')
    if j < 0:
        print("FATAL: install anchor missing")
        sys.exit(1)
    j = s.find("\n", j) + 1
    s = s[:j] + PERMISSIVE + s[j:]

    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c: ksud root escape + permissive patched")


if __name__ == "__main__":
    main()
