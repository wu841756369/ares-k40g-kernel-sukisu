#!/usr/bin/env python3
"""Release reboot(2) from the seccomp filter for the manager only.

Manager now reports "working" (appid crowned, driver fd installed), but ksud
keeps calling reboot(0xDEADBEEF, 0xCAFEBABE) to (re)connect and seccomp kills
it before the syscall:  `KernelSU driver install syscall was blocked by seccomp`.

Upstream releases it with ksu_seccomp_allow_cache(), which only clears a bitmap
that 4.14's seccomp_run_filters() never reads -- a no-op here.  Switching the
filter off crashed this device, twice.

So intercept the verdict instead of the state: kretprobe seccomp_run_filters()
and, if the syscall about to be judged is __NR_reboot and it comes from the
manager uid, return SECCOMP_RET_ALLOW.  Nothing about the process' seccomp
state changes, so nothing can go stale or explode; the cost is two kprobes per
syscall (entry stores the nr, return compares it).

Idempotent.  Run after ksu_fd_log.py.

Usage: ksu_seccomp_rp.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_SECCOMP_RP"

BLOCK = '''/* ==== KSU_414_SECCOMP_RP ==== */
/*
 * seccomp_run_filters() is static and gets inlined into __secure_computing()
 * (register_kretprobe found no such symbol, and the device still logged
 * "blocked by seccomp").  Hook the exported entry point instead and force its
 * verdict to 0 (allow) when the syscall is __NR_reboot from the manager uid.
 */
struct ksu_sec_rp {
	u32 nr;
};

static int ksu_sec_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seccomp_data *sd = (struct seccomp_data *)PT_REGS_PARM1(regs);
	struct ksu_sec_rp *d = (struct ksu_sec_rp *)ri->data;

	d->nr = sd ? sd->nr : 0xffffffff;
	return 0;
}

static int ksu_sec_hits;

static int ksu_sec_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ksu_sec_rp *d = (struct ksu_sec_rp *)ri->data;
	int appid;
	bool ok;

	if (d->nr != __NR_reboot)
		return 0;

	appid = (int)(current_uid().val % KSU_PER_USER_RANGE);
	ok = current_uid().val == 0 ||
	     (ksu_is_manager_appid_valid() && appid == (int)ksu_get_manager_appid());
	if (!ok)
		return 0;

	if (ksu_sec_hits < 5) {
		ksu_sec_hits++;
		pr_emerg("KSUKRET| hit uid=%d comm=%s nr=%u appid=%d\n", current_uid().val, current->comm,
			 d->nr, appid);
	}

	/* __secure_computing() returns -1 when the filter wants the task killed;
	 * 0 means "carry on".  Force 0 for reboot only. */
	regs->regs[0] = 0;
	return 0;
}

static struct kretprobe ksu_sec_krp = {
	.kp.symbol_name = "__secure_computing",
	.entry_handler = ksu_sec_entry,
	.handler = ksu_sec_ret,
	.data_size = sizeof(struct ksu_sec_rp),
	.maxactive = 32,
};

int ksu_sec_krp_ok(void)
{
	return ksu_sec_krp.kp.addr != NULL;
}


/* ==== end KSU_414_SECCOMP_RP ==== */

'''

INSTALL = '''    ret = register_kretprobe(&ksu_sec_krp);
    pr_info("ksu: seccomp reboot release kretprobe: %d\\n", ret);
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    if "#include <linux/seccomp.h>" not in s:
        s = s.replace('#include <linux/kprobes.h>\n',
                      '#include <linux/kprobes.h>\n#include <linux/seccomp.h>\n', 1)

    m = re.search(r"void __init ksu_ksud_init\(\)\s*\{\s*int ret;\s*\n", s)
    if not m:
        print("ksud_integration.c: ksu_ksud_init anchor missing")
        return
    s = s[:m.start()] + BLOCK + s[m.start():]

    m2 = re.search(r'pr_info\("ksu su: selinux rules applied\\n"\);\n', s)
    if not m2:
        print("ksud_integration.c: install anchor missing")
        return
    s = s[:m2.end()] + INSTALL + s[m2.end():]

    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c patched")


if __name__ == "__main__":
    main()
