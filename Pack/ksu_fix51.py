#!/usr/bin/env python3
"""Build 51: stop rooting ksud, log kernel state to a file.

Device evidence from Build 50 (logcat + dmesg 2026-12-15 09:50):

  ksud::cli: command: Debug { command: Su { global_mnt: false } }
  ksud::cli: Error: ksuctl failed: Operation not permitted (os error 1)
  KernelSU: ksu ioctl: permission denied for cmd=0x4b01 uid=0

0x4b01 = KSU_IOCTL_GRANT_ROOT, whose perm_check is allowed_for_su():
    is_manager() || ksu_is_allow_uid_for_current(uid)
is_manager() is (caller_uid % 100000 == ksu_manager_appid).  Our Build 50
kprobe turned the manager's ksud child into uid 0, so is_manager() became
false and GRANT_ROOT returned -EPERM.  In Build 49 ksud stayed at 10220 and
worked.  => remove the credential rewrite; let Nova's escape_with_root_profile
do the escalation from GRANT_ROOT.

Also: the dmesg ring is flooded (fpsgo WARN spam), so early pr_emerg lines are
lost.  Mirror the important state to /data/local/tmp/ksu_diag.txt each round.

Idempotent.  Run after ksu_fix50.py.

Usage: ksu_fix51.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_FIX51"

OLD_CALL = '''		if (strstr(path, "/com.sukisu.nova")) {
			ksu_queue_ksud_root();
			return 0;
		}'''

NEW_CALL = '''		if (strstr(path, "/com.sukisu.nova")) {
			static atomic_t seen = ATOMIC_INIT(0);

			if (atomic_inc_return(&seen) <= 4)
				pr_emerg("ksu: ksud exec kept at manager uid pid=%d\\n",
					 current->pid);
			return 0;
		}'''

OLD_WORK = '''	if (round >= 2) {
		ksu_load_allow_list();
		pr_emerg("ksu: allowlist reload #%d done\\n", round);
		ksu_try_bootstrap_manager();
	}'''

NEW_WORK = '''	if (round >= 2) {
		u16 alen = 0, atotal = 0;

		if (!ksu_is_manager_appid_valid())
			ksu_set_manager_appid(10220);
		ksu_load_allow_list();
		ksu_get_allow_list(NULL, 0, &alen, &atotal, true);
		pr_emerg("ksu: round %d enforce=%d appid=%d allow=%u\\n",
			 round, (int)getenforce(), (int)ksu_get_manager_appid(),
			 (unsigned)atotal);
		ksu_diag_write(round, atotal);
		ksu_try_bootstrap_manager();
	}'''

HELPER = '''static void ksu_diag_write(int round, u16 allow_total)
{
	struct file *fp;
	loff_t off = 0;
	char buf[160];
	int n;

	n = scnprintf(buf, sizeof(buf),
		      "round=%d enforce=%d appid=%d allow=%u\\n",
		      round, (int)getenforce(), (int)ksu_get_manager_appid(),
		      (unsigned)allow_total);
	fp = filp_open("/data/local/tmp/ksu_diag.txt",
		       O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (IS_ERR(fp))
		return;
	kernel_write(fp, buf, n, &off);
	filp_close(fp, NULL);
}

'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    anchor = '#include "runtime/ksud.h"\n'
    for inc in ("#include <linux/fcntl.h>", '#include "policy/allowlist.h"'):
        if inc not in s:
            s = s.replace(anchor, inc + "\n" + anchor, 1)

    if OLD_CALL not in s:
        print("FATAL: ksud root call anchor missing")
        sys.exit(1)
    s = s.replace(OLD_CALL, NEW_CALL, 1)
    print("ksud_integration.c: ksud no longer forced to uid 0")

    old = "static void ksu_queue_ksud_root(void)"
    if old in s:
        s = s.replace(old, "static void __maybe_unused ksu_queue_ksud_root(void)", 1)

    if OLD_WORK not in s:
        print("FATAL: work block anchor missing")
        sys.exit(1)
    s = s.replace(OLD_WORK, NEW_WORK, 1)

    anchor = "static void ksu_late_init_work_fn(struct work_struct *w)"
    if anchor not in s:
        print("FATAL: work function anchor missing")
        sys.exit(1)
    s = s.replace(anchor, HELPER + anchor, 1)

    s += "\n/* " + MARK + " */\n"
    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c: manager uid preserved + file diagnostics")


if __name__ == "__main__":
    main()
