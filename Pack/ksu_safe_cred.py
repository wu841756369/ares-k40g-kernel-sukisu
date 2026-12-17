#!/usr/bin/env python3
"""ARES_SAFE_CRED: restore minimal su prerequisites on top of ARES_SAFE_SU.

Problem: ksu_safe_su disabled ksu_late_init_work to avoid the 4.14 policydb
surgery (which hangs the framework). But that work was also the only place
that ran cache_sid()/setup_ksu_cred() and set the manager appid. With those
missing, opening the SukiSU-Nova manager drives the su path with an
uninitialised ksu_cred domain and triggers a kernel panic
(sys.boot.reason=kernel_panic).

This patch adds a *safe* delayed work that restores ONLY:
  * cache_sid()          -- resolve cached SELinux SIDs (no policy write)
  * setup_ksu_cred()     -- put ksu_cred into the ksu domain (secctx->secid)
  * manager appid=10220  -- stop throne_tracker rescan churn

It deliberately does NOT call apply_kernelsu_rules() (4.14 policydb surgery),
does NOT call susfs_init(), and does NOT touch the 6 disabled kprobes.

Idempotent. Run after ksu_safe_su.py.

Usage: ksu_safe_cred.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "ARES_SAFE_CRED"


def edit(path, pairs):
    s = open(path, encoding="utf-8").read()
    if MARK in s:
        print("%s already patched" % os.path.basename(path))
        return
    for old, new in pairs:
        if old not in s:
            print("FATAL: anchor missing in %s:\n%s" % (path, old))
            sys.exit(1)
        if s.count(old) != 1:
            print("FATAL: anchor not unique in %s (%d)" % (path, s.count(old)))
            sys.exit(1)
        s = s.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(s)
    print("%s patched" % os.path.basename(path))


HELPER = r'''
/* ==== ARES_SAFE_CRED ==== */
/*
 * Minimal, policy-write-free su prerequisite work:
 *   - cache_sid(): read-only secctx->secid lookups
 *   - setup_ksu_cred(): move ksu_cred into u:r:ksu:s0 via secctx->secid
 *   - manager appid fallback so throne_tracker stops rescanning
 * No policydb surgery, no susfs_init, no kprobes.
 */
static struct delayed_work ares_safe_cred_work;
static atomic_t ares_safe_cred_done = ATOMIC_INIT(0);
static int ares_safe_cred_round;

static void ares_safe_cred_fn(struct work_struct *w)
{
	struct delayed_work *dw = container_of(w, struct delayed_work, work);

	if (atomic_read(&ares_safe_cred_done))
		return;

	/* Wait until the real sepolicy has been loaded by init.
	 * Use the existing wrapper: ksud_integration.c has no visibility of
	 * selinux_state, but ksu_4_14_policy_loaded() is already declared here.
	 */
	if (!ksu_4_14_policy_loaded()) {
		if (++ares_safe_cred_round < 600)
			schedule_delayed_work(dw, HZ / 10);
		return;
	}

	/* Read-only SID cache + cred domain switch. No policy write. */
	cache_sid();
	setup_ksu_cred();

	if (!ksu_is_manager_appid_valid())
		ksu_set_manager_appid(10220);

	atomic_set(&ares_safe_cred_done, 1);
	pr_emerg("ksu: ARES_SAFE_CRED done enforce=%d appid=%d\n",
		 (int)getenforce(), (int)ksu_get_manager_appid());
}

static void ares_safe_cred_schedule(void)
{
	INIT_DELAYED_WORK(&ares_safe_cred_work, ares_safe_cred_fn);
	schedule_delayed_work(&ares_safe_cred_work, HZ / 10);
}
/* ==== end ARES_SAFE_CRED ==== */
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("%s already patched" % os.path.basename(p))
        return

    # 1) Insert helper before ksu_ksud_init
    anchor_fn = "void __init ksu_ksud_init()\n{\n"
    if anchor_fn not in s:
        # some trees use (void)
        anchor_fn = "void __init ksu_ksud_init(void)\n{\n"
    if anchor_fn not in s:
        print("FATAL: ksu_ksud_init anchor missing")
        sys.exit(1)
    s = s.replace(anchor_fn, HELPER + "\n" + anchor_fn, 1)

    # 2) Schedule safe cred work where the disabled late work used to be
    old = "\t/* ARES_SAFE_SU: ksu_late_init_work disabled (no policydb surgery, no susfs_init) */"
    new = ("\t/* ARES_SAFE_SU: ksu_late_init_work disabled (no policydb surgery, no susfs_init) */\n"
           "\t/* ARES_SAFE_CRED: restore read-only cred/manager prerequisites */\n"
           "\tares_safe_cred_schedule();")
    if old not in s:
        print("FATAL: late-work anchor missing")
        sys.exit(1)
    if s.count(old) != 1:
        print("FATAL: late-work anchor not unique (%d)" % s.count(old))
        sys.exit(1)
    s = s.replace(old, new, 1)

    open(p, "w", encoding="utf-8").write(s)

    # verify
    s = open(p, encoding="utf-8").read()
    for k in ("ARES_SAFE_CRED", "ares_safe_cred_schedule();", "cache_sid();",
              "setup_ksu_cred();", "ksu_set_manager_appid(10220);"):
        if k not in s:
            print("VERIFY FAIL:", k)
            sys.exit(1)
    # ensure policydb surgery NOT re-enabled
    if "apply_kernelsu_rules();" in s[s.find("ares_safe_cred_fn"):s.find("ares_safe_cred_fn")+1200]:
        print("VERIFY FAIL: policydb surgery leaked into safe cred work")
        sys.exit(1)
    print("ksu_safe_cred: verified minimal cred work added, no policydb surgery")


if __name__ == "__main__":
    main()
