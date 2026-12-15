#!/usr/bin/env python3
"""Build 53: real SELinux enforcing + working ksu domain on 4.14.

Root cause of "SUSFS ok but SELinux stuck permissive":
  * ksu_ksud_root.py forced setenforce(false) from init, workqueue, and
    every manager exec.
  * apply_kernelsu_rules() was disabled because it crashed in add_type().
    On this 4.14 tree type_attr_map_array is a flex_array of `struct ebitmap`
    values, but Nova's 4.14 sepolicy adaptation used flex_array_get_ptr() on
    it (treats the first 8 bytes of an ebitmap as a pointer -> do_mem_abort).

Fix:
  1. sepolicy.c: flex_array_get_ptr(type_attr_map_array) -> flex_array_get.
  2. Apply Nova's policy rules once at round 2 (after SELinux policy load),
     then cache_sid() + setup_ksu_cred().
  3. Drop every setenforce(false). SELinux stays Enforcing.
  4. Allowlist load / diagnostics run under override_creds(ksu_cred) so the
     enforcing kernel domain does not block access to /data/adb.

Idempotent. Run after ksu_fix52.py.

Usage: ksu_fix53.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_FIX53"

OLD_PRE_CALL = '''		ksu_schedule_late_selinux();
		if (getenforce())
			setenforce(false);
'''

NEW_PRE_CALL = '''		ksu_schedule_late_selinux();
'''

OLD_SEL_WORK = '''static void ksu_late_sel_work_fn(struct work_struct *w)
{
	setenforce(false);
	pr_emerg("ksu: late selinux permissive, enforce=%d\\n", (int)getenforce());
}'''

NEW_SEL_WORK = '''static void ksu_late_sel_work_fn(struct work_struct *w)
{
	(void)w;
	pr_emerg("ksu: late selinux work enforce=%d\\n", (int)getenforce());
}'''

OLD_INIT_BLOCK = '''    if (getenforce()) {
        pr_emerg("ksu: selinux enforcing -> permissive for ksud bootstrap\\n");
        setenforce(false);
    }
    schedule_work(&ksu_late_sel_work);
'''

NEW_INIT_BLOCK = '''    pr_emerg("ksu: selinux at ksud_init enforce=%d\\n", (int)getenforce());
    schedule_work(&ksu_late_sel_work);
'''

OLD_WORK = '''static void ksu_late_init_work_fn(struct work_struct *w)
{
	struct delayed_work *dw = container_of(w, struct delayed_work, work);
	static int round;

	round++;
	setenforce(false);
	pr_emerg("ksu: late permissive #%d enforce=%d\\n", round, (int)getenforce());

	if (round >= 2) {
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
	}

#ifdef CONFIG_KSU_SUSFS
	if (round == 3) {
		susfs_init();
		pr_emerg("ksu: susfs_init called at round 3\\n");
	}
#endif

	if (round < 10)
		schedule_delayed_work(dw, 4 * HZ);
}'''

NEW_WORK = '''static atomic_t ksu_rules_ready = ATOMIC_INIT(0);

static void ksu_4_14_apply_rules_once(void)
{
	if (atomic_cmpxchg(&ksu_rules_ready, 0, 1) != 0)
		return;
	pr_emerg("ksu: applying 4.14 sepolicy rules\\n");
	apply_kernelsu_rules();
	cache_sid();
	setup_ksu_cred();
	atomic_set(&ksu_rules_ready, 2);
	pr_emerg("ksu: sepolicy rules done enforce=%d\\n", (int)getenforce());
}

static void ksu_late_init_work_fn(struct work_struct *w)
{
	struct delayed_work *dw = container_of(w, struct delayed_work, work);
	static int round;

	round++;
	pr_emerg("ksu: round %d enforce=%d appid=%d\\n", round,
		 (int)getenforce(), (int)ksu_get_manager_appid());

	if (!ksu_is_manager_appid_valid())
		ksu_set_manager_appid(10220);

	if (round == 2)
		ksu_4_14_apply_rules_once();

#ifdef CONFIG_KSU_SUSFS
	if (round == 3) {
		susfs_init();
		pr_emerg("ksu: susfs_init called at round 3\\n");
	}
#endif

	if (round >= 3 && atomic_read(&ksu_rules_ready) == 2) {
		const struct cred *old = NULL;
		u16 alen = 0, atotal = 0;

		if (ksu_cred)
			old = override_creds(ksu_cred);
		ksu_load_allow_list();
		ksu_get_allow_list(NULL, 0, &alen, &atotal, true);
		ksu_diag_write(round, atotal);
		if (old)
			revert_creds(old);
		pr_emerg("ksu: round %d enforce=%d appid=%d allow=%u\\n",
			 round, (int)getenforce(), (int)ksu_get_manager_appid(),
			 (unsigned)atotal);
	}

	if (!getenforce() && atomic_read(&ksu_rules_ready) == 2)
		setenforce(true);

	if (round < 12)
		schedule_delayed_work(dw, 4 * HZ);
}'''


def patch_sepolicy(base):
    p = os.path.join(base, "selinux", "sepolicy.c")
    s = open(p, encoding="utf-8").read()
    a = "struct ebitmap *e = flex_array_get_ptr(db->type_attr_map_array, value - 1);"
    b = "struct ebitmap *sattr = flex_array_get_ptr(db->type_attr_map_array, type->value - 1);"
    na = "struct ebitmap *e = flex_array_get(db->type_attr_map_array, value - 1);"
    nb = "struct ebitmap *sattr = flex_array_get(db->type_attr_map_array, type->value - 1);"
    hit = 0
    if a in s:
        s = s.replace(a, na, 1)
        hit += 1
    if b in s:
        s = s.replace(b, nb, 1)
        hit += 1
    open(p, "w", encoding="utf-8").write(s)
    print("sepolicy.c: type_attr_map flex_array fix hits=%d" % hit)
    if hit == 0 and "flex_array_get(db->type_attr_map_array" not in s:
        print("FATAL: type_attr_map anchor missing")
        sys.exit(1)


def patch_ksud(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    if OLD_PRE_CALL not in s:
        print("FATAL: pre_handler setenforce anchor missing")
        sys.exit(1)
    s = s.replace(OLD_PRE_CALL, NEW_PRE_CALL, 1)

    if OLD_SEL_WORK not in s:
        print("FATAL: late sel work anchor missing")
        sys.exit(1)
    s = s.replace(OLD_SEL_WORK, NEW_SEL_WORK, 1)

    if OLD_INIT_BLOCK not in s:
        print("FATAL: init permissive block anchor missing")
        sys.exit(1)
    s = s.replace(OLD_INIT_BLOCK, NEW_INIT_BLOCK, 1)

    if OLD_WORK not in s:
        print("FATAL: late work anchor missing")
        sys.exit(1)
    s = s.replace(OLD_WORK, NEW_WORK, 1)

    if "ksu_try_bootstrap_manager" in s:
        # extern still declared; function stays but no longer called here
        pass

    if "\tsetenforce(false);" in s or "setenforce(false);\n" in s.replace(" *  - setenforce(false) issued from ksu_ksud_init (t=2.2s) is overwritten when", ""):
        print("FATAL: setenforce(false) still present")
        sys.exit(1)

    s += "\n/* " + MARK + " */\n"
    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c: enforcing + 4.14 rules injection")


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    patch_sepolicy(base)
    patch_ksud(base)


if __name__ == "__main__":
    main()
