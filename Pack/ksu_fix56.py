#!/usr/bin/env python3
"""Build 56: fix the boot hang introduced by fix55.

Root cause of the Redmi-logo hang:
  * fix55 polled `selinux_state.initialized` every 100ms and called
    apply_kernelsu_rules() the instant it flipped to 1.  In this 4.14 tree
    `security_load_policy()` sets `state->initialized = 1` in the MIDDLE of
    loading: after it still runs selinux_complete_init(), avc_ss_reset(),
    policyload notifications and before returning to init.  Our worker then
    swapped `selinux_state.ss->policydb` while init was still finishing the
    load -> torn policydb for every concurrent security check -> panic /
    frozen boot at the logo.
  * The swap itself (`*live = pol->policydb`) was also done without
    `ss->policy_rwlock`, so concurrent readers could see a half-copied db.

Fix:
  1. Register a kretprobe on `security_load_policy`; mark policy done only
     when the function has RETURNED, and wake ksu_late_init_work right away.
     ksu_4_14_policy_loaded() requires that flag whenever the kretprobe is
     installed (falls back to the old check only if registration failed).
  2. ksu_4_14_commit_policy() swaps the live policydb under
     write_lock_irqsave(&ss->policy_rwlock) before synchronize_rcu() +
     destroy of the old db.
  3. Do not call apply_kernelsu_rules() from the init second_stage execve
     hook anymore (exec context); only the workqueue applies rules.
  4. Drop the workqueue `on_post_fs_data()` fallback (it ran kernel boot
     logic from a kworker if the zygote exec hook was missed).  Keep the
     zygote hook as the single caller.
  5. Delayed polling cadence is kept as a safety net (100ms up to 60s, then
     1s) so a missed wakeup can never leave the rules unapplied forever.
  6. `setenforce(true)` only from round 2 on (same timing as the working
     Build 53, ~2s after policy load), never in the same tick as apply.

Idempotent. Run after ksu_fix55.py.

Usage: ksu_fix56.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_FIX56"


def edit(path, pairs, marker=None):
    s = open(path, encoding="utf-8").read()
    if marker and marker in s:
        print("%s already patched" % os.path.basename(path))
        return
    for old, new in pairs:
        if old not in s:
            print("FATAL: anchor missing in %s:\n%s" % (os.path.basename(path), old[:200]))
            sys.exit(1)
        if s.count(old) != 1:
            print("FATAL: anchor not unique in %s (%d):\n%s"
                  % (os.path.basename(path), s.count(old), old[:120]))
            sys.exit(1)
        s = s.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(s)
    print("%s patched" % os.path.basename(path))


def patch_rules(base):
    p = os.path.join(base, "selinux", "rules.c")
    pairs = [
        # includes for rwlock
        (
            "/* KSU_RULES_4_14: 4.14 keeps a single global policydb inside selinux_state.ss */\n"
            "#include <linux/mutex.h>\n"
            "#include <linux/rcupdate.h>\n",
            "/* KSU_RULES_4_14: 4.14 keeps a single global policydb inside selinux_state.ss */\n"
            "#include <linux/mutex.h>\n"
            "#include <linux/rcupdate.h>\n"
            "#include <linux/spinlock.h>\n"
            "#include <linux/rwlock.h>\n",
        ),
        # loaded gate
        (
            "/* KSU_414_FIX55 */\n"
            "bool ksu_4_14_policy_loaded(void)\n"
            "{\n"
            "    return READ_ONCE(selinux_state.initialized) && selinux_state.ss != NULL;\n"
            "}\n",
            "/* KSU_414_FIX56: only true after security_load_policy() has RETURNED */\n"
            "atomic_t ksu_414_policy_done = ATOMIC_INIT(0);\n"
            "int ksu_414_policy_ret_hooked;\n"
            "\n"
            "bool ksu_4_14_policy_loaded(void)\n"
            "{\n"
            "    if (!READ_ONCE(selinux_state.initialized) || selinux_state.ss == NULL)\n"
            "        return false;\n"
            "    if (ksu_414_policy_ret_hooked)\n"
            "        return atomic_read(&ksu_414_policy_done) != 0;\n"
            "    return true;\n"
            "}\n",
        ),
        # commit under policy_rwlock
        (
            "    if (!pol || !selinux_state.ss)\n"
            "        return;\n"
            "    live = &selinux_state.ss->policydb;\n"
            "    old = *live;\n"
            "    *live = pol->policydb;\n",
            "    if (!pol || !selinux_state.ss)\n"
            "        return;\n"
            "    live = &selinux_state.ss->policydb;\n"
            "    {\n"
            "        unsigned long flags;\n"
            "\n"
            "        write_lock_irqsave(&selinux_state.ss->policy_rwlock, flags);\n"
            "        old = *live;\n"
            "        *live = pol->policydb;\n"
            "        write_unlock_irqrestore(&selinux_state.ss->policy_rwlock, flags);\n"
            "    }\n",
        ),
    ]
    edit(p, pairs, MARK)


def patch_integration(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    pairs = [
        # 1) second_stage: don't touch policy from the execve hook
        (
            "            ksu_dbg_second_stage++;\n"
            "            ksu_414_apply_rules_guarded();\n",
            "            ksu_dbg_second_stage++;\n"
            "            /* KSU_414_FIX56: policy is only mutated from the workqueue\n"
            "             * after security_load_policy() has returned. */\n",
        ),
        # 2) kretprobe after the delayed work declaration
        (
            "static DECLARE_DELAYED_WORK(ksu_late_init_work, ksu_late_init_work_fn);\n"
            "/* ==== end KSU_414_FIX50 ==== */\n",
            "static DECLARE_DELAYED_WORK(ksu_late_init_work, ksu_late_init_work_fn);\n"
            "\n"
            "/* KSU_414_FIX56: wake the rules work only after the load really returned */\n"
            "extern atomic_t ksu_414_policy_done;\n"
            "extern int ksu_414_policy_ret_hooked;\n"
            "\n"
            "static int ksu_414_policy_ret_handler(struct kretprobe_instance *ri,\n"
            "                                      struct pt_regs *regs)\n"
            "{\n"
            "    (void)ri;\n"
            "    (void)regs;\n"
            "    atomic_set(&ksu_414_policy_done, 1);\n"
            "    schedule_delayed_work(&ksu_late_init_work, 0);\n"
            "    return 0;\n"
            "}\n"
            "\n"
            "static struct kretprobe ksu_414_policy_krp = {\n"
            "    .kp.symbol_name = \"security_load_policy\",\n"
            "    .handler = ksu_414_policy_ret_handler,\n"
            "    .maxactive = 16,\n"
            "};\n"
            "/* ==== end KSU_414_FIX50 ==== */\n",
        ),
        # 3) register kretprobe in ksu_ksud_init
        (
            "    ret = register_kprobe(&ksu_exec_sec_kp);\n"
            "    pr_info(\"ksu su: exec seccomp-clear kprobe: %d\\n\", ret);\n",
            "    ret = register_kprobe(&ksu_exec_sec_kp);\n"
            "    pr_info(\"ksu su: exec seccomp-clear kprobe: %d\\n\", ret);\n"
            "    /* KSU_414_FIX56 */\n"
            "    ret = register_kretprobe(&ksu_414_policy_krp);\n"
            "    if (ret == 0)\n"
            "        ksu_414_policy_ret_hooked = 1;\n"
            "    pr_info(\"ksu 56: security_load_policy kretprobe: %d\\n\", ret);\n",
        ),
        # 4) work fn
        (
            "static void ksu_late_init_work_fn(struct work_struct *w)\n"
            "{\n"
            "\tstruct delayed_work *dw = container_of(w, struct delayed_work, work);\n"
            "\tstatic int round;\n"
            "\tstatic int wait_ticks;\n"
            "\tstatic bool post_fs_fallback;\n"
            "\n"
            "\tif (atomic_read(&ksu_rules_ready) == 0) {\n"
            "\t\tif (!ksu_4_14_policy_loaded()) {\n"
            "\t\t\tif (++wait_ticks < 150)\n"
            "\t\t\t\tschedule_delayed_work(dw, HZ / 10);\n"
            "\t\t\treturn;\n"
            "\t\t}\n"
            "\t\tksu_414_apply_rules_guarded();\n"
            "\t}\n"
            "\n"
            "\tround++;\n"
            "\tpr_emerg(\"ksu: round %d enforce=%d appid=%d\\n\", round,\n"
            "\t\t (int)getenforce(), (int)ksu_get_manager_appid());\n"
            "\n"
            "\tif (!ksu_is_manager_appid_valid())\n"
            "\t\tksu_set_manager_appid(10220);\n"
            "\n"
            "#ifdef CONFIG_KSU_SUSFS\n"
            "\tif (round == 2) {\n"
            "\t\tsusfs_init();\n"
            "\t\tpr_emerg(\"ksu: susfs_init called at round 2\\n\");\n"
            "\t}\n"
            "#endif\n"
            "\n"
            "\tif (!post_fs_fallback && round >= 4 && !ksu_dbg_zygote) {\n"
            "\t\tpost_fs_fallback = true;\n"
            "\t\ton_post_fs_data();\n"
            "\t}\n"
            "\n"
            "\tif (round >= 2 && atomic_read(&ksu_rules_ready) == 2) {\n",
            "static void ksu_late_init_work_fn(struct work_struct *w)\n"
            "{\n"
            "\tstruct delayed_work *dw = container_of(w, struct delayed_work, work);\n"
            "\tstatic int round;\n"
            "\tstatic int wait_ticks;\n"
            "\n"
            "\tif (atomic_read(&ksu_rules_ready) == 0) {\n"
            "\t\tif (!ksu_4_14_policy_loaded()) {\n"
            "\t\t\t/* KSU_414_FIX56: 100ms while waiting for the policy,\n"
            "\t\t\t * then 1s so a missed wakeup can never stall forever. */\n"
            "\t\t\twait_ticks++;\n"
            "\t\t\tschedule_delayed_work(dw, wait_ticks < 600 ? HZ / 10 : HZ);\n"
            "\t\t\treturn;\n"
            "\t\t}\n"
            "\t\tksu_414_apply_rules_guarded();\n"
            "\t}\n"
            "\n"
            "\tround++;\n"
            "\tpr_emerg(\"ksu: round %d enforce=%d appid=%d\\n\", round,\n"
            "\t\t (int)getenforce(), (int)ksu_get_manager_appid());\n"
            "\n"
            "\tif (!ksu_is_manager_appid_valid())\n"
            "\t\tksu_set_manager_appid(10220);\n"
            "\n"
            "#ifdef CONFIG_KSU_SUSFS\n"
            "\tif (round == 2) {\n"
            "\t\tsusfs_init();\n"
            "\t\tpr_emerg(\"ksu: susfs_init called at round 2\\n\");\n"
            "\t}\n"
            "#endif\n"
            "\n"
            "\tif (round >= 2 && atomic_read(&ksu_rules_ready) == 2) {\n",
        ),
        # 5) setenforce only from round 2
        (
            "\tif (!getenforce() && atomic_read(&ksu_rules_ready) == 2)\n"
            "\t\tsetenforce(true);\n",
            "\t/* KSU_414_FIX56: re-assert enforcing from round 2 (like Build 53) */\n"
            "\tif (round >= 2 && !getenforce() && atomic_read(&ksu_rules_ready) == 2)\n"
            "\t\tsetenforce(true);\n",
        ),
    ]
    edit(p, pairs, MARK)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    patch_rules(base)
    patch_integration(base)
    print("fix56 done")


if __name__ == "__main__":
    main()
