#!/usr/bin/env python3
"""Build 55: apply SELinux rules the moment init finishes loading policy.

Why:
  * init runs `on post-fs-data` very early (~2s) and the injected KERNEL_SU_RC
    execs `/data/adb/ksu/bin/ksud post-fs-data` with `u:r:ksu:s0`.  Until
    Build 53 rules were injected at round 2 of the delayed work (~6-10s), so
    the ksu type did not exist yet, init's exec failed and **the whole
    post-fs-data stage never ran**: no post-fs-data.sh, no system.prop, no
    handle_updated_modules/prune_modules (uninstalled modules stayed behind),
    no feature config push.
  * Fix: poll `selinux_state.initialized` every 100ms from ksud_init and call
    apply_kernelsu_rules()/cache_sid()/setup_ksu_cred() as soon as the policy
    is there (typically <1s after second stage).  ksu domain then exists
    before init reaches post-fs-data.
  * Also guard the second_stage hook so it never runs apply_kernelsu_rules()
    on a not-yet-loaded policy (which could destroy the backup snapshot).
  * Any ksud exec from init (uid 0) gets the ksu driver fd via the execve
    kprobe as well, in case the syscall-table hook misses it.
  * Diag file now records extra counters so we can verify without dmesg:
    rules, second_stage hits, zygote hits, execve-hook hits, ksu sid.

Idempotent. Run after ksu_fix54.py.

Usage: ksu_fix55.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_FIX55"


def edit(path, pairs, marker=None):
    s = open(path, encoding="utf-8").read()
    if marker and marker in s:
        print("%s already patched" % os.path.basename(path))
        return
    for old, new in pairs:
        if old not in s:
            print("FATAL: anchor missing in %s:\n%s" % (os.path.basename(path), old[:160]))
            sys.exit(1)
        if s.count(old) != 1:
            print("FATAL: anchor not unique in %s (%d)" % (os.path.basename(path), s.count(old)))
            sys.exit(1)
        s = s.replace(old, new, 1)
    open(path, "w", encoding="utf-8").write(s)
    print("%s patched" % os.path.basename(path))


def patch_rules(base):
    p = os.path.join(base, "selinux", "rules.c")
    pairs = [(
        "DEFINE_MUTEX(ksu_4_14_policy_mutex);\n",
        "DEFINE_MUTEX(ksu_4_14_policy_mutex);\n\n"
        "/* KSU_414_FIX55 */\n"
        "bool ksu_4_14_policy_loaded(void)\n"
        "{\n"
        "    return READ_ONCE(selinux_state.initialized) && selinux_state.ss != NULL;\n"
        "}\n",
    )]
    edit(p, pairs, MARK)


def patch_selinux(base):
    p = os.path.join(base, "selinux", "selinux.c")
    pairs = [(
        "u32 ksu_file_sid __read_mostly = 0;\n",
        "u32 ksu_file_sid __read_mostly = 0;\n\n"
        "/* KSU_414_FIX55 */\n"
        "u32 ksu_4_14_get_ksu_sid(void)\n"
        "{\n"
        "    return cached_su_sid;\n"
        "}\n",
    )]
    edit(p, pairs, MARK)


def patch_integration(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    pairs = []

    # 1) globals + externs
    pairs.append((
        '#include "hook/syscall_event_bridge.h"\n'
        '#include "preinit/preinit.h"\n',
        '#include "hook/syscall_event_bridge.h"\n'
        '#include "preinit/preinit.h"\n'
        '\n'
        '/* KSU_414_FIX55 */\n'
        'int ksu_dbg_second_stage;\n'
        'int ksu_dbg_zygote;\n'
        'int ksu_dbg_exec_hits;\n'
        'int ksu_dbg_rules_ready;\n'
        'extern bool ksu_4_14_policy_loaded(void);\n'
        'extern void ksu_414_apply_rules_guarded(void);\n'
        'extern u32 ksu_4_14_get_ksu_sid(void);\n',
    ))

    # 2) second_stage: guarded apply
    pairs.append((
        "            ksu_preinit_release();\n"
        "            ksu_selinux_hide_handle_second_stage();\n"
        "            apply_kernelsu_rules();\n"
        "            cache_sid();\n"
        "            setup_ksu_cred();\n",
        "            ksu_preinit_release();\n"
        "            ksu_selinux_hide_handle_second_stage();\n"
        "            ksu_dbg_second_stage++;\n"
        "            ksu_414_apply_rules_guarded();\n",
    ))

    # 3) zygote: counter
    pairs.append((
        "            ksu_preinit_release();\n"
        "            on_post_fs_data();\n"
        "            first_zygote = false;\n",
        "            ksu_preinit_release();\n"
        "            ksu_dbg_zygote++;\n"
        "            on_post_fs_data();\n"
        "            first_zygote = false;\n",
    ))

    # 4) execve hook hit counter
    pairs.append((
        "    ksu_handle_execveat_ksud(path, &argv);\n",
        "    ksu_dbg_exec_hits++;\n"
        "    ksu_handle_execveat_ksud(path, &argv);\n",
    ))

    # 5) kprobe: hand ksud (uid 0 from init) the driver fd too
    pairs.append((
        '\tif (!strcmp(path, "/system/bin/su")) {\n',
        '\t/* KSU_414_FIX55: init-spawned ksud runs as uid 0; hand it the fd\n'
        '\t * here in case the syscall-table hook never sees this exec. */\n'
        '\tif (strstr(path, "ksud") && (current_euid().val == 0 || uid == 10220)) {\n'
        '\t\tksu_schedule_fd_install();\n'
        '\t}\n'
        '\n'
        '\tif (!strcmp(path, "/system/bin/su")) {\n',
    ))

    # 6) richer diag line
    old_diag = (
        "\tn = scnprintf(buf, sizeof(buf),\n"
        "\t\t      \"round=%d enforce=%d appid=%d allow=%u\\n\",\n"
        "\t\t      round, (int)getenforce(), (int)ksu_get_manager_appid(),\n"
        "\t\t      (unsigned)allow_total);\n"
    )
    new_diag = (
        "\tn = scnprintf(buf, sizeof(buf),\n"
        "\t\t      \"round=%d enforce=%d appid=%d allow=%u rules=%d ss=%d zyg=%d ex=%d ksid=%u\\n\",\n"
        "\t\t      round, (int)getenforce(), (int)ksu_get_manager_appid(),\n"
        "\t\t      (unsigned)allow_total, ksu_dbg_rules_ready,\n"
        "\t\t      ksu_dbg_second_stage, ksu_dbg_zygote, ksu_dbg_exec_hits,\n"
        "\t\t      (unsigned)ksu_4_14_get_ksu_sid());\n"
    )
    pairs.append((old_diag, new_diag))

    # 7) guarded apply helper after ksu_4_14_apply_rules_once
    old_once_tail = (
        "\tatomic_set(&ksu_rules_ready, 2);\n"
        "\tpr_emerg(\"ksu: sepolicy rules done enforce=%d\\n\", (int)getenforce());\n"
        "}\n"
    )
    new_once_tail = (
        "\tatomic_set(&ksu_rules_ready, 2);\n"
        "\tksu_dbg_rules_ready = 2;\n"
        "\tpr_emerg(\"ksu: sepolicy rules done enforce=%d\\n\", (int)getenforce());\n"
        "}\n"
        "\n"
        "/* KSU_414_FIX55: only ever touch the policy once init has loaded it */\n"
        "void ksu_414_apply_rules_guarded(void)\n"
        "{\n"
        "\tif (!ksu_4_14_policy_loaded())\n"
        "\t\treturn;\n"
        "\tksu_4_14_apply_rules_once();\n"
        "}\n"
    )
    pairs.append((old_once_tail, new_once_tail))

    # 8) work fn: wait for policy loaded quickly, then normal cadence
    old_work_head = (
        "static void ksu_late_init_work_fn(struct work_struct *w)\n"
        "{\n"
        "\tstruct delayed_work *dw = container_of(w, struct delayed_work, work);\n"
        "\tstatic int round;\n"
        "\n"
        "\tround++;\n"
        "\tpr_emerg(\"ksu: round %d enforce=%d appid=%d\\n\", round,\n"
        "\t\t (int)getenforce(), (int)ksu_get_manager_appid());\n"
        "\n"
        "\tif (!ksu_is_manager_appid_valid())\n"
        "\t\tksu_set_manager_appid(10220);\n"
        "\n"
        "\tif (round == 2)\n"
        "\t\tksu_4_14_apply_rules_once();\n"
        "\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (round == 3) {\n"
        "\t\tsusfs_init();\n"
        "\t\tpr_emerg(\"ksu: susfs_init called at round 3\\n\");\n"
        "\t}\n"
        "#endif\n"
        "\n"
        "\tif (round >= 3 && atomic_read(&ksu_rules_ready) == 2) {\n"
    )
    new_work_head = (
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
        "\tif (round >= 2 && atomic_read(&ksu_rules_ready) == 2) {\n"
    )
    pairs.append((old_work_head, new_work_head))

    # 9) work tail cadence
    pairs.append((
        "\tif (round < 12)\n"
        "\t\tschedule_delayed_work(dw, 4 * HZ);\n"
        "}\n",
        "\tif (round < 10)\n"
        "\t\tschedule_delayed_work(dw, 2 * HZ);\n"
        "}\n",
    ))

    # 10) faster first tick
    pairs.append((
        "\tschedule_delayed_work(&ksu_late_init_work, 2 * HZ);\n",
        "\tschedule_delayed_work(&ksu_late_init_work, HZ / 10);\n",
    ))

    edit(p, pairs, MARK)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    patch_rules(base)
    patch_selinux(base)
    patch_integration(base)
    print("fix55 done")


if __name__ == "__main__":
    main()
