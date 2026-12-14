#!/usr/bin/env python3
"""Build 50 fixes, taken from the device (dmesg 2026-12-14 23:38, build 49).

Three facts from the live device:

  1. The manager never gets rooted.  The pre_handler matches
     strstr(path, "/com.sukisu.nova/") but the real path is

         /data/app/~~hash==/com.sukisu.nova-YyCeFyDBv6fn1yxP2vZqsQ==/lib/arm64/liblaapkjdiji.so

     i.e. "com.sukisu.nova-<hash>", so the trailing slash never matches and
     ksu_queue_ksud_root() has never run.  Every "manager child root
     scheduled" line is absent from dmesg, which proves it.

  2. "ksu bootstrap: manager appid=-1 (invalid)" at t=20.0s: track_throne()
     opens /data/system/packages.list and gets -EACCES because SELinux is still
     enforcing (our setenforce(false) only lands at t=27.8s, from the first
     execve kprobe).  appid stays -1, so the allowlist can never resolve the
     manager package and grants are lost on every reboot.

  3. /proc/susfs does not exist even though fs/susfs.o was compiled and
     CONFIG_KSU_SUSFS=y is in .config, so susfs_init() either never ran or ran
     before /proc was usable.  Defer it to t+10s where it is observable.

Fixes:
  * match "/com.sukisu.nova" (no trailing slash);
  * a 4s self-rescheduling work that re-asserts permissive from t+2s and pokes
    ksu_try_bootstrap_manager() (so appid gets resolved while permissive);
  * susfs_init() moved from ksu_ksud_init() (t=2.2s, invisible) into that work
    at round 3 (t=10s).

Idempotent.  Run after ksu_susfs.py.

Usage: ksu_fix50.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_FIX50"

BAD_MATCH = 'strstr(path, "/com.sukisu.nova/")'
GOOD_MATCH = 'strstr(path, "/com.sukisu.nova")'

SUSFS_OLD = '''	/* ==== KSU_SUSFS_WIRE ==== */
#ifdef CONFIG_KSU_SUSFS
	susfs_init();
	pr_emerg("ksu: susfs_init done\\n");
#else
	pr_emerg("ksu: built without CONFIG_KSU_SUSFS\\n");
#endif
	/* ==== end KSU_SUSFS_WIRE ==== */
'''

SUSFS_NEW = '''	/* ==== KSU_414_FIX50 ==== */
#ifdef CONFIG_KSU_SUSFS
	pr_emerg("ksu: susfs builtin present, init deferred to t+10s\\n");
#else
	pr_emerg("ksu: built without CONFIG_KSU_SUSFS\\n");
#endif
	schedule_delayed_work(&ksu_late_init_work, 2 * HZ);
	/* ==== end KSU_414_FIX50 ==== */
'''

WORK = '''/* ==== KSU_414_FIX50 ==== */
/*
 * Why a self-rescheduling work:
 *  - setenforce(false) issued from ksu_ksud_init (t=2.2s) is overwritten when
 *    SELinux loads its policy, so permissive has to be re-asserted later.
 *  - track_throne() needs /data/system/packages.list readable, which needs
 *    permissive AND /data mounted; it runs at t=20s and currently fails with
 *    -EACCES, leaving manager appid = -1 (no allowlist -> grants lost on boot).
 *  - susfs_init() at t=2.2s is too early for /proc and its log lines are
 *    overwritten in the ring buffer, so /proc/susfs never appears.
 *  - the allowlist is only read from on_post_fs_data(), which this ROM never
 *    triggers (it never runs ksud).  So grants written by the manager are
 *    never loaded back into the kernel -> root vanishes on every reboot.
 *    ksu_load_allow_list() is not __init and has no precondition, so call it
 *    from here every round until /data is up.
 */
extern void ksu_try_bootstrap_manager(void);
extern void ksu_load_allow_list(void);

static void ksu_late_init_work_fn(struct work_struct *w)
{
	struct delayed_work *dw = container_of(w, struct delayed_work, work);
	static int round;

	round++;
	setenforce(false);
	pr_emerg("ksu: late permissive #%d enforce=%d\\n", round, (int)getenforce());

	if (round >= 2) {
		ksu_load_allow_list();
		pr_emerg("ksu: allowlist reload #%d done\\n", round);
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
}

static DECLARE_DELAYED_WORK(ksu_late_init_work, ksu_late_init_work_fn);
/* ==== end KSU_414_FIX50 ==== */

'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    if BAD_MATCH not in s:
        print("FATAL: manager path match anchor missing")
        sys.exit(1)
    s = s.replace(BAD_MATCH, GOOD_MATCH, 1)
    print("ksud_integration.c: manager path match fixed (no trailing slash)")

    if SUSFS_OLD not in s:
        print("FATAL: susfs init block anchor missing")
        sys.exit(1)
    s = s.replace(SUSFS_OLD, SUSFS_NEW, 1)
    print("ksud_integration.c: susfs_init deferred out of ksu_ksud_init")

    anchor = "void __init ksu_ksud_init()"
    i = s.find(anchor)
    if i < 0:
        print("FATAL: ksu_ksud_init anchor missing")
        sys.exit(1)
    s = s[:i] + WORK + s[i:]

    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c: late-permissive + bootstrap poke work installed")

    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    old = "static void ksu_try_bootstrap_manager(void)"
    if old in s:
        s = s.replace(old, "void ksu_try_bootstrap_manager(void)", 1)
        open(p, "w", encoding="utf-8").write(s)
        print("setuid_hook.c: ksu_try_bootstrap_manager exported")
    else:
        print("setuid_hook.c: already exported")


if __name__ == "__main__":
    main()
