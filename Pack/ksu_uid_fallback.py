#!/usr/bin/env python3
"""Crown the manager by uid as a last resort, and make diagnostics late enough
to survive.

Everything we tried to learn *who* the manager is has failed on this device:
comm is "main", the openat diagnostic never printed, ksud's own execve never
shows up.  The one thing the reports do give us is the uid -- every ksud /
manager line is uid 10220.  So use it: if an app uid equals the manager uid,
crown it directly.  setresuid is the one hook proven to fire (38 KSUCD| lines
on an earlier build), so crowning there guarantees the appid is set before
Nova's own is_uid_manager branch runs, which installs the driver fd.

Also move the openat diagnostic behind a 60 s gate: earlier versions printed
nothing at all, most likely because those lines were at t=14..20s in a 41 MB
dmesg ring and got overwritten.

Idempotent.  Run after ksu_diag2.py.

Usage: ksu_uid_fallback.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_UID_FALLBACK"
MANAGER_UID = "10220"

FALLBACK = '''/* ==== KSU_414_UID_FALLBACK ==== */
/*
 * Last-resort identification: the manager runs as uid 10220 on this device
 * (every ksud/manager line in bugreport says so).  Everything name based
 * failed -- comm is "main", argv[0] reads never matched, and the openat
 * diagnostic printed nothing at all.
 */
#define KSU_MANAGER_UID_FALLBACK __UID__

extern int ksu_sec_krp_ok(void);

static bool ksu_crown_by_uid(void)
{
	if (ksu_is_manager_appid_valid())
		return false;
	if (current_uid().val % KSU_PER_USER_RANGE != KSU_MANAGER_UID_FALLBACK)
		return false;

	ksu_set_manager_appid(KSU_MANAGER_UID_FALLBACK);
	pr_emerg("ksu: crowned by uid fallback uid=%d appid=%d\\n", current_uid().val,
		 ksu_get_manager_appid());
	return true;
}
/* ==== end KSU_414_UID_FALLBACK ==== */

'''.replace('__UID__', MANAGER_UID)


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"

    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("setuid_hook.c already patched")
    else:
        i = s.find("bool ksu_crown_by_pkg(void)")
        if i < 0:
            print("setuid_hook.c: ksu_crown_by_pkg not found")
            return
        s = s[:i] + FALLBACK + s[i:]

        j = s.find("bool ksu_crown_by_pkg(void)")
        k = s.find("char cmd[64];", j)
        if k < 0:
            print("setuid_hook.c: cmd decl not found")
            return
        k = s.find("\n", k) + 1
        s = s[:k] + "\n\tif (ksu_crown_by_uid())\n\t\treturn true;\n" + s[k:]
        open(p, "w", encoding="utf-8").write(s)
        print("setuid_hook.c patched")

    # late gate for the openat diagnostic
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    old = "\tif (current_uid().val < 10000)\n\t\treturn;\n\tksu_oa_diag_count++;\n"
    new = ("\tif (current_uid().val < 10000)\n\t\treturn;\n"
           "\t/* skip boot-time noise: those lines get overwritten in dmesg */\n"
           "\tif (time_before(jiffies, 60 * HZ))\n\t\treturn;\n"
           "\tksu_oa_diag_count++;\n")
    if old in s:
        s = s.replace(old, new, 1)
        open(p, "w", encoding="utf-8").write(s)
        print("openat diagnostic gated to t>60s")


if __name__ == "__main__":
    main()
