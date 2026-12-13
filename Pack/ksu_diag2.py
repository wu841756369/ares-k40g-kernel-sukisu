#!/usr/bin/env python3
"""Loud openat diagnostics so one report tells us the whole truth.

Everything diagnostic came back as zero in the last report while ksud kept
reporting "blocked by seccomp", so we cannot tell whether the openat trampoline
runs at all, what an app's comm really is, or whether the appid was ever set.

This adds ksu_openat_diag(): for the first 40 openat() calls from an app uid it
prints (pr_emerg, unmissable):

    KSUOA| uid=<uid> comm=<task name> cmd=<argv[0]> appid=<current manager appid>

With one boot we learn: is the hook alive, is comm "main", is argv[0] the
package name, and has the appid been crowned.  It also keeps the crown + fd
install path unchanged.

Idempotent.  Run after ksu_ksud_fd3.py.

Usage: ksu_diag2.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_DIAG2"

HELPER = '''/* ==== KSU_414_DIAG2 ==== */
static int ksu_oa_diag_count;

void ksu_openat_diag(void)
{
	char cmd[64];

	if (ksu_oa_diag_count >= 40)
		return;
	if (current_uid().val < 10000)
		return;
	ksu_oa_diag_count++;

	cmd[0] = 0;
	if (ksu_proc_cmdline(cmd, sizeof(cmd)))
		strscpy(cmd, "<err>", sizeof(cmd));

	pr_emerg("KSUOA| n=%d uid=%d comm=%s cmd=%s appid=%d\\n", ksu_oa_diag_count, current_uid().val,
		 current->comm, cmd, ksu_get_manager_appid());
}
/* ==== end KSU_414_DIAG2 ==== */

'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"

    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("setuid_hook.c already patched")
    else:
        i = s.find("void ksu_maybe_fd_for_ksud(void)")
        if i < 0:
            print("setuid_hook.c: ksud helper not found")
            return
        s = s[:i] + HELPER + s[i:]
        open(p, "w", encoding="utf-8").write(s)
        print("setuid_hook.c patched")

    h = os.path.join(base, "hook", "setuid_hook.h")
    hs = open(h, encoding="utf-8").read()
    if "ksu_openat_diag" not in hs:
        anchor = "void ksu_maybe_fd_for_ksud(void);\n"
        if anchor not in hs:
            print("setuid_hook.h: anchor missing")
            return
        hs = hs.replace(anchor, anchor + "void ksu_openat_diag(void);\n", 1)
        open(h, "w", encoding="utf-8").write(hs)

    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if "KSU_414_DIAG2" in s:
        print("ksud_integration.c already patched")
        return
    old = "\tksu_maybe_fd_for_ksud();\n"
    if old not in s:
        print("ksud_integration.c: anchor missing")
        return
    s = s.replace(old, "\t/* KSU_414_DIAG2 */\n\tksu_openat_diag();\n" + old, 1)
    open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c patched")


if __name__ == "__main__":
    main()
