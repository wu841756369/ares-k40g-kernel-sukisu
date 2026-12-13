#!/usr/bin/env python3
"""Crown + arm inside ksu_handle_setresuid itself, and make the trace loud.

Facts from the J build (deliver9):

  * read/fstat are unhooked by stop_init_rc_hook() right after init.rc is
    parsed (t=3.35s), so any crown placed in the read trampoline can never see
    an app process -- apps start at t>=14s.  Crown must live on setresuid.
  * the KSUCD| trace printed nothing at all this time, while the very same
    call site printed 38 lines in the previous build.  Rather than guess why,
    make the trace unmissable: pr_emerg (level 3) plus a 500 ms ratelimit, and
    move the actual work into ksu_handle_setresuid(), which the trampoline
    always reaches.

So:

1. ksu_trace_setresuid() -> pr_emerg + ratelimit, no hard cap;
2. at the top of ksu_handle_setresuid(): crown by /proc/self/cmdline; the
   moment it succeeds, disable seccomp and install the driver fd right there.

Idempotent.  Run after ksu_cmdline.py.

Usage: ksu_crown2.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_CROWN2"

NEW_TRACE = '''/* ==== KSU_414_CROWN2 ==== */
void ksu_trace_setresuid(uid_t ruid, uid_t euid)
{
	static unsigned long ksu_cd_last;

	if (time_before(jiffies, ksu_cd_last + HZ / 2))
		return;
	ksu_cd_last = jiffies;
	pr_emerg("KSUCD| ruid=%d euid=%d comm=%s appid=%d\\n", ruid, euid, current->comm,
		 ksu_get_manager_appid());
}

void ksu_crown_here(void)
{
	/* Crown only -- Nova's own is_uid_manager branch handles fd + seccomp. */
	ksu_crown_by_pkg();
}
/* ==== end KSU_414_CROWN2 ==== */

'''

CALL = '''	ksu_crown_here();

'''

OLD_TRACE = r"void ksu_trace_setresuid\(uid_t ruid, uid_t euid\)\s*\{.*?\n\}\n"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("setuid_hook.c already patched")
        return

    m = re.search(OLD_TRACE, s, re.S)
    if not m:
        print("setuid_hook.c: ksu_trace_setresuid not found")
        return
    s = s[:m.start()] + NEW_TRACE + s[m.end():]

    m = re.search(r"int ksu_handle_setresuid\(uid_t old_uid, uid_t new_uid\)\s*\{\s*\n\s*ksu_try_bootstrap_manager\(\);\n", s)
    if not m:
        print("setuid_hook.c: setresuid body anchor missing")
        return
    s = s[:m.end()] + CALL + s[m.end():]

    open(p, "w", encoding="utf-8").write(s)
    print("setuid_hook.c patched")


if __name__ == "__main__":
    main()
