#!/usr/bin/env python3
"""Settle one question with hard evidence: does the execve trampoline run at all?

patch syscall 221/281 report success, yet nothing from that path ever prints --
not the ksud check, not even the diagnostic.  Two possibilities and only one can
be true, so probe both in places that are *known* to execute:

  * ksu_sys_execve_414(): first instruction is an unconditional pr_emerg for the
    first 10 hits ("KSUEX1|") -- if these never appear, the table entry never
    reaches our function.
  * ksu_crown_by_uid(): when the manager is crowned (proven to run, uid 10220),
    compare the live table slot with our function address ("KSUEX0| tblok=1/0").
    If tblok=0 while patch reported success, the write is lost.

No behaviour change.  Run after ksu_seccomp_rp.py.

Usage: ksu_execve_probe.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_EXECVE_PROBE"

PROBE_FN = '''/* ==== KSU_414_EXECVE_PROBE ==== */
/* Does the live syscall slot really point at our trampoline? */
int ksu_execve_tbl_ok(void)
{
	if (!ksu_syscall_table)
		return -1;
	return READ_ONCE(ksu_syscall_table[__NR_execve]) == (syscall_fn_t)ksu_sys_execve_414;
}
/* ==== end KSU_414_EXECVE_PROBE ==== */

'''

HIT = '''	{
		static int ksu_ex1;
		if (ksu_ex1 < 10) {
			ksu_ex1++;
			pr_emerg("KSUEX1| n=%d pid=%d comm=%s\\n", ksu_ex1, current->pid, current->comm);
		}
	}
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksud_integration.c already patched")
        return

    # probe function must sit after the trampoline definition
    m = re.search(r"static long __nocfi ksu_sys_execveat_414\([^)]*\)\s*\{", s)
    if not m:
        print("ksud_integration.c: execveat trampoline not found")
        return
    # insert after the execveat function body (find its closing brace at column 0)
    end = s.find("\n}\n", m.end())
    if end < 0:
        print("ksud_integration.c: execveat body end not found")
        return
    s = s[:end + 3] + PROBE_FN + s[end + 3:]

    # unconditional first-hit log in the execve trampoline
    m2 = re.search(r"static long __nocfi ksu_sys_execve_414\([^)]*\)\s*\{\s*\n", s)
    if not m2:
        print("ksud_integration.c: execve trampoline not found")
        return
    # after declarations (-std=gnu89 forbids statements before them)
    m3 = re.search(r"struct pt_regs r;\s*\n", s[m2.end():])
    if not m3:
        print("ksud_integration.c: execve body anchor missing")
        return
    ins = m2.end() + m3.end()
    s = s[:ins] + HIT + s[ins:]

    open(p, "w", encoding="utf-8").write(s)

    # report from the crown path (guaranteed to run for uid 10220)
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if "ksu_execve_tbl_ok" not in s:
        s = s.replace('#define KSU_MANAGER_UID_FALLBACK 10220\n',
                      '#define KSU_MANAGER_UID_FALLBACK 10220\n\n'
                      '/* KSU_414_EXECVE_PROBE */\n'
                      'extern int ksu_execve_tbl_ok(void);\n', 1)
        old = ('	pr_emerg("ksu: crowned by uid fallback uid=%d appid=%d\\n", current_uid().val,\n'
               '		 ksu_get_manager_appid());')
        new = ('	pr_emerg("ksu: crowned by uid fallback uid=%d appid=%d tblok=%d\\n",\n'
               '		 current_uid().val, ksu_get_manager_appid(), ksu_execve_tbl_ok());')
        if old in s:
            s = s.replace(old, new, 1)
        open(p, "w", encoding="utf-8").write(s)
    print("ksud_integration.c + setuid_hook.c patched")


if __name__ == "__main__":
    main()
