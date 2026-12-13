#!/usr/bin/env python3
"""Crown the manager by process name and neutralise seccomp on 4.14.

Two facts from the device (adb bugreport on the 4.14 build):

  * every hook is installed correctly (dispatcher slot 42, read/fstat/setresuid
    patched, sys_enter tracepoint + reboot kprobe registered) -- so the kernel
    side is fine;
  * `ksud::ksucalls: KernelSU driver install syscall was blocked by seccomp`
    repeats -- the only thing stopping root is the seccomp filter.

Nova releases reboot from seccomp via `ksu_seccomp_allow_cache()`, which only
clears a bitmap that 4.14's seccomp_run_filters() never reads.  So on 4.14 the
filter must be turned off for the process tree that needs it.

This script:

1. crowns the manager from `current->comm` (Android sets it to the package
   name) inside the native setresuid trampoline -- no /data, no
   packages.list, no apk signature needed;
2. disables seccomp (SECCOMP_MODE_DISABLED) once a process is the manager, so
   forks (ksud spawned by the manager) inherit an unrestricted filter;
3. prints a bounded trace line per setresuid so the next bugreport shows
   exactly what happened.

Idempotent.  Run after ksu_ksud_fd.py.

Usage: ksu_manager_hard.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_MGR_HARD"

HELPER = '''/* ==== KSU_414_MGR_HARD ==== */
/*
 * 4.14 has no seccomp action cache, so Nova's ksu_seccomp_allow_cache() cannot
 * release reboot(2) and ksud can never install its driver fd.  Turning the
 * filter off for the manager's process tree is the only way on this kernel.
 */
static int ksu_setresuid_trace;

void ksu_seccomp_disable_current(void)
{{
	if (current->seccomp.mode == SECCOMP_MODE_DISABLED)
		return;

	spin_lock_irq(&current->sighand->siglock);
	current->seccomp.mode = SECCOMP_MODE_DISABLED;
	spin_unlock_irq(&current->sighand->siglock);

	pr_info("ksu: seccomp disabled for %s (%d)\\n", current->comm, current->pid);
}}

/* Crown by comm: Android names the process after its package. */
void ksu_crown_by_comm(uid_t ruid, uid_t euid, uid_t suid)
{{
	uid_t target;

	if (ksu_is_manager_appid_valid())
		return;
	if (!strstr(current->comm, "sukisu"))
		return;

	if (euid != (uid_t)-1)
		target = euid;
	else if (ruid != (uid_t)-1)
		target = ruid;
	else
		target = current_uid().val;

	ksu_set_manager_appid(target % KSU_PER_USER_RANGE);
	pr_info("ksu: crowned by comm=%s appid=%d\\n", current->comm, ksu_get_manager_appid());
}}

void ksu_trace_setresuid(uid_t ruid, uid_t euid)
{{
	if (ksu_setresuid_trace >= 40)
		return;
	ksu_setresuid_trace++;
	pr_info("KSUCD| ruid=%d euid=%d comm=%s appid=%d\\n", ruid, euid, current->comm,
		ksu_get_manager_appid());
}}
/* ==== end KSU_414_MGR_HARD ==== */

'''


def patch_setuid(base):
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "setuid_hook.c already patched"

    m = re.search(r"int ksu_handle_setresuid\(uid_t old_uid, uid_t new_uid\)\s*\{\s*\n", s)
    if not m:
        return "setuid_hook.c: anchor missing"
    s = s[:m.start()] + HELPER.format(mark=MARK) + s[m.start():]

    # disable seccomp inside the manager branch
    m = re.search(r"if \(unlikely\(is_uid_manager\(new_uid\)\)\) \{\s*\n", s)
    if not m:
        return "setuid_hook.c: is_uid_manager branch missing"
    s = s[:m.end()] + "\t\tksu_seccomp_disable_current();\n" + s[m.end():]

    open(p, "w", encoding="utf-8").write(s)

    h = os.path.join(base, "hook", "setuid_hook.h")
    hs = open(h, encoding="utf-8").read()
    if "ksu_seccomp_disable_current" not in hs:
        anchor = "int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid);\n"
        if anchor not in hs:
            return "setuid_hook.h anchor missing"
        hs = hs.replace(anchor, anchor + "void ksu_seccomp_disable_current(void);\n", 1)
        open(h, "w", encoding="utf-8").write(hs)
    return "setuid_hook.c/h patched"


def patch_ksud(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "ksud_integration.c already patched"

    m = re.search(r"static long __nocfi ksu_sys_setresuid_414\(uid_t ruid, uid_t euid, uid_t suid\)\s*\{\s*\n", s)
    if not m:
        return "ksud_integration.c: setresuid trampoline missing (run ksu_ksud_fd.py first)"

    # declarations must stay ahead of statements (the kernel builds -std=gnu89)
    m2 = re.search(r"long ret;\s*\n", s[m.end():])
    if not m2:
        return "ksud_integration.c: trampoline body anchor missing"
    ins = m.end() + m2.end()

    body = (
        '\n\tksu_trace_setresuid(ruid, euid);\n'
        '\tksu_crown_by_comm(ruid, euid, suid);\n'
    )
    s = s[:ins] + body + s[ins:]

    # prototypes next to the other includes
    decl = ('/* KSU_414_MGR_HARD */\n'
            'extern void ksu_crown_by_comm(uid_t, uid_t, uid_t);\n'
            'extern void ksu_trace_setresuid(uid_t, uid_t);\n')
    anchor = '#include "manager/manager_identity.h"\n'
    if anchor in s and 'ksu_crown_by_comm' not in s.split(anchor, 1)[1][:200]:
        s = s.replace(anchor, anchor + decl, 1)

    open(p, "w", encoding="utf-8").write(s)
    return "ksud_integration.c patched"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    print(patch_setuid(base))
    print(patch_ksud(base))


if __name__ == "__main__":
    main()
