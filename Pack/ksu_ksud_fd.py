#!/usr/bin/env python3
"""Install the KSU driver fd for ksud at exec time.

On 4.14 the seccomp filter Nova relies on (``ksu_seccomp_allow_cache``) does not
exist: 4.14's seccomp_run_filters() has no action cache, so clearing the
allow_natve bitmap is a no-op.  Result on this device (from bugreport):

    ksud::ksucalls: KernelSU driver install syscall was blocked by seccomp
    ksud::cli: Error: could not retrieve kernelsu driver fd

i.e. ksud is present and runs, but its reboot(2)-magic install is killed before
it reaches sys_call_table, so no fd, so the manager says "not installed".

Fix: when a privileged process execve()s /data/adb/ksud, schedule a task_work
that installs the driver fd.  task_work runs after exec has completed, so the
fresh fd (O_CLOEXEC) survives into ksud -- ksud then finds it by scanning
/proc/self/fd and never calls the blocked install syscall.

Idempotent.

Usage: ksu_ksud_fd.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_KSUD_FD"

SUPERCALL_FN = '''/* ==== KSU_414_KSUD_FD ==== */
/*
 * Install a driver fd from task_work: runs after execve() completes, so the
 * fd is created in the new program's fd table and survives (CLOEXEC only
 * closes fds that existed before the exec).
 */
struct ksu_fd_install_tw {
	struct callback_head cb;
};

static void ksu_fd_install_tw_func(struct callback_head *cb)
{
	struct ksu_fd_install_tw *tw = container_of(cb, struct ksu_fd_install_tw, cb);
	int fd;

	fd = ksu_install_fd();
	if (fd >= 0)
		pr_info("ksu: preinstalled fd %d for pid %d\\n", fd, current->pid);
	kfree(tw);
}

void ksu_schedule_fd_install(void)
{
	struct ksu_fd_install_tw *tw;

	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return;
	tw->cb.func = ksu_fd_install_tw_func;
	if (task_work_add(current, &tw->cb, TWA_RESUME)) {
		kfree(tw);
		pr_warn("ksu: schedule fd install failed\\n");
	}
}
/* ==== end KSU_414_KSUD_FD ==== */

'''

DECL = '/* KSU_414_KSUD_FD */\nvoid ksu_schedule_fd_install(void);\n'


def patch_supercall(base):
    p = os.path.join(base, "supercall", "supercall.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "supercall.c already patched"
    m = re.search(r"void __init ksu_supercalls_init\(void\)\s*\{\s*\n", s)
    if not m:
        return "supercall.c: ksu_supercalls_init anchor missing"
    s = s[:m.start()] + SUPERCALL_FN + s[m.start():]
    open(p, "w", encoding="utf-8").write(s)

    h = os.path.join(base, "supercall", "supercall.h")
    hs = open(h, encoding="utf-8").read()
    if "ksu_schedule_fd_install" not in hs:
        anchor = "void ksu_supercalls_init(void);\n"
        if anchor not in hs:
            return "supercall.h: anchor missing"
        hs = hs.replace(anchor, DECL + anchor, 1)
        open(h, "w", encoding="utf-8").write(hs)
    return "supercall.c/h patched"


def patch_ksud(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "ksud_integration.c already patched"

    if '#include "supercall/supercall.h"' not in s:
        m = re.search(r'#include "hook/setuid_hook\.h"\n', s)
        if m:
            s = s[:m.end()] + '#include "supercall/supercall.h"\n#include "manager/manager_identity.h"\n' + s[m.end():]
    elif '#include "manager/manager_identity.h"' not in s:
        s = s.replace('#include "supercall/supercall.h"\n',
                      '#include "supercall/supercall.h"\n#include "manager/manager_identity.h"\n', 1)

    anchor = "\tksu_handle_execveat_ksud(path, &argv);\n"
    if anchor not in s:
        # source may be space-indented
        m = re.search(r"\n[ \t]*ksu_handle_execveat_ksud\(path, &argv\);\n", s)
        if not m:
            return "ksud_integration.c: execve ksud anchor missing"
        ins = m.end()
    else:
        ins = s.find(anchor) + len(anchor)

    block = (
        '\n\t/* KSU_414_KSUD_FD: ksud cannot install the fd itself on 4.14\n'
        '\t * (no seccomp action cache) -- unleash seccomp and hand it one. */\n'
        '\tif (strstr(path, "ksud") &&\n'
        '\t    (current_euid().val == 0 || is_manager())) {\n'
        '\t\tksu_seccomp_disable_current();\n'
        '\t\tksu_schedule_fd_install();\n'
        '\t}\n'
    )
    s = s[:ins] + block + s[ins:]
    open(p, "w", encoding="utf-8").write(s)
    return "ksud_integration.c patched"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    print(patch_supercall(base))
    print(patch_ksud(base))


if __name__ == "__main__":
    main()
