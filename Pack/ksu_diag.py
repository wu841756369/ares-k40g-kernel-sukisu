#!/usr/bin/env python3
"""Write a one-shot diagnostic dump to user-visible storage on 4.14.

The manager still reports "not installed", so we need to know *where* the
chain breaks on the device itself:

  * is sys_call_table patchable at all (dispatcher_nr != -1, tbl slots swapped)?
  * does the setresuid trampoline actually run (who setresuid()s, from which
    process name -- i.e. the real manager package name)?
  * does ksu_try_bootstrap_manager() reach /data and crown a uid?

A delayed work 120 s after init writes everything to
/data/media/0/Download/ksu_diag.txt (visible from any file manager), falling
back to /data/local/tmp and /cache.

Usage: ksu_diag.py <path-to-drivers/kernelsu>
"""
import os
import re
import sys

MARK = "KSU_414_DIAG"

DIAG = r'''/* ==== KSU_414_DIAG ==== */
/*
 * On-device diagnostic dump: the manager cannot report anything until it gets
 * a driver fd, so record the state of the hook infrastructure and the
 * setresuid traffic, then write it to user-visible storage.
 */
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/workqueue.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/vmalloc.h>
#include <linux/delay.h>
#include <asm/uaccess.h>

static char ksu_diag_buf[8192];
static int ksu_diag_len;
static int ksu_diag_notes;
static struct delayed_work ksu_diag_work;

void ksu_diag(const char *fmt, ...)
{
	va_list ap;
	int n;

	if (ksu_diag_len >= (int)sizeof(ksu_diag_buf) - 256)
		return;
	va_start(ap, fmt);
	n = vsnprintf(ksu_diag_buf + ksu_diag_len, sizeof(ksu_diag_buf) - ksu_diag_len, fmt, ap);
	va_end(ap);
	if (n > 0)
		ksu_diag_len += n;
}

static int ksu_diag_write(const char *path, const char *data, int len)
{
	struct file *fp;
	loff_t pos = 0;
	mm_segment_t old;
	ssize_t n;

	fp = filp_open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp))
		return PTR_ERR(fp);

	old = get_fs();
	set_fs(KERNEL_DS);
	n = kernel_write(fp, data, len, &pos);
	set_fs(old);
	filp_close(fp, NULL);
	return n == len ? 0 : -EIO;
}

static void ksu_diag_work_fn(struct work_struct *w)
{
	static const char *paths[] = {
		"/data/media/0/Download/ksu_diag.txt",
		"/data/local/tmp/ksu_diag.txt",
		"/cache/ksu_diag.txt",
	};
	const struct cred *old;
	int i;

	ksu_diag("len=%d\n", ksu_diag_len);

	old = override_creds(ksu_cred);
	for (i = 0; i < (int)ARRAY_SIZE(paths); i++) {
		if (!ksu_diag_write(paths[i], ksu_diag_buf, ksu_diag_len)) {
			pr_info("ksu diag: wrote %s\n", paths[i]);
			break;
		}
	}
	revert_creds(old);

	/* also push it to the kernel ring buffer: /cache and /data are not
	 * readable without root, dmesg is (via bugreport). */
	{
		char *p = ksu_diag_buf;

		while (*p) {
			char *nl = strchr(p, '\n');

			if (nl)
				*nl = 0;
			pr_info("KSUDIAG| %s\n", p);
			if (!nl)
				break;
			p = nl + 1;
		}
	}
}

void ksu_diag_note_setresuid(uid_t uid)
{
	if (ksu_diag_notes >= 80)
		return;
	ksu_diag_notes++;
	ksu_diag("call#%d uid=%d comm=%s\n", ksu_diag_notes, uid, current->comm);
}

void ksu_diag_start(const char *where)
{
	ksu_diag("%s\n", where);
	INIT_DELAYED_WORK(&ksu_diag_work, ksu_diag_work_fn);
	schedule_delayed_work(&ksu_diag_work, 120 * HZ);
}
/* ==== end KSU_414_DIAG ==== */

'''

CALL_NOTE = '''	ksu_diag_note_setresuid(current_uid().val);
'''

CALL_START = '''	ksu_diag_start("ksud_init done");
'''


def patch_setuid(base):
    p = os.path.join(base, "hook", "setuid_hook.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "setuid_hook.c already patched"

    m = re.search(r"int ksu_handle_setresuid\(uid_t old_uid, uid_t new_uid\)\s*\{\s*\n", s)
    if not m:
        return "setuid_hook.c: anchor missing"
    s = s[:m.start()] + DIAG + s[m.start():]

    # after the bootstrap call inside ksu_handle_setresuid
    m = re.search(r"int ksu_handle_setresuid\(uid_t old_uid, uid_t new_uid\)\s*\{\s*\n\s*ksu_try_bootstrap_manager\(\);\n", s)
    if not m:
        return "setuid_hook.c: bootstrap call not found"
    s = s[:m.end()] + CALL_NOTE + s[m.end():]

    open(p, "w", encoding="utf-8").write(s)
    return "setuid_hook.c patched"


def patch_ksud(base):
    p = os.path.join(base, "runtime", "ksud_integration.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        return "ksud_integration.c already patched"

    s = s.replace('#include "hook/setuid_hook.h"\n',
                  '#include "hook/setuid_hook.h"\n'
                  '/* KSU_414_DIAG */\n'
                  'extern void ksu_diag(const char *fmt, ...);\n'
                  'extern void ksu_diag_start(const char *where);\n', 1)

    needle = 'setresuid native hook installed\\n");\n'
    i = s.find(needle)
    if i < 0:
        return "ksud_integration.c: install anchor missing"

    probe = (
        '\n    pr_info("ksu diag: tbl=%p dispatcher_nr=%d\\n",\n'
        '            (void *)ksu_syscall_table, ksu_dispatcher_nr);\n'
        '    ksu_diag("tbl=%p dispatcher_nr=%d\\n", (void *)ksu_syscall_table, ksu_dispatcher_nr);\n'
        '    ksu_diag("read=%p want_read=%p\\n",\n'
        '             ksu_syscall_table ? (void *)ksu_syscall_table[__NR_read] : NULL,\n'
        '             (void *)ksu_sys_read_414);\n'
        '    ksu_diag("fstat=%p want_fstat=%p\\n",\n'
        '             ksu_syscall_table ? (void *)ksu_syscall_table[__NR_fstat] : NULL,\n'
        '             (void *)ksu_sys_fstat_414);\n'
        '    ksu_diag("setresuid=%p want=%p\\n",\n'
        '             ksu_syscall_table ? (void *)ksu_syscall_table[__NR_setresuid] : NULL,\n'
        '             (void *)ksu_sys_setresuid_414);\n'
        '    ksu_diag_start("ksud_init done");\n'
    )
    s = s[:i + len(needle)] + probe + s[i + len(needle):]

    open(p, "w", encoding="utf-8").write(s)
    return "ksud_integration.c patched"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    print(patch_setuid(base))
    print(patch_ksud(base))


if __name__ == "__main__":
    main()
