#!/usr/bin/env python3
"""ARES_RESCUE_ZYGISK: one-shot boot rescue for the ares (4.14) build.

Once /data is mounted (polled from ksu_ksud_init + synchronous check when init
execs /data/adb/ksud), drop the built-in Zygisk enable flag so ksud will not
inject the zygote (that injection boot-loops on this 4.14 kernel) and park any
Zygisk companion module with a `disable` marker.  Every action is logged to
/data/local/tmp/ares_rescue2.txt.

Usage: ksu_rescue_zygisk.py <drivers/kernelsu>
"""
import os
import sys

MARK = "ARES_RESCUE_ZYGISK"

CODE = r'''
/* ==== ARES_RESCUE_ZYGISK ==== */
#include <linux/jiffies.h>
#include <linux/dcache.h>
#define ARES_RESCUE_LOG "/data/local/tmp/ares_rescue2.txt"
static atomic_t ares_rescue_done = ATOMIC_INIT(0);
static int ares_rescue_poll_tries;

static void ares_rescue_diag(const char *msg)
{
	struct file *f;
	loff_t pos = 0;

	f = filp_open(ARES_RESCUE_LOG, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (IS_ERR(f))
		return;
	kernel_write(f, msg, strlen(msg), &pos);
	filp_close(f, NULL);
}

static void ares_rescue_unlink(const char *path)
{
	struct path p;
	struct inode *dir;
	struct inode *delegated = NULL;
	char line[220];
	int ret;

	ret = kern_path(path, 0, &p);
	if (ret != 0) {
		snprintf(line, sizeof(line), "unlink %s : lookup=%d\n", path, ret);
		ares_rescue_diag(line);
		return;
	}
	if (d_is_dir(p.dentry)) {
		path_put(&p);
		snprintf(line, sizeof(line), "unlink %s : is-dir, skipped\n", path);
		ares_rescue_diag(line);
		return;
	}
	dir = d_inode(p.dentry->d_parent);
	inode_lock_nested(dir, I_MUTEX_PARENT);
	ret = vfs_unlink2(p.mnt, dir, p.dentry, &delegated);
	inode_unlock(dir);
	path_put(&p);
	snprintf(line, sizeof(line), "unlink %s = %d\n", path, ret);
	ares_rescue_diag(line);
	pr_info("ares-rescue: unlink %s = %d\n", path, ret);
}

static void ares_rescue_disable_module(const char *path)
{
	struct file *f;
	char line[220];

	f = filp_open(path, O_WRONLY | O_CREAT, 0644);
	if (IS_ERR(f))
		return;
	filp_close(f, NULL);
	snprintf(line, sizeof(line), "disable %s\n", path);
	ares_rescue_diag(line);
}

static void ares_rescue_cleanup_do(void)
{
	bool was;

	if (atomic_cmpxchg(&ares_rescue_done, 0, 1) != 0)
		return;

	was = getenforce();
	if (was)
		setenforce(false);

	ares_rescue_diag("cleanup start\n");
	ares_rescue_unlink("/data/adb/ksu/.builtin_zygisk");
	ares_rescue_disable_module("/data/adb/modules/zygisksu/disable");
	ares_rescue_disable_module("/data/adb/modules/nyazygisk/disable");
	ares_rescue_disable_module("/data/adb/modules/neozygisk/disable");
	ares_rescue_disable_module("/data/adb/modules/zygisk/disable");

	if (was)
		setenforce(true);
	ares_rescue_diag("cleanup done\n");
	pr_info("ares-rescue: cleanup done enforce=%d\n", (int)getenforce());
}

static void ares_rescue_poll_fn(struct work_struct *work)
{
	struct delayed_work *dw = to_delayed_work(work);
	struct path p;

	if (atomic_read(&ares_rescue_done))
		return;
	if (kern_path("/data/adb", 0, &p) == 0) {
		path_put(&p);
		ares_rescue_cleanup_do();
		return;
	}
	if (++ares_rescue_poll_tries > 900)
		return;
	schedule_delayed_work(dw, msecs_to_jiffies(200));
}

static DECLARE_DELAYED_WORK(ares_rescue_poll, ares_rescue_poll_fn);

static void ares_rescue_schedule(void)
{
	pr_info("ares-rescue: poll scheduled\n");
	schedule_delayed_work(&ares_rescue_poll, msecs_to_jiffies(300));
}
/* ==== end ARES_RESCUE_ZYGISK ==== */
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "runtime", "ksud_integration.c")
    if not os.path.exists(p):
        raise SystemExit("missing file: " + p)
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("ksu_rescue_zygisk: already applied")
        return

    anchor_rc = "static const char KERNEL_SU_RC[] ="
    if anchor_rc not in s:
        raise SystemExit("anchor missing: KERNEL_SU_RC")
    s = s.replace(anchor_rc, CODE + "\n" + anchor_rc, 1)

    anchor_exec = "void ksu_handle_execveat_ksud(const char *path, struct user_arg_ptr *argv)\n{"
    if anchor_exec not in s:
        raise SystemExit("anchor missing: ksu_handle_execveat_ksud")
    i = s.find(anchor_exec) + len(anchor_exec)
    hook = ("\n\tif (unlikely(path && !strcmp(path, KSUD_PATH))) {\n"
            "\t\tares_rescue_cleanup_do();\n"
            "\t}")
    s = s[:i] + hook + s[i:]

    anchor_init = "void __init ksu_ksud_init()\n{\n    int ret;"
    if anchor_init not in s:
        raise SystemExit("anchor missing: ksu_ksud_init")
    s = s.replace(anchor_init, anchor_init + "\n\n    ares_rescue_schedule();", 1)

    open(p, "w", encoding="utf-8").write(s)
    print("ksu_rescue_zygisk: patched", p)
    for k in ("ARES_RESCUE_ZYGISK", "ares_rescue_cleanup_do();", "ares_rescue_schedule();"):
        print("  verify:", k, s.count(k))


if __name__ == "__main__":
    main()
