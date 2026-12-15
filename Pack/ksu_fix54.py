#!/usr/bin/env python3
"""Build 54: minimal 4.14 SELinux-modification hiding ("selinux_hide").

Nova's upstream selinux_hide.c needs 5.7+ SELinux internals (struct
selinux_policy / selinux_state.policy / sidtab_entry / policy backups), so
nova_compat.py stubs it out below 5.7 and the manager reports
"内核不支持此特性".

On 4.14 the only policy change we make is Nova's apply_kernelsu_rules()
adding the `ksu` and `ksu_file` types plus allow rules.  To hide that from
unprivileged probes:

  * hook the selinuxfs transaction write_op[] table (uid >= 10000 only):
    any context/access/create/relabel/user/member query mentioning the
    `ksu` type token gets -EINVAL, exactly like a stock kernel that has
    never heard of that type.  Other queries fall through to the original.
  * hook sel_handle_status_ops.open to hand uid >= 10000 a fake status page
    whose policyload count excludes our in-memory rules injection.

The feature handler is registered so the manager shows the toggle and can
persist it.  Enable is idempotent; disable flips the gate without touching
the patched pointers again (avoids in-flight call races).

Idempotent. Run after ksu_fix53.py.

Usage: ksu_fix54.py <path-to-drivers/kernelsu>
"""
import os
import sys

MARK = "KSU_414_HIDE"

STUB_HEAD = '''/* KSU_SELINUX_HIDE_4_14: upstream needs 5.7+ policy internals (struct selinux_policy) */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)
'''

REAL_HEAD = '''/* KSU_SELINUX_HIDE_4_14: upstream needs 5.7+ policy internals (struct selinux_policy) */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)

/* KSU_414_HIDE: minimal 4.14 implementation (selinuxfs write-op + status spoof) */
#include <linux/file.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/pagemap.h>

#define KSU_SH_INO_CONTEXT 5
#define KSU_SH_INO_ACCESS 6
#define KSU_SH_INO_CREATE 7
#define KSU_SH_INO_RELABEL 8
#define KSU_SH_INO_USER 9
#define KSU_SH_INO_MEMBER 14
#define KSU_SH_SLOTS 6

typedef ssize_t (*ksu_sh_write_fn)(struct file *, char *, size_t);
typedef int (*ksu_sh_open_fn)(struct inode *, struct file *);

static DEFINE_MUTEX(ksu_sh_mutex);
static bool ksu_sh_enabled;
static bool ksu_sh_hooked;
static ksu_sh_write_fn *ksu_sh_table;
static ksu_sh_write_fn ksu_sh_orig[KSU_SH_SLOTS];
static const int ksu_sh_ino[KSU_SH_SLOTS] = {
    KSU_SH_INO_ACCESS, KSU_SH_INO_CREATE, KSU_SH_INO_RELABEL,
    KSU_SH_INO_USER, KSU_SH_INO_MEMBER, KSU_SH_INO_CONTEXT,
};
static ksu_sh_open_fn *ksu_sh_status_slot;
static ksu_sh_open_fn ksu_sh_status_orig;
static struct page *ksu_sh_fake_page;

static bool ksu_sh_buf_has_ksu(const char *buf, size_t size)
{
    size_t i;

    for (i = 0; i + 3 <= size; i++) {
        if (buf[i] == 'k' && buf[i + 1] == 's' && buf[i + 2] == 'u') {
            bool left = (i == 0) || buf[i - 1] == ':';
            bool right = (i + 3 == size) || buf[i + 3] == ':' ||
                         buf[i + 3] == ' ' || buf[i + 3] == '\\n' ||
                         buf[i + 3] == '\\0';

            if (left && right)
                return true;
        }
    }
    return false;
}

static ssize_t ksu_sh_write(struct file *file, char *buf, size_t size)
{
    int ino = file_inode(file)->i_ino;
    int i;

    for (i = 0; i < KSU_SH_SLOTS; i++) {
        if (ksu_sh_ino[i] != ino)
            continue;
        if (ksu_sh_enabled && current_uid().val >= 10000 && buf &&
            ksu_sh_buf_has_ksu(buf, size))
            return -EINVAL;
        if (ksu_sh_orig[i])
            return ksu_sh_orig[i](file, buf, size);
        return -EINVAL;
    }
    return -EINVAL;
}

static int ksu_sh_status_open(struct inode *inode, struct file *filp)
{
    if (ksu_sh_enabled && ksu_sh_fake_page && current_uid().val >= 10000) {
        filp->private_data = ksu_sh_fake_page;
        return 0;
    }
    if (ksu_sh_status_orig)
        return ksu_sh_status_orig(inode, filp);
    return -ENOMEM;
}

static void ksu_sh_make_fake_status(void)
{
    struct page *real;
    struct selinux_kernel_status *st;

    if (ksu_sh_fake_page)
        return;
    real = selinux_kernel_status_page(&selinux_state);
    if (!real)
        return;
    ksu_sh_fake_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!ksu_sh_fake_page)
        return;
    st = page_address(ksu_sh_fake_page);
    memcpy(st, page_address(real), sizeof(*st));
    /* our in-memory rules injection bumped policyload once: report stock */
    if (st->policyload > 1)
        st->policyload--;
    st->enforcing = 1;
}

static int ksu_sh_hook_writes(void)
{
    ksu_sh_write_fn *table;
    int i, patched = 0;

    if (ksu_sh_table)
        return 0;
    table = (ksu_sh_write_fn *)find_kernel_symbol_exact("write_op");
    if (!table) {
        pr_err("selinux_hide: write_op symbol not found\\n");
        return -ENOENT;
    }
    for (i = 0; i < KSU_SH_SLOTS; i++)
        ksu_sh_orig[i] = table[ksu_sh_ino[i]];

    for (i = 0; i < KSU_SH_SLOTS; i++) {
        ksu_sh_write_fn new_fn = ksu_sh_write;
        int ret;

        if (!ksu_sh_orig[i]) {
            pr_warn("selinux_hide: write_op[%d] empty, skip\\n", ksu_sh_ino[i]);
            continue;
        }
        ret = ksu_patch_text(&table[ksu_sh_ino[i]], &new_fn, sizeof(new_fn),
                             KSU_PATCH_TEXT_FLUSH_DCACHE);
        if (ret) {
            pr_err("selinux_hide: patch write_op[%d] err %d\\n", ksu_sh_ino[i], ret);
            while (patched > 0) {
                ksu_sh_write_fn orig;
                patched--;
                orig = ksu_sh_orig[patched];
                ksu_patch_text(&table[ksu_sh_ino[patched]], &orig, sizeof(orig),
                               KSU_PATCH_TEXT_FLUSH_DCACHE);
                ksu_sh_orig[patched] = NULL;
            }
            return ret;
        }
        patched++;
    }
    ksu_sh_table = table;
    pr_info("selinux_hide: write_op hooked (%d slots)\\n", patched);
    return 0;
}

static void ksu_sh_hook_status(void)
{
    struct file_operations *ops;
    ksu_sh_open_fn new_fn;
    int ret;

    if (ksu_sh_status_slot)
        return;
    ops = (struct file_operations *)find_kernel_symbol_exact("sel_handle_status_ops");
    if (!ops || !ops->open) {
        pr_warn("selinux_hide: sel_handle_status_ops not found, status not faked\\n");
        return;
    }
    ksu_sh_status_orig = ops->open;
    new_fn = ksu_sh_status_open;
    ret = ksu_patch_text(&ops->open, &new_fn, sizeof(new_fn),
                         KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret) {
        pr_err("selinux_hide: patch status open err %d\\n", ret);
        ksu_sh_status_orig = NULL;
        return;
    }
    ksu_sh_status_slot = &ops->open;
    pr_info("selinux_hide: status open hooked\\n");
}

static int ksu_sh_enable(void)
{
    int ret;

    ksu_sh_make_fake_status();
    ret = ksu_sh_hook_writes();
    if (ret)
        return ret;
    ksu_sh_hook_status();
    ksu_sh_hooked = true;
    return 0;
}

static int ksu_sh_feature_get(u64 *value)
{
    *value = ksu_sh_enabled ? 1 : 0;
    return 0;
}

static int ksu_sh_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret = 0;

    mutex_lock(&ksu_sh_mutex);
    if (enable) {
        if (!ksu_sh_hooked)
            ret = ksu_sh_enable();
        if (!ret)
            ksu_sh_enabled = true;
    } else {
        ksu_sh_enabled = false;
    }
    mutex_unlock(&ksu_sh_mutex);
    pr_info("selinux_hide: set %d ret=%d\\n", enable, ret);
    return ret;
}

static const struct ksu_feature_handler ksu_sh_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = ksu_sh_feature_get,
    .set_handler = ksu_sh_feature_set,
};

void ksu_selinux_hide_handle_second_stage()
{
}

void ksu_selinux_hide_handle_post_fs_data()
{
}

void __init ksu_selinux_hide_init()
{
    if (ksu_register_feature_handler(&ksu_sh_handler))
        pr_err("selinux_hide: register feature handler failed\\n");
    else
        pr_info("selinux_hide: 4.14 handler registered\\n");
}

void __exit ksu_selinux_hide_exit()
{
    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
    mutex_lock(&ksu_sh_mutex);
    ksu_sh_enabled = false;
    mutex_unlock(&ksu_sh_mutex);
}

void ksu_selinux_hide_drop_backup_if_unused()
{
}

#else
'''


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "drivers/kernelsu"
    p = os.path.join(base, "feature", "selinux_hide.c")
    s = open(p, encoding="utf-8").read()
    if MARK in s:
        print("selinux_hide.c already patched")
        return
    if STUB_HEAD not in s:
        print("FATAL: 4.14 stub anchor missing")
        sys.exit(1)
    tail_anchor = "\n#else\n\nstatic DEFINE_MUTEX(selinux_hide_mutex);"
    i = s.find(STUB_HEAD)
    j = s.find(tail_anchor, i)
    if i < 0 or j < 0:
        print("FATAL: stub tail anchor missing")
        sys.exit(1)
    s = s[:i] + REAL_HEAD + s[j + len("\n#else\n"):]
    open(p, "w", encoding="utf-8").write(s)
    print("selinux_hide.c: 4.14 minimal hide installed")


if __name__ == "__main__":
    main()
