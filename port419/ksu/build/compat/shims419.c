/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Runtime shims for the kernel symbols SukiSU-Nova needs but 4.19 does not
 * export.
 *
 * A module cannot link against an unexported symbol: the loader rejects it
 * with "Unknown symbol".  Instead of patching every call site, we define the
 * symbol ourselves inside the module and forward to the real kernel address,
 * resolved lazily with kallsyms_lookup_name().  The address of
 * kallsyms_lookup_name itself is handed to the module by gl12 as `kln=0x...`
 * (it is unexported too, but the exploit already knows the KASLR slide).
 *
 * The prototypes below are the 4.19 ones, so the compiler checks every call
 * site against them.  We keep the kernel names so the call sites look like
 * upstream; a per-symbol `ksu_ptr_*` table would work just as well.
 *
 * path_mount()/path_umount() do not exist at all on 4.19 (they arrived with
 * the 5.9 mount API), so those two are actual adapters on top of do_mount()
 * and ksys_umount() with the classic set_fs(KERNEL_DS) trick for the kernel
 * path string.
 */
#include "compat419.h"

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/err.h>
#include <linux/uaccess.h>
#include <linux/pagemap.h>
#include <linux/kallsyms.h>
#include <linux/fs_struct.h>
#include <linux/seccomp.h>
#include <linux/tracepoint.h>
#include <linux/srcu.h>
#include <asm/uaccess.h>
#include <asm/fixmap.h>
#include <asm/ptrace.h>

#include "ss/avtab.h"
#include "ss/ebitmap.h"
#include "ss/hashtab.h"
#include "avc_ss.h"

/* address of kallsyms_lookup_name(), passed by gl12 */
unsigned long ksu_kln_addr;
module_param_named(kln, ksu_kln_addr, ulong, 0);

/* accepted for the prebuilt KO's argument string; only affects its logging */
static int ksu_compat_level;
module_param_named(level, ksu_compat_level, int, 0);

/* KASLR-adjusted kernel image base (0xffffff8008080000 + slide); supplied by
 * the late-load caller so data symbols can be resolved even though this
 * kernel is built with CONFIG_KALLSYMS_ALL=n. */
unsigned long ksu_kimage;
module_param_named(kimage, ksu_kimage, ulong, 0);

struct ksu_data_sym {
	const char *name;
	unsigned long off;
};

static const struct ksu_data_sym ksu_data_syms[] = {
	{ "selinux_state", 0x1c08fa8UL },
	{ "init_mm", 0x19eac18UL },
	{ "tasklist_lock", 0x19a6040UL },
	{ "mntns_operations", 0x1282dc0UL },
	{ "__tracepoint_sys_enter", 0x1b42278UL },
	{ "tracepoint_srcu", 0x19db868UL },
	{ "sys_call_table", 0xf01690UL },
	{ "init_uts_ns", 0x19bc5e8UL },
};

void *ksu_data_symbol(const char *name)
{
	size_t i;

	if (!ksu_kimage || !name)
		return NULL;
	for (i = 0; i < ARRAY_SIZE(ksu_data_syms); i++) {
		if (!strcmp(ksu_data_syms[i].name, name))
			return (void *)(ksu_kimage + ksu_data_syms[i].off);
	}
	return NULL;
}

/*
 * Late-loading through init_module() means module parameters are parsed
 * before kernelsu_init() runs, so ksu_kln_addr is already valid here.
 */
unsigned long ksu_kln(const char *name)
{
	static unsigned long (*fn)(const char *);

	if (unlikely(!fn))
		fn = (void *)ksu_kln_addr;
	return fn ? fn(name) : 0;
}

static struct selinux_state *ksu_selinux_state;
struct selinux_state *ksu_selinux_state_get(void)
{
	if (unlikely(!ksu_selinux_state)) {
		ksu_selinux_state = (void *)ksu_kln("selinux_state");
		if (!ksu_selinux_state)
			ksu_selinux_state = ksu_data_symbol("selinux_state");
		if (!ksu_selinux_state)
			pr_err("KernelSU: 4.19 shim: cannot resolve selinux_state\n");
	}
	return ksu_selinux_state;
}

#define RESOLVE_FN(p, symbol)                                                        \
	do {                                                                         \
		if (unlikely(!(p))) {                                                \
			(p) = (__typeof__(p))ksu_kln(symbol);                        \
			if (unlikely(!(p)))                                          \
				pr_err("KernelSU: 4.19 shim: cannot resolve %s\n",   \
				       symbol);                                      \
		}                                                                    \
	} while (0)

/* ------------------------------------------------------------- fs_struct */

/*
 * set_fs_pwd() is not exported on this 4.19.191 kernel (present in
 * kallsyms, no EXPORT_SYMBOL), so the linker leaves an undefined symbol.
 * Forward to the resolved address instead.
 */
static void (*p_set_fs_pwd)(struct fs_struct *, const struct path *);
void set_fs_pwd(struct fs_struct *fs, const struct path *path)
{
	RESOLVE_FN(p_set_fs_pwd, "set_fs_pwd");
	if (p_set_fs_pwd)
		p_set_fs_pwd(fs, path);
}

/* ---------------------------------------------------------------- kallsyms */

unsigned long kallsyms_lookup_name(const char *name)
{
	return ksu_kln(name);
}

static const char *(*p_kallsyms_lookup)(unsigned long, unsigned long *,
					unsigned long *, char **, char *);

const char *kallsyms_lookup(unsigned long addr, unsigned long *symbolsize,
			    unsigned long *offset, char **modname, char *namebuf)
{
	RESOLVE_FN(p_kallsyms_lookup, "kallsyms_lookup");
	return p_kallsyms_lookup ? p_kallsyms_lookup(addr, symbolsize, offset,
						     modname, namebuf)
				 : NULL;
}

static int (*p_kallsyms_lookup_size_offset)(unsigned long, unsigned long *,
					    unsigned long *);

int kallsyms_lookup_size_offset(unsigned long addr, unsigned long *symbolsize,
				unsigned long *offset)
{
	RESOLVE_FN(p_kallsyms_lookup_size_offset, "kallsyms_lookup_size_offset");
	return p_kallsyms_lookup_size_offset
		       ? p_kallsyms_lookup_size_offset(addr, symbolsize, offset)
		       : 0;
}

/* -------------------------------------------------------------- task_work */

static int (*p_task_work_add)(struct task_struct *, struct callback_head *, bool);

int task_work_add(struct task_struct *task, struct callback_head *twork, bool notify)
{
	RESOLVE_FN(p_task_work_add, "task_work_add");
	return p_task_work_add ? p_task_work_add(task, twork, notify) : -ENOSYS;
}

/* --------------------------------------------------------------- fsnotify */

static struct fsnotify_group *(*p_fsnotify_alloc_group)(const struct fsnotify_ops *);
static void (*p_fsnotify_init_mark)(struct fsnotify_mark *, struct fsnotify_group *);
static int (*p_fsnotify_add_mark)(struct fsnotify_mark *, fsnotify_connp_t *,
				  unsigned int, int);
static void (*p_fsnotify_destroy_mark)(struct fsnotify_mark *, struct fsnotify_group *);
static void (*p_fsnotify_put_mark)(struct fsnotify_mark *);
static void (*p_fsnotify_put_group)(struct fsnotify_group *);

struct fsnotify_group *fsnotify_alloc_group(const struct fsnotify_ops *ops)
{
	RESOLVE_FN(p_fsnotify_alloc_group, "fsnotify_alloc_group");
	return p_fsnotify_alloc_group ? p_fsnotify_alloc_group(ops) : ERR_PTR(-ENOSYS);
}

void fsnotify_init_mark(struct fsnotify_mark *mark, struct fsnotify_group *group)
{
	RESOLVE_FN(p_fsnotify_init_mark, "fsnotify_init_mark");
	if (p_fsnotify_init_mark)
		p_fsnotify_init_mark(mark, group);
}

int fsnotify_add_mark(struct fsnotify_mark *mark, fsnotify_connp_t *connp,
		      unsigned int type, int allow_dups)
{
	RESOLVE_FN(p_fsnotify_add_mark, "fsnotify_add_mark");
	return p_fsnotify_add_mark ? p_fsnotify_add_mark(mark, connp, type, allow_dups)
				   : -ENOSYS;
}

void fsnotify_destroy_mark(struct fsnotify_mark *mark, struct fsnotify_group *group)
{
	RESOLVE_FN(p_fsnotify_destroy_mark, "fsnotify_destroy_mark");
	if (p_fsnotify_destroy_mark)
		p_fsnotify_destroy_mark(mark, group);
}

void fsnotify_put_mark(struct fsnotify_mark *mark)
{
	RESOLVE_FN(p_fsnotify_put_mark, "fsnotify_put_mark");
	if (p_fsnotify_put_mark)
		p_fsnotify_put_mark(mark);
}

void fsnotify_put_group(struct fsnotify_group *group)
{
	RESOLVE_FN(p_fsnotify_put_group, "fsnotify_put_group");
	if (p_fsnotify_put_group)
		p_fsnotify_put_group(group);
}

/* ---------------------------------------------------------- task/pid/cred */

static struct task_struct *(*p_find_task_by_vpid)(pid_t);
static const struct cred *(*p_get_task_cred)(struct task_struct *);
static void (*p_change_pid)(struct task_struct *, enum pid_type, struct pid *);

struct task_struct *find_task_by_vpid(pid_t nr)
{
	RESOLVE_FN(p_find_task_by_vpid, "find_task_by_vpid");
	return p_find_task_by_vpid ? p_find_task_by_vpid(nr) : NULL;
}

const struct cred *get_task_cred(struct task_struct *task)
{
	RESOLVE_FN(p_get_task_cred, "get_task_cred");
	return p_get_task_cred ? p_get_task_cred(task) : NULL;
}

/* 4.19 passes the pid, 5.x the new task_struct; the call site passes struct pid */
void change_pid(struct task_struct *task, enum pid_type type, struct pid *pid)
{
	RESOLVE_FN(p_change_pid, "change_pid");
	if (p_change_pid)
		p_change_pid(task, type, pid);
}

/* ------------------------------------------------------------- user/ns */

static struct user_struct *(*p_alloc_uid)(kuid_t);
static void (*p_free_uid)(struct user_struct *);
static void *(*p_ns_get_path)(struct path *, struct task_struct *,
			      const struct proc_ns_operations *);

struct user_struct *alloc_uid(kuid_t uid)
{
	RESOLVE_FN(p_alloc_uid, "alloc_uid");
	return p_alloc_uid ? p_alloc_uid(uid) : NULL;
}

void free_uid(struct user_struct *up)
{
	RESOLVE_FN(p_free_uid, "free_uid");
	if (p_free_uid)
		p_free_uid(up);
}

void *ns_get_path(struct path *path, struct task_struct *task,
		  const struct proc_ns_operations *ns_ops)
{
	RESOLVE_FN(p_ns_get_path, "ns_get_path");
	return p_ns_get_path ? p_ns_get_path(path, task, ns_ops) : NULL;
}

/* ----------------------------------------------------- SELinux internals */

static struct avtab_node *(*p_avtab_insert_nonunique)(struct avtab *, struct avtab_key *,
						      struct avtab_datum *);
static struct avtab_node *(*p_avtab_search_node)(struct avtab *, struct avtab_key *);
static struct avtab_node *(*p_avtab_search_node_next)(struct avtab_node *, int);
static int (*p_avtab_alloc)(struct avtab *, u32);
static void (*p_avtab_destroy)(struct avtab *);
static int (*p_ebitmap_get_bit)(struct ebitmap *, unsigned long);
static int (*p_ebitmap_set_bit)(struct ebitmap *, unsigned long, int);
static int (*p_hashtab_insert)(struct hashtab *, void *, void *);
static void *(*p_hashtab_search)(struct hashtab *, const void *);
static int (*p_avc_ss_reset)(struct selinux_avc *, u32);
static void (*p_selnl_notify_policyload)(u32);
static void (*p_selinux_status_update_policyload)(struct selinux_state *, int);

int avtab_alloc(struct avtab *h, u32 nr)
{
	RESOLVE_FN(p_avtab_alloc, "avtab_alloc");
	return p_avtab_alloc ? p_avtab_alloc(h, nr) : -ENOSYS;
}

void avtab_destroy(struct avtab *h)
{
	RESOLVE_FN(p_avtab_destroy, "avtab_destroy");
	if (p_avtab_destroy)
		p_avtab_destroy(h);
}

struct avtab_node *avtab_insert_nonunique(struct avtab *h, struct avtab_key *key,
					  struct avtab_datum *datum)
{
	RESOLVE_FN(p_avtab_insert_nonunique, "avtab_insert_nonunique");
	return p_avtab_insert_nonunique ? p_avtab_insert_nonunique(h, key, datum) : NULL;
}

struct avtab_node *avtab_search_node(struct avtab *h, struct avtab_key *key)
{
	RESOLVE_FN(p_avtab_search_node, "avtab_search_node");
	return p_avtab_search_node ? p_avtab_search_node(h, key) : NULL;
}

struct avtab_node *avtab_search_node_next(struct avtab_node *node, int specified)
{
	RESOLVE_FN(p_avtab_search_node_next, "avtab_search_node_next");
	return p_avtab_search_node_next ? p_avtab_search_node_next(node, specified) : NULL;
}

int ebitmap_get_bit(struct ebitmap *e, unsigned long bit)
{
	RESOLVE_FN(p_ebitmap_get_bit, "ebitmap_get_bit");
	return p_ebitmap_get_bit ? p_ebitmap_get_bit(e, bit) : 0;
}

int ebitmap_set_bit(struct ebitmap *e, unsigned long bit, int value)
{
	RESOLVE_FN(p_ebitmap_set_bit, "ebitmap_set_bit");
	return p_ebitmap_set_bit ? p_ebitmap_set_bit(e, bit, value) : -ENOSYS;
}

int hashtab_insert(struct hashtab *h, void *k, void *d)
{
	RESOLVE_FN(p_hashtab_insert, "hashtab_insert");
	return p_hashtab_insert ? p_hashtab_insert(h, k, d) : -ENOSYS;
}

void *hashtab_search(struct hashtab *h, const void *k)
{
	RESOLVE_FN(p_hashtab_search, "hashtab_search");
	return p_hashtab_search ? p_hashtab_search(h, k) : NULL;
}

int avc_ss_reset(struct selinux_avc *avc, u32 seqno)
{
	RESOLVE_FN(p_avc_ss_reset, "avc_ss_reset");
	return p_avc_ss_reset ? p_avc_ss_reset(avc, seqno) : -ENOSYS;
}

void selnl_notify_policyload(u32 seqno)
{
	RESOLVE_FN(p_selnl_notify_policyload, "selnl_notify_policyload");
	if (p_selnl_notify_policyload)
		p_selnl_notify_policyload(seqno);
}

void selinux_status_update_policyload(struct selinux_state *state, int seqno)
{
	RESOLVE_FN(p_selinux_status_update_policyload,
		   "selinux_status_update_policyload");
	if (p_selinux_status_update_policyload)
		p_selinux_status_update_policyload(state, seqno);
}

/* ---------------------------------------------------------------- ext4 */

static void (*p_ext4_unregister_sysfs)(struct super_block *);

void ext4_unregister_sysfs(struct super_block *sb)
{
	RESOLVE_FN(p_ext4_unregister_sysfs, "ext4_unregister_sysfs");
	if (p_ext4_unregister_sysfs)
		p_ext4_unregister_sysfs(sb);
}

/* --------------------------------------------------------------- mount */

/*
 * 5.9 renamed the path-based mount helpers.  4.19 only has the old
 * do_mount(dev, user_dir, type, flags, data) / ksys_umount(user_name, flags)
 * pair, and both take a __user path, so walk the struct path back to a string
 * and run the call with KERNEL_DS - the standard pre-5.0 idiom.
 */
static long (*p_do_mount)(const char *, const char __user *, const char *,
			  unsigned long, void *);
static int (*p_ksys_umount)(char __user *, int);

int path_mount(const char *dev_name, struct path *path, const char *type_page,
	       unsigned long flags, void *data_page)
{
	char *page, *name;
	mm_segment_t old_fs;
	long ret;

	RESOLVE_FN(p_do_mount, "do_mount");
	if (!p_do_mount)
		return -ENOSYS;

	page = (char *)__get_free_page(GFP_KERNEL);
	if (!page)
		return -ENOMEM;
	name = d_path(path, page, PAGE_SIZE);
	if (IS_ERR(name)) {
		ret = PTR_ERR(name);
		goto out;
	}

	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = p_do_mount(dev_name, (const char __user *)name, type_page, flags,
			 data_page);
	set_fs(old_fs);
out:
	free_page((unsigned long)page);
	return ret;
}

int path_umount(struct path *path, int flags)
{
	char *page, *name;
	mm_segment_t old_fs;
	int ret;

	RESOLVE_FN(p_ksys_umount, "ksys_umount");
	if (!p_ksys_umount)
		return -ENOSYS;

	page = (char *)__get_free_page(GFP_KERNEL);
	if (!page)
		return -ENOMEM;
	name = d_path(path, page, PAGE_SIZE);
	if (IS_ERR(name)) {
		ret = PTR_ERR(name);
		goto out;
	}

	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = p_ksys_umount((char __user *)name, flags);
	set_fs(old_fs);
out:
	free_page((unsigned long)page);
	return ret;
}

/* --------------------------------------------------------------- seccomp */

/*
 * 5.9 grew seccomp_filter_release(tsk); 4.19's equivalent is
 * put_seccomp_filter(tsk), which drops the reference held by tsk->seccomp.
 */
static void (*p_put_seccomp_filter)(struct task_struct *);

#ifdef CONFIG_SECCOMP_FILTER
void put_seccomp_filter(struct task_struct *tsk)
{
	RESOLVE_FN(p_put_seccomp_filter, "put_seccomp_filter");
	if (p_put_seccomp_filter)
		p_put_seccomp_filter(tsk);
}
#endif

/* ------------------------------------------------------- mount namespace */

/*
 * mntns_operations is const in fs/namespace.c and not exported on 4.19;
 * su_mount_ns.c needs it for ns_get_path().
 */
static const struct proc_ns_operations *ksu_mntns_ops;

const struct proc_ns_operations *ksu_mntns_operations(void)
{
	if (unlikely(!ksu_mntns_ops)) {
		ksu_mntns_ops = (void *)ksu_kln("mntns_operations");
		if (!ksu_mntns_ops)
			ksu_mntns_ops = ksu_data_symbol("mntns_operations");
		if (!ksu_mntns_ops)
			pr_err("KernelSU: 4.19 shim: cannot resolve mntns_operations\n");
	}
	return ksu_mntns_ops;
}

/* ------------------------------------------------------ init_mm/tasklist */

/*
 * Both are plain data symbols that this kernel does not export, so hand out
 * pointers resolved through kallsyms (CONFIG_KALLSYMS_ALL is on, so a name
 * lookup finds them).
 */
static struct mm_struct *ksu_init_mm_ptr;

struct mm_struct *ksu_init_mm(void)
{
	if (unlikely(!ksu_init_mm_ptr)) {
		ksu_init_mm_ptr = (void *)ksu_kln("init_mm");
		if (!ksu_init_mm_ptr)
			ksu_init_mm_ptr = ksu_data_symbol("init_mm");
		if (!ksu_init_mm_ptr)
			pr_err("KernelSU: 4.19 shim: cannot resolve init_mm\n");
	}
	return ksu_init_mm_ptr;
}

static rwlock_t *ksu_tasklist_lock_ptr;

rwlock_t *ksu_tasklist_lock(void)
{
	if (unlikely(!ksu_tasklist_lock_ptr)) {
		ksu_tasklist_lock_ptr = (void *)ksu_kln("tasklist_lock");
		if (!ksu_tasklist_lock_ptr)
			ksu_tasklist_lock_ptr = ksu_data_symbol("tasklist_lock");
		if (!ksu_tasklist_lock_ptr)
			pr_err("KernelSU: 4.19 shim: cannot resolve tasklist_lock\n");
	}
	return ksu_tasklist_lock_ptr;
}

/*
 * strscpy_pad() is declared in this kernel's <linux/string.h> but the tree it
 * was built from has no definition (lib/string.c exports only strscpy), so
 * provide the 5.x-compatible implementation; a local definition shadows the
 * kernel's if it happens to exist.
 */
ssize_t strscpy_pad(char *dest, const char *src, size_t count)
{
	ssize_t ret;
	size_t written;

	if (unlikely(!count))
		return -E2BIG;

	ret = strscpy(dest, src, count);
	if (ret < 0)
		return ret;

	written = (size_t)ret + 1; /* strscpy() wrote the NUL as well */
	if (written < count)
		memset(dest + written, 0, count - written);

	return ret;
}

/* ------------------------------------------------------------ tracepoints */

/*
 * tracepoint_probe_register* are exported (GPL) on 4.19, but the sys_enter
 * tracepoint itself and tracepoint_srcu are not, so resolve those by name.
 */
int ksu_register_sys_enter_tracepoint(void *probe, void *data, int prio)
{
	static int (*reg_prio)(struct tracepoint *, void *, void *, int);
	static int (*reg)(struct tracepoint *, void *, void *);
	struct tracepoint *tp = (void *)ksu_kln("__tracepoint_sys_enter");

	if (!tp)
		tp = ksu_data_symbol("__tracepoint_sys_enter");
	if (!tp)
		return -ENOENT;

	if (!reg_prio && !reg) {
		reg_prio = (void *)ksu_kln("tracepoint_probe_register_prio");
		if (!reg_prio)
			reg = (void *)ksu_kln("tracepoint_probe_register");
	}
	if (reg_prio)
		return reg_prio(tp, probe, data, prio);
	if (reg)
		return reg(tp, probe, data);
	return -ENOSYS;
}

int ksu_unregister_sys_enter_tracepoint(void *probe, void *data)
{
	static int (*unreg)(struct tracepoint *, void *, void *);
	struct tracepoint *tp = (void *)ksu_kln("__tracepoint_sys_enter");

	if (!tp)
		tp = ksu_data_symbol("__tracepoint_sys_enter");
	RESOLVE_FN(unreg, "tracepoint_probe_unregister");
	if (!tp || !unreg)
		return -ENOENT;
	return unreg(tp, probe, data);
}

/* tracepoint_synchronize_unregister() is inline and needs tracepoint_srcu */
void ksu_tracepoint_synchronize_unregister(void)
{
	static void (*sync_srcu)(struct srcu_struct *);
	struct srcu_struct *tp_srcu = (void *)ksu_kln("tracepoint_srcu");

	if (!tp_srcu)
		tp_srcu = ksu_data_symbol("tracepoint_srcu");
	RESOLVE_FN(sync_srcu, "synchronize_srcu");
	if (sync_srcu && tp_srcu)
		sync_srcu(tp_srcu);
	synchronize_sched();
}

/* ------------------------------------------------------ syscalls in kernel */

/*
 * ksyscall() in include/util.h calls the arm64 syscall wrappers directly.
 * They are not exported, so forward through kallsyms.
 */
static long (*p_sys_close)(const struct pt_regs *);
static long (*p_sys_setns)(const struct pt_regs *);
static long (*p_sys_unshare)(const struct pt_regs *);

long __arm64_sys_close(const struct pt_regs *regs)
{
	RESOLVE_FN(p_sys_close, "__arm64_sys_close");
	return p_sys_close ? p_sys_close(regs) : -ENOSYS;
}

long __arm64_sys_setns(const struct pt_regs *regs)
{
	RESOLVE_FN(p_sys_setns, "__arm64_sys_setns");
	return p_sys_setns ? p_sys_setns(regs) : -ENOSYS;
}

long __arm64_sys_unshare(const struct pt_regs *regs)
{
	RESOLVE_FN(p_sys_unshare, "__arm64_sys_unshare");
	return p_sys_unshare ? p_sys_unshare(regs) : -ENOSYS;
}

/* --------------------------------------------------------------- fixmap */

static void (*p_set_fixmap)(enum fixed_addresses, phys_addr_t, pgprot_t);

void __set_fixmap(enum fixed_addresses idx, phys_addr_t phys, pgprot_t prot)
{
	RESOLVE_FN(p_set_fixmap, "__set_fixmap");
	if (p_set_fixmap)
		p_set_fixmap(idx, phys, prot);
}

/* --------------------------------------------------------- nofault copies */

/*
 * copy_*_nofault() arrived in 5.8.  probe_kernel_read()/write() on 4.19 do the
 * same thing (set_fs(KERNEL_DS) + pagefault_disable + fault-tolerant copy) and
 * on arm64 the KERNEL_DS range check accepts user addresses too - the uaccess
 * asm itself only faults via the exception table.
 */
static long (*p_probe_kernel_read)(void *, const void *, size_t);
static long (*p_probe_kernel_write)(void *, const void *, size_t);
static long (*p_strncpy_from_user)(char *, const char __user *, long);

long copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
	RESOLVE_FN(p_probe_kernel_read, "probe_kernel_read");
	return p_probe_kernel_read ? p_probe_kernel_read(dst, src, size) : -ENOSYS;
}

long copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
	RESOLVE_FN(p_probe_kernel_write, "probe_kernel_write");
	return p_probe_kernel_write ? p_probe_kernel_write(dst, src, size) : -ENOSYS;
}

long copy_to_kernel_nofault(void *dst, const void *src, size_t size)
{
	RESOLVE_FN(p_probe_kernel_write, "probe_kernel_write");
	return p_probe_kernel_write ? p_probe_kernel_write(dst, src, size) : -ENOSYS;
}

long strncpy_from_user_nofault(char *dst, const void __user *src, long count)
{
	long ret;

	if (unlikely(count <= 0))
		return 0;

	RESOLVE_FN(p_strncpy_from_user, "strncpy_from_user");
	if (!p_strncpy_from_user)
		return -ENOSYS;

	pagefault_disable();
	ret = p_strncpy_from_user(dst, src, count);
	pagefault_enable();

	return ret;
}
