/* SPDX-License-Identifier: GPL-2.0 */
/*
 * 4.19.157-perf compatibility header for SukiSU-Nova, force-included in
 * every translation unit.
 *
 * SukiSU-Nova targets Android GKI kernels (5.10+).  This device is a 4.19
 * kernel, so everything it needs but 4.19 does not have is adapted here.
 * Two kinds of fixes live in this file:
 *
 *   1. Names/macros that only exist on newer kernels (TWA_RESUME,
 *      fallthrough, linux/minmax.h, linux/pgtable.h, uapi/linux/mount.h).
 *      The headers themselves are shimmed in compat/include/.
 *
 *   2. Global kernel symbols that the module references but the kernel does
 *      not EXPORT_SYMBOL.  4.19 only exports a small subset, so a module
 *      cannot link against them: the loader would fail with "Unknown symbol".
 *      shims419.c therefore *defines* the symbol in the module and forwards
 *      the call to the real address, resolved through kallsyms_lookup_name()
 *      whose address arrives as the `kln=` module parameter from gl12.
 *      No source file has to be touched for this.
 *
 * selinux_state needs the same treatment but is a data symbol used all over
 * selinux/rules.c, selinux/selinux.c and feature/selinux_hide.c, so it is
 * reached through a lazily resolved pointer and the macro below.
 */
#ifndef KSU_COMPAT419_H
#define KSU_COMPAT419_H

#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/user.h>
/*
 * 4.19's linux/sched.h does not pull in sched/signal.h (5.x does), so
 * task_pgrp()/task_session() would otherwise become implicit declarations -
 * which compiles to a truncated-pointer call into nowhere.
 */
#include <linux/sched/signal.h>
#include <linux/cred.h>
#include <linux/pid.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/task_work.h>
#include <linux/fsnotify_backend.h>
#include <linux/proc_ns.h>

/* SELinux internals: struct selinux_state and friends are not in kheaders */
#include "security.h"

/* 5.11 turned the boolean argument of task_work_add() into TWA_RESUME */
#define TWA_RESUME true

/* 5.4 statement attribute; clang also accepts the GNU spelling */
#ifndef fallthrough
#define fallthrough __attribute__((__fallthrough__))
#endif

/*
 * selinux_state is BSS in vmlinux, not exported.  It is resolved on first use
 * (shims419.c), and the three files that poke it map the name to the accessor
 * themselves - a global macro would also rewrite `struct selinux_state`.
 */
extern struct selinux_state *ksu_selinux_state_get(void);

/* kallsyms_lookup_name() through the address gl12 passes as kln= */
unsigned long ksu_kln(const char *name);

/*
 * MT8183 (4.19.191) has CONFIG_KALLSYMS_ALL=n: kallsyms_lookup_name()
 * resolves text symbols only, not data.  The late-load loader passes the
 * KASLR-adjusted image base as module param kimage=0x...; ksu_data_symbol()
 * resolves the data symbols KernelSU needs from fixed image offsets (offsets
 * measured on this firmware, relative to 0xffffff8008080000).
 */
extern unsigned long ksu_kimage;
void *ksu_data_symbol(const char *name);

/* 4.19 does not export mntns_operations (fs/namespace.c) */
const struct proc_ns_operations *ksu_mntns_operations(void);

/* 4.19 does not export init_mm (mm/init-mm.c) or tasklist_lock (kernel/fork.c) */
struct mm_struct *ksu_init_mm(void);
rwlock_t *ksu_tasklist_lock(void);

/* sys_enter tracepoint data symbols are not exported on 4.19 */
int ksu_register_sys_enter_tracepoint(void *probe, void *data, int prio);
int ksu_unregister_sys_enter_tracepoint(void *probe, void *data);
void ksu_tracepoint_synchronize_unregister(void);

/* 5.8 nofault copy helpers, implemented in compat/shims419.c */
long copy_from_user_nofault(void *dst, const void __user *src, size_t size);
long copy_to_user_nofault(void __user *dst, const void *src, size_t size);
long copy_to_kernel_nofault(void *dst, const void *src, size_t size);
long strncpy_from_user_nofault(char *dst, const void __user *src, long count);

/*
 * 5.x SELinux has selinux_cred()/selinux_inode() blob helpers; 4.19 stores the
 * SELinux blobs directly in cred->security and inode->i_security.  Without
 * these the calls below compile as implicit int functions and the module ends
 * up importing symbols this kernel does not have.
 */
#define selinux_cred(cred) ((struct task_security_struct *)((cred)->security))
#define selinux_inode(inode) ((struct inode_security_struct *)((inode)->i_security))

/*
 * struct policydb: 4.19 keeps type_val_to_struct, type_attr_map and
 * sym_val_to_name in flex_arrays, 5.0 turned them into plain arrays.  The
 * patched sources use these accessors so one spelling works on both.
 *
 * The element type differs per table and so does the accessor:
 *   type_val_to_struct_array  flex_array_alloc(sizeof(struct type_datum *))
 *                             -> elements are pointers, use flex_array_get_ptr()
 *   sym_val_to_name[sym]      flex_array_alloc(sizeof(char *))      -> get_ptr()
 *   type_attr_map_array       flex_array_alloc(sizeof(struct ebitmap))
 *                             -> elements ARE the ebitmaps, use flex_array_get()
 *                             (policydb.c policydb_index_others() does the same).
 * Using get_ptr() on the attr map reads the ebitmap's first field - node, NULL
 * for an empty bitmap - and returns that as the address: ebitmap_init(NULL)
 * is a memset(0, 0, sizeof(struct ebitmap)) inside add_type(), i.e. the exact
 * "Unable to handle kernel NULL pointer dereference" panic seen on the first
 * on-device load of the from-source KO.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
#define ksu_type_val_to_struct(db, i) ((db)->type_val_to_struct[(i)])
#define ksu_type_attr_map(db, i) (&(db)->type_attr_map_array[(i)])
#define ksu_sym_val_to_name(db, sym, i) ((db)->sym_val_to_name[(sym)][(i)])
#else
#define ksu_type_val_to_struct(db, i) \
	((struct type_datum *)flex_array_get_ptr((db)->type_val_to_struct_array, (i)))
#define ksu_type_attr_map(db, i) \
	((struct ebitmap *)flex_array_get((db)->type_attr_map_array, (i)))
#define ksu_sym_val_to_name(db, sym, i) \
	((char *)flex_array_get_ptr((db)->sym_val_to_name[(sym)], (i)))
#endif

#endif /* KSU_COMPAT419_H */
