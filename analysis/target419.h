/* target419.h — CVE-2026-43499 port target: ZYB ZPD12 T20Pro 4.3.0
 * kernel Linux 4.19.191 arm64 (tb8788p1_64_bsp_k419, MTK MT8788/mt6771)
 *
 * Sources:
 *  - struct offsets: DWARF of alps-4.19 tree (alps-mp-t0.mp1.tc16sp-pr1-V1)
 *    compiled with the target's own IKCONFIG extract (kernel_config.txt)
 *  - text symbols: target Image kallsyms (absolute-address layout, 65080 syms)
 *  - data symbols: target Image PREL32 ksymtab (12,102 exports) + static
 *    initializer of init_task (comm/cred fields verified in-image)
 *  - runtime address = link-time VA + kaslr_slide
 *
 * Verified: commit_creds ksymtab == kallsyms (0xffffff80080e0404),
 * init_task.comm = "swapper", init_cred.usage = 4, system_state = SYSTEM_BOOTING.
 */
#ifndef TARGET419_H
#define TARGET419_H

/* ---- target profile ---- */
#define KIMAGE_TEXT_BASE    0xffffff8008080000ULL
#define KIMAGE_END          0xffffff80098fa160ULL   /* _einittext */
#define P0_PAGE_OFFSET      0xffffff8000000000ULL
#define P0_PHYS_OFFSET      0x40000000ULL           /* verify via dts on device */
#define P0_KERNEL_PHYS_LOAD 0x40080000ULL           /* boot.img header kernel_addr */

/* ---- kernel text symbols (link-time VA) ---- */
#define COMMIT_CREDS              0xffffff80080e0404ULL
#define PREPARE_KERNEL_CRED       0xffffff80080e06a4ULL
#define DO_FUTEX                  0xffffff800815d7a4ULL
#define FUTEX_LOCK_PI             0xffffff800815f780ULL
#define FUTEX_REQUEUE             0xffffff800815ecf8ULL
#define RT_MUTEX_SETPRIO          0xffffff80080ecf84ULL
#define RT_MUTEX_ADJUST_PRIO_CHAIN 0xffffff800811fd20ULL
#define UCLAMP_EFF_VALUE          0xffffff80080e94d8ULL
#define MTK_CPU_OVERUTILIZED      0xffffff80080f55ccULL
#define FIND_TASK_BY_VPID         0xffffff80080d9ce0ULL
#define __SWITCH_TO               0xffffff8008089958ULL

/* ---- kernel data symbols (link-time VA; from PREL32 ksymtab / init_task init) ---- */
#define INIT_TASK           0xffffff8009a3d480ULL
#define INIT_CRED           0xffffff8009a48de8ULL  /* = init_task.real_cred == init_task.cred, usage=4 */
#define INIT_MM             0xffffff8009a6ac18ULL  /* = init_task.active_mm */
#define PER_CPU_OFFSET      0xffffff8009a2f450ULL  /* __per_cpu_offset */
#define SYSTEM_STATE        0xffffff8009a2eb00ULL
#define INIT_UTS_NS         0xffffff8009a3c5e8ULL
#define INIT_NET            0xffffff8009b8a640ULL
#define INIT_PID_NS         0xffffff8009a48aa0ULL
#define SAVED_COMMAND_LINE  0xffffff8009bee000ULL
#define IRQ_STACK_PTR       0xffffff8009a02050ULL  /* percpu */
#define ELF_HWCAP           0xffffff8009a2eb20ULL
#define STACK_CHK_GUARD     0xffffff8009a2eb08ULL
/* runtime-resolve TODO: root_task_group / selinux_enforcing / __entry_task (percpu)
 * — not exported, not statically referenced; not needed for the
 * commit_creds(prepare_kernel_cred(0)) root path. */

/* ---- task_struct field offsets (DWARF, target config; size 0xe80) ---- */
#define TASK_THREAD_INFO_OFF        0
#define TASK_STATE_OFF              32
#define TASK_STACK_OFF              40
#define TASK_USAGE_OFF              48
#define TASK_ON_RQ_OFF              112
#define TASK_SE_OFF                 192
#define TASK_UCLAMP_REQ_OFF         1064
#define TASK_UCLAMP_OFF             1072
#define TASK_TASKS_OFF              1200
#define TASK_PID_OFF                1456
#define TASK_TGID_OFF               1460
#define TASK_SCHED_TASK_GROUP_OFF   824
#define TASK_MM_OFF                 1280
#define TASK_ACTIVE_MM_OFF          1288
#define TASK_SECCOMP_OFF            2056
#define TASK_PI_LOCK_OFF            2092
#define TASK_PI_WAITERS_OFF         2104
#define TASK_PI_TOP_TASK_OFF        2120
#define TASK_PI_BLOCKED_ON_OFF      2128
#define TASK_REAL_CRED_OFF          1880
#define TASK_CRED_OFF               1888
#define TASK_COMM_OFF               1896
#define TASK_PRIO_OFF               120
#define TASK_NORMAL_PRIO_OFF        128

/* ---- rt_mutex_waiter (MTK 4.19: inline prio/deadline; rb_node = 24B) ---- */
#define WAITER_TREE_ENTRY_OFF       0
#define WAITER_PI_TREE_ENTRY_OFF    24
#define WAITER_TASK_OFF             48
#define WAITER_LOCK_OFF             56
#define WAITER_PRIO_OFF             64
#define WAITER_DEADLINE_OFF         72

/* ---- rt_mutex ---- */
#define RT_MUTEX_WAIT_LOCK_OFF      0
#define RT_MUTEX_WAITERS_OFF        8
#define RT_MUTEX_OWNER_OFF          24

/* ---- cred (partially verified via init_cred static image) ---- */
#define CRED_USAGE_OFF              0
#define CRED_SECUREBITS_OFF         16
#define CRED_UID_OFF                120
#define CRED_GID_OFF                124
#define CRED_USER_OFF               88
#define CRED_USER_NS_OFF            136
#define CRED_GROUP_INFO_OFF         144

/* ---- futex/PI constants for the 4.19 trigger ---- */
/* FUTEX_LOCK_PI(6)/FUTEX_UNLOCK_PI(7)/FUTEX_WAIT_REQUEUE_PI(13)/FUTEX_CMP_REQUEUE_PI(14)
 * unchanged from 6.x; the deadlock backout path is futex_requeue ->
 * rt_mutex_futex_unlock -> __rt_mutex_futex_unlock. */

#endif /* TARGET419_H */
