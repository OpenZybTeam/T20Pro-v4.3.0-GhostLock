#include "selinux.h"
#include "linux/cred.h"
#include "linux/sched.h"
#include "objsec.h"
#include "linux/version.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "linux/rcupdate.h"
#include "ss/services.h" // struct selinux_ss: the policydb behind selinux_state
#include "infra/symbol_resolver.h"

#ifdef CONFIG_ANDROID
#define ksu_security_secid_to_secctx security_secid_to_secctx
#define ksu_security_release_secctx security_release_secctx
#else
int ksu_security_secctx_to_secid(const char *secdata, u32 seclen, u32 *secid)
{
    static int (*real_func)(const char *, u32, u32 *) = NULL;
    if (!real_func) {
        real_func = (void *)find_kernel_symbol_exact("security_secctx_to_secid");
        if (!real_func) pr_warn_once("KernelSU: failed to resolve security_secctx_to_secid\n");
    }
    if (real_func) {
        return real_func(secdata, seclen, secid);
    }
    return -1;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
static int ksu_security_secid_to_secctx(u32 secid, struct lsm_context *cp)
{
    static int (*real_func)(u32, struct lsm_context *) = NULL;
    if (!real_func) {
        real_func = (void *)find_kernel_symbol_exact("security_secid_to_secctx");
        if (!real_func) pr_warn_once("KernelSU: failed to resolve security_secid_to_secctx\n");
    }
    if (real_func) {
        return real_func(secid, cp);
    }
    return -1;
}

static void ksu_security_release_secctx(struct lsm_context *cp)
{
    static void (*real_func)(struct lsm_context *) = NULL;
    if (!real_func) {
        real_func = (void *)find_kernel_symbol_exact("security_release_secctx");
        if (!real_func) pr_warn_once("KernelSU: failed to resolve security_release_secctx\n");
    }
    if (real_func) {
        real_func(cp);
    }
}
#else
static int ksu_security_secid_to_secctx(u32 secid, char **secdata, u32 *seclen)
{
    static int (*real_func)(u32, char **, u32 *) = NULL;
    if (!real_func) {
        real_func = (void *)find_kernel_symbol_exact("security_secid_to_secctx");
        if (!real_func) pr_warn_once("KernelSU: failed to resolve security_secid_to_secctx\n");
    }
    if (real_func) {
        return real_func(secid, secdata, seclen);
    }
    return -1;
}

static void ksu_security_release_secctx(char *secdata, u32 seclen)
{
    static void (*real_func)(char *, u32) = NULL;
    if (!real_func) {
        real_func = (void *)find_kernel_symbol_exact("security_release_secctx");
        if (!real_func) pr_warn_once("KernelSU: failed to resolve security_release_secctx\n");
    }
    if (real_func) {
        real_func(secdata, seclen);
    }
}
#endif
#endif

/* 4.19: selinux_state is not exported; compat/shims419.c resolves the address
 * through kallsyms.  Use the accessor instead of the symbol itself. */
#define selinux_state (*ksu_selinux_state_get())

/*
 * Cached SID values for frequently checked contexts.
 * These are resolved once at init and used for fast u32 comparison
 * instead of expensive string operations on every check.
 *
 * A value of 0 means "no cached SID is available" for that context.
 * This covers both the initial "not yet cached" state and any case
 * where resolving the SID (e.g. via ksu_security_secctx_to_secid) failed.
 * In all such cases we intentionally fall back to the slower
 * string-based comparison path; this degrades performance only and
 * does not cause a functional failure.
 */
static u32 cached_su_sid __read_mostly = 0;
static u32 cached_zygote_sid __read_mostly = 0;
static u32 cached_init_sid __read_mostly = 0;
static u32 cached_adbd_sid __read_mostly = 0;
u32 ksu_file_sid __read_mostly = 0;

static int transive_to_domain(const char *domain, struct cred *cred, bool clear_exec_sid)
{
    u32 sid;
    int error;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    struct task_security_struct *tsec;
#else
    struct cred_security_struct *tsec;
#endif
    tsec = selinux_cred(cred);
    if (!tsec) {
        pr_err("tsec == NULL!\n");
        return -1;
    }
    error = ksu_security_secctx_to_secid(domain, strlen(domain), &sid);
    if (error) {
        pr_info("ksu_security_secctx_to_secid %s -> sid: %d, error: %d\n", domain,
                sid, error);
    }
    if (!error) {
        tsec->sid = sid;
        tsec->create_sid = 0;
        tsec->keycreate_sid = 0;
        tsec->sockcreate_sid = 0;
        if (clear_exec_sid) {
            tsec->exec_sid = 0;
        }
    }
    return error;
}

void setup_selinux(const char *domain, struct cred *cred)
{
    if (transive_to_domain(domain, cred, false)) {
        pr_err("transive domain failed.\n");
        return;
    }
}

void setup_ksu_cred(void)
{
    if (transive_to_domain(KERNEL_SU_CONTEXT, ksu_cred, false)) {
        pr_err("setup ksu cred failed.\n");
    }
}

void setenforce(bool enforce)
{
#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    selinux_state.enforcing = enforce;
#endif
}

bool getenforce(void)
{
#ifdef CONFIG_SECURITY_SELINUX_DISABLE
    if (selinux_state.disabled) {
        return false;
    }
#endif

#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
    return selinux_state.enforcing;
#else
    return true;
#endif
}

/*
 * Late load only: undo the collateral damage of the loader's "disable SELinux"
 * store.
 *
 * gl12 clears `enforcing` by storing one 8-byte value (a kernel text address,
 * whose low 16 bits are zero) over the start of struct selinux_state.  The
 * first two bytes do what the exploit wants, but the remaining six land on
 * checkreqprot, initialized and policycap[0..3] - and policycap[3] is
 * ALWAYSNETWORK.  With that bit set, selinux_secmark_enabled() and
 * selinux_peerlbl_enabled() return true, so the kernel starts checking every
 * packet against the peer label.  This device has no NetLabel, no XFRM and no
 * SECMARK rules, so that label is SECINITSID_UNLABED and nothing allows
 * `unlabeled:packet { send }`; as soon as init restores enforcing every
 * packet is dropped and the phone has no network.
 *
 * selinuxfs reads the capability bits from the policy, not from here, so
 * policy_capabilities/always_check_network keeps printing 0 and the corruption
 * is invisible from userspace.  Re-deriving the runtime copy from the policydb
 * is exactly what security_load_policycaps() does at policy load.
 */
void ksu_selinux_state_repair(void)
{
    struct policydb *db;
    unsigned int i;

    /*
     * `selinux_state` is an object-like macro here, so the struct tag cannot
     * be spelled out; go through the macro object itself.
     */
    if (!ksu_selinux_state_get() || !selinux_state.ss) {
        pr_warn("selinux_state unavailable, cannot repair it\n");
        return;
    }

    rcu_read_lock();
    db = &rcu_dereference(selinux_state.ss)->policydb;
    for (i = 0; i < ARRAY_SIZE(selinux_state.policycap); i++)
        selinux_state.policycap[i] = !!ebitmap_get_bit(&db->policycaps, i);
    selinux_state.android_netlink_route = db->android_netlink_route;
    selinux_state.android_netlink_getneigh = db->android_netlink_getneigh;
    rcu_read_unlock();

    selinux_state.checkreqprot = false;
    selinux_state.initialized = true;

    pr_info("selinux_state repaired: checkreqprot=%u initialized=%u caps=%u%u%u%u%u%u\n",
            selinux_state.checkreqprot, selinux_state.initialized,
            selinux_state.policycap[0], selinux_state.policycap[1],
            selinux_state.policycap[2], selinux_state.policycap[3],
            selinux_state.policycap[4], selinux_state.policycap[5]);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 14, 0)
struct lsm_context {
    char *context;
    u32 len;
};

static int __ksu_security_secid_to_secctx(u32 secid, struct lsm_context *cp)
{
    return ksu_security_secid_to_secctx(secid, &cp->context, &cp->len);
}
static void __ksu_security_release_secctx(struct lsm_context *cp)
{
    ksu_security_release_secctx(cp->context, cp->len);
}
#else
#define __ksu_security_secid_to_secctx ksu_security_secid_to_secctx
#define __ksu_security_release_secctx ksu_security_release_secctx
#endif

/*
 * Initialize cached SID values for frequently checked SELinux contexts.
 * Called once after SELinux policy is loaded (post-fs-data).
 * This eliminates expensive string comparisons in hot paths.
 */
void cache_sid(void)
{
    int err;

    err = ksu_security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT),
                                   &cached_su_sid);
    if (err) {
        pr_warn("Failed to cache kernel su domain SID: %d\n", err);
        cached_su_sid = 0;
    } else {
        pr_info("Cached su SID: %u\n", cached_su_sid);
    }

    err = ksu_security_secctx_to_secid(ZYGOTE_CONTEXT, strlen(ZYGOTE_CONTEXT),
                                   &cached_zygote_sid);
    if (err) {
        pr_warn("Failed to cache zygote SID: %d\n", err);
        cached_zygote_sid = 0;
    } else {
        pr_info("Cached zygote SID: %u\n", cached_zygote_sid);
    }

    err = ksu_security_secctx_to_secid(INIT_CONTEXT, strlen(INIT_CONTEXT),
                                   &cached_init_sid);
    if (err) {
        pr_warn("Failed to cache init SID: %d\n", err);
        cached_init_sid = 0;
    } else {
        pr_info("Cached init SID: %u\n", cached_init_sid);
    }

    err = security_secctx_to_secid(ADBD_CONTEXT, strlen(ADBD_CONTEXT), &cached_adbd_sid);
    if (err) {
        pr_warn("Failed to cache adbd SID: %d\n", err);
        cached_adbd_sid = 0;
    } else {
        pr_info("Cached adbd SID: %u\n", cached_adbd_sid);
    }

    err = ksu_security_secctx_to_secid(KSU_FILE_CONTEXT, strlen(KSU_FILE_CONTEXT),
                                   &ksu_file_sid);
    if (err) {
        pr_warn("Failed to cache ksu_file SID: %d\n", err);
        ksu_file_sid = 0;
    } else {
        pr_info("Cached ksu_file SID: %u\n", ksu_file_sid);
    }
}

/*
 * Fast path: compare task's SID directly against cached value.
 * Falls back to string comparison if cache is not initialized.
 */
static bool is_sid_match(const struct cred *cred, u32 cached_sid,
                         const char *fallback_context)
{
    if (!cred) {
        return false;
    }
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
    const struct task_security_struct *tsec = selinux_cred(cred);
#else
    const struct cred_security_struct *tsec = selinux_cred(cred);
#endif
    if (!tsec) {
        return false;
    }

    // Fast path: use cached SID if available
    if (likely(cached_sid != 0)) {
        return tsec->sid == cached_sid;
    }

    // Slow path fallback: string comparison (only before cache is initialized)
    struct lsm_context ctx;
    bool result;
    if (__ksu_security_secid_to_secctx(tsec->sid, &ctx)) {
        return false;
    }
    result = strncmp(fallback_context, ctx.context, ctx.len) == 0;
    __ksu_security_release_secctx(&ctx);
    return result;
}

bool is_task_ksu_domain(const struct cred *cred)
{
    return is_sid_match(cred, cached_su_sid, KERNEL_SU_CONTEXT);
}

bool is_ksu_domain(void)
{
    return is_task_ksu_domain(current_cred());
}

bool is_zygote(const struct cred *cred)
{
    return is_sid_match(cred, cached_zygote_sid, ZYGOTE_CONTEXT);
}

bool is_init(const struct cred *cred)
{
    return is_sid_match(cred, cached_init_sid, INIT_CONTEXT);
}

bool is_adbd(const struct cred *cred)
{
    return is_sid_match(cred, cached_adbd_sid, ADBD_CONTEXT);
}

void escape_to_root_for_adb_root(void)
{
    struct cred *cred = prepare_creds();
    if (!cred) {
        pr_err("Failed to prepare adbd's creds!\n");
        return;
    }

    if (transive_to_domain(KERNEL_SU_CONTEXT, cred, true)) {
        pr_err("transive domain failed.\n");
        abort_creds(cred);
        return;
    }
    commit_creds(cred);
}
