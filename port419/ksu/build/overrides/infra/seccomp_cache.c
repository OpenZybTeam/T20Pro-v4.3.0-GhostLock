// SPDX-License-Identifier: GPL-2.0
/*
 * 4.19 replacement for infra/seccomp_cache.c.
 *
 * The seccomp action cache (SECCOMP_ARCH_NATIVE_NR, struct
 * seccomp_filter.cache) only exists since 5.9.  On 4.19 every syscall runs
 * through the filter, so there is nothing to invalidate or allow; the
 * install-fd handshake therefore drops the manager's filter instead
 * (patches/0015, hook/setuid_hook.c).
 */
#include <linux/types.h>

#include "infra/seccomp_cache.h"

void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)
{
}

void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)
{
}
