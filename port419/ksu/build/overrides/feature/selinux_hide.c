// SPDX-License-Identifier: GPL-2.0
/*
 * 4.19 replacement for feature/selinux_hide.c.
 *
 * Upstream selinux_hide relies on the 5.7 SELinux policy model: it keeps a
 * backup copy of `struct selinux_policy` and answers the kernel's setxattr /
 * getxattr / setprocattr hooks with `security_*_with_policy(backup, ...)` so
 * that manager-written file contexts look like they never happened.  None of
 * that exists on 4.19 (no struct selinux_policy, no *_with_policy() helpers,
 * and we edit the live policydb in place), so the feature is simply reported
 * as unavailable.  The five entry points below are the whole interface the
 * rest of the module uses (feature/selinux_hide.h); the feature handler is
 * not registered, so the manager sees a failing get/set for it.
 */
#include <linux/kernel.h>
#include <linux/types.h>
#include "klog.h" // IWYU pragma: keep
#include "feature/selinux_hide.h"

void ksu_selinux_hide_init(void)
{
	pr_info("selinux_hide: not supported on 4.19, feature disabled\n");
}

void ksu_selinux_hide_exit(void)
{
}

void ksu_selinux_hide_drop_backup_if_unused(void)
{
}

void ksu_selinux_hide_handle_second_stage(void)
{
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
}
