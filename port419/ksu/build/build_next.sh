#!/usr/bin/env bash
# Build kernelsu.ko for ZPD1201 / MT8183 / Linux 4.19.191 from the vendored
# KernelSU Next v3.4.2 source tree (vendor/kernelsu-next), without kbuild.
#
# Inputs (env overridable):
#   SUKISU_SRC  vendored KernelSU Next source tree (default ../vendor/kernelsu-next)
#   KH          kernel headers (default mtksrc/alps419)
#   TREE        4.19 security/selinux headers tree (default mtksrc/alps419)
#   NDK         Android NDK (aarch64 clang + ld.lld)
#   KSU_UAPI_VERSION  optional override of KERNEL_SU_UAPI_VERSION (default 7)
#   KO_OUT      output path (default ksu-next-thyme.ko)
#
# Why no kbuild: there is no Linux host and kheaders alone cannot run kbuild.
# Sources are compiled directly with NDK clang and linked with ld.lld -r;
# mod_glue.c supplies this_module / vermagic / name / empty __versions /
# PLT sections.  The 4.19 backports (compat419.h, shims419.c and the source
# edits already baked into vendor/kernelsu-next) are part of this tree.
#
# Manager identity defaults: com.rifsxd.ksunext, cert 0x3e6
# 79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7 (v3.4.2),
# KSU_VERSION=33355, KSU_VERSION_TAG=v3.4.2, UAPI 7.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
SUKISU_SRC=${1:-${SUKISU_SRC:-$HERE/../vendor/kernelsu-next}}
KH=${KH:-$ROOT/mtksrc/alps419}
TREE=${TREE:-$ROOT/mtksrc/alps419}
NDK=${NDK:-$ROOT/ndk-cache/android-ndk-r29}
CLANG=${CLANG:-$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang}
LLD=${LLD:-$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/ld.lld}
OBJCOPY=${OBJCOPY:-$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objcopy}

for f in "$CLANG" "$LLD" "$OBJCOPY"; do
	[ -x "$f" ] || { echo "missing tool: $f" >&2; exit 1; }
done
for d in "$SUKISU_SRC/kernel/core/init.c" "$KH/include/generated/autoconf.h" \
         "$TREE/security/selinux/include/avc.h" "$TREE/security/selinux/ss/policydb.h" \
         "$TREE/security/selinux/flask.h"; do
	[ -e "$d" ] || { echo "missing input: $d" >&2; exit 1; }
done

RESINC=$("$CLANG" -print-resource-dir)/include
W() { echo "$1"; }   # macOS: paths are already POSIX
KH_W=$(W "$KH"); TREE_W=$(W "$TREE"); HERE_W=$(W "$HERE"); SRC_W=$(W "$SUKISU_SRC")

OUT=$HERE/out
rm -rf "$OUT"
mkdir -p "$OUT"
TREE_OUT=$OUT/tree

# Manager identity / UAPI overrides (default = KernelSU Next v3.4.2 manager).
KSU_PACKAGE_NAME=${KSU_PACKAGE_NAME:-com.rifsxd.ksunext}
KSU_EXPECTED_SIZE=${KSU_EXPECTED_SIZE:-0x3e6}
KSU_EXPECTED_HASH=${KSU_EXPECTED_HASH:-79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7}
KSU_UAPI_VERSION=${KSU_UAPI_VERSION:-}
KO_OUT=${KO_OUT:-$HERE/ksu-next-thyme.ko}

# ---- stage: copy, normalise line endings (upstream checkout is CRLF), patch
cp -r "$SUKISU_SRC/kernel" "$TREE_OUT" || exit 1
find "$TREE_OUT" -type f \( -name '*.c' -o -name '*.h' \) -exec sed -i 's/\r$//' {} +
# The 4.19 port (compat patches + overrides) is already applied to
# vendor/kernelsu-next; see patches-next/ for the record.

if [ -n "$KSU_UAPI_VERSION" ]; then
	mkdir -p "$TREE_OUT/uapi"
	cp -r "$SUKISU_SRC/uapi/." "$TREE_OUT/uapi/" || exit 1
	sed -i -E "s/^static const __u32 KERNEL_SU_UAPI_VERSION = [0-9]+;/static const __u32 KERNEL_SU_UAPI_VERSION = $KSU_UAPI_VERSION;/" "$TREE_OUT/uapi/supercall.h" || exit 1
	grep -q "KERNEL_SU_UAPI_VERSION = $KSU_UAPI_VERSION;" "$TREE_OUT/uapi/supercall.h" || { echo "failed to set KSU uapi version $KSU_UAPI_VERSION" >&2; exit 1; }
	echo "overriding KERNEL_SU_UAPI_VERSION=$KSU_UAPI_VERSION"
fi
TREE_OUT_W=$(W "$TREE_OUT")

# Same source set as KernelSU Next v3.4.2 kernel/Kbuild, arm64 branch,
# manager on, preinit off, SUSFS off.
SRCS=(
	core/init.c extras.c
	feature/kernel_umount.c feature/module_blacklist.c feature/sulog.c
	feature/sucompat.c feature/adb_root.c feature/selinux_hide.c
	feature/shell_su_adb_only.c
	hook/lsm_hook.c hook/setuid_hook.c hook/syscall_event_bridge.c
	hook/syscall_hook_manager.c hook/tp_marker.c
	hook/arm64/patch_memory.c hook/arm64/syscall_hook.c
	infra/file_wrapper.c infra/event_queue.c infra/seccomp_cache.c
	infra/su_mount_ns.c infra/symbol_resolver.c
	manager/apk_sign.c manager/pkg_observer.c manager/throne_tracker.c
	policy/allowlist.c policy/app_profile.c policy/feature.c
	runtime/boot_event.c runtime/ksud_integration.c
	selinux/selinux.c selinux/rules.c selinux/sepolicy.c
	sulog/event.c sulog/fd.c
	supercall/dispatch.c supercall/perm.c supercall/supercall.c
)

INCS=(
	"-I$HERE_W/compat/include"
	"-I$KH_W/arch/arm64/include"
	"-I$KH_W/arch/arm64/include/generated"
	"-I$KH_W/include"
	"-I$KH_W/include/generated"
	"-I$KH_W/arch/arm64/include/uapi"
	"-I$KH_W/include/uapi"
	"-I$KH_W/arch/arm64/include/generated/uapi"
	"-I$KH_W/include/generated/uapi"
	"-I$TREE_OUT_W"
	"-I$TREE_OUT_W/include"
	"-I$SRC_W"
	"-I$KH_W/drivers/misc/mediatek/include"
	"-I$KH_W/drivers/misc/mediatek/include/mt-plat"
	"-I$TREE_W/security/selinux"
	"-I$TREE_W/security/selinux/include"
)

CFLAGS=(
	--target=aarch64-linux-gnu
	-nostdinc
	"-isystem$RESINC"
	-D__KERNEL__
	-DMODULE
	-DKBUILD_MODNAME='"kernelsu"'
	'-DMODULE_IMPORT_NS(x)='
	"-include$KH_W/include/linux/kconfig.h"
	"-include$KH_W/include/generated/autoconf.h"
	"-include$HERE_W/compat/compat419.h"
	"${INCS[@]}"
	"-include$KH_W/include/uapi/asm-generic/errno.h"
	-O2
	-fno-strict-aliasing
	-fno-common
	-fno-builtin
	-fno-stack-protector
	-fno-pic
	-fno-PIE
	-fno-asynchronous-unwind-tables
	-fno-unwind-tables
	-fno-delete-null-pointer-checks
	-mgeneral-regs-only
	-mno-outline-atomics
	# Kbuild's ccflags for the module
	-DKSU_VERSION=33355
	-DKSU_VERSION_TAG='"v3.4.2"'
	"-DKSU_MANAGER_PACKAGE=\"$KSU_PACKAGE_NAME\""
	-DEXPECTED_MANAGER_SIZE=$KSU_EXPECTED_SIZE
	"-DEXPECTED_MANAGER_HASH=\"$KSU_EXPECTED_HASH\""
	-DKSU_NEW_DCACHE_FLUSH=0
	# 4.19: no proc_ops, vfs_getattr has no query_flags; Kbuild greps the tree
	# for these, we already know the answers.
	-Wno-unused-value -Wno-unused-variable -Wno-unused-function
	-Wno-address-of-packed-member -Wno-unknown-warning-option
	-Wno-strict-prototypes -Wno-int-conversion -Wno-gcc-compat
	-Wno-missing-prototypes -Wno-declaration-after-statement
	-Werror=implicit-function-declaration
	-Werror=incompatible-pointer-types
)

fail=0
compile() { # <source> <object basename>
	local o="$OUT/$2.o"
	if ! "$CLANG" "${CFLAGS[@]}" -c "$1" -o "$o" 2>"$o.log"; then
		echo "FAIL $1"
		head -25 "$o.log"
		fail=$((fail + 1))
	fi
}

for s in "${SRCS[@]}"; do
	compile "$(W "$TREE_OUT/$s")" "${s//\//_}"
done
compile "$HERE_W/compat/shims419.c" "compat_shims419"
compile "$HERE_W/mod_glue.c" "mod_glue"

if [ "$fail" -ne 0 ]; then
	echo "!! $fail file(s) failed" >&2
	exit 1
fi

"$LLD" -r -o "$OUT/kernelsu.debug.ko" "$OUT"/*.o || exit 1
"$OBJCOPY" --strip-debug "$OUT/kernelsu.debug.ko" "$KO_OUT" || exit 1

echo "built $KO_OUT ($(stat -c %s "$KO_OUT") bytes)"
readelf -SW "$KO_OUT" | grep -E "this_module|modinfo|versions|\.plt|\.text|symtab" || true

# A symbol the device does not export is an insmod failure, and finding that
# out on the phone costs a reboot - so fail the build here instead.
bash "$HERE/check-exports.sh" "$KO_OUT" "$ROOT/port419/ksu/build/device-exports.txt" || exit 1
