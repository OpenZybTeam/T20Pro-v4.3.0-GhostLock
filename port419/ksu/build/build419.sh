#!/usr/bin/env bash
# Build a 4.19.157 kernelsu.ko for thyme from SukiSU-Nova source, without kbuild.
#
#   ./build.sh [path-to-SukiSU-Nova-repo]
#
# Inputs (env overridable):
#   SUKISU_SRC  SukiSU-Nova checkout (tag v3.0.0)          default .tmp/sukisu-src/repo
#   KH          device kheaders (from /sys/kernel/kheaders.tar.xz)  default .tmp/ko-inspect/kheaders
#   TREE        kernel tree partial checkout               default .tmp/sukisu-src/kernel-tree
#               (security/selinux headers + generated flask.h/av_permissions.h)
#   NDK         Android NDK (aarch64 clang + ld.lld)
#
# Why no kbuild: there is no Linux host here and kheaders alone cannot run
# kbuild.  The device kheaders carry the exact generated headers (autoconf.h,
# utsrelease.h, asm-offsets.h, the whole include/ tree of the device build), so
# compiling the sources directly with the NDK clang and linking with ld.lld -r
# reproduces what kbuild+modpost would do.  mod_glue.c supplies the pieces
# modpost normally generates (this_module, vermagic/name modinfo, empty
# __versions, PLT sections).
#
# 4.19 adaptation lives in this directory, not in the SukiSU checkout:
#   compat/compat419.h   force-included into every TU: 5.x-only macros,
#                        SELinux internal headers, selinux_state indirection
#   compat/shims419.c    defines the kernel symbols 4.19 does not export and
#                        forwards them to kallsyms-resolved addresses
#   compat/include/      missing headers (minmax.h, pgtable.h, uapi mount.h)
#   overrides/           files replaced wholesale (4.19 fsnotify API, no
#                        seccomp action cache)
#   patches/             minimal edits to upstream files
#
# The build works on a staged copy so the SukiSU checkout stays pristine.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
SUKISU_SRC=${1:-${SUKISU_SRC:-$HERE/../vendor/sukisu}}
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

# ---- stage: copy, normalise line endings (upstream checkout is CRLF), patch
cp -r "$SUKISU_SRC/kernel" "$TREE_OUT" || exit 1
find "$TREE_OUT" -type f \( -name '*.c' -o -name '*.h' \) -exec sed -i 's/\r$//' {} +
for p in "$HERE"/patches/*.patch; do
	echo "applying $(basename "$p")"
	patch -p1 -d "$TREE_OUT" --batch --forward < "$p" || exit 1
done
cp -r "$HERE/overrides/." "$TREE_OUT/" || exit 1
TREE_OUT_W=$(W "$TREE_OUT")

# Same source set as kernel/Kbuild at v3.0.0, arm64 branch, CONFIG_KPM off,
# manager on, preinit off (no usr/include in kheaders; late-load never runs it).
SRCS=(
	core/init.c
	feature/kernel_umount.c feature/module_blacklist.c feature/mount_hide.c
	feature/sulog.c feature/sucompat.c
	hook/lsm_hook.c hook/setuid_hook.c hook/syscall_event_bridge.c
	hook/syscall_hook_manager.c hook/tp_marker.c
	hook/arm64/patch_memory.c hook/arm64/syscall_hook.c
	infra/file_wrapper.c infra/event_queue.c infra/seccomp_cache.c
	infra/su_mount_ns.c infra/symbol_resolver.c infra/btf_parser.c
	manager/apk_sign.c manager/pkg_observer.c manager/throne_tracker.c
	extension/dynamic_manager.c extension/dynamic_sig_fallback.c
	policy/allowlist.c policy/app_profile.c policy/feature.c
	extension/extension.c extension/cpu_spoof.c extension/umount_paths.c
	extension/susfs_extension.c extension/version_spoof.c extension/kpm.c
	runtime/boot_event.c runtime/ksud_integration.c
	selinux/inode.c selinux/selinux.c selinux/rules.c selinux/sepolicy.c
	sulog/event.c sulog/fd.c
	supercall/dispatch.c supercall/perm.c supercall/supercall.c
	feature/adb_root.c feature/selinux_hide.c feature/shell_su_adb_only.c
	feature/uts_spoof.c feature/avc_spoof.c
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
	-DKSU_VERSION=30000
	-DKSU_VERSION_FULL='"v3.0.0-mt8183"'
	-DKSU_PACKAGE_NAME='"com.sukisu.nova"'
	-DEXPECTED_SIZE=0x35c
	-DEXPECTED_HASH='"947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef"'
	-DKSU_IS_PR_BUILD=0
	-DKSU_NO_PREINIT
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
"$OBJCOPY" --strip-debug "$OUT/kernelsu.debug.ko" "$HERE/kernelsu-thyme.ko" || exit 1

echo "built $HERE/kernelsu-thyme.ko ($(stat -c %s "$HERE/kernelsu-thyme.ko") bytes)"
readelf -SW "$HERE/kernelsu-thyme.ko" | grep -E "this_module|modinfo|versions|\.plt|\.text|symtab" || true

# A symbol the device does not export is an insmod failure, and finding that
# out on the phone costs a reboot - so fail the build here instead.
bash "$HERE/check-exports.sh" "$HERE/kernelsu-thyme.ko" "$ROOT/port419/ksu/build/device-exports.txt" || exit 1
