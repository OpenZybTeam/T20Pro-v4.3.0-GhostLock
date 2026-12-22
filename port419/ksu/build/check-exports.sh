#!/usr/bin/env bash
# Every UND symbol of the module must be EXPORT_SYMBOL'ed by the device kernel,
# otherwise insmod fails with "Unknown symbol" - and testing that costs a reboot
# (one escalation per boot, docs/01 §7.5).  Check it offline instead.
#
#   ./check-exports.sh <ko> [kallsyms.txt]
#
# The symbol list comes from a /proc/kallsyms dump of the device.  With
# CONFIG_KALLSYMS_ALL=y the dump carries every __ksymtab_<name> entry symbol,
# which is exactly the set the loader's find_symbol() searches - a name that
# appears there is resolvable regardless of whether the export is GPL-only
# (this module is license=GPL).
set -uo pipefail

KO=${1:?usage: check-exports.sh <ko> [kallsyms.txt]}
HERE=$(cd "$(dirname "$0")" && pwd)
KALLSYMS=${2:-$HERE/../../refs/kernel/kallsyms.txt}

[ -f "$KO" ] || { echo "no such ko: $KO" >&2; exit 1; }
[ -f "$KALLSYMS" ] || { echo "no such kallsyms dump: $KALLSYMS" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

readelf -sW "$KO" | awk '$7 == "UND" && $8 != "" { print $8 }' | sort -u > "$tmp/und"
awk '$3 ~ /^__ksymtab_/ { n = $3; sub(/^__ksymtab_/, "", n); print n }' "$KALLSYMS" | sort -u > "$tmp/exp"

echo "undefined symbols: $(wc -l < "$tmp/und")   device exports: $(wc -l < "$tmp/exp")"

# Empty result means every import resolves.  Anything listed here will fail
# insmod: add a shim/pointer in compat/shims419.c (see the file header).
missing=$(comm -23 "$tmp/und" "$tmp/exp")
if [ -n "$missing" ]; then
	echo "!! not exported by the device kernel:" >&2
	echo "$missing" | sed 's/^/   /' >&2
	exit 1
fi
echo "ok: all imports resolve against the device export table"
