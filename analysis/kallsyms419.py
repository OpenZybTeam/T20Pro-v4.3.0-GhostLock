#!/usr/bin/env python3
"""kallsyms parser for Linux 4.19 arm64 kernel Image (base-relative)."""
import struct, sys, json

data = open(sys.argv[1] if len(sys.argv) > 1 else "Image", "rb").read()
END = len(data)

def u16(o): return struct.unpack_from("<H", data, o)[0]
def u32(o): return struct.unpack_from("<I", data, o)[0]
def u64(o): return struct.unpack_from("<Q", data, o)[0]

# ---- token_index: u16[0]==0, strictly increasing 256 entries ----
idx_hits = []
for off in range(0, END - 512, 2):
    if u16(off) != 0:
        continue
    ok = True
    prev = 0
    for k in range(1, 256):
        v = u16(off + 2*k)
        if v <= prev:
            ok = False
            break
        prev = v
    if ok:
        idx_hits.append(off)
print(f"token_index candidates: {len(idx_hits)}", file=sys.stderr)

def build_tokens(idx_off):
    seq = [u16(idx_off + 2*k) for k in range(256)]
    base = idx_off - seq[-1]
    # seq[-1] is the start offset of the LAST token; table size = that + len(last)+1
    for delta in range(0, 16):
        tt_start = base - delta
        if tt_start < 0:
            return None
        toks, p = [], tt_start
        ok = True
        for _ in range(256):
            s = p
            while p < END and data[p] != 0:
                p += 1
            if p >= END or p - s > 64:
                ok = False
                break
            toks.append(data[s:p].decode("ascii", "replace"))
            p += 1
        if not ok or p > idx_off or p < idx_off - 8 or any(not t for t in toks):
            continue
        return toks, tt_start
    return None

sol = None
for off in idx_hits:
    r = build_tokens(off)
    if r:
        sol = (off, r[0], r[1])
        break
if not sol:
    sys.exit("no token table")
idx_off, toks, tt_start = sol
print(f"token_index @ {idx_off:#x} token_table @ {tt_start:#x}", file=sys.stderr)

# ---- markers: u32[] monotone, [0]=0, ends near token_table ----
def find_markers():
    for pad in range(0, 24):
        e = tt_start - pad
        if e <= 0:
            return None
        # last value must be <= e (names size sanity) and > 0
        last = u32(e - 4)
        if not (0 < last <= 0x800000):
            continue
        # walk back while monotone (strictly increasing forward, deltas <= 4096)
        p = e - 4
        mstart = p
        first = last
        while p >= 4:
            v = u32(p)
            if v == 0 and p > 4:
                mstart = p
                break
            if v > first:
                break
            prev = u32(p - 4)
            if prev >= v or v - prev > 4096:
                if prev == 0:
                    mstart = p - 4
                    break
                break
            first = prev
            p -= 4
        else:
            return None
        n_m = (e - mstart) // 4
        if n_m < 16:
            continue
        if u32(mstart) != 0:
            continue
        return mstart, e, n_m
    return None

# simpler robust: scan back from tt_start for array start where [0]=0 and monotone
def find_markers2():
    for e in (tt_start & ~3, tt_start):
        if u32(e - 4) == 0:
            continue
        p = e - 4
        vals = [u32(p)]
        while True:
            p -= 4
            if p < 0:
                return None
            v = u32(p)
            if v >= vals[-1] or vals[-1] - v > 4096:
                break
            vals.append(v)
        # p is 4 below the first entry? first entry at p+4 must be 0
        if u32(p) == 0:
            vals.append(0)
            p -= 0
            mstart = p
        else:
            mstart = p + 4
        n_m = (e - mstart) // 4
        if n_m < 16 or vals[-1] != 0:
            continue
        return mstart, e, n_m, list(reversed(vals))
    return None

mk = find_markers2()
if not mk:
    sys.exit("markers not found")
mstart, mend, n_m, mvals = mk
print(f"markers @ {mstart:#x}..{mend:#x} entries={n_m} last={mvals[-1]:#x}", file=sys.stderr)

names_size = mvals[-1]
syms_est = (n_m - 1) * 256

def decode_names(names_start, names_end, toks):
    names, p = [], names_start
    while p < names_end:
        ln = data[p]; p += 1
        if ln == 0 or p + ln > names_end:
            return None
        try:
            s = "".join(toks[data[p + k]] for k in range(ln))
        except IndexError:
            return None
        p += ln
        names.append(s)
    return names if p == names_end else None

found = None
for pad in range(0, 16):
    names_end = mstart - pad
    names_start = names_end - names_size
    if names_start < 0:
        continue
    names = decode_names(names_start, names_end, toks)
    if not names:
        continue
    ns = len(names)
    if abs(ns - syms_est) > 300:
        continue
    bad = sum(1 for s in names[:256] if not s or not s[0].isalpha() or not s[1].islower())
    if bad > 12:
        continue
    # num_syms u64 before names (8-aligned)
    for a in (8, 4, 0):
        cand = names_start - a
        if cand % 8:
            continue
        if u64(cand - 8) == ns:  # relative_base check impossible yet; try num first
            pass
    # layout: ... relative_base(8) num_syms(8) names ...
    for off_num in range(names_start - 16, names_start - 4):
        if u64(off_num) == ns:
            rel_base = u64(off_num - 8)
            if (rel_base >> 56) != 0xFF:
                continue
            # offsets: ns u32 entries ending at off_num-8
            off_end = off_num - 8
            off_start = off_end - ns * 4
            if off_start < 0:
                continue
            offs = [u32(off_start + 4*i) for i in range(ns)]
            if any(offs[i] > offs[i+1] for i in range(ns - 1)):
                continue
            found = (names_start, ns, rel_base, off_start, off_end, names, offs)
            break
    if found:
        break

if not found:
    sys.exit("names/symbols layout not resolved")
names_start, ns, rel_base, off_start, off_end, names, offs = found
syms = {}
for i in range(ns):
    addr = rel_base + offs[i]
    nm = names[i]
    syms.setdefault(nm[1:], []).append((addr, nm[0]))

print(f"symbols: {ns}, rel_base={rel_base:#x}", file=sys.stderr)
INTEREST = ["init_task", "commit_creds", "prepare_kernel_cred", "__per_cpu_offset",
            "__per_cpu_start", "__entry_task", "root_task_group", "init_cred",
            "selinux_enforcing", "selinux_state", "selinux_avc", "nf_log_register",
            "nf_log_syslog", "init_uts_ns", "linux_banner", "security_hook_heads",
            "init_nsproxy", "kimage_voffset", "init_pid_ns", "__kvm_nvhe_...",
            "mod_tree", "cpu_entry_area", "selinux_enabled"]
out = {"rel_base": rel_base, "num_syms": ns, "symbols": {}}
for nm in INTEREST:
    if nm in syms:
        out["symbols"][nm] = [hex(a) for a, t in syms[nm]]
        print(f"{nm:24s} {hex(syms[nm][0][0])}  type={syms[nm][0][1]}", file=sys.stderr)
    else:
        print(f"{nm:24s} MISSING", file=sys.stderr)
json.dump(out, open(sys.argv[2] if len(sys.argv) > 2 else "kallsyms419.json", "w"), indent=1)
print("saved", file=sys.stderr)
