#!/usr/bin/env python3
"""Decode target kernel kallsyms via brute-force validated token table.

Anchors: addresses[] u64 @0x1490500 (65080), num_syms @0x150f700, names @~0x150f800,
token_index @0x15df800. Find token_table start by requiring that decoding the
first N name records yields valid kallsyms symbols (type letter + identifier).
"""
import struct, sys, json

d = open("Image", "rb").read()
NUM_SYMS = 65080
ADDR_OFF = 0x1490500
NAMES_OFF = 0x150f800
IDX_OFF = 0x15df800

def u32(o): return struct.unpack_from("<I", d, o)[0]

# candidate token table starts: search a window before token_index
def decode_tokens(tt):
    toks, p = [], tt
    for _ in range(256):
        s = p
        while d[p] != 0:
            p += 1
            if p - s > 64: return None
        if p - s == 0: return None
        try:
            toks.append(d[s:p].decode("ascii"))
        except Exception:
            return None
        p += 1
    return toks, p

TYPE_CHARS = set(b"TtDdBbAaWwVvRrIiNnMmSsFfUuGgKkPpOo" + b"0123456789")
IDCHARS = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.")

def validate_with(toks, nrec=24):
    q = NAMES_OFF
    names = []
    for _ in range(nrec):
        ln = d[q]
        if ln == 0 or ln > 80: return None
        q += 1
        s = "".join(toks[d[q + k]] for k in range(ln))
        q += ln
        if not s or (s[0] not in "TtDdBbAaWwVvRrIiNnMmSsFfUuGgKkPpOo"):
            return None
        if any(c not in IDCHARS for c in s[1:]):
            return None
        names.append(s)
    return names

best = None
window = range(0x15df000, 0x15df800)
for tt in window:
    r = decode_tokens(tt)
    if not r:
        continue
    toks, tend = r
    if tend > IDX_OFF:  # table must end before token_index
        continue
    names = validate_with(toks)
    if names:
        best = (tt, toks, tend)
        print(f"token_table validated @ {hex(tt)} (ends {hex(tend)})")
        print("first symbols:", names[:12])
        break
if not best:
    sys.exit("no token table validated")

tt, toks, tend = best

# decode ALL name records
q = NAMES_OFF
names = []
for _ in range(NUM_SYMS):
    ln = d[q]; q += 1
    try:
        s = "".join(toks[d[q + k]] for k in range(ln))
    except Exception as e:
        print(f"decode error at record {len(names)} off {hex(q)}: {e}")
        break
    q += ln
    names.append(s)
print(f"decoded {len(names)} names, consumed to {hex(q)}")

# markers: u32 array should sit between names_end and token_table start
addrs = [struct.unpack_from("<Q", d, ADDR_OFF + 8*k)[0] for k in range(min(10, NUM_SYMS))]
syms = []
for k in range(min(len(names), NUM_SYMS)):
    syms.append((addrs[0] + (struct.unpack_from("<Q", d, ADDR_OFF + 8*k)[0] - addrs[0]), names[k]))

full = []
base = addrs[0]
for k in range(min(len(names), NUM_SYMS)):
    a = struct.unpack_from("<Q", d, ADDR_OFF + 8*k)[0]
    full.append((a, names[k]))

json.dump([[a, n] for a, n in full], open("kallsyms419_full.json", "w"))
print(f"saved kallsyms419_full.json; first: {full[0]}, last: {full[-1]}")
# quick sanity: print a few well-known function names
for target in ["_text", "stext", "__start_rodata", "commit_creds", "prepare_kernel_cred",
               "do_futex", "futex_wait_requeue_pi", "rt_mutex_adjust_prio", "run_timer_softirq"]:
    hits = [(hex(a), n) for a, n in full if n[1:] == target]
    print(target, "->", hits[:2])
