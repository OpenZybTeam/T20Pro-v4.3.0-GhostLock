# Static verification against Image / kernel source (2026-12-20)

All addresses are image addresses (base `KIMAGE_TEXT_BASE=0xffffff8008080000`);
runtime addresses = base + KASLR slide.  Evidence sources: `Image` disassembly
(`llvm-objdump`), `kallsyms419_full.json`, DWARF probes (`mtksrc/probe2_offsets.json`,
`probe_skb.o`), `mtksrc/alps419` kernel sources, `kernel_config.txt`.

## 1. KASLR geometry (verified)
- `CONFIG_ARM64_VA_BITS=39` (kernel_config.txt).
- `arch/arm64/kernel/kaslr.c:kaslr_early_init()`:
  `mask = ((1UL << (VA_BITS-2)) - 1) & ~(SZ_2M-1); offset = BIT(VA_BITS-3) + (seed & mask);`
  → slide ∈ [0x1000000000, 0x3000000000), 2 MB aligned (BIT(36)=0x1000000000,
  max seed part 0x1FFFE00000).
- Both slide_read_stext() and slide_leak_kernel_base() enforce this range+alignment.

## 2. Slide leak channel = /proc/self/maps "inode" column (numeric, NUL-free)
- `mm_struct` DWARF offsets (probe2): `mmap 0x0, mm_rb 0x8, get_unmapped_area 0x20,
  binfmt 0x2f0, owner 0x330, user_ns 0x338, exe_file 0x340`.
- `struct inode` DWARF: `i_sb 0x28, i_ino 0x40`.
- fake file's `f_inode` = `mm + 0x20 - 0x40`  ⇒  `inode->i_ino` reads
  `mm->get_unmapped_area` (kernel text pointer); `inode->i_sb` reads `mm->mm_rb`
  (a valid vma rb-node pointer; `s_dev` read is harmless).
- `arch_pick_mmap_layout()` (arch/arm64/mm/mmap.c:101-106) sets
  `mm->get_unmapped_area = arch_get_unmapped_area` (0xffffff800823b928) or
  `arch_get_unmapped_area_topdown` (0xffffff800823bb10).  Both offsets are tried.
- `/proc/self/maps` header (`show_vma_header_prefix`, fs/proc/task_mmu.c:330):
  start-end perms pgoff dev ino(padded) — `ino` is printed with
  `seq_put_decimal_ull` (decimal, no NUL/d_path problem).  Parser:
  `sscanf("%llx-%llx %7s %llx %15s %llu")`.
- Old d_name-based leak removed: `prepend_name()` (fs/d_path.c) stops at the
  first 0x00 in the 8-byte name and leaves reserved bytes uninitialized;
  `mangle_path()` then stops at the first NUL.  A pointer containing 0x00
  (e.g. this boot's `ffffff9e00c733c8`) got corrupted (seen).

## 3. GhostLock write primitive / rtmutex chain walk (Image disassembly)
- `rt_mutex_adjust_prio_chain` @ `0xffffff800811fd20` (off 0x9fd20):
  - +0x6c `ldr x25,[x19,#0x850]` = `task->pi_blocked_on` (waiter)
  - +0x84 `ldr x8,[x25,#0x38]` = `waiter->lock` (compare with next_lock)
  - +0x90 `waiter->prio` at +0x40 compare with `task->prio` (task+0x78)
  - +0x104 `raw_spin_trylock(lock)` (call 0x9fe24); on failure:
    `raw_spin_unlock_irq(task->pi_lock); yield; retry` (0x9fe30..0x9fe3c)
    → persistent failure = infinite retry (confirmed as the stall: return
    address 0x9fe38 = +0x118 in the RCU stall trace).
  - ok path: [7] `rt_mutex_dequeue` (rb_erase_cached(waiter->tree, lock->waiters@lock+8))
    → writes; `rt_mutex_enqueue`; [9] `owner = *(lock+0x18)`; owner==0 →
    +0xa017c: top waiter = `*(lock+0x10)` (rb_leftmost); check
    `top->lock == lock`; `prerequeue_top_waiter != top` → `wake_up_process(top->task)`
    → `raw_spin_unlock_irq(lock->wait_lock)`; return 0.
- Fabricated waiter (sendmsg stack copy, `___sys_sendmsg` sockaddr_storage at
  stack_top-0x338): tree_pc=value @0x0, right @8, left @0x10, task @0x30,
  lock @0x38, prio @0x40, deadline @0x48 (all verified against the disasm).
- Fake `rt_mutex` (in payload page, off LOCK_OFF): wait_lock=0 @0, waiters
  rb_root @8, rb_leftmost @0x10, owner=0 @0x18 — required by chain walk above.
- `wake_up_process(fake_task)`: fake_task->state (payload, zero) so
  try_to_wake_up exits at `if (!(p->state & state))` (kernel/sched/core.c:2742).
- Fake task fields used are in payload (usage/prio/pi_lock/pi_waiters...).

## 4. Payload page / skb geometry (verified from source + probe_skb.o)
- `sizeof(struct skb_shared_info)=0x140`, `MAX_SKB_FRAGS=17`,
  `SKB_MAX_HEAD(0)=0xec0` (probe compiled with kernel headers).
- `net/unix/af_unix.c:unix_stream_sendmsg`: `UNIX_SKB_FRAGS_SZ = PAGE_SIZE <<
  get_order(32768) = 0x8000`; for len 0x8e80: data_len = PAGE_ALIGN(0x8e80-0xec0)
  = 0x8000; header_len = 0xe80; `sock_alloc_send_pskb(..., max_page_order=
  get_order(0x8000)=3)` → `alloc_skb_with_frags` allocates an **order-3** page
  (offset 0) and `skb_fill_page_desc(..., offset 0)`.  ⇒ stream byte X (≥0xe80)
  is at frag page offset X-0xe80; i.e. payload address = page_base - 0xe80 + off
  (`SKB_DATA_DELTA=-0xe80`), matching code.
- If the order-3 alloc fails, `alloc_skb_with_frags` falls back to eight order-0
  pages → our page-content assumption breaks.  SLUB page return also needs the
  whole mm slab to be freed (`prepare_ctx` close triggers put_cpu_partial drain).

## 5. Direct stage (post-KASLR)
- Own task lookup via `init_task.tasks.prev` (+0x4b8):
  - side effect of read at q writes B at q+8 = init_task+0x4c0
    (`pushable_tasks.prio`; init_task is idle → unused);
  - helper thread H (tgid == getpid()) created first; the read's fork child is
    inserted after H and removed normally on exit → tail back to H;
  - `cand = prev - TASK_TASKS_OFF(0x4b0)`; pid/tgid read at +0x5b0 (8B: low32
    pid, high32 tgid) → side effect at +0x5b8 = `stack_canary` (unused on
    arm64: see here: `task->stack_canary` only set at boot, `__stack_chk_guard`
    is the global canary) → harmless;
  - if cand is thread (pid!=tgid): read `group_leader` @+0x5f0 → 0x5f8
    (`ptraced.next`) clobbered → repaired with a shape-0 write
    target=value=cand+0x5f8 (writes ptraced.next=self and — via
    __rb_change_child on value+8 — ptraced.prev=self).
  - verify leader pid/tgid; then cred writes.
- Offsets verified from DWARF probes: task `pid 0x5b0, tgid 0x5b4, stack_canary
  0x5b8, real_cred 0x758, cred 0x760, comm 0x768, tasks 0x4b0, group_leader
  0x5f0, ptraced 0x5f8, pi_lock 0x82c, pi_blocked_on 0x850`.
- cred: `usage@0, uid@4, gid@8, suid@0xc, euid@0x14 ...` (DWARF cred 0xa8).
  shape-0 write to task->cred/real_cred with value=init_cred: `*(slot)=init_cred`
  plus secondary `*(init_cred+8)=slot` → clobbers init_cred gid/suid only;
  then setresgid(0)/setresuid(0) commits fresh creds (uid/euid stay 0 so caps ok).
- KASLR image validation prevents any bad slide from reaching direct stage.

## 6. Residual nondeterminism (not statically removable)
- The payload page is a freed mm_struct slab page reclaimed by an order-3 skb
  frag; success depends on SLUB partial-list drain / buddy ordering.  A chain
  walk whose `lock->wait_lock` is nonzero (page not ours) spins in the kernel
  trylock-retry loop.  Mitigations in this build:
  - reclaim spray raised 8 → 64 skb pages (`SKB_RECLAIM_SENDS`);
  - failed attempt wait shortened 30 s → 10 s, then worker keeps its threads
    alive (never exit_group → waiter stack stays mapped → no panic);
  - up to SLIDE_MAX_ATTEMPTS=20 attempts.

## 7. 本轮（build 5a0b5258）改动摘要
- `SKB_RECLAIM_SENDS 8 → 64`：reclaim 阶段多发 order-3 skb 页，覆盖被
  SLUB partial 列表 drain 出去的目标 slab 页；发送循环改为容忍 EAGAIN
  （SO_SNDBUF 可能被 net.core.wmem_max 钳制），只要发出 ≥1 页即继续，并打印
  `reclaim skb pages sent=N ok=1`。
- slide 失败 attempt 的 route 等待 30s → 10s，失败后 worker 永久 pause（保留
  waiter 线程栈，避免 exit_group 造成 freed-stack fault）。
- `kill_and_reap_group()` 改为 WNOHANG + 2s 上限：direct 子进程若卡在内核
  链走 trylock 循环（SIGKILL 无法中断），父进程不会再永久 waitpid。
- 静态核对补充：`CONFIG_ARM64_VA_BITS=39`、`CONFIG_PGTABLE_LEVELS=3`。
