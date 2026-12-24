# 07 · 适配 KernelSU Next（v3.4.2）到 ZPD1201 / 4.19.191

> 状态：**已编译通过、150 个未定义符号全部能在本机导出表解析**；尚未真机验证。

## 产物

| 文件 | 说明 | sha256 |
|---|---|---|
| `port419/build/bin/preload.so` | 主程序（内嵌 Next LKM + Next ksud） | `374caf6100619453bd4ff385acccb4026f9024271e7085674711e307598c4757` |
| `port419/ksu/build/ksu-next-thyme.ko` | KernelSU Next LKM（4.19 适配） | `371a43003a1a6fe5cc9a38f6cdf3f4913bb929578cfe435b476189bd1c9d1501` |
| `port419/ksu/official-ksu-next-v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk` | Next 管理器 v3.4.2 | `774a5511f7034a4930e881114e202319cbdc34c5aaaa5c7c6b6d2902364e4c58` |
| `port419/ksu/official-ksu-next-v3.4.2/ksud-aarch64-linux-android` | Next ksud v3.4.2（已内嵌） | `2771a2ae989b522b5d70f3288ad5a2f379488962d09c1fe11e13a745eba89362` |

身份参数：`KSU_MANAGER_PACKAGE=com.rifsxd.ksunext`、`EXPECTED_MANAGER_SIZE=0x3e6`、
`EXPECTED_MANAGER_HASH=79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7`、
`KSU_VERSION=33355`、`KSU_VERSION_TAG=v3.4.2`、UAPI=7（源码默认，未改）。

## 构建

```sh
cd port419/ksu/build
bash build_next.sh          # 输出 ksu-next-thyme.ko，并做 164/150 符号导出校验
cd ../../..
rm -f port419/build/embed/kernelsu.ko port419/build/embed/ksud
make -C port419 preload NDK_ROOT=$PWD/ndk-cache/android-ndk-r29 \
  OUTDIR=build/bin-next \
  KSU_KO_SRC=ksu/build/ksu-next-thyme.ko \
  KSUD_SRC=ksu/official-ksu-next-v3.4.2/ksud-aarch64-linux-android
```

`build_next.sh` 直接编译 `port419/ksu/vendor/kernelsu-next`（4.19 适配已打进该源码树）。

## 4.19 适配内容

- 复用 `compat/compat419.h`、`compat/shims419.c`、`mod_glue.c`、`overrides/`；
- 原有 17 个 4.19 补丁中，按 Next 源码上下文重放/修正：
  selinux_state 访问器、rules.c 的 4.19 live-policydb 分支、sepolicy.c 的 flex_array 版本/type_attr_map/filename_trans、
  file_wrapper 的 iopoll/remap/copy_file_range/anonymous inode、
  su_mount_ns（`mntns_operations` + `ksyscall(unshare)`）、tp_marker（tasklist_lock）、
  syscall_hook_manager（tracepoint_srcu + sys_enter）、patch_memory（init_mm + block mapping）、
  dispatch（tasklist_lock）、syscall_hook（dispatcher 安装校验）、install-fd（seccomp/reboot magic）、
  module-unload（4.19 保留 sysfs 节点）、symbol_resolver 的 `ksu_data_symbol` 数据符号兜底；
- `feature/selinux_hide.c` 使用 4.19 空实现覆盖（功能关闭）；
- `supercall.c` 的版本伪装：`uts_sem` 经 `ksu_kln` 解析，解析不到（`KALLSYMS_ALL=n`）时跳过加锁；
- `ksu_load.c`：去掉 `/proc/modules` 读取（此前卡死点），加载日志改为
  `ksu-load: KernelSU Next module loaded (late-load)`；
- `fops.c`：修复 direct route 的触发竞态——`punch_consume_go` 原先在
  `pr_info` 之前写入，消费者可能在 waiter 还睡在 stdio write() 时就触发
  `sched_setattr`，此时 `pi_blocked_on` 指向的栈上不是 fake waiter，chain walk
  会转圈把整机卡死。现改为先打印、再置 go、紧接着进 `sendmsg`（与 slide route 一致）；
- 新增 `wait_thread_sendmsg_blocked()`：消费者只有在
  `/proc/self/task/<tid>/stat` 为 S/D **且** `/proc/self/task/<tid>/syscall`
  显示当前系统调用号 == `SYS_sendmsg`(211)（连续两次）时才允许
  `sched_setattr`；否则本次 attempt 直接失败，不触发 chain walk（slide/direct 均用）。
  静态反汇编已确认 futex 的 `rt_waiter` 与 sendmsg 的 `sockaddr_storage` 都在
  `stack_top-0x338`（两侧帧总量同为 0x250，对象均在各自 sp+0xb8）。

## 设备安装（待验证）

```sh
adb install -r port419/ksu/official-ksu-next-v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk
adb push port419/build/bin-next/preload.so /data/local/tmp/preload.so
adb shell chmod 0644 /data/local/tmp/preload.so
adb shell 'LD_PRELOAD=/data/local/tmp/preload.so /system/bin/true 2>&1 | tee /sdcard/run.log'
adb shell su -c id
```

## 仍未确认 / 已知风险

- 未上机；Next 官方文档写 4.19–5.4“需要 built-in 驱动”，我们跑的是 LKM late-load 自行移植路径。
- 未编译 SUSFS、preinit、KPM、KOWSU 等额外组件；`selinux_hide` 在 4.19 上关闭。
- `lsm_hook` 依赖的 `security_hook_heads`（data）在 `KALLSYMS_ALL=n` 下解析不到时会失败返回，属可选 hook 降级。
- 若 `init_module` 报错，请抓 `dmesg | grep -i kernel` 定位未知参数/符号问题。

## 8. 用着用着重启（poisoned slide worker 被 lmkd 杀掉时的 exit_mmap panic）

真机现象：exploit 成功后管理器正常，过一段时间（约 20 分钟后内存压力）设备自己重启。
kmsg：`true`（slide worker 的 owner 线程）`do_group_exit -> do_exit -> mmput ->
exit_mmap -> unmap_vmas -> unmap_single_vma -> unmap_page_range+0xf4`，读
`ffffffc1...` Oops，`Last boot reason: kernel_panic`。

根因：slide 写原语把 `mm->mmap` 改成 payload 里的 fake vma，而 rb_erase 的副写把
`vma->vm_end`（vma+8）写成 TARGET（= &mm->mmap == mm）。于是该 worker 的
`mm->mmap = fake vma, vm_end = mm`（巨大），`vm_start` 原为 0x1000。worker 一直
pause，被 lmkd/system SIGKILL 时走 `exit_mmap`，`unmap_single_vma` 认为
`[0x1000, mm)` 有效 → `unmap_page_range` 走巨量范围 → 页表项异常 → Oops → panic → 重启。

修复（`util.c put_leak_structs`，只影响 PAGE_PAYLOAD_SLIDE 的 fake vma）：

- `vm_start` 改为 `round_up(mm, PMD_SIZE)`（≥ vm_end=mm）→ `unmap_single_vma`
  的 `if (start >= vma->vm_end) return;` 直接返回；同时 `free_pgd_range`
  （arm64 上 floor=ceiling=0）在 `if (addr > end - 1) return;` 返回；
- `anon_vma_chain`（vma+0x78）自环成空链表 → `unlink_anon_vmas` 不遍历；
- `vm_ref_count`（vma+0xc4，`CONFIG_SPECULATIVE_PAGE_FAULT=y`）= 2 →
  `put_vma` 的 `atomic_dec_and_test` 永远不到 0，不会对 payload 页里的 fake vma
  调 `vm_area_free`；
- 其余字段沿用：`vm_next=0`、`vm_ops=0`、`vm_file` 指向 f_count 巨大的假 file、
  `vm_flags=VM_PFNMAP|VM_DONTCOPY`（无 VM_ACCOUNT/VM_LOCKED）、`vm_mm=mm`。
  `free_pgtables` 的 `unlink_file_vma` 走假 `address_space`（全 0 的
  `i_mmap_rwsem`、空 `i_mmap` 树）后安全返回。

产物：`port419/build/bin/preload.so` 7,479,792 B，sha256
`374caf6100619453bd4ff385acccb4026f9024271e7085674711e307598c4757`
（LKM 仍是 `371a4300…`）。
