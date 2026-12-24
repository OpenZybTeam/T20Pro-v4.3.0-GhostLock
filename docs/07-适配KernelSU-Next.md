# 07 · 适配 KernelSU Next（v3.4.2）到 ZPD1201 / 4.19.191

> 状态：**已编译通过、150 个未定义符号全部能在本机导出表解析**；尚未真机验证。

## 产物

| 文件 | 说明 | sha256 |
|---|---|---|
| `port419/build/bin/preload.so` | 主程序（内嵌 Next LKM + Next ksud） | `a1fe32c208c6399dd67b844258fdbf88f1080bf6143f395d047111f2acf6aebd` |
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
