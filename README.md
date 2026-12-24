# GhostLock (CVE-2026-43499) — ZPD1201 / MT8183 / 4.19.191 临时 root + KernelSU Next (AIbangOS V4.3.0)

> 设备：**AIbangOS V4.3.0（Android 12）、Bootloader 锁定、内核 4.19.191、MT8183（作业帮 ZPD1201）**。
> 从 `adb shell`（uid 2000）用 GhostLock（CVE-2026-43499）拿到 uid 0，并加载
> **KernelSU Next v3.4.2 内核模块（late-load / 越狱模式）**。
>
> **不刷机、不解 BL、不改分区；只改内核内存，重启即恢复。**

---

## 1. 快速开始

```sh
# 1) KernelSU Next 管理器
adb install -r port419/ksu/official-ksu-next-v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk

# 2) 单文件 preload.so（内嵌 ksu-next-thyme.ko 与官方 ksud v3.4.2）
adb push port419/build/bin/preload.so /data/local/tmp/preload.so
adb shell chmod 0644 /data/local/tmp/preload.so
adb shell 'LD_PRELOAD=/data/local/tmp/preload.so /system/bin/true 2>&1 | tee /sdcard/run.log'
```

成功后才在**同一次开机**里验证：

```sh
adb shell su -c id
# uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
```

日志里应出现 `ksu-load: KernelSU Next module loaded (late-load)`；
管理器包名 `com.rifsxd.ksunext`，内核上报 UAPI 5。

> 一次开机只跑一次 exploit。重启后临时 root、内核模块、ksud 全部消失。
> 若日志出现 `slide route timeout` / `... not blocked in sendmsg` / `direct ... 失败`：
> **Ctrl-C 并重启，不要在同一次开机重跑**（残留的毒 mm/pi_blocked_on 会让后续尝试异常）。

---

## 2. 产物（SukiSU 已整体删除，不再保留）

| 文件 | 说明 | 大小 | sha256 |
|---|---|---|---|
| [`port419/build/bin/preload.so`](port419/build/bin/preload.so) | 主产物（exploit + 内嵌 LKM + ksud） | 7,479,760 B | `a1fe32c208c6399dd67b844258fdbf88f1080bf6143f395d047111f2acf6aebd` |
| [`port419/ksu/build/ksu-next-thyme.ko`](port419/ksu/build/ksu-next-thyme.ko) | KernelSU Next v3.4.2 LKM（4.19.191） | 344,592 B | `371a43003a1a6fe5cc9a38f6cdf3f4913bb929578cfe435b476189bd1c9d1501` |
| [`port419/ksu/official-ksu-next-v3.4.2/ksud-aarch64-linux-android`](port419/ksu/official-ksu-next-v3.4.2/ksud-aarch64-linux-android) | 官方 ksud v3.4.2（已内嵌） | 7,059,592 B | `2771a2ae989b522b5d70f3288ad5a2f379488962d09c1fe11e13a745eba89362` |
| [`port419/ksu/official-ksu-next-v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk`](port419/ksu/official-ksu-next-v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk) | 官方管理器 v3.4.2 | 16,682,167 B | `774a5511f7034a4930e881114e202319cbdc34c5aaaa5c7c6b6d2902364e4c58` |

管理器 APK 签名证书（v2）：DER `0x3e6`，sha256
`79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7`，与
`kernel/Kbuild` 的 `KSU_NEXT_MANAGER_SIZE/HASH` 一致；包名 `com.rifsxd.ksunext`。
内核模块身份：`KSU_MANAGER_PACKAGE=com.rifsxd.ksunext`、`KSU_VERSION=33355`、
`KSU_VERSION_TAG=v3.4.2`、UAPI 5。

---

## 3. 目录结构

```
.
├── README.md
├── docs/                        文档（01/02/03/05/06/07 + static-analysis）
├── port419/
│   ├── Makefile                 编译 preload.so（默认内嵌 KernelSU Next 物料）
│   ├── src/                     利用链：slide / util / fops / pipe / main / ksu_load
│   ├── build/bin/preload.so     产物
│   └── ksu/
│       ├── build/build_next.sh  编译 KernelSU Next LKM
│       ├── build/compat/        4.19 兼容层（compat419.h、shims419.c、include/）
│       ├── build/mod_glue.c     module modinfo / vermagic / __versions
│       ├── build/ksu-next-thyme.ko
│       ├── vendor/kernelsu-next/ KernelSU Next v3.4.2 源码（已含 4.19 适配）
│       └── official-ksu-next-v3.4.2/ 官方 ksud + 管理器 APK
├── analysis/                    内核/固件分析输入（Image、boot.img、kallsyms、offsets、sepolicy、poc）
├── mtksrc/alps419/              4.19.191 内核源码（编译头文件来源；未入库）
├── ndk-cache/android-ndk-r29/   NDK 工具链（未入库）
└── references/                  参考仓库
```

已删除：`port419/ksu/vendor/sukisu`（SukiSU-Nova 源码）、SukiSU 的 APK/ksud/LKM、
`build419.sh`、SukiSU 补丁集与 overrides、混合官方管理器实验产物。
`mtksrc/`、`ndk-cache/` 在 `.gitignore` 中不入库。文档里的 `scripts/...` 指
`mtksrc/alps419/scripts/...`（内核源码树内）。

---

## 4. 原理与静态分析（防卡死依据）

```
adb shell (uid 2000)
 └─ LD_PRELOAD=preload.so /system/bin/true
    ├─ slide：reclaim page → 假 vma → /proc/self/maps inode → KASLR slide
    ├─ direct：写 selinux policydb.permissive_map（16×ebitmap 全 1）
    │          → 写 own task->real_cred/cred = init_cred
    │          → setresgid/setresuid 归一化
    └─ ksu_late_load：init_module(内嵌 KernelSU Next LKM)
                       → 安装 /data/adb/ksud，建 /data/adb/ksu/bin 链接
```

### 写原语与栈几何（Image 反汇编核对）

- `rt_mutex_waiter`（4.19 MTK）：`tree_entry@0x00`、`pi_tree_entry@0x18`、
  `task@0x30`、`lock@0x38`、`prio@0x40`、`deadline@0x48`；`struct rt_mutex`：
  `wait_lock@0`、`waiters.rb_node@8`、`waiters.rb_leftmost@0x10`、`owner@0x18`。
- **栈偏移完全一致**：`pt_regs = 0x140`，`el0_svc_handler = 0x20`，
  `el0_svc_common = 0x40`；
  - futex：`__arm64_sys_futex` 0x70 + `do_futex` 0x1e0，`rt_waiter = sp+0xb8`
    → `stack_top-0x338`；
  - sendmsg：`__arm64_sys_sendmsg` 0x20 + `__sys_sendmsg` 0xa0 + `___sys_sendmsg`
    0x190，`&address = sp+0xb8` → `stack_top-0x338`。
  两侧帧总量都是 0x250，`msg_name` 拷贝正好覆盖被释放的 `rt_waiter` 槽位。
- fake waiter：`tree.__rb_parent_color=value`、`rb_left=target`、`rb_right=0`，
  `lock=fake_lock`、`owner=0`；`rt_mutex_dequeue()` 的 rb_erase 在 `!child`
  分支写 `*(target)=value`（`__rb_change_child` 另在 `value+8` 留一次副写）。
- fake lock 的 `wait_lock` 为 0（payload `LOCK_OFF` 清零），chain walk
  `[9] owner==0` 后 `wake_up_process(waiter->task)` 读 fake task `state@0x20=0`
  立即返回，链在正常路径结束，不会进入二次 requeue。

### 防卡死加固

历史卡死根因：消费者线程在 waiter 线程**尚未真正阻塞在 sendmsg**（或栈上 fake
waiter 尚未落位）时就调用 `sched_setattr()`，PI chain walk 读到非法的
`waiter->lock`，在 `rt_mutex_adjust_prio_chain` 的 `raw_spin_trylock(wait_lock)`
重试环里永久自旋（硬 IRQ 关、该 CPU 卡死，整机无响应）。

现在消费者侧统一使用 `wait_thread_sendmsg_blocked()`（fops.c）：同时要求
`/proc/self/task/<tid>/stat` 为 `S/D` 且 `/proc/self/task/<tid>/syscall` 的
当前系统调用号是 `SYS_sendmsg`（211），连续两次通过才允许 `sched_setattr`；
条件不满足时该 attempt 直接失败（route_done 置位、不触发链走），不会卡死。
`fops.c` 的 direct route 也把 `punch_consume_go` 的置位挪到 `pr_info` 之后、
`carrier_sendmsg_block` 之前（先打印再武装消费者）。

---

## 5. 文档

| 文档 | 内容 |
|---|---|
| [01-目标与背景](docs/01-目标与背景.md) | 设备/固件/内核 config、CVE 背景 |
| [02-利用链与偏移](docs/02-利用链与偏移.md) | 原语、整体链、SELinux permissive_map、关键地址表 |
| [03-编译与上机](docs/03-编译与上机.md) | 编译、设备部署、日志解读、排错 |
| [05-zyb系列临时root适配教程](docs/05-zyb系列临时root适配教程.md) | zyb 系列适配教程（含 .frp 打包） |
| [06-开发记录](docs/06-开发记录.md) | 历史全量排错记录 |
| [07-适配KernelSU-Next](docs/07-适配KernelSU-Next.md) | KernelSU Next v3.4.2 的 4.19 适配细节与产物 |
| [static-analysis-419](docs/static-analysis-419.md) | 早期 4.19 静态分析笔记 |

注：05/06 中出现的 SukiSU 字样是历史记录，当前工程已不再包含 SukiSU 源码或二进制。

---

## 6. 重新构建

```sh
# LKM
cd port419/ksu/build
bash build_next.sh
# preload.so（内嵌上面的 ko 与 Next ksud）
cd /workspace/T20Pro-430-GhostLock
make -C port419 preload NDK_ROOT=$PWD/ndk-cache/android-ndk-r29
```

依赖：`ndk-cache/android-ndk-r29`、`mtksrc/alps419`（4.19.191 源码/头文件，含生成的
`security/selinux/{flask.h,av_permissions.h}`）。

## 7. 限制与风险

- 仅限自有设备 / 已获授权的安全研究；内核漏洞利用有 panic、重启、数据损坏可能。
- 临时 root：重启即失效；同一次开机只跑一次 exploit。
- KernelSU Next 的 LKM 路线在 4.19 上是自行移植（Next 官方文档写 4.19–5.4 需
  built-in 驱动），**尚未真机验证**；`selinux_hide` 在 4.19 上关闭，SUSFS/preinit/KPM
  未编译。
- 所有地址/偏移绑定本机固件（ZPD1201 / AIbangOS V4.3.0 / 4.19.191）。换固件必须
  按 docs/05 重新标定。

## 8. 参考与致谢

- 漏洞与原始利用：NebuSec / CyberMeowfia（IonStack / CVE-2026-43499）
- KernelSU Next：https://github.com/KernelSU-Next/KernelSU-Next
- 4.19 移植参考：`references/CVE-2026-43499-popsicle/`
- zyb App/.frp 包壳：`references/zybaibangos-ghostlock/`
