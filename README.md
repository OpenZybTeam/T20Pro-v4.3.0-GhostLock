# GhostLock (CVE-2026-43499) — ZPD1201 / MT8183 / 4.19.191 临时 root + KernelSU (AIbangOS V4.3.0)

> 一台 **AIbangOS V4.3.0（Android 12）、BL 锁着、内核 4.19.191、MT8183（作业帮 ZPD1201 学习机）** 的
> 设备上，从 `adb shell`（uid 2000）拿到 uid 0，并加载 **SukiSU-Nova KernelSU
> 内核模块（late-load / 越狱模式）** 的完整实现。
>
> **不刷机、不解锁 Bootloader、不改分区；全部只改内核内存，重启即恢复。**
>
> 状态（2026-12-22）：已在本机跑通 — `preload.so` 提权 + `init_module(kernelsu.ko)`
> 成功，管理器显示「越狱模式」，`adb shell su -c id` 得到
> `uid=0(root) ... context=u:r:ksu:s0`。

---

## 1. 快速开始（设备上只有两步）

```sh
# 1) 管理器（可选但建议，给 App 授权要用）
adb install port419/ksu/SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk

# 2) 单文件 preload.so（kernelsu.ko 与 ksud 已内嵌）
adb push port419/build/bin/preload.so /data/local/tmp/preload.so
adb shell chmod 0644 /data/local/tmp/preload.so
adb shell 'LD_PRELOAD=/data/local/tmp/preload.so /system/bin/true 2>&1 | tee /sdcard/run.log'
```

成功后在**同一次开机**里：

```sh
adb shell su -c id
# uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
```

其他 App：在 SukiSU Nova 管理器里点“超级用户”授权，App 内调用 `su` 即可。

> 注意：**一次开机只跑一次 exploit**（拿到 root 后失败也不再自动重试）。
> 重启后临时 root / 内核模块 / ksud 全部消失，SELinux 恢复 enforcing；需要时重新
> 执行上面的 `LD_PRELOAD` 命令即可（preload.so 仍在 /data/local/tmp）。
> 若 run.log 停在 `ksu-load: SukiSU-Nova module loaded (late-load)` 不再输出：
> 属于已知现象（读 `/proc/modules` 阶段卡住/系统异常），**模块已经加载成功**；
> 按 Ctrl-C 结束命令，别重跑，直接 `adb shell su -c id` 验证；adb 无响应则长按
> 电源重启（内存改动，重启即复原，不会变砖）。

---

## 2. 产物

| 文件 | 大小 | sha256 |
|---|---|---|
| [`port419/build/bin/preload.so`](port419/build/bin/preload.so) — 主产物，内嵌 ko+ksud | 9,184,608 B | `bc1a4e9c75ba5e981dc973f3bde868ce08226673f034d25127a4af609e0ce704` |
| [`port419/ksu/build/kernelsu-thyme.ko`](port419/ksu/build/kernelsu-thyme.ko) — SukiSU-Nova v3.0.0 LKM（已内嵌） | 405,144 B | `97155aa1645e9c65a92ea2982231bc4d8fa56b284939cd3a9845e9467fcbb7cd` |
| [`port419/ksu/ksud-aarch64-linux-android`](port419/ksu/ksud-aarch64-linux-android) — 官方 ksud（已内嵌） | 8,704,240 B | `61e81ce1d1508e2edbf9bcd2ec7bb5535bd4856f009509194f808631ae2e908f` |
| [`port419/ksu/SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk`](port419/ksu/SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk) — 管理器 | 12,016,450 B | `1202adb835a64d8b3df703da7884a2966f8728c131cffb29fb5f48d31d81ac85` |

管理器 APK 的 v2 签名证书已离线核对：证书 DER 大小 `0x35c`、sha256
`947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef`，与
`kernelsu.ko` 内置的 `EXPECTED_SIZE/EXPECTED_HASH` 完全一致。

**v1.0.1 修复（slide 阶段卡死级联）**：`slide` 的 route 等待从 10s 提到 30s；
失败子进程一律 `pause()` 不再 `_exit`（避免 `exit_mmap` 走 fake vma → `bad pgd`
panic）；`SLIDE_MAX_ATTEMPTS` 20→3。run.log 若出现 `slide route timeout`，请
Ctrl-C 并重启后再试，同一次开机不要重复跑。

---

## 3. 目录结构

```
.
├── README.md                    本文件
├── docs/                        文档（见第 5 节）
├── port419/                     主工程（利用链 + KernelSU LKM 构建）
│   ├── Makefile                 编译 preload.so
│   ├── src/                     利用链源码（slide/util/fops/pipe/main/ksu_load）
│   ├── build/bin/preload.so     产物
│   └── ksu/                     SukiSU-Nova LKM 构建与物料
│       ├── build/               build419.sh、4.19 适配层、kernelsu-thyme.ko
│       ├── vendor/sukisu/       SukiSU-Nova v3.0.0 kernel 源码
│       ├── ksud-aarch64-linux-android
│       └── SukiSU_Nova_*.apk
├── analysis/                    内核/固件分析输入（重建偏移用）
│   ├── Image, boot.img, kernel_config.txt
│   ├── kallsyms419_full.json, ksymtab_full.json
│   ├── offsets419.json, target419.h, sepolicy/, poc/
├── mtksrc/alps419/              4.19.191 内核源码（编译 LKM/探针的头文件来源；未入库）
├── ndk-cache/android-ndk-r29/   NDK 工具链（未入库）
└── references/                  参考仓库
    ├── zybaibangos-ghostlock/   zyb（作业帮）App + .frp 包壳（适配教程样例）
    └── CVE-2026-43499-popsicle/ 上游 popsicle 移植基础
```

> `mtksrc/`、`ndk-cache/` 是本地构建依赖，已写入 `.gitignore` **不在本仓库中**。
> 文档里出现的 `scripts/...` 路径一律指 `mtksrc/alps419/scripts/...`（内核源码树内），
> 不是仓库根目录下的 `scripts/`。

已清理：早先散落在根目录的固件/OTA 解包中间文件、重复的 Image.elf、与 4.19
无关的参考仓库（CyberMeowfia、kasld、oppo/yijia/joinchang 等）、旧的 su 守护
进程代码与构建中间产物（`ksu/build/out`、alioth 的 ko）等。完整来龙去脉见
`docs/06-开发记录.md`。

---

## 4. 工作原理（一页版）

```
adb shell (uid 2000)
 └─ LD_PRELOAD=preload.so /system/bin/true
      ├─ slide.c：reclaim page → 假 vma/inode → /proc/self/maps inode 列
      │            = mm->get_unmapped_area (text 指针) → KASLR slide
      ├─ 准备 order-3 payload 页（fake lock/waiter/task）
      ├─ direct worker：读 init_task.tasks tail → marker → 自身 task
      │   ├─ 写 selinux_ss->policydb.permissive_map（ebitmap 16 节点全 1
      │   │   → 所有 type permissive；因 DEVELOP=n 无 enforcing 可写）
      │   ├─ 写 task->real_cred/cred = init_cred（shape0 8 字节写）
      │   ├─ setresgid/setresuid 归一化 id（并 pin init_cred 引用防 put_cred_rcu 崩）
      │   └─ ksu_late_load：init_module(内嵌 kernelsu.ko,
      │        "kln=... kimage=... level=3 allow_shell=1") → 安装 /data/adb/ksud
      └─ 退出；pause 子进程持有 reclaim socket，保证 permissive_map 页不释放
```

关键适配点（细节见 docs/02、docs/04）：

- **KALLSYMS_ALL=n**：LKM 不能被 kallsyms 查数据符号 → 传 `kimage=`，按 Image
  静态偏移解析（`selinux_state`、`init_mm`、`tasklist_lock`、`mntns_operations`、
  `__tracepoint_sys_enter`、`tracepoint_srcu`、`sys_call_table`…）。
- **SELINUX_DEVELOP=n**：`struct selinux_state` 没有 `enforcing` 字段；也不用
  `initialized=0`（会破坏 ext4 inode 创建）→ 走 `policydb.permissive_map`。
- **MODVERSIONS=y / FORCE_LOAD=n**：LKM 的 `__versions` 保留 1 字节空 section。
- **vermagic**：`4.19.191 SMP preempt mod_unload modversions aarch64`。
- **struct module 大小**：0x3c0（用本机 config 编译探测）。
- **读原语副作用**：固定写 `q+8`，因此按“读 sibling.next 而非 real_parent”等
  方式规避破坏关键字段（历史 panic 根因见 docs/06）。

---

## 5. 文档

| 文档 | 内容 |
|---|---|
| [01-目标与背景](docs/01-目标与背景.md) | 设备/固件/内核 config、漏洞 CVE-2026-43499 背景、工具链 |
| [02-利用链与偏移](docs/02-利用链与偏移.md) | 原语、整体链、SELinux permissive_map、关键地址表、已知坑 |
| [03-编译与上机](docs/03-编译与上机.md) | 编译 preload.so / LKM、设备部署、日志解读、排错 |
| [04-KernelSU越狱模式](docs/04-KernelSU越狱模式.md) | SukiSU-Nova 4.19 LKM 构建与加载细节、KALLSYMS_ALL=n 适配 |
| [05-zyb系列临时root适配教程](docs/05-zyb系列临时root适配教程.md) | **zyb（作业帮）系列适配教程**：从取内核到打包 .frp/App 的完整步骤 |
| [06-开发记录](docs/06-开发记录.md) | 2026-12-18 ~ 12-22 全量排错时间线（5.1～5.26） |
| [static-analysis-419](docs/static-analysis-419.md) | 早期 4.19 静态分析笔记 |

---

## 6. 重新构建

只重编 `preload.so`（已有 `kernelsu.ko` 与 `ksud` 时）：

```sh
cd /workspace/T20Pro-430-GhostLock
make -C port419 preload NDK_ROOT=$PWD/ndk-cache/android-ndk-r29
# 完整重来
make -C port419 clean preload NDK_ROOT=$PWD/ndk-cache/android-ndk-r29
```

重编 KernelSU LKM（约 405 KB）：

```sh
cd port419/ksu/build
bash build419.sh          # 输出 kernelsu-thyme.ko，并跑 check-exports.sh
```

依赖：

- `ndk-cache/android-ndk-r29`（clang 21 / ld.lld）
- `mtksrc/alps419`（4.19.191 源码，`autoconf.h` 与本机 config 一致；含生成的
  `security/selinux/{flask.h,av_permissions.h}` 与 generic-y wrapper 头）
- `port419/ksu/vendor/sukisu`（SukiSU-Nova v3.0.0）与 `port419/ksu/build/`
  （compat/overrides/patches/mod_glue）

环境与命令细节：docs/03、docs/04。

---

## 7. 限制与风险（务必读）

- **仅限自有设备 / 已获授权的安全研究**；内核漏洞利用有 panic、重启、数据
  损坏的可能，极端情况下需要官方工具救砖。
- 临时 root：**重启即失效**；同一次开机**只跑一次** exploit。
- 本 boot 内 SELinux 被全局设为 permissive（policydb.permissive_map 妥协；
  KernelSU 亦把 ksu 域设 permissive），重启恢复。安全性自行评估。
- slide 阶段污染的 mm 可能让关机路径的 `exit_mmap` 出问题；不要长期挂着不重启。
- 所有地址/偏移都绑定本机固件（ZPD1201 / AIbangOS V4.3.0 / 4.19.191）。换固件
  后必须按 docs/05 的流程重新标定，否则会写坏别的字段甚至 panic。

---

## 8. 参考与致谢

- 漏洞与原始利用：NebuSec/CyberMeowfia（IonStack CVE-2026-43499）
- popsicle 4.19 移植基础：`references/CVE-2026-43499-popsicle/`
- SukiSU-Nova（4.14+ / LKM late-load）：`port419/ksu/vendor/sukisu`
- 4.19 LKM 适配层与构建脚本思路：alioth 4.19 移植（`Repobor/ghostlock-cve-2026-43499-4.19-thyme` 等）
- zyb App/.frp 包壳：`references/zybaibangos-ghostlock/`
