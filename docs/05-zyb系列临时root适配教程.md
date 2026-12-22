# 05 · zyb 系列临时 root 适配教程

> 适用读者：想把 zyb（作业帮学习机）系列设备的“临时 root + KernelSU 越狱模式”
> 移植到另一台机器（不同 MTK 型号 / 不同内核版本 / A-B 双槽）的人。
> 参考实现：`references/zybaibangos-ghostlock`（MT6771 / 4.19.191 / b 槽的
> GhostLock419 App + `.frp` 物料包），以及本仓库的 ZPD1201 / MT8183 / 4.19.191
> `preload.so` 实现。

## 0. 先搞清楚：zyb 系列目前有两种落地形态

| | 形态 A：`preload.so`（本仓库） | 形态 B：zyb App + `.frp`（参考仓库） |
|---|---|---|
| 用户入口 | `LD_PRELOAD=/data/local/tmp/preload.so <任意动态程序>` | 安装 GhostLock419 APK → 点“一键提权”（Shizuku） |
| 内核利用 | 同一个 C 项目（port419） | 包内一个 aarch64 ELF `e`（自带执行契约） |
| 运行目录 | 无硬编码 | **`/data/local/tmp/ksu_fne`**（`e` 硬编码） |
| KernelSU | `init_module` 内嵌 LKM + ksud（本文档 04） | `load_ko` insmod + `ksud` + `magiskpolicy` + 脚本 |
| 门控 | 代码内 | 脚本两档：`ZYB_MODE=precheck` / `live` + 二次确认 |
| 打包校验 | 无（单文件） | 强契约：`manifest.json` + `offsets.json` + 10 项物料 + 尺寸/哈希/vermagic/行数互绑 |
| 适合 | 自己机器、调试迭代快 | 给别人用、要自动扫描/导入/在线更新 |

无论哪种形态，**内核侧要做的事是同一套**：泄漏 KASLR → 8 字节写原语 →
拿 cred → 加载适配本机的 KernelSU LKM。zyb 适配 = 把这套东西按目标机的
内核参数重新标定，再满足 App/包的契约。

---

## 1. 第 0 步：确认目标机和内核

```sh
adb shell 'uname -r; cat /proc/version; getprop ro.boot.slot_suffix; getprop ro.product.device'
adb shell 'zcat /proc/config.gz | egrep "CONFIG_(KALLSYMS|SECURITY_SELINUX_DEVELOP|MODVERSIONS|MODULE_SIG|MODULE_FORCE_LOAD|RANDOMIZE_BASE|ARM64_VA_BITS|KPROBES)="'
```

必须记下来的信息：

1. **`uname -r`**（例如 `4.19.191`）：zyb 的 `manifest.package.kernel_releases`、
   `offsets.kernels[].uname_r`、脚本门控都会用它。
2. **`/proc/version` 里的构建主机/时间串**：MTK 的 A/B 槽 `uname -r` 可以
   完全相同但两槽内核是不同构建（偏移不同）。参考仓库的 MT6771 包用的是
   build host `8b0fea93c9a3`（b 槽）与 `4fa6da8f5e50`（a 槽）做指纹门控。
   **适配新机型时务必确认你标定的是哪个槽/哪个构建**。
3. **槽位**：`ro.boot.slot_suffix`（`_a` / `_b` / 空）。A/B 机必须做二次门控，
   否则偏移打错槽可能静默写坏内核内存。
4. **关键 config**：
   - `CONFIG_MODULES=y`、`MODVERSIONS`、`MODULE_SIG`、`MODULE_FORCE_LOAD`
     —— 决定 LKM 能不能装（见第 4 步）；
   - `CONFIG_KALLSYMS_ALL` —— 若 `n`，数据符号不在 kallsyms 里，
     `kallsyms_lookup_name("selinux_state")` 会返回 0（本机就是 `n`，
     解决办法见 docs/04）；
   - `CONFIG_SECURITY_SELINUX_DEVELOP` —— 若 `n`，`selinux_state.enforcing`
     字段不存在、不能 `setenforce`，需要走 permissive_map 或类似 bypass；
   - `CONFIG_RANDOMIZE_BASE`、`ARM64_VA_BITS`（39/48）—— 地址模型。

## 2. 第 1 步：取内核物料

需要：

| 物料 | 获取方法 | 用途 |
|---|---|---|
| `Image`（解压后的内核） | 从 `boot.img` 解出 kernel | 符号/偏移/字符串/vermagic |
| `kernel_config.txt` | `zcat /proc/config.gz` 或内核源码树 `mtksrc/alps419/scripts/extract-ikconfig` | 判断 config 分支 |
| kallsyms 全量表 | 从 Image 解码（`analysis/kallsyms419.py` 之类脚本） | 74+ 项偏移；zyb 要求 `fne_syms.txt` |
| 导出符号表 `ksymtab` | PREL32 解析 | 校验 LKM 的 UND 符号是否可解析 |
| sepolicy | ramdisk 里的 `sepolicy` 或 `/system/etc/selinux` | 看 `selinux_state`、type 值、DEVELOP 分支 |

本仓库的 `analysis/` 目录就是这套物料的范例：

```
analysis/Image                   内核映像
analysis/boot.img                boot 镜像
analysis/kernel_config.txt       配置
analysis/kallsyms419_full.json   kallsyms 解码结果（64,156 项）
analysis/ksymtab_full.json       导出符号（12,102 项）
analysis/sepolicy/               sepolicy + fstab
analysis/offsets419.json         本机偏移表
analysis/target419.h             本机地址表
```

> 提示：kallsyms 解码的关键是找到 kallsyms_addresses / kallsyms_num_syms /
> kallsyms_names / kallsyms_token_table 等数组（4.19 不是 BASE_RELATIVE 格式，
> 本机 `CONFIG_KALLSYMS_BASE_RELATIVE` 未设）。自己写脚本时先确认这几个变量
> 是否被编译进 Image，以及 `CONFIG_KALLSYMS_ALL` 是否开启（决定符号表里有没有数据符号）。

## 3. 第 2 步：标定偏移

zyb 的 `offsets/offsets.json` 需要 75 个字段（4.19 允许其中 1 项为 null：
`off_selinux_blob_sizes`，因为 4.19 没有 LSM stacking）。字段分几类：

1. **链接/运行时基址**
   - `kimage_text_base` = `_text` 的链接地址（不是 `_stext`；本机
     `0xffffff8008080000`，`_stext = +0x800`）。
   - `kernel_phys_load`：boot 头记录的物理装载地址（MT6771 是 `0x40080000`；
     不同 SoC 不同，看 boot.img 头）。
   - `DM_PAGE_OFFSET` / `P0_PAGE_OFFSET`（通常 `0xffffff8000000000`）、
     `GL_MEMSTART`（DRAM 基址）。
   - `off_* = 链接 VA − _text`。
2. **固定全局对象**
   `off_init_task`、`off_init_cred`、`off_init_uts_ns`、`off_root_task_group`、
   `off_empty_zero_page`、`off_sec…` 等。
3. **SELinux**
   `off_selinux_enforcing`、`off_sig_enforce`（有/无）、`off_kptr_restrict`。
   注意：**`CONFIG_SECURITY_SELINUX_DEVELOP=n` 时 `enforcing` 字段不存在**，
   不要照抄别家的偏移表；要按本机结构重新标定，并选择别的 bypass（如本仓库的
   permissive_map）。
4. **结构体偏移**（`task_*`、`mm_*`、`fops_*`、`waiter_compact` 等）：
   优先从 `DWARF`（自己编译同 config 的 kernel + 结构体探针）取；没有 DWARF 的
   可以从 Image 的反汇编/数据交叉验证。MTK 的 config 可能会改变字段布局
   （`CONFIG_UCLAMP_TASK`、`CONFIG_MTK_SCHED_EXTENSION` 等），必须用**目标 config**
   编译探测，不能照抄通用 4.19。
5. **漏洞专用量**：`off_slide_*`（slide 泄漏用）、`off_ashmem_*`/`off_configfs_*`
   等取决于 exploit 选择什么栈回收/触发路径；如果你直接用本仓库的 port419
   实现，需要的是本仓库 `target.h` 里那一套（`SELINUX_SS_IMAGE`、
   `RANDOM_TABLE_*`、`SLIDE_*`、`INIT_TASK`、`INIT_CRED` …）。

**偏移的验证方法**（强烈建议静态做完再上机）：

- kallsyms 符号地址与 Image 中引用的 adrp/add 目标交叉核对（例如 `__mmdrop`
  里引用 `init_mm`，核对 `0xffffff8009a6ac18`）。
- 结构体偏移用同一 config 编译 probe（`offsetof`）打印，与本机运行时日志/崩溃
  地址对齐。
- `vermagic` 字符串直接从 Image 搜，别手写。

## 4. 第 3 步：适配 exploit

### 路线 A（推荐，本仓库的做法）：用 port419

1. 复制 `port419/` 为新目录；
2. 修改 `src/target.h`：`KIMAGE_TEXT_BASE`、`INIT_TASK`、`INIT_CRED`、
   `RANDOM_TABLE_*`、`SLIDE_*`、`SELINUX_STATE_IMAGE`、`SELINUX_SS_IMAGE`、
   `KALLSYMS_LOOKUP_NAME_IMAGE`、`TASK_*` 偏移等；
3. 重新标定 `slide.c` 用的泄漏路径（`get_unmapped_area` 的引用地址、
   vma/inode 布局），确认 `/proc/self/maps` inode 列能泄漏 text 指针；
4. 若目标内核的 SELinux config 不同（`DEVELOP=y`），可以直接写
   `selinux_state.enforcing=0`，不需要 permissive_map hack；
5. 编译：`make -C port419 preload NDK_ROOT=...`；
6. 上机：见 `docs/03-编译与上机.md`。

### 路线 B：做成 zyb 的 `e` 二进制

zyb App 的 `fne_local.sh` 会以一组环境变量调用 `$D/e`（`D=/data/local/tmp/ksu_fne`）：

```
DM_PAGE_OFFSET, P0_PAGE_OFFSET, GL_AIM_DM, GL_MEMSTART, GL_KERNEL_SERIES,
GL_MT6771_SLOT_GATE, GL_KIMAGE_TEXT_BASE, GL_KERNEL_PHYS_LOAD,
GL_OFFSETS_REF, GL_W1_ATTEMPTS, GL_W2_ROUNDS, GL_SILENT_SEC, GL_KASLR
```

并且：

- `e` 自己硬编码 `/data/local/tmp/ksu_fne`（脚本、加载器、`e` 三处必须一致）；
- `e` 的 stdout 里要出现可供脚本判定的关键字（参考：`child is root!`，脚本
  按 `EOUT` 里是否包含该串判定；不同版本脚本判定串要对照 `fne_local.sh` 实读）；
- `e` 输出“未拿到 root”时必须非 0 返回，脚本不会继续 chain_hook；
- `e` 尺寸（`e_size`）必须同时写入 manifest、`fne_local.sh` 的 `E_SIZE` 与
  文本断言；
- 若用本仓库 port419 的代码改 `e`：去掉 `LD_PRELOAD` 构造函数，`main()` 直接
  调用 `run_exploit()`；保留 `ksu_late_load()` 或交给 `chain_hook.sh` 走
  `load_ko`（二选一，不要两边都加载）。

zyb 的参考 `e` 有自己的一套 `OFFSETS_ENTRY`/known_offsets 表与 `PSELECT` 布局；
你要么按它源码修改（看起来参考仓库没有附带 `e` 的源码，只有二进制与偏移
schema），要么直接用路线 A 替换掉 App 的执行层（工作量更大）。**适配别人的
zyb 包时，先用 `frp_tool.py inspect` 看它的 `e` 是不是你内核能跑的（vermagic/
内核指纹/尺寸）**。

## 5. 第 4 步：KernelSU LKM 与 ksud

与 docs/04 相同，本质是三件事：

1. **LKM 必须针对本机内核编译**：
   - vermagic 与 `uname -r` + config 匹配（4.19 的 vermagic 含空格：
     `vermagic=4.19.191 SMP preempt mod_unload modversions aarch64`）；
   - `MODVERSIONS=y` 时用空 `__versions` 绕 CRC；`MODULE_FORCE_LOAD=n` 时
     不能删 section；
   - `struct module` 大小用本机 config 编译核对（本机 0x3c0）；
   - `KALLSYMS_ALL=n` 时数据符号用 `kimage=` 参数 + Image 偏移兜底（本仓库做法）；
   - `MODULE_PLTS=y` 需要 `.plt`/`.init.plt` section。
2. **ksud**：直接使用 SukiSU 官方 release 的 ksud（与内核模块同版本），
   设备上落在 `/data/adb/ksud` 0755，建
   `/data/adb/ksu/bin/{ksud,resetprop,su}`。
3. **管理器 APK**：`com.sukisu.nova`，模块按 APK v2 签名证书校验（大小
   `0x35c`、sha256 `947ae944…`）。只有装了管理器才能方便地给 App 授权；
   `allow_shell=1` 可让 shell 直接 `su`。

## 6. 第 5 步：zyb 脚本与门控

`references/zybaibangos-ghostlock` 的 `payload/` 里 10 项物料：

| role | 文件 | 要点 |
|---|---|---|
| exploit | `e` | aarch64 ELF（`EM_AARCH64=0xB7`） |
| entry_script | `fne_local.sh` | 门控、precheck、调用 e、判定、拉起 chain |
| chain_hook | `chain_hook.sh` | root 后：gate、合并 fake_ksyms、magiskpolicy 规则、insmod ko、启动 ksud |
| kallsyms | `fne_syms.txt` | 与目标内核**同一次构建**的符号表；行数写入断言 |
| kernelsu_ko | `kernelsu.ko` | vermagic 必须与 `package.ko_vermagic` 一致 |
| ksud | `ksud` | 0755 |
| magiskpolicy | `magiskpolicy` | 0755，用于 --live 打 ksu_rules |
| load_ko | `load_ko` | 0755，insmod 封装（校验 /proc/modules） |
| kmsg_dumper | `kmsg_dumper` | 0755，抓 dmesg/kmsg |
| ksu_rules | `ksu_rules` | 给 magiskpolicy 的 SELinux 规则 |

门控要点：

- `fne_local.sh` 里 `gate_b()` 同时检查 `uname -r` 与 `/proc/version` 的
  build host；A 槽 build host 命中直接 fatal。
- `chain_hook.sh` 的 `gate0` 再查一次槽/build host（防 entry 被绕过）；
  `gate1` 尝试清 `/sys/module/module/parameters/sig_enforce`（4.19 MTK 常无此节点）。
- `KOVM` 必须用 `strings "$KO" | grep -m1 '^vermagic='` 整行取（vermagic 含空格，
  用 `[^ ]*` 会截断）。
- `fne_syms.txt` 行数与脚本常量 `SYMS_LINES_B`、manifest
  `assertions.kallsyms_lines` 三处一致。
- 脚本里 `workdir` 必须与 manifest `execution.workdir`、`e` 的硬编码一致。

## 7. 第 6 步：offsets.json ↔ manifest

参照参考包的 `offsets/offsets.json`（series=4.19，74 个数值 + 1 个 null
`off_selinux_blob_sizes`）。核心约束（`frp_tool.py verify` 会查）：

- `field_dictionary` 里的 `OFFSET_FIELDS` 必须全覆盖（75 个键；4.19 仅
  `off_selinux_blob_sizes` 允许 null，且需在 `field_dictionary` 声明 4.19 例外）。
- `kernels[].uname_r` 以 `4.19.` 开头、不重复；`package.kernel_releases` 的
  每一项都要在 `kernels[]` 里有条目。
- 数值写法：非负 JSON 整数或 `0x…` 十六进制或十进制字符串；不能 `+0x10`、
  `1_000`、`0b...` 等。
- `addressing` / `runtime_contract` / `slot_gate` 写清楚你的实际布局。

`manifest.json` 关键字段：`format=fne-rootpkg`、`format_version=1`、
`kernel_series="4.19"`、`package`（id/name/kernel_releases/ko_vermagic/built）、
`execution`（workdir、e_path、entry_script、e_size、assertions、env、
hardcoded_paths）、`files[]`（path/dest/role/size/sha256/mode/desc）、
`offsets_ref="offsets/offsets.json"`。

**静态绑定**：`e_size` 必须等于 `e` 实际字节数，并出现在 `fne_local.sh` 文本里；
`ko_vermagic` 必须同时出现在 `kernelsu.ko` 与两个 `.sh` 里；两个 `.sh` 要有
shebang 且 `sh -n` 通过。

## 8. 第 7 步：打包与 APC 内置

```sh
cd references/zybaibangos-ghostlock

# 1) 准备 payload/（10 项）与 manifest.json、offsets/offsets.json
python3 frp_tool.py build   <素材目录> <输出>.frp --id <id> --name "<展示名>"
python3 frp_tool.py verify  <输出>.frp
python3 frp_tool.py inspect <输出>.frp
python3 frp_tool.py extract <输出>.frp <目录>
```

APK：把新的 `.frp` 放进 `app/src/assets/`（改名/改内置文件名要同步改
`MainActivity.java` 里的 `BUILTIN_FRP`）后重新 `bash app/src/build.sh`
（脚本里的 SDK/Shizuku 路径是本机作者环境的绝对路径，按你的环境改），输出
`app/GhostLock419-v1.0.apk`。签名证书要沿用同一把（如果你也要管理器/包库
更新）。

## 9. 第 8 步：上机流程

1. 安装 APK；打开 Shizuku 并授权；确保设备屏幕已解锁（FBE 下 `am start`
   才解析得到 Activity）。
2. 首次启动：App 会校验并释放内置 `.frp` 到
   `/data/local/tmp/ksu_fne/`（模块里叫 active_pkg）。
3. 点“一键提权”：先跑 `ZYB_MODE=precheck`（只门控预检，不碰内核）→ 通过后
   弹二次确认 → 点确认才 `ZYB_MODE=live`。
4. 日志：`/data/local/tmp/ksu_fne/zyb_run.log`、`zyb_chain.log`。
5. 成功后：`adb shell su -c id` 预期 `context=u:r:ksu:s0`。
6. 失败：不要反复点；先重启（临时 root/LKM 都在内存，重启恢复）。

## 10. 以 ZPD1201 / MT8183 / 4.19.191 为例的适配清单

本仓库已经走通的是**形态 A**（`preload.so` + 内嵌 LKM）：

- 目标：ZPD1201（MT8183，Android 12，4.19.191，BL 锁，SELinux enforcing）。
- KASLR：`/proc/self/maps` inode 列泄漏（`slide.c`）。
- SELinux：`DEVELOP=n`，用 `permissive_map`（见 docs/02）。
- KernelSU：SukiSU-Nova v3.0.0 LKM，`KALLSYMS_ALL=n` 的数据符号走 `kimage=`
  偏移兜底。
- 已产出：`preload.so`（内嵌 ko+ksud）、管理器 APK；上机命令见 docs/03。

如果要把 ZPD1201 塞进 zyb 的 App/`.frp`（形态 B），需要做的工作：

1. 在参考 `zybaibangos-ghostlock` 的基础上复制一份包；
2. 把 `payload/e` 换成能在 ZPD1201 上执行我们利用链的二进制（可以按
   `port419/src` 改一个 `main()` 版本，遵守 zyb 的 workdir/输出/返回码契约）；
   或者干脆让 `e` 是一个调用我们 `preload.so` 逻辑的包装器（注意 `e` 环境变量）；
3. 用本机的 `kallsyms`（64,156 项）、`Image`、config 重新填 `offsets.json`
   的 75 项；
4. 把本机的 `kernelsu.ko`（`vermagic=4.19.191 SMP preempt mod_unload
   modversions aarch64`）与 `ksud`、`magiskpolicy` 等放入 payload；
5. 脚本门控改成 ZPD1201 的 `uname -r` / `/proc/version` build host / 槽位
   （本机是 A-only 还是 A/B 取决于设备；`/proc/version` 的 `root@...` 指纹）；
6. 更新 `manifest.json`（e_size / ko_vermagic / assertions / kernel_releases）；
7. `frp_tool.py build` + `verify` + 重打包 APK 并签名。

## 11. 常见坑速查

| 坑 | 说明 |
|---|---|
| A/B 槽偏移不同 | 两槽 `uname -r` 可能一样；用 `/proc/version` build host 或 `slot_suffix` 门控 |
| `vermagic` 含空格 | 必须整行 `strings | grep '^vermagic='`，不要 `[^ ]*` |
| 符号表行数 | 与内核同一次构建；zyb 脚本/ manifest/ offsets 三处一致 |
| `KALLSYMS_ALL=n` | kallsyms 没有数据符号，KernelSU 4.19 适配要自己做数据地址兜底 |
| `SELINUX_DEVELOP=n` | 没有 `enforcing` 字段；不要照抄别家 offset；`initialized=0` 会破坏 ext4 |
| 模块签名/强制加载 | `MODULE_SIG=n`；`MODULE_FORCE_LOAD=n` 时不能删 `__versions` section |
| `struct module` 大小 | 用目标 config 编译探测（本机 0x3c0） |
| 模块 CRC | `MODVERSIONS=y`：空 `__versions`（存在但 0 条）可绕过 |
| 重复 exploit | 同一次开机只跑一次；失败先重启 |
| 页面被释放 | KernelSU/SELinux 用的 payload 页要有进程持住（本仓库 pin_child） |
| zip 契约 | 10 项角色唯一、无重复条目、脚本 sh -n、尺寸/哈希/vermagic 互绑 |

## 12. 参考

- zyb 包壳与规范：`references/zybaibangos-ghostlock/`（`README.md`、
  `docs/包格式规范.md`、`frp_tool.py`、`app/src/com/fne/universal/*.java`）
- 本仓库 ZPD1201 实现：`port419/` 与 `docs/02`、`docs/04`
- 上游：`references/CVE-2026-43499-popsicle/`（popsicle 移植基础）、
  SukiSU-Nova（`port419/ksu/vendor/sukisu`）
