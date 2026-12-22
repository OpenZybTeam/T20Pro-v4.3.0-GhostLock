# 04 · KernelSU（SukiSU-Nova）越狱模式

“越狱模式”是社区的叫法：不刷 boot、不解 BL，先用内核漏洞拿到临时 root，
再用 `init_module()` 把 KernelSU 内核模块 **late-load** 进正在运行的内核，
之后由模块按 allowlist 提供 `su`。重启即失效。

本仓库使用 **SukiSU-Nova v3.0.0**（支持 4.14+ 非 GKI；上游 KernelSU 官方
v1.0 起已放弃非 GKI，且 LKM 形态只有 SukiSU/APatch 等提供）。

## 1. 我们是怎样接进来的

```
GhostLock（见 docs/02）拿到 uid 0 + init_cred
  → ksu_late_load()（port419/src/ksu_load.c）
      init_module(内嵌 kernelsu.ko,
                  "kln=0x<&kallsyms_lookup_name> kimage=0x<ImageBase> level=3 allow_shell=1")
  → SukiSU init：
      ksu_selinux_state_repair()（按 policydb 修复 policycap/initialized）
      apply_kernelsu_rules()（向当前 live policydb 加 ksu 域 / allow 规则）
      cache_sid() / setup_ksu_cred()
      escape_to_root_for_init()（当前进程切到 u:r:ksu:s0）
      syscall hook（sys_call_table 的 ni 槽位放 dispatcher）+ sys_enter tracepoint
      allowlist / observer / throne tracker / 等
  → 写 /data/adb/ksud（内嵌的官方 ksud，0755）
  → 建 /data/adb/ksu/bin/{ksud,resetprop,su} 软链
```

之后 `adb shell su -c id`：
`su_compat` 在 `execve("/system/bin/su")`（及 mksh 的 faccessat/stat）处把路径
重写到 `/data/adb/ksud` 并把进程提到 root/ksu 域；ksud 看到 `argv[0]` 是 `su`
后走 `su::root_shell()`。

`allow_shell=1` 使 uid 2000（shell）无需管理器 allowlist 即被允许；管理器
APK（`com.sukisu.nova`）安装后可按 App 授权、管理 allowlist。

## 2. LKM 构建（port419/ksu/build/build419.sh）

不用 kbuild：直接用 NDK clang 编译 SukiSU 源码 + 4.19 适配层，`ld.lld -r`
链接，`llvm-objcopy --strip-debug`，最后用 `mod_glue.c` 手工提供 modpost 的产物。

输入：

| 项 | 值 |
|---|---|
| SukiSU 源 | `port419/ksu/vendor/sukisu`（v3.0.0 的 kernel/） |
| 4.19 适配层 | `port419/ksu/build/{compat,overrides,patches,mod_glue.c}`（来自 alioth 的 4.19 移植） |
| 内核头 | `mtksrc/alps419`（`autoconf.h` 与设备 config 逐项一致） |
| selinux 生成头 | `security/selinux/{flask.h,av_permissions.h}`（genheaders 生成） |
| NDK | `ndk-cache/android-ndk-r29` |

本机修正（重要）：

1. **`sizeof(struct module) = 0x3c0`**（用本机 config 编译探测；alioth 是
   0x340）→ `mod_glue.c` 的编译期断言改成 0x3c0。
2. **vermagic**：`4.19.191 SMP preempt mod_unload modversions aarch64`
   （与 Image 中字符串一致；本机 `CONFIG_MODVERSIONS=y`、`MODULE_UNLOAD=y`、
   `PREEMPT=y`、`SMP=y`）。
3. **`__versions` section 保留 1 字节**：kernel 的 `check_version()` 对
   “section 存在但记录数为 0”只 `pr_warn_once` 后 return 1（放行）。若完全没有
   section，会走 `try_to_force_load()`；本机 `CONFIG_MODULE_FORCE_LOAD=n` →
   -ENOEXEC。因此故意留一个空 section。
4. **`CONFIG_KALLSYMS_ALL=n`**：`kallsyms_lookup_name()` 只能找到函数，找不到
   数据符号。SukiSU 的 4.19 shim 原本依赖 KALLSYMS_ALL=y。我们给模块加了
   `kimage=0x...` 参数（KASLR 后的 image base），在 `compat/shims419.c` 的
   `ksu_data_symbol()` 里按 Image 静态偏移解析：
   - `selinux_state` 0x1c08fa8、`init_mm` 0x19eac18、`tasklist_lock` 0x19a6040、
     `mntns_operations` 0x1282dc0、`__tracepoint_sys_enter` 0x1b42278、
     `tracepoint_srcu` 0x19db868、`sys_call_table` 0xf01690、`init_uts_ns` 0x19bc5e8
   - 各 getter 在 `ksu_kln()` 返回 NULL 时回退到 `ksu_data_symbol()`；
   - 新增 patch `0019-data-symbol-fallback.patch`：让
     `find_kernel_symbol_exact()` 也回退到 `ksu_data_symbol()`（`sys_call_table`
     走这条路）。
5. **`set_fs_pwd` 未导出**：`compat/shims419.c` 增加了转发（4.19 它在
   kallsyms 里，但没 `EXPORT_SYMBOL`）。
6. 头文件环境：`arch/arm64/include/generated/{asm,uapi/asm}` 的 generic-y 头
   改成 `#include <asm-generic/x.h>` wrapper；否则 `__KERNEL__` 下
   `_IOC_TYPECHECK` 未定义，整个模块编译失败。
7. 版本串：`-DKSU_VERSION_FULL='"v3.0.0-mt8183"'`。

产物：`kernelsu-thyme.ko` 405,144 B；`check-exports.sh` 核对 164 个
UND 符号全部能在本机 ksymtab（12,100 个导出）里找到。

## 3. 模块参数

`init_module` 传入：

```
kln=0x<kallsyms_lookup_name 运行时地址>
kimage=0x<ImageBase = 0xffffff8008080000 + slide>
level=3
allow_shell=1
```

- `kln`：`KALLSYMS_LOOKUP_NAME_IMAGE = 0xffffff800816a8c4`（`canon_addr` 后得到）。
- `kimage`：`canon_addr(KIMAGE_TEXT_BASE)`。
- `level`：shim 接受但不使用（兼容旧参数串）。
- `allow_shell`：SukiSU 模块参数（默认 false）。

## 4. ksud 与管理器

- ksud 使用官方 release v3.0.0 的 `ksud-aarch64-linux-android`
  （8,704,240 B，PIE，Android 26+，内嵌在 preload.so 里）。
- 管理器 APK：`SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk`。
  模块按 v2 签名证书校验管理器：证书 DER 大小 **0x35c**、sha256
  **947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef**。
  该 APK 的 v2 签名证书已离线核对一致（见 README）。
- 模块 late-load 时若管理器已安装，会自动 crown 它（按签名）；安装管理器不是
  shell `su` 的必要条件（有 `allow_shell=1`），但要给 App 授权就需要它。

## 5. 已知限制

- 模块 init 后**不要 `rmmod`**（4.19 `free_module` / sysfs 路径的坑；
  alioth 4.19 适配里 0016 已处理，但官方建议卸载直接重启）。
- 加载后整机 SELinux 仍处于 permissive（我们的 permissive_map 妥协），
  重启恢复。
- 模块与内核版本严格绑定（vermagic、结构体布局、KALLSYMS_ALL=n 的数据偏移
  都是针对 4.19.191 本机 Image 的）；换固件/内核需要重做偏移并重新编译 LKM。
- 不要在同一次开机反复运行 exploit / 重复 init_module。

## 6. 复现/核对用到的静态数据

- `analysis/Image`（linux_banner、vermagic 字符串、符号地址）
- `analysis/kallsyms419_full.json`（`Tkallsyms_lookup_name`）
- `analysis/ksymtab_full.json`（导出符号表，含 `tracepoint_srcu` 等地址）
- `analysis/kernel_config.txt`（KALLSYMS_ALL / DEVELOP / MODVERSIONS 等）
- `analysis/sepolicy/sepolicy`（policy 中 `kernel` type 值 = 0x1ff）

构建细节的逐条历史见 `docs/06-开发记录.md` 的 5.23～5.26 节。
