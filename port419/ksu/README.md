# SukiSU-Nova（KernelSU）4.19 late-load · ZPD1201 / MT8183

本目录是 `preload.so` 用的 KernelSU 侧物料与构建环境。完整说明见
`docs/04-KernelSU越狱模式.md` 与根目录 `README.md`。

## 产物

| 文件 | 说明 |
|---|---|
| `build/kernelsu-thyme.ko` | SukiSU-Nova v3.0.0 LKM，vermagic `4.19.191 SMP preempt mod_unload modversions aarch64`（405,144 B，sha256 `97155aa1…cbb7cd`） |
| `ksud-aarch64-linux-android` | 官方 ksud v3.0.0（8,704,240 B，已内嵌进 `preload.so`） |
| `SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk` | 管理器 APK（证书 0x35c / sha256 `947ae944…`，与模块 `EXPECTED_*` 一致） |

`kernelsu.ko` 与 `ksud` 会被 `port419/Makefile` 拷进 `build/embed/` 再通过
`src/ksu_blob.S` 的 `.incbin` 嵌进 `preload.so`，所以设备上不需要单独 push。

## 重编 LKM

```sh
cd port419/ksu/build
bash build419.sh
```

依赖：`ndk-cache/android-ndk-r29`、`mtksrc/alps419`（4.19.191 源码/头文件，
含生成的 `security/selinux/{flask.h,av_permissions.h}` 与 generic-y wrapper
头）、`vendor/sukisu`（SukiSU-Nova v3.0.0 kernel 源码）、以及 `build/` 下的
4.19 适配层（compat/overrides/patches/mod_glue.c）。

构建末尾会自动 `check-exports.sh`，核对 164 个 UND 符号都能在本机
`ksymtab`（12,100 个导出）中找到；任何缺失都会让 insmod 失败并可能耗掉一次
开机机会，所以这一步是必需的。

## 关键点（移植到别的内核时必须核对）

1. `sizeof(struct module)` 用本机 config 编译探测（本机 **0x3c0**，不是 alioth 的 0x340）；
2. vermagic 与目标内核逐字一致（从 Image 里搜 `vermagic=`；4.19 含空格）；
3. `CONFIG_MODVERSIONS=y` → 用“空 `__versions`”（存在，0 条）绕 CRC；
   `CONFIG_MODULE_FORCE_LOAD=n` → 不能删 section；
4. 本机 `CONFIG_KALLSYMS_ALL=n` → 数据符号不能靠 kallsyms 查。给模块传
   `kimage=0x<ImageBase>`，`compat/shims419.c` 的 `ksu_data_symbol()` 用 Image
   静态偏移：
   `selinux_state` 0x1c08fa8、`init_mm` 0x19eac18、`tasklist_lock` 0x19a6040、
   `mntns_operations` 0x1282dc0、`__tracepoint_sys_enter` 0x1b42278、
   `tracepoint_srcu` 0x19db868、`sys_call_table` 0xf01690、`init_uts_ns` 0x19bc5e8；
   并加了 patch `0019-data-symbol-fallback.patch` 让 `find_kernel_symbol_exact()`
   也走这个兜底；
5. `CONFIG_KPROBES=y` → reboot kprobe 握手可用；`CONFIG_HAVE_SYSCALL_TRACEPOINTS=y`
   → sys_enter tracepoint + `sys_call_table` dispatcher 可用。

## 设备加载（由 preload.so 自动完成）

`preload.so` 在拿到 root 后调用：

```
init_module(kernelsu.ko,
            "kln=0x<&kallsyms_lookup_name> kimage=0x<ImageBase> level=3 allow_shell=1")
```

然后写 `/data/adb/ksud`（0755）并建 `/data/adb/ksu/bin/{ksud,resetprop,su}`。
之后 `adb shell su -c id` 应得 `context=u:r:ksu:s0`。

管理器 APK（可选但建议）：

```sh
adb install SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk
```

## 注意

- 本模块与 `preload.so` 的内嵌副本必须配套；改 LKM 后重新 `make -C port419 preload`。
- 模块 init 后不要 `rmmod`（4.19 路径的坑）；重启即可清除。
- 模块不改变磁盘上的 boot/system 分区，重启后全部消失。
