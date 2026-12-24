# KernelSU Next v3.4.2（4.19.191 · ZPD1201 / MT8183）

本目录是 `preload.so` 的 KernelSU Next 物料与构建环境。SukiSU 源码/二进制已全部删除。
完整说明见 `docs/07-适配KernelSU-Next.md` 与根目录 `README.md`。

## 产物

| 文件 | 说明 |
|---|---|
| `build/ksu-next-thyme.ko` | KernelSU Next v3.4.2 LKM，4.19.191 适配，vermagic `4.19.191 SMP preempt mod_unload modversions aarch64`（344,592 B，sha256 `371a43003a1a6fe5cc9a38f6cdf3f4913bb929578cfe435b476189bd1c9d1501`） |
| `official-ksu-next-v3.4.2/ksud-aarch64-linux-android` | 官方 ksud v3.4.2（7,059,592 B，已内嵌进 preload.so） |
| `official-ksu-next-v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk` | 官方管理器 v3.4.2（16,682,167 B） |
| `vendor/kernelsu-next/` | KernelSU Next v3.4.2 源码（kernel + uapi），4.19 适配修改已打在该源码树里 |

管理器 APK 签名证书：DER `0x3e6`，sha256
`79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7`，与
`kernel/Kbuild` 的 `KSU_NEXT_MANAGER_SIZE/HASH` 一致。管理器包名 `com.rifsxd.ksunext`。

## 重编 LKM

```sh
cd port419/ksu/build
bash build_next.sh          # 输出 ksu-next-thyme.ko，并核对设备导出符号
```

依赖：`ndk-cache/android-ndk-r29`、`mtksrc/alps419`（4.19.191 头文件，含生成的
`security/selinux/{flask.h,av_permissions.h}`）、`vendor/kernelsu-next`。

## 关键点（移植到别的内核时必须核对）

1. 4.19 兼容层在 `build/compat/`（`compat419.h` 强制包含、`shims419.c` 转发未导出符号、
   `compat/include/` 缺失头）与 `mod_glue.c`；
2. 内核配置 `CONFIG_KALLSYMS_ALL=n`、`CONFIG_SECURITY_SELINUX_DEVELOP=n`、
   `CONFIG_DEBUG_RT_MUTEXES/SPINLOCK/LOCK_ALLOC=n`、`CONFIG_MODVERSIONS=y`、
   `CONFIG_MODULE_FORCE_LOAD=n`；
3. 模块参数：`kln=0x<kallsyms_lookup_name>`、`kimage=0x<ImageBase>`、`level=3`、
   `allow_shell=1`；`ksu_data_symbol()` 用 Image 静态偏移兜底数据符号
   （`selinux_state` 0x1c08fa8、`init_mm` 0x19eac18、`tasklist_lock` 0x19a6040、
   `mntns_operations` 0x1282dc0、`__tracepoint_sys_enter` 0x1b42278、
   `tracepoint_srcu` 0x19db868、`sys_call_table` 0xf01690、`init_uts_ns` 0x19bc5e8）；
4. `sizeof(struct module)=0x3c0`；`__versions` 保留 1 字节空 section；
5. `UAPI=5`、`KSU_VERSION=33355`、`KSU_VERSION_TAG=v3.4.2`；
   `feature/selinux_hide.c` 用 4.19 空实现（功能关闭）；
   `uts_sem` 经 `ksu_kln` 解析不到时跳过锁；`ksys_unshare` 改为 `ksyscall(unshare, ...)`。

## 设备安装

```sh
adb install -r port419/ksu/official-ksu-next-v3.4.2/KernelSU_Next_v3.4.2_33355-release.apk
adb push port419/build/bin/preload.so /data/local/tmp/preload.so
adb shell chmod 0644 /data/local/tmp/preload.so
adb shell 'LD_PRELOAD=/data/local/tmp/preload.so /system/bin/true 2>&1 | tee /sdcard/run.log'
adb shell su -c id
```

`preload.so` 的 `ksu_load.c` 会调用
`init_module(kernelsu.ko, "kln=… kimage=… level=3 allow_shell=1")`，然后写
`/data/adb/ksud` 并建 `/data/adb/ksu/bin/{ksud,resetprop,su}` 链接。
