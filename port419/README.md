# port419 — ZPD1201 / MT8183 / 4.19.191 临时 root 主工程

- `src/`：利用链（slide 泄漏、payload 页、rt_mutex 写原语、cred/SELinux、KernelSU
  加载）。
- `Makefile`：编译 `build/bin/preload.so`（内嵌 `kernelsu.ko` 与 `ksud`）。
- `ksu/`：KernelSU Next v3.4.2 4.19 LKM 构建（见 `ksu/README.md`）。

```sh
# 在仓库根目录
make -C port419 preload NDK_ROOT=$PWD/ndk-cache/android-ndk-r29
```

产物 `build/bin/preload.so`；设备部署与排错见 `../docs/03-编译与上机.md`，
原理见 `../docs/02-利用链与偏移.md`，KernelSU 细节见
`../docs/04-KernelSU越狱模式.md`。
