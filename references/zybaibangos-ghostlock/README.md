# GhostLock · 4.19 提权专版（MT6771）

> 内核竞态提权（CVE-2026-43499）的 **Android / Linux 4.19** 专用壳，目标平台 **MT6771（Helio P60）/ Android 12 / kernel 4.19.191**。
> 与原 5.4 通用壳（荣耀70 FNE-AN00）**完全独立**：不同仓库、不同包名，可同时安装、互不覆盖。

## ⚠️ 风险声明（务必先读）

- 本项目所用 4.19 提权物料来自社区适配包，**作者标注 `runnable=false`：未真机验证，live 阶段有内核 panic / 设备重启风险**。
- 因此 App 的「一键提权」走**两档**：先跑 `precheck`（只做 B 槽 / build host 指纹 / 物料 / 偏移门控预检，**不碰内核**），全部通过后弹**二次确认**，只有你点「确认 live 真提」才会执行漏洞链。
- **仅限自有设备、安全研究用途。** 请确认你操作的是目标设备（MT6771 / 4.19.191 / B 槽）后再点确认。

## 它做什么

把设备/内核相关物料打包成 `.frp`，App 只负责：扫描 → 完整校验 → 原子导入 → 借 Shizuku 搬运执行。内置包在首次启动时自动校验就位。

- **内置物料包**：`app/src/assets/MT6771-4.19.191.frp`（约 4.3 MB，含 4.19 专用 `e` / `kernelsu.ko` / `ksud` 及 74/75 项实证偏移）。
- **执行链**：`ZYB_MODE=precheck` 摸门控 → 二次确认 → `ZYB_MODE=live` 真提；全程日志实时回显。
- **下载**：在线更新 / 包库统一走 `v4.gh-proxy.org` 镜像，失败回退直连；进度在二级页实时显示。

## 交付物

| 文件 | 说明 |
|---|---|
| `app/GhostLock419-v1.0.apk` | 成品 APK（versionCode 1 / `1.0-kernel419`），v1+v2+v3 全签，证书指纹与原壳一致（`90f74ef2…f957`），桌面名「GhostLock · 4.19 专版」 |
| `app/src/` | 完整源码：包名 `com.edge.Jinglian.fne419`、资源、`AndroidManifest.xml`、`build.sh`、图标脚本 |
| `app/src/assets/MT6771-4.19.191.frp` | 内置 4.19 提权包 |
| `frp_tool.py` | 包工具：`build` / `verify` / `inspect` / `extract`（校验基准内置，assertions 从物料重算，严格 RFC 8259 词法预检） |
| `docs/包格式规范.md` | `fne-rootpkg` v1 格式规范 |

## 与原 5.4 通用壳的区别

| 项 | 本仓库（4.19 专版） | 原仓库 Honor-Root-43499（5.4 通用壳） |
|---|---|---|
| 目标内核 | Linux 4.19.191 / MT6771 | Linux 5.4.295 / 荣耀70 FNE-AN00 |
| 包名 | `com.edge.Jinglian.fne419` | `com.edge.Jinglian.fneroot` |
| 内置包 | `MT6771-4.19.191.frp` | `FNE-AN00-5.4.295.frp` |
| 提权档位 | precheck + 二次确认 live | 一键直提 |
| 签名证书 | 同一把 | 同一把 |

## 构建

```bash
cd app/src && bash build.sh
```

依赖 SDK/Shizuku 库路径见 `build.sh` 顶部变量；输出 `app/GhostLock419-v1.0.apk`。

## 在线更新 / 包库

指向本仓库 GitHub Releases：`caodaxian007/zybaibangos-ghostlock`。发布新 APK 到 Release 即可被 App 检测到。
