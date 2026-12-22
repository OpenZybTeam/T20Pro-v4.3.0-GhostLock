#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GhostLock 4.19 专版体检：包名隔离 / 内置包 / 4.19 校验 / 双档链 / 证书 / 与原5.4工程隔离。"""
import os, sys, zipfile, subprocess, re

ROOT = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(ROOT, "app")
SRC = os.path.join(APP, "src")
U = os.path.join(SRC, "com", "fne", "universal")
APK = os.path.join(APP, "GhostLock419-v1.0.apk")
FRP = os.path.join(SRC, "assets", "MT6771-4.19.191.frp")
results = []

def check(name, cond):
    results.append((name, bool(cond)))

def read(p):
    with open(p, encoding="utf-8", errors="ignore") as f:
        return f.read()

main = read(os.path.join(U, "MainActivity.java"))
frpj = read(os.path.join(U, "Frp.java"))
online = read(os.path.join(U, "OnlineHelper.java"))
manifest = read(os.path.join(SRC, "AndroidManifest.xml"))
build = read(os.path.join(SRC, "build.sh"))
values = read(os.path.join(SRC, "res", "values", "values.xml"))

print("=== A. 包名隔离（与原5.4可共存）===")
check("A1 Manifest package = fne419", 'package="com.edge.Jinglian.fne419"' in manifest)
check("A2 Shizuku authority = fne419", "com.edge.Jinglian.fne419.shizuku" in manifest)
check("A3 ApkProvider authority = fne419", "com.edge.Jinglian.fne419.apkprovider" in manifest)
check("A4 源码无 fneroot 包名残留", "com.edge.Jinglian.fneroot" not in (main+frpj+online+manifest))
check("A5 关于页显示 fne419", "com.edge.Jinglian.fne419" in main)

print("=== B. 内置 4.19 物料包 ===")
check("B1 内置包名常量 = MT6771-4.19.191.frp", 'BUILTIN_FRP = "MT6771-4.19.191.frp"' in main)
check("B2 assets 存在 4.19 包", os.path.isfile(FRP))
check("B3 4.19 包非空(>4MB)", os.path.getsize(FRP) > 4_000_000 if os.path.isfile(FRP) else False)
check("B4 assets 无 5.4 包", not os.path.exists(os.path.join(SRC, "assets", "FNE-AN00-5.4.295.frp")))
check("B5 build.sh 塞 4.19 包进 assets", "cp \"$SRC/assets/MT6771-4.19.191.frp\"" in build)

print("=== C. 4.19 校验链保留（不能删，否则4.19包自身过不了）===")
check("C1 kernel_series 含 4.19", '"4.19".equals(series)' in frpj)
check("C2 非5.4分支 DM_PAGE_OFFSET 放宽", 'dmpo.startsWith("0x")' in frpj)
check("C3 非5.4分支 kallsyms 下限 1", '? 1;' in frpj or 'minLines = "5.4".equals(series) ? MIN_KALLSYMS_LINES : 1' in frpj)
check("C4 N/A 例外（off_selinux_blob_sizes）", "not_applicable" in frpj)
check("C5 WORKDIR 保持 ksu_fne", 'WORKDIR = "/data/local/tmp/ksu_fne"' in frpj)
check("C6 ENTRY_SCRIPT 保持 fne_local.sh", 'ENTRY_SCRIPT = "fne_local.sh"' in frpj)

print("=== D. 双档确认链（precheck→二次确认→live）===")
check("D1 isTwoStage 能力检测", "isTwoStage" in frpj and "isTwoStage" in main)
check("D2 precheckShellCommand", "precheckShellCommand" in frpj)
check("D3 liveShellCommand", "liveShellCommand" in frpj)
check("D4 pendingLiveConfirm 防重入", "pendingLiveConfirm" in main)
check("D5 二次确认页", "showLiveConfirmDialog" in main)
check("D6 live 新线程", "launchTwoStageLive" in main)

print("=== E. 在线更新/关于页指向新仓库 ===")
check("E1 API_LATEST = zybaibangos-ghostlock", "caodaxian007/zybaibangos-ghostlock/releases/latest" in online)
check("E2 API_LIST = zybaibangos-ghostlock", "caodaxian007/zybaibangos-ghostlock/releases?" in online)
check("E3 关于页仓库链接", "github.com/caodaxian007/zybaibangos-ghostlock" in main)
check("E4 打开发布页链接", "zybaibangos-ghostlock/releases" in main)
check("E5 代理下载保留", "v4.gh-proxy.org" in online)
check("E6 UA = GhostLock419", "GhostLock419-App/1.0" in online)

print("=== F. 版本链与桌面名 ===")
check("F1 versionCode 1", "--version-code 1" in build)
check("F2 versionName 1.0-kernel419", "--version-name 1.0-kernel419" in build)
check("F3 桌面名 4.19专版", "GhostLock 4.19专版" in values)
check("F4 启动日志 4.19 专版", "GhostLock · 4.19 专版 v1.0 已启动" in main)

print("=== G. APK 产物 ===")
if os.path.isfile(APK):
    check("G1 APK >4MB", os.path.getsize(APK) > 4_000_000)
    with zipfile.ZipFile(APK) as z:
        names = z.namelist()
        check("G2 APK 含 4.19 内置包", "assets/MT6771-4.19.191.frp" in names)
        check("G3 APK 无 5.4 内置包", "assets/FNE-AN00-5.4.295.frp" not in names)
        check("G4 APK 含 classes.dex", "classes.dex" in names)
        dex = z.read("classes.dex")
        for marker in [b"isTwoStage", b"pendingLiveConfirm", b"MT6771-4.19.191.frp"]:
            check("G5 dex 含 "+marker.decode(), marker in dex)
else:
    check("G1 APK 存在", False)

print("=== H. 与原5.4工程隔离（铁律）===")
orig_e = "/workspace/FNERoot_通用提权包/packages/_素材_FNE-AN00-5.4.295/payload/e"
orig_sh = "/workspace/FNERoot_通用提权包/packages/_素材_FNE-AN00-5.4.295/payload/fne_local.sh"
if os.path.exists(orig_e):
    import hashlib
    md5 = hashlib.md5(open(orig_e,"rb").read()).hexdigest()
    check("H1 原5.4 e md5 未变(7044d9e9)", md5.startswith("7044d9e9"))
if os.path.exists(orig_sh):
    import hashlib
    md5 = hashlib.md5(open(orig_sh,"rb").read()).hexdigest()
    check("H2 原5.4 fne_local.sh md5 未变(7b7a69ab)", md5.startswith("7b7a69ab"))

ok = sum(1 for _, c in results if c)
print("\n=== 失败项 ===")
for n, c in results:
    if not c: print("  ✗", n)
print(f"\nGhostLock419 体检：{ok}/{len(results)} 通过")
sys.exit(0 if ok == len(results) else 1)
