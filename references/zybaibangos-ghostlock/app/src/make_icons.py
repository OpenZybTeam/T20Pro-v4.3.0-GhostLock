#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 FNE-AN00 老版启动图标（5 密度 PNG）铺进 res/mipmap-*。

图标来源固定为 _old_icon/ic_launcher_*.png，直接取自
1.6-295-fix-v14-appunpack-officialE.apk 的 res/mipmap-*/ic_launcher.png。
本脚本只做字节级复制，不重绘、不生成 adaptive-icon / monochrome，
保证每次构建桌面图标与老版本完全一致。
"""
import os, shutil, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "_old_icon")
RES = os.path.join(HERE, "res")
DENS = ("mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi")


def main():
    for d in DENS:
        s = os.path.join(SRC, "ic_launcher_%s.png" % d)
        if not os.path.isfile(s):
            raise SystemExit("缺少老图标源文件: " + s)
        t = os.path.join(RES, "mipmap-" + d, "ic_launcher.png")
        os.makedirs(os.path.dirname(t), exist_ok=True)
        shutil.copyfile(s, t)
        with open(t, "rb") as f:
            md5 = hashlib.md5(f.read()).hexdigest()[:12]
        print("  mipmap-%-8s %6d B  md5=%s" % (d, os.path.getsize(t), md5))
    # 防御：老图标是完整 PNG，不提供 adaptive/monochrome 覆盖，避免 API 26+ 被接管
    for rel in ("res/mipmap-anydpi-v26/ic_launcher.xml",
                "res/drawable/ic_launcher_background.xml",
                "res/drawable/ic_launcher_foreground.xml",
                "res/drawable/ic_launcher_monochrome.xml"):
        p = os.path.join(HERE, rel)
        if os.path.exists(p):
            os.remove(p)
            print("  移除覆盖图标定义:", rel)


if __name__ == "__main__":
    main()
