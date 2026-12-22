#!/bin/bash
# 通用壳 App 构建：aapt2 + javac + d8 + zipalign + v1/v2/v3 全签
# SDK 用 robolectric android-all (API 33)，它带完整 framework resources.arsc 与 org.json，
# 能正确解析 vector / adaptive-icon / monochrome 等属性 ID。
set -e
A=/root/.codebuddy/artifact/2f8a7d30-9c21-4f0b-1d67-b55eb80b4000
BT="$A/fneroot_app/bt/android-14"
J="$A/sdk/android-all-13.jar"
SHZ="$A/shizuku_lib/lib"
# Shizuku 通道库（v2.8 起）：api/aidl/provider/shared + 手写 annotation stub
CP="$J:$SHZ/api-13.1.5.jar:$SHZ/aidl-13.1.5.jar:$SHZ/provider-13.1.5.jar:$SHZ/shared-13.1.5.jar:$SHZ/annotation-stub.jar"
APP=/workspace/FNE419-GhostLock/app
SRC="$APP/src"
B="$APP/build"
JKS=/workspace/FNERoot_295_成品/fne.jks
OUT="$APP/GhostLock419-v1.0.apk"

echo "===== 0/7 生成各密度 PNG 图标 ====="
python3 "$SRC/make_icons.py"

echo "===== 1/7 aapt2 compile 资源 ====="
rm -rf "$B/compiled" "$B/classes" "$B/dex" "$B/out"
mkdir -p "$B/compiled" "$B/classes" "$B/dex" "$B/out"
"$BT/aapt2" compile --dir "$SRC/res" -o "$B/compiled/res.zip"

echo "===== 2/7 aapt2 link（位置参数传主资源表）====="
"$BT/aapt2" link -o "$B/base.apk" -I "$J" \
  --manifest "$SRC/AndroidManifest.xml" \
  "$B/compiled/res.zip" \
  --min-sdk-version 24 --target-sdk-version 35 \
  --version-code 1 --version-name 1.0-kernel419
echo "base.apk: $(stat -c%s "$B/base.apk") B"

echo "===== 3/7 javac 编译 App 源码 ====="
# 不用管道吞 javac 的退出码；编译失败立即中止，避免留下旧 class 继续打包
javac -source 8 -target 8 -encoding UTF-8 \
  -cp "$CP" -d "$B/classes" \
  "$SRC"/com/fne/universal/*.java > "$B/javac.log" 2>&1 || {
    echo "javac 编译失败："; cat "$B/javac.log"; exit 1;
  }
grep -v 'bootstrap class path' "$B/javac.log" || true
echo "class 数: $(find "$B/classes" -name '*.class' | wc -l)"

echo "===== 4/7 d8 -> classes.dex ====="
# Shizuku 库的 class 也要进 dex（App 直接引用 rikka.shizuku / moe.shizuku.server）；
# annotation-stub 是 CLASS retention，仅供编译期解析，一并打入无害。
"$BT/d8" --lib "$J" --min-api 24 \
  --output "$B/dex" $(find "$B/classes" -name '*.class') \
  "$SHZ/api-13.1.5.jar" "$SHZ/aidl-13.1.5.jar" "$SHZ/provider-13.1.5.jar" \
  "$SHZ/shared-13.1.5.jar" "$SHZ/annotation-stub.jar"
echo "classes.dex: $(stat -c%s "$B/dex/classes.dex") B"

echo "===== 5/7 塞 dex 进 APK ====="
cp "$B/base.apk" "$B/unsigned.apk"
(cd "$B/dex" && zip -q "$B/unsigned.apk" classes.dex)

echo "===== 5b/7 塞内置 .frp 进 assets/ ====="
# 纯 4.19 专版：APK 自带 MT6771-4.19.191 物料包，启动自动校验就位。
# 必须在 zipalign 之前塞入；zip 条目要带 assets/ 前缀，AssetManager.open() 才能读到。
mkdir -p "$B/apkassets/assets"
cp "$SRC/assets/MT6771-4.19.191.frp" "$B/apkassets/assets/"
(cd "$B/apkassets" && zip -q "$B/unsigned.apk" "assets/MT6771-4.19.191.frp")
echo "assets/MT6771-4.19.191.frp: $(stat -c%s "$B/apkassets/assets/MT6771-4.19.191.frp") B"

echo "===== 6/7 zipalign + v1/v2/v3 全签 ====="
"$BT/zipalign" -f 4 "$B/unsigned.apk" "$B/aligned.apk"
java -jar "$BT/lib/apksigner.jar" sign \
  --ks "$JKS" --ks-pass pass:fneroot123 --key-pass pass:fneroot123 \
  --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
  --out "$OUT" "$B/aligned.apk"

echo "===== 7/7 验签 + 内容核对 ====="
echo "-- 按 APK minSdk(24) 验：v2/v3 生效，v1 按规范不参与 --"
java -jar "$BT/lib/apksigner.jar" verify --verbose --min-sdk-version 24 --print-certs "$OUT" 2>&1 | head -12
echo "-- 回退到 minSdk 23 验 v1 三件套确实有效 --"
java -jar "$BT/lib/apksigner.jar" verify --min-sdk-version 23 "$OUT" 2>&1 | head -3
echo
echo "产物: $OUT ($(stat -c%s "$OUT") B)"
echo "md5 : $(md5sum "$OUT" | cut -d' ' -f1)"
echo "--- APK 内容 ---"
unzip -l "$OUT" | head -35
