#!/bin/bash
# GhostRoot 构建脚本 —— aapt2 + aidl + javac + d8 + zipalign + apksigner
# 依赖：Android SDK (build-tools 34.0.0, platforms;android-34) + JDK 17
#
# 用法：./build.sh [输出文件名.apk]
set -e

# ── 环境探测（可被环境变量覆盖）──
: "${JAVA_HOME:=}"
if [ -z "$JAVA_HOME" ]; then
  JAVAC=$(command -v javac || true)
  [ -n "$JAVAC" ] && JAVA_HOME=$(dirname "$(dirname "$(readlink -f "$JAVAC")")")
fi
[ -z "$JAVA_HOME" ] && { echo "找不到 JAVA_HOME / javac，请设置 JAVA_HOME"; exit 1; }

: "${ANDROID_HOME:=/usr/lib/android-sdk}"
BT="$ANDROID_HOME/build-tools/34.0.0"
AJ="$ANDROID_HOME/platforms/android-34/android.jar"
FW_AIDL="$ANDROID_HOME/platforms/android-34/framework.aidl"
[ -d "$BT" ] || { echo "找不到 build-tools 34.0.0：$BT"; exit 1; }
[ -f "$AJ" ] || { echo "找不到 android.jar：$AJ"; exit 1; }

OUT="${1:-GhostRoot.apk}"
cd "$(dirname "$0")"

# ── 签名 keystore ──
# 正式发布：由环境变量提供（CI 里从 GitHub Secrets 注入），keystore 不入库
#   KEYSTORE_B64  base64 的 .jks 内容
#   KEYSTORE_PASS / KEY_PASS / KEY_ALIAS
# 本地开发：不提供则自动生成一份开发签名
KEYSTORE="${KEYSTORE_PATH:-keystore/ghostroot.jks}"
if [ -n "$KEYSTORE_B64" ]; then
  mkdir -p "$(dirname "$KEYSTORE")"
  printf '%s' "$KEYSTORE_B64" | base64 -d > "$KEYSTORE"
  echo "[i] 已从 KEYSTORE_B64 还原签名 keystore（CI 模式）"
else
  : "${KEYSTORE_PASS:=ghostroot}"
  : "${KEY_PASS:=$KEYSTORE_PASS}"
  : "${KEY_ALIAS:=ghostroot}"
  if [ ! -f "$KEYSTORE" ]; then
    mkdir -p "$(dirname "$KEYSTORE")"
    "$JAVA_HOME/bin/keytool" -genkeypair \
      -keystore "$KEYSTORE" -alias "$KEY_ALIAS" \
      -keyalg RSA -keysize 2048 -validity 10000 \
      -storepass "$KEYSTORE_PASS" -keypass "$KEY_PASS" \
      -dname "CN=GhostRoot Dev" >/dev/null 2>&1
    echo "[i] 已生成开发签名 $KEYSTORE（开发签名，发布请换自己的 keystore + 强密码）"
  fi
fi

rm -rf classes build gen-aidl && mkdir -p classes build gen-aidl

# ── 1. AIDL → java（Shizuku 的 IShizukuApplication/IShizukuService 等接口）──
for f in aidl/moe/shizuku/server/*.aidl; do
  "$BT/aidl" -Iaidl -p"$FW_AIDL" -ogen-aidl "$f"
done
echo "[1/6] AIDL 生成完成"

# ── 2. 资源编译 + 链接（先出 R.java）──
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -o build/base.apk -I "$AJ" --manifest AndroidManifest.xml \
  --java build/gen build/res.zip --min-sdk-version 31 --target-sdk-version 34
echo "[2/6] 资源链接完成"

# ── 3. javac（app + AIDL 生成类 + R.java）──
"$JAVA_HOME/bin/javac" -nowarn -source 17 -target 17 -encoding UTF-8 \
  -cp "$AJ:libs/api.aar:libs/provider.aar" \
  -d classes $(find src gen-aidl build/gen -name "*.java") 2>/dev/null || true
# aar 不能直接当 jar 用，展开后编译
for a in libs/api.aar libs/provider.aar; do
  [ -f "$a" ] || { echo "缺少 $a"; exit 1; }
done
rm -rf build/aar && mkdir -p build/aar
for a in api provider; do
  mkdir -p "build/aar/$a"
  unzip -qo "libs/$a.aar" classes.jar -d "build/aar/$a"
done
"$JAVA_HOME/bin/javac" -nowarn -source 17 -target 17 -encoding UTF-8 \
  -cp "$AJ:build/aar/api/classes.jar:build/aar/provider/classes.jar" \
  -d classes $(find src gen-aidl build/gen -name "*.java")
echo "[3/6] javac 完成"

# ── 4. dex（app + Shizuku api + provider；缺 provider 会 NoClassDefFoundError）──
"$BT/d8" --release --min-api 31 --lib "$AJ" --output build/ \
  $(find classes -name "*.class") build/aar/api/classes.jar build/aar/provider/classes.jar
echo "[4/6] dex 完成"

# ── 5. 打包（resources.arsc 必须 STORED 不压缩）──
cd build && rm -rf stage && mkdir stage && cd stage
unzip -qo ../base.apk
cp ../classes.dex .
mkdir -p lib/arm64-v8a
cp ../../jniLibs/arm64-v8a/libkhleak.so lib/arm64-v8a/
cd ..
rm -f unsigned.apk
cd stage
zip -q -r -0 ../unsigned.apk resources.arsc
zip -q -r ../unsigned.apk . -x "resources.arsc"
cd ..
echo "[5/6] 打包完成"

# ── 6. 对齐 + 签名 + 校验 ──
"$BT/zipalign" -f -p 4 unsigned.apk aligned.apk
"$BT/apksigner" sign --ks "../$KEYSTORE" --ks-pass "pass:$KEYSTORE_PASS" \
  --key-pass "pass:$KEY_PASS" --ks-key-alias "$KEY_ALIAS" --out "$OUT" aligned.apk
"$BT/apksigner" verify "$OUT"
echo "[6/6] === BUILD OK: build/$OUT ==="
