#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
JDK="${JAVA_HOME:?Set JAVA_HOME to a JDK 17 folder}"
BT="$SDK/build-tools/34.0.0"
PLATFORM="$SDK/platforms/android-34/android.jar"
export PATH="$JDK/bin:$PATH"
rm -rf build dist
mkdir -p build/gen build/classes build/dex build/res dist keys
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -o build/base.apk -I "$PLATFORM" --manifest AndroidManifest.xml build/res.zip \
  --java build/gen --min-sdk-version 26 --target-sdk-version 34 --version-code 1 --version-name 1.0
find java build/gen -name '*.java' > build/sources.txt
"$JDK/bin/javac" -source 8 -target 8 -classpath "$PLATFORM" -d build/classes @build/sources.txt
find build/classes -name '*.class' > build/classes.txt
"$BT/d8" --release --lib "$PLATFORM" --min-api 26 --output build/dex $(cat build/classes.txt)
python3 - <<'PY'
import zipfile
z = zipfile.ZipFile('build/base.apk', 'a')
z.write('build/dex/classes.dex', 'classes.dex')
z.close()
PY
"$BT/zipalign" -f 4 build/base.apk build/aligned.apk
if [ ! -f keys/hold-release.jks ]; then
  PASS="$(cat keys/password.txt 2>/dev/null || true)"
  if [ -z "$PASS" ]; then PASS="HoldPhoneGuard-2026"; printf '%s' "$PASS" > keys/password.txt; chmod 600 keys/password.txt; fi
  "$JDK/bin/keytool" -genkeypair -keystore keys/hold-release.jks -alias hold -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$PASS" -keypass "$PASS" -dname "CN=Hold Phone Guard, OU=Hold, O=IFENUELHTML, L=Lagos, ST=Lagos, C=NG" >/dev/null 2>&1
fi
PASS="$(cat keys/password.txt)"
"$BT/apksigner" sign --ks keys/hold-release.jks --ks-pass "pass:$PASS" --key-pass "pass:$PASS" --out dist/HoldPhoneGuard-1.0.apk build/aligned.apk
"$BT/apksigner" verify --verbose --print-certs dist/HoldPhoneGuard-1.0.apk | head -12
ls -lh dist/HoldPhoneGuard-1.0.apk
