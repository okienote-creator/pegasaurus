#!/usr/bin/env bash
# Builds Pegasaurus-2.0.apk with only the Android SDK (no Gradle).
# Usage: ANDROID_HOME=/path/to/sdk ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
SDK="${ANDROID_HOME:?set ANDROID_HOME to your Android SDK}"
BT="$SDK/build-tools/35.0.0"; JAR="$SDK/platforms/android-35/android.jar"
# Phones refuse a rules file without "format": 1, and nothing would show it: stop here instead.
python3 -I -c 'import json; assert json.load(open("rules/rules.json"))["format"] == 1' || { echo "rules/rules.json is broken"; exit 1; }
OUT=build; rm -rf "$OUT"; mkdir -p "$OUT/res" "$OUT/gen" "$OUT/classes" "$OUT/dex"

cp pc/tools/known-malware.txt app/assets/known-malware.txt   # one list for both apps
"$BT/aapt2" compile --dir app/res -o "$OUT/res/res.zip"
"$BT/aapt2" link -I "$JAR" --manifest app/AndroidManifest.xml -A app/assets \
    --java "$OUT/gen" -o "$OUT/unsigned.apk" "$OUT/res/res.zip" --auto-add-overlay
javac -nowarn -encoding UTF-8 -source 11 -target 11 -Xlint:-options -cp "$JAR" -d "$OUT/classes" \
    $(find app/src "$OUT/gen" -name '*.java')
"$BT/d8" --release --min-api 26 --lib "$JAR" --output "$OUT/dex" $(find "$OUT/classes" -name '*.class')
cp "$OUT/unsigned.apk" "$OUT/with-dex.apk"
(cd "$OUT/dex" && zip -q -j ../with-dex.apk classes.dex)
"$BT/zipalign" -f -p 4 "$OUT/with-dex.apk" "$OUT/aligned.apk"

KS="${KEYSTORE:-pegasaurus-release.jks}"
# The key's password is never written in this file: set KS_PASS, or type it when asked.
if [ -z "${KS_PASS:-}" ]; then read -r -s -p "Signing key password: " KS_PASS; echo; fi
export KS_PASS
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -storepass:env KS_PASS -keypass:env KS_PASS -alias pegasaurus \
    -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=Pegasaurus, O=okie" >/dev/null 2>&1
  echo "Created signing key $KS (keep it: future updates must be signed with it)"
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass env:KS_PASS --ks-key-alias pegasaurus \
    --out Pegasaurus-2.0.apk "$OUT/aligned.apk"
"$BT/apksigner" verify Pegasaurus-2.0.apk && ls -l Pegasaurus-2.0.apk
