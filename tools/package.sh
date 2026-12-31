#!/usr/bin/env bash
# Assemble a candidate in a clean checkout, without creating a tag or release.
set -euo pipefail
cd "$(dirname "$0")/.."
out=dist/release
mkdir -p "$out"
version=$(awk '/^version:/ {print $2}' tsinbei_rasp/pubspec.yaml | tr -d '\r')
test -n "$version"
python3 -c 'import json,sys; sys.exit(json.load(open("verifier/package.json"))["version"] != sys.argv[1])' "$version"
for path in prebuilt/{x64,arm64}/{rasp_core.dll,librasp_core.so} \
    android/src/main/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/librasp_core.so \
    ios/tsinbei_rasp/rasp_core.xcframework/{Info.plist,ios-arm64/librasp_core.a,ios-arm64_x86_64-simulator/librasp_core_sim.a} \
    macos/rasp_core.xcframework/{Info.plist,macos-arm64_x86_64/librasp_core.dylib} \
    ohos/libs/arm64-v8a/librasp_core.so; do
  test -s "tsinbei_rasp/$path" || { echo "Missing $path" >&2; exit 1; }
done
python3 tools/check-native.py tsinbei_rasp
tar --exclude=.dart_tool --exclude=build --exclude=ephemeral --exclude=Pods -czf "$out/sdk.tar.gz" tsinbei_rasp README*.md LICENSE THIRD-PARTY-NOTICES.md
tar -czf "$out/verifier.tar.gz" verifier/{*.js,package.json,package-lock.json,README.md} LICENSE
cp artifacts/ohos/tsinbei_rasp.har "$out/"
cd "$out"
tar -xOf tsinbei_rasp.har package/libs/arm64-v8a/librasp_core.so | cmp - ../../tsinbei_rasp/ohos/libs/arm64-v8a/librasp_core.so
tar -tzf sdk.tar.gz >/dev/null
tar -tzf verifier.tar.gz >/dev/null
sha256sum sdk.tar.gz verifier.tar.gz tsinbei_rasp.har > SHA256SUMS
sha256sum --check SHA256SUMS
