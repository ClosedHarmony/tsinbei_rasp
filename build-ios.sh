#!/usr/bin/env bash
# Builds the Rust core for iOS (device + simulator) and packs it into the xcframework the
# podspec / Package.swift vendor. Run on macOS before `flutter build ios`.
#
#   ./build-ios.sh            # release, all slices
#
# Requires: Xcode, cargo, and rustup targets
#   aarch64-apple-ios  aarch64-apple-ios-sim  x86_64-apple-ios
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CRATE="$HERE/rust/rasp-core"
OUT="$HERE/tsinbei_rasp/ios/tsinbei_rasp/rasp_core.xcframework"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cd "$CRATE"
cargo build --release --target aarch64-apple-ios
cargo build --release --target aarch64-apple-ios-sim
cargo build --release --target x86_64-apple-ios

# Apple-Silicon and Intel simulators share one slice; the device slice stays separate because
# it is also arm64 (an xcframework keeps the two arm64 slices distinguishable by platform).
lipo -create \
  target/aarch64-apple-ios-sim/release/librasp_core.a \
  target/x86_64-apple-ios/release/librasp_core.a \
  -output "$TMP/librasp_core_sim.a"

rm -rf "$OUT"
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/librasp_core.a -headers include \
  -library "$TMP/librasp_core_sim.a" -headers include \
  -output "$OUT"

echo "xcframework written to $OUT"
du -sh "$OUT"
