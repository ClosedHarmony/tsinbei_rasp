#!/usr/bin/env bash
# Builds the Rust core for the current desktop host and places the library where the
# Flutter plugin bundles it (Linux: lib/librasp_core.so, macOS: rasp_core.xcframework).
#
#   ./build-desktop.sh            # release, host arch (+ universal2 on macOS when both rustup
#                                 # targets are installed: x86_64-apple-darwin, aarch64-apple-darwin)
#
# Requires: cargo, a C toolchain (Linux) or Xcode (macOS).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CRATE="$HERE/rust/rasp-core"
OUT="$HERE/tsinbei_rasp/prebuilt"
TARGET_DIR="$(cd "$CRATE" && cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"

cd "$CRATE"
case "$(uname -s)" in
  Linux)
    cargo build --release
    ARCH="$(uname -m)"
    DEST="$OUT/$([ "$ARCH" = "aarch64" ] && echo arm64 || echo x64)"
    mkdir -p "$DEST"
    cp "$TARGET_DIR/release/librasp_core.so" "$DEST/librasp_core.so"
    echo "built $DEST/librasp_core.so"
    ;;
  Darwin)
    cargo build --release --target aarch64-apple-darwin
    cargo build --release --target x86_64-apple-darwin
    TMP="$(mktemp -d)"
    lipo -create \
      "$TARGET_DIR/aarch64-apple-darwin/release/librasp_core.dylib" \
      "$TARGET_DIR/x86_64-apple-darwin/release/librasp_core.dylib" \
      -output "$TMP/librasp_core.dylib"
    install_name_tool -id '@rpath/librasp_core.dylib' "$TMP/librasp_core.dylib"
    codesign --force --sign - "$TMP/librasp_core.dylib"
    XCF="$HERE/tsinbei_rasp/macos/rasp_core.xcframework"
    rm -rf "$XCF"
    xcodebuild -create-xcframework -library "$TMP/librasp_core.dylib" -headers include -output "$XCF"
    rm -rf "$TMP"
    echo "built $XCF"
    ;;
  *)
    echo "Unsupported host: $(uname -s). On Windows use build-desktop.ps1." >&2
    exit 1
    ;;
esac
