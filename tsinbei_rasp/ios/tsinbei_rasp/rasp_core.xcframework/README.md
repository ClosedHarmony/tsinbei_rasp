# rasp_core.xcframework

This directory holds the iOS build of the Rust core (`rust/rasp-core`), vendored by
`tsinbei_rasp.podspec` and `Package.swift`. The device and simulator libraries are checked in.

Generate it on macOS with:

```sh
../../../build-ios.sh
```

Slices: `ios-arm64` (device) and `ios-arm64_x86_64-simulator` (fat arm64-sim + x86_64).
The module map in `include/` makes the C ABI importable from Swift as `import rasp_core`.
