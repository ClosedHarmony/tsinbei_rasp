# Requires the HarmonyOS SDK linker and sysroot configured for cargo.
$ErrorActionPreference = 'Stop'
Push-Location "$PSScriptRoot/rust/rasp-core"
try {
    $target = 'aarch64-unknown-linux-ohos'
    cargo build --release --locked --target $target
    if ($LASTEXITCODE) { throw 'OHOS build failed' }
    $dir = (cargo metadata --format-version 1 --no-deps | ConvertFrom-Json).target_directory
    $out = New-Item -ItemType Directory -Force "$PSScriptRoot/tsinbei_rasp/ohos/libs/arm64-v8a"
    Copy-Item "$dir/$target/release/librasp_core.so" $out.FullName
} finally { Pop-Location }
