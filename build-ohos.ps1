# Requires the HarmonyOS SDK linker and sysroot configured for cargo.
param([string] $FlutterHar, [string] $OutputDirectory = "$PSScriptRoot/dist/ohos")
$ErrorActionPreference = 'Stop'
Push-Location "$PSScriptRoot/rust/rasp-core"
try {
    $target = 'aarch64-unknown-linux-ohos'
    cargo build --release --locked --target $target
    if ($LASTEXITCODE) { throw 'OHOS build failed' }
    $dir = (cargo metadata --format-version 1 --no-deps | ConvertFrom-Json).target_directory
    $out = New-Item -ItemType Directory -Force "$PSScriptRoot/tsinbei_rasp/ohos/libs/arm64-v8a"
    $strip = Join-Path $env:OHOS_HOME 'native/llvm/bin/llvm-strip.exe'
    & $strip -o "$out/librasp_core.so" "$dir/$target/release/librasp_core.so"
    if ($LASTEXITCODE) { throw 'OHOS library strip failed' }
} finally { Pop-Location }

if (!$FlutterHar) { return }
$flutter = (Resolve-Path -LiteralPath $FlutterHar).Path
$output = New-Item -ItemType Directory -Force $OutputDirectory
$stage = New-Item -ItemType Directory (Join-Path $output.FullName ([guid]::NewGuid().ToString('N')))
try {
    Copy-Item "$PSScriptRoot/tools/ohos-host/*" $stage.FullName -Recurse
    $module = New-Item -ItemType Directory "$stage/tsinbei_rasp"
    foreach ($item in 'build-profile.json5','hvigorfile.ts','index.ets','oh-package.json5','src','libs') {
        Copy-Item "$PSScriptRoot/tsinbei_rasp/ohos/$item" $module.FullName -Recurse
    }
    Copy-Item -LiteralPath $flutter -Destination "$stage/flutter.har"
    $manifest = Get-Content "$module/oh-package.json5" -Raw | ConvertFrom-Json
    $manifest.dependencies = @{}
    $manifest | Add-Member -NotePropertyName peerDependencies -NotePropertyValue @{'@ohos/flutter_ohos'='*'}
    $manifest | ConvertTo-Json -Depth 8 | Set-Content "$module/oh-package.json5" -Encoding utf8NoBOM
    Push-Location $stage.FullName
    try {
        ohpm install
        if ($LASTEXITCODE) { throw 'OHOS dependencies failed' }
        hvigorw --mode module -p 'module=tsinbei_rasp@default' -p buildMode=release assembleHar --no-daemon
        if ($LASTEXITCODE) { throw 'OHOS HAR build failed' }
        $har = "$module/build/default/outputs/default/tsinbei_rasp.har"
        $entries = tar -tf $har
        if ($LASTEXITCODE -or 'package/index.ets' -notin $entries -or 'package/libs/arm64-v8a/librasp_core.so' -notin $entries -or ($entries -match '\.har$')) {
            throw 'Incomplete HAR archive'
        }
        Copy-Item $har $output.FullName -Force
        Get-FileHash "$output/tsinbei_rasp.har"
    } finally { Pop-Location }
} finally { Remove-Item -LiteralPath $stage.FullName -Recurse -Force }
