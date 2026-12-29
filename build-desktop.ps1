# Builds the Rust core for Windows (x64 and arm64) and places the DLLs where the Flutter
# plugin's windows/CMakeLists.txt bundles them next to the app executable.
#
#   pwsh ./build-desktop.ps1            # x64 + arm64 if the rustup target is installed
#   pwsh ./build-desktop.ps1 -Targets x86_64-pc-windows-msvc
#
# Requires: cargo, MSVC build tools (and `rustup target add aarch64-pc-windows-msvc` for arm64).
param(
    [string[]]$Targets = @('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc'),
    [switch]$Debug
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$crate = Join-Path $here 'rust\rasp-core'
$out = Join-Path $here 'tsinbei_rasp\prebuilt'
$profile = if ($Debug) { 'debug' } else { 'release' }

Push-Location $crate
try {
    $targetDir = (cargo metadata --format-version 1 --no-deps | ConvertFrom-Json).target_directory
    $built = 0
    foreach ($t in $Targets) {
        cargo build --$profile --target $t
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "cargo build failed for $t (toolchain for that target missing?); skipping"
            continue
        }
        $built++
        $arch = if ($t -like 'aarch64*') { 'arm64' } else { 'x64' }
        $dest = Join-Path $out "$arch"
        New-Item -ItemType Directory -Force $dest | Out-Null
        Copy-Item (Join-Path $targetDir "$t\$profile\rasp_core.dll") (Join-Path $dest 'rasp_core.dll') -Force
        Write-Host "built $arch <- $t"
    }
    if ($built -eq 0) { throw "no target could be built" }
} finally {
    Pop-Location
}
Get-ChildItem $out -Recurse -Filter rasp_core.dll | ForEach-Object { "{0}  {1:N0} KB" -f $_.FullName.Substring($out.Length + 1), ($_.Length / 1KB) }
