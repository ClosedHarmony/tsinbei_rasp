# Builds librasp_core.so for every Android ABI and drops it into the Flutter plugin's jniLibs.
#
#   pwsh ./build-android.ps1                 # all ABIs, release
#   pwsh ./build-android.ps1 -Targets arm64-v8a,x86_64
#
# Requires: cargo, cargo-ndk (`cargo install cargo-ndk`) and an Android NDK
# (ANDROID_NDK_HOME, or any version under $ANDROID_HOME/ndk).
param(
    [string]$Ndk = $env:ANDROID_NDK_HOME,
    [string[]]$Targets = @('arm64-v8a', 'armeabi-v7a', 'x86_64'),
    [switch]$Debug
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not $Ndk) {
    $sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { 'E:\Android\SDK' }
    $Ndk = (Get-ChildItem "$sdk\ndk" -Directory | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1).FullName
}
if (-not (Test-Path $Ndk)) { throw "NDK not found: $Ndk (set ANDROID_NDK_HOME)" }
$env:ANDROID_NDK_HOME = $Ndk

$jniLibs = Join-Path $here 'tsinbei_rasp\android\src\main\jniLibs'
$crate = Join-Path $here 'rust\rasp-core'
$profile = if ($Debug) { 'debug' } else { 'release' }
Write-Host "cargo-ndk -> $jniLibs [$profile] targets: $($Targets -join ', ')"
# cargo-ndk reads the crate's manifest from the working directory.
Push-Location $crate
try {
    cargo ndk -t ($Targets -join ',') -o $jniLibs build --locked --profile $profile.Replace('debug','dev')
    if ($LASTEXITCODE -ne 0) { throw "cargo-ndk failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}
Get-ChildItem $jniLibs -Recurse -Filter *.so | ForEach-Object { "{0}  {1:N0} KB" -f $_.FullName.Substring($jniLibs.Length + 1), ($_.Length / 1KB) }
