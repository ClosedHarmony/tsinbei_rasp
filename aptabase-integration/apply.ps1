# Applies the RASP integration to a checkout of ClosedHarmony/aptabase_flutter.
#
#   pwsh ./apply.ps1 -Checkout E:\path\to\aptabase_flutter                 # local validation
#   pwsh ./apply.ps1 -Checkout ... -RaspUrl https://github.com/ClosedHarmony/tsinbei_rasp.git -RaspRef main -Version 0.6.0
#
# The tsinbei_rasp dependency is recorded as a path dependency (default: the sibling tree in
# rasp-sdk) unless -RaspUrl is given, in which case it becomes a git dependency (optionally
# pinned to -RaspRef). -Version rewrites the pubspec version. Idempotent.
param(
    [Parameter(Mandatory)] [string] $Checkout,
    [string] $RaspPath = "",
    [string] $RaspUrl = "",
    [string] $RaspRef = "",
    [string] $Version = ""
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $RaspPath -and -not $RaspUrl) { $RaspPath = Join-Path (Split-Path -Parent $here) 'tsinbei_rasp' }
$utf8 = New-Object Text.UTF8Encoding $false

function Patch($file, $anchor, $addition) {
    $t = [IO.File]::ReadAllText($file)
    # Insert with the file's own line endings so a CRLF checkout stays CRLF throughout.
    $nl = if ($t.Contains("`r`n")) { "`r`n" } else { "`n" }
    $addition = $addition.Replace("`r`n", "`n").Replace("`n", $nl)
    if ($t.Contains($addition)) { Write-Host "  already applied: $file"; return }
    if (-not $t.Contains($anchor)) { throw "anchor not found in $file : $anchor" }
    [IO.File]::WriteAllText($file, $t.Replace($anchor, $anchor + $nl + $addition), $utf8)
    Write-Host "  patched: $file"
}

# 1. The facade and its test (public library files live at the root of lib/, like the rest).
New-Item -ItemType Directory -Force "$Checkout\test" | Out-Null
Copy-Item "$here\aptabase_flutter\lib\rasp.dart" "$Checkout\lib\rasp.dart" -Force
Copy-Item "$here\aptabase_flutter\test\rasp_test.dart" "$Checkout\test\rasp_test.dart" -Force
Write-Host "  copied lib/rasp.dart, test/rasp_test.dart"

# 2. Public surface: import + export + `Aptabase.instance.rasp`.
$main = "$Checkout\lib\aptabase_flutter.dart"
Patch $main 'import "package:aptabase_flutter/random_string.dart";' 'import "package:aptabase_flutter/rasp.dart";'
Patch $main 'export "package:aptabase_flutter/init_options.dart";' 'export "package:aptabase_flutter/rasp.dart";'
Patch $main '  static final instance = Aptabase._();' "  /// Runtime application self-protection, see [AptabaseRasp].`n  static AptabaseRasp get rasp => AptabaseRasp.instance;"

# 3. Dependency and version.
$spec = "$Checkout\pubspec.yaml"
if ($RaspUrl) {
    # The package lives in the tsinbei_rasp/ subdirectory of its repository.
    $dep = "  tsinbei_rasp:`n    git:`n      url: $RaspUrl`n      path: tsinbei_rasp"
    if ($RaspRef) { $dep += "`n      ref: $RaspRef" }
} else {
    $dep = "  tsinbei_rasp:`n    path: $RaspPath"
}
Patch $spec '  shared_preferences: ^2.3.3' $dep
if ($Version) {
    $t = [IO.File]::ReadAllText($spec)
    $t = [regex]::Replace($t, '(?m)^version: .*$', "version: $Version")
    [IO.File]::WriteAllText($spec, $t, $utf8)
    Write-Host "  version -> $Version"
}
Write-Host "done."
