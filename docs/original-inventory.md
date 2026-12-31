# Historical inventory for 0.1.0 (superseded, do not use the integration snippets)

A drop-in replacement for [talsec/Free-RASP-Flutter](https://github.com/talsec/Free-RASP-Flutter)
built on the MIT Dart layer of freeRASP with the API renamed to `Rasp`, `RaspConfig`, `AndroidConfig`, `IOSConfig`, `ThreatCallback`
but replaces the closed-source engines with an open Rust core plus thin Kotlin / Swift adapters.
Reports go to **your own Aptabase** instead of Talsec's backend; there is no licensing,
remote config or Rasp plugin.

| Layer | Android | iOS | Windows / Linux / macOS |
|---|---|---|---|
| Dart API (`tsinbei_rasp`) | platform channel `com.tsinbei.rasp/*` | same | `dart:ffi` into `rasp_core` |
| Native core (`rust/rasp-core`) | `jniLibs/<abi>/librasp_core.so` via JNI | `rasp_core.xcframework` | bundled by the plugin's CMake / podspec |
| Platform adapter (Kotlin / Swift) | APK signing block, key attestation, emulator, VPN, malware scan, screenshots | Keychain, Secure Enclave, App Store receipt, proxy scope, screenshots | — (everything lives in Rust) |
| Analytics (Aptabase facade) | `rasp_<threat>` events with `severity`, `reason`, `stage`, details — via `Aptabase.instance.rasp` in the forked `aptabase_flutter` | same | same |

## Layout

```
rasp-sdk/
├── rust/rasp-core/          crate: checks/, platform/{android,apple,linux,windows}.rs, ffi.rs, jni.rs, include/rasp_core.h
├── tsinbei_rasp/                Flutter plugin (Dart API + Kotlin + Swift + desktop bundling shells)
│   ├── lib/                 Dart: rasp.dart (the `Rasp` singleton), models/, enums/, desktop_rasp_binding.dart
│   ├── android/             Kotlin adapter (com.tsinbei.rasp.core.*) + plugin shell (com.tsinbei.rasp.flutter.*)
│   │                        + committed jniLibs/<abi>/librasp_core.so
│   ├── ios/                 Swift adapter + podspec (vendors rasp_core.xcframework) + Package.swift
│   ├── windows|linux/       CMake shells that bundle the prebuilt core (ffiPlugin: true)
│   ├── prebuilt/            committed desktop cores (rasp_core.dll / librasp_core.so)
│   ├── macos/               podspec + Package.swift (vendored library)
│   ├── example/             minimal app: Android + iOS + desktop, with Aptabase forwarding
│   └── test/                wire-format tests
├── aptabase-integration/    `Aptabase.instance.rasp` facade + apply.ps1: merges RASP into the forked aptabase_flutter
├── build-android.ps1        cargo-ndk -> tsinbei_rasp/android/src/main/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}
├── build-ios.sh             (macOS) cargo + lipo + xcodebuild -create-xcframework
├── build-desktop.ps1/.sh    Windows DLL / Linux .so / macOS xcframework -> tsinbei_rasp/prebuilt, tsinbei_rasp/macos
├── THIRD-PARTY-NOTICES.md   Duck Detector catalog data (Apache-2.0), freeRASP Dart layer (MIT)
└── LICENSE
```

## Build

| Target | Command | Produces |
|---|---|---|
| Android | `pwsh ./build-android.ps1` (needs NDK + `cargo install cargo-ndk`) | `tsinbei_rasp/android/src/main/jniLibs/<abi>/librasp_core.so` |
| iOS | `./build-ios.sh` (macOS, rustup targets `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`) | `tsinbei_rasp/ios/tsinbei_rasp/rasp_core.xcframework` |
| Windows | `pwsh ./build-desktop.ps1` | `tsinbei_rasp/prebuilt/{x64,arm64}/rasp_core.dll` |
| Linux / macOS | `./build-desktop.sh` | `tsinbei_rasp/prebuilt/<arch>/librasp_core.so`, `tsinbei_rasp/macos/rasp_core.xcframework` |

The prebuilt cores are **committed**, so an app that depends on `tsinbei_rasp` (git dependency)
needs no Rust toolchain. Vendored today: Android `arm64-v8a` / `armeabi-v7a` / `x86_64` and
Windows `x64`. Still to build on their host OS and commit: the iOS and macOS xcframeworks
(`build-ios.sh`, `build-desktop.sh` on a Mac), Linux `librasp_core.so` (`build-desktop.sh`) and
Windows `arm64`. Until then, builds for those platforms stop at the plugin's bundling shell with
a "prebuilt core missing" message. Rebuild a core with the commands above and commit the result
together with the Rust change that produced it.

Then use the plugin like any Flutter plugin (git dependency; from this repository:
`git: {url: ..., path: tsinbei_rasp}`). The desktop CMake shells fail the build with a clear
message if the prebuilt core is missing.

Core checks on the host: `cargo test`, `cargo clippy --all-targets`,
`cargo run --release --example scan` (prints one scan as JSON — a quick look at what the
core sees on your machine).

## Usage

```dart
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

await Rasp.instance.start(RaspConfig(
  watcherMail: 'security@example.com',            // kept for API parity; an optional operator contact
  isProd: true,
  androidConfig: AndroidConfig(packageName: 'sb.whu.luotopia', certificateHashes: [...], supportedAlternativeStores: [...]),
  iosConfig: IOSConfig(appBundleIds: ['sb.whu.luotopia'], appTeamId: 'TEAMID'),
  desktopConfig: DesktopConfig(                   // new: Windows / Linux / macOS pins
    expectedSigner: '<Apple team id | Authenticode thumbprint>',
    ntpHosts: ['pool.ntp.org'],
    disabledThreats: ['virtualization'],
    harden: false,                                // opt-in PR_SET_DUMPABLE / PT_DENY_ATTACH / mitigation policies
  ),
));

// Legacy callbacks — unchanged, including onBootloader and onObfuscationIssues.
Rasp.instance.attachListener(ThreatCallback(
  onHooks: () {}, onDebug: () {}, onPrivilegedAccess: () {}, /* ... */
  onInjection: () {}, onElevation: () {}, onVirtualization: () {}, onSignatureInvalid: () {}, // new
));

// Structured events (every platform, every phase) — what Aptabase consumes.
Rasp.instance.events.listen((RaspEvent e) {
  debugPrint('${e.threat.name} ${e.severity.name} ${e.reason} ${e.details}');
});

await Rasp.instance.storeExternalId(installId);   // correlation id (Aptabase install id)
```

What changed relative to upstream:

* `RaspConfig.watcherMail` is optional; `killOnBypass` is accepted but the SDK never
  terminates the process — the app decides how to react.
* `desktopConfig` (new) and desktop support (Windows / Linux / macOS) through the same API.
* New threats: `injection`, `functionHook`, `elevation`, `virtualization`, `signatureInvalid`, `inspector`,
  and `suspiciousApp` (Android: a catalogued tool is installed — root manager, hook framework,
  app hider, repack tool, Xposed module, virtualization host; comes with its own
  `ThreatCallback.onSuspiciousApp` so an installed tool is not mistaken for an active hook).
* `Rasp.instance.events` is a `Stream<RaspEvent>` (threat, severity, reason, details, stage);
  detections found before the first listener attaches are replayed.
* `Rasp.instance.getExternalId()`, `Rasp.instance.stop()` (desktop periodic scan).
* `decryptPackedData` is Android-only upstream and unsupported here (no backend to unpack for).
* The Talsec Gradle plugin is not needed: it only fetched Talsec's licensed SDK and minted
  `lcs.ts`, and this SDK uses neither.

### App catalog (Android)

`Rasp.instance.events` emits `Threat.suspiciousApp` with `details = {package, app, category,
methods, otherProfile}` (reason `app_catalog`), `root_manager` with `{package, family, anchors}`,
`app_catalog_history` (packages changed since boot), and `debug_install_record` (OPPO / OnePlus /
realme debug-install settings). Severity follows the category:

| Category | Severity | Examples |
|---|---|---|
| `hookFramework`, `appHideTool`, `rootManager`, `rootTool` | critical | LSPosed, LSPatch, Magisk, KernelSU / SukiSU / APatch / SKRoot, Hide My Applist, SuperSU |
| `modTool`, `deviceIdModification`, `locationSpoof`, `chatHook`, `systemModification`, `backgroundControl`, `misc`, `virtualizationHost` | warning | Lucky Patcher, MT Manager, Fake Location, QAuxiliary, HyperCeiler, Thanox, Scene, VMOS, Parallel Space |
| `privacyBypass`, `terminalDev` | info | Shizuku, Storage Isolation, Termux |

`methods` lists every independent path that saw the package: `packageManager`, `launcher`
(another profile), `dataDir` (`/data/data/<pkg>` exists but is denied — works without package
visibility and through hiding modules), `specialPath`, `ownPath` (we run inside that host).
Running inside a virtualization host is additionally reported as `MultiInstance` critical.

The catalog comes from Duck Detector (Apache-2.0, see `THIRD-PARTY-NOTICES.md`). The plugin's
manifest declares `<queries>` for every catalogued package; a host that trims that list keeps
the `dataDir`, `specialPath` and `ownPath` paths. `Rasp.instance.addToWhitelist(pkg)` removes a
package from both this catalog and the `onMalware` scan.

What was deliberately *not* taken from that project: timing side channels (Binder, cold-start
I/O, SRCU, prctl), mount-namespace and SELinux policy probes, the online TEE revocation refresh,
heap-residue scanning, and two probes that need `QUERY_ALL_PACKAGES` to avoid false positives
(`getpriority` hidden-UID scan, default-IME visibility) — a permission Google Play does not
grant to ordinary apps. Nothing in the SDK calls Google services: key attestation uses the SoC's
Keymaster, and the only network access is the optional NTP drift check.

### Aptabase

RASP ships inside the forked Aptabase SDK (`ClosedHarmony/aptabase_flutter`) as
`Aptabase.instance.rasp` — see `aptabase-integration/README.md` for how it is applied:

```dart
import 'package:aptabase_flutter/aptabase_flutter.dart';

await Aptabase.instance.init('A-XXXXXXXX');      // consent gate applies to RASP events too
await Aptabase.instance.rasp.start(config);      // forwards each detection, repeats throttled (30 min)
Aptabase.instance.rasp.events.listen((e) => print('${e.threat.name} ${e.reason}'));
```

Every detection becomes `trackEvent('rasp_<threat>', props: {reason, severity, stage, ...details})`.
(An earlier standalone glue package, `aptabase_rasp`, is superseded by this facade and kept
outside this tree.)
The queries and the Security page live in the ClosedHarmony/aptabase fork; see
`aptabase-integration/README.md`.

## Detection inventory

Severity is a recommendation; the app decides. Events carry `reason` and `details` so a
dashboard can tell a `root_binary` from a `magisk_mount`.

| Threat | Android (Rust + Kotlin) | iOS (Rust + Swift) | Desktop (Rust) |
|---|---|---|---|
| PrivilegedAccess | su/Magisk/KernelSU paths, `ro.*` props, kernel version, mount table, process uid, **spoofing-module residue properties** (`persist.sys.pihooks_*`, `persist.sys.pixelprops.*`); seccomp mode 0 → MultiInstance | jailbreak paths (rootful / rootless / roothide `.jbroot`), `fork()` sandbox probe, `/Developer` DDI, URL schemes (need `LSApplicationQueriesSchemes`) | macOS SIP bits; Linux/Windows → `Elevation` |
| Debug | `Debug.isDebuggerConnected`, per-thread `TracerPid`, `FLAG_DEBUGGABLE` | `csops` `CS_DEBUGGED` (sticky), `P_TRACED` via `sysctl`, parent ≠ launchd, exception ports | `TracerPid` per thread, PEB `BeingDebugged`/`NtGlobalFlag`, `ProcessDebugPort/ObjectHandle/Flags`, DR0-DR7 hardware breakpoints, ASLR off, `_dl_debug_state` int3 |
| Hooks | Xposed/LSPosed/SandHook/Epic/YAHFA/Substrate/Frida classes, live `XposedBridge` state, **ART `Modifier.NATIVE` audit of pure-Java framework methods**, framework uncaught-exception handler, class-loader chain, stack frames, LSPatch shared libs, loaded images, **Zygisk/Riru/Magisk loader residue in maps and FDs**, threads, port 27042 | dyld images, `LC_LOAD_DYLIB` audit (`.jbroot`, `@rpath` resolved outside the bundle), Frida threads, port 27042, `DYLD_*` env | loaded modules vs address space (manual-mapped / `memfd:` / private PE images), GLib/Frida threads, loader env (`LD_PRELOAD`, `LD_AUDIT`, `DYLD_*`), analysis-tool processes, IFEO / AppInit / `ld.so.preload` |
| FunctionHook (native) | **libc symbol resolution** (`dlsym` landing outside libc or in anonymous memory), **entry-prologue decode** (`LDR X16;BR X16`, `B` leaving the image, `BRK` at entry), **crash-signal handlers in anonymous memory** | — | same on Linux |
| AppIntegrity / SignatureInvalid | APK Signing Block parsed from disk **and** `PackageManager` (LSPatch `SigBypass` cross-check), pinned cert hashes, key attestation (challenge, security level, Root of Trust, patch levels), **`Build.*` fields vs native property area** | `csops` team id vs pin, bundle frameworks' team id (Security framework), `CS_VALID` | Authenticode of exe + bundled DLLs (WinVerifyTrust), executable SHA-256 pin, framework team (macOS) |
| Bootloader | attestation `deviceLocked` / `verifiedBootState`, `ro.boot.*`, **`ro.boot.vbmeta.digest` equal to the digest of empty input, veritymode, `partition.system.verified`, Samsung warranty bit / Knox** | — | — |
| ObfuscationIssues | `libapp.so` keeps `package:` URIs, debug kernel bundled | same heuristic (Rust) | same heuristic + `kernel_blob.bin` in release |
| SuspiciousApp | **Built-in catalog** (≈140 packages in 13 categories, 12 virtualization hosts, 7 root-manager families) observed through PackageManager, `LauncherApps` (other profiles), **bare `stat` of `/data/data/<pkg>`**, tool-specific files, our own process paths, `getChangedPackages(0)` history, OPPO `debug_package`; **root managers identified by signing certificate** (KernelSU / SukiSU / BakaSU / KSU-Next), `libksud.so`-style payloads, Application class | — | — |
| UnofficialStore | installer / initiator / originator vs trusted list | App Store receipt vs `embedded.mobileprovision` | — |
| SecureHardwareNotAvailable | attestation security level, `KeyInfo.isInsideSecureHardware` (SoC Keymaster; no Google services involved) | Secure Enclave key creation | — |
| DeviceBinding / deviceID | AndroidKeyStore key + `ANDROID_ID` (prod only) | Keychain `ThisDeviceOnly` item + IDFV | — |
| Simulator / Virtualization | Build constants, emulator files, props, cpuinfo, mounts, **native bridge (`libhoudini` / ndk_translation), `Build.SUPPORTED_ABIS` vs abilist, virtualization-host catalog and host token in own paths** | simulator env | DMI / cpuinfo / WSL (Linux), firmware vendor + hypervisor (Windows), `hw.model` / `kern.hv_vmm_present` / Rosetta (macOS), container / Flatpak / Snap / AppImage |
| DevMode / AdbEnabled | `DEVELOPMENT_SETTINGS_ENABLED`, `ADB_ENABLED`, **adbd alive via `/dev/socket/adbd` stat and the `@jdwp-control` abstract socket, USB sticky broadcast, `init.svc.adbd`, network-ADB port props**; **custom ROM and custom-kernel markers** | — | `__COMPAT_LAYER`, Yama scope, `perf_event_paranoid`, custom-kernel marker |
| SystemVPN | `TRANSPORT_VPN`, tun/ppp interfaces | `CFNetworkCopySystemProxySettings` scope, ppp/ipsec interfaces | tun/wg/ppp interfaces |
| Passcode | `KeyguardManager.isDeviceSecure` | `LAContext.deviceOwnerAuthentication` | — |
| UnsecureWiFi / LocationSpoofing / Automation / MultiInstance | Wi-Fi security type, mock-location app/fix, accessibility services & `/proc` tools, work profile / virtual container / **running inside a virtualization host** | — | — |
| TimeSpoofing | wall vs monotonic anchor (persisted) + NTP (hosts tried in order; defaults reachable from mainland China) | same | same |
| Screenshot / ScreenRecording | `ScreenCaptureCallback` (API 34), `ScreenRecordingCallback` (API 35) | screenshot notification, `UIScreen.isCaptured` | — |
| Malware (`onMalware`) | suspicious-app scan (names, hashes, permissions, install source, scope, reasons) | — | — |
| Injection / FunctionHook / Elevation / SignatureInvalid / Inspector | Rust findings merged into the same stream | same | same |

Each phase (`fast` → `critical` → `postponed`) is announced on `onRaspExecutionState` with
the upstream codes; the postponed phase re-runs every two minutes while the app is active.

## Verification performed on this machine

* Rust core: `cargo test` (5), `cargo clippy --all-targets` clean, `cargo check` for
  `x86_64/aarch64-pc-windows-msvc`, `aarch64-linux-android`, `x86_64-unknown-linux-gnu`,
  `aarch64-apple-ios`, `aarch64-unknown-linux-ohos`; `examples/scan` on Windows prints one
  `hypervisor_present` info event on a clean host (Microsoft Hv = Hyper-V/VBS).
* Android: `build-android.ps1` → 3 ABIs; a scratch Flutter app referencing the plugin builds
  `app-debug.apk` with `lib/*/librasp_core.so` inside and the 141 catalogued `<queries>`
  packages merged into the manifest.
* Windows: scratch app `flutter build windows` with the FFI plugin; the CMake shell bundles
  `rasp_core.dll`; one scan flows back as a `RaspEvent` through `Rasp.instance.events`.
* Dart: `flutter test` (4 wire-format tests), `flutter analyze` without errors/warnings
  (upstream `very_good_analysis` style infos remain).
* Not executed here (no macOS / device): iOS and Linux/macOS builds, on-device runs.
  The iOS Swift adapter is written against the public SDK and the Rust side compiles for
  `aarch64-apple-ios`; expect a first-run fix-up on a Mac.

## Not implemented (roadmap)

Stronger primitives that are not wired in yet: `dyld_all_image_infos` cross-check,
GOT/`__la_symbol_ptr` integrity on Apple, memory scanning for Frida strings, App Attest /
DeviceCheck, sibling-tracer ptrace slot holding, seccomp/Landlock sandboxes, out-of-process
watchdog, and on Android the `PT_GNU_RELRO` remap check (LSPlt / BreZygisk `plti`) and the
maps-gap `mincore` scan for hidden VMAs. These are the roadmap; the facts they need are already
shaped for it (`HostFacts.unknown_exec_regions`, `code_signature_flags`, `environment_facts`).
