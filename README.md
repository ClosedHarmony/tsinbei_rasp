# Tsinbei RASP

## Startup health

Await `Rasp.instance.start(config)` and inspect `health`. Unsupported platforms report `unsupported`. On OHOS and desktop, a missing library, rejected initialization or failed scan reports `failed` and lets the host continue. A configured OHOS signer query that fails, times out after three seconds or returns malformed data yields `degraded` if the scan completes. A valid mismatched fingerprint emits `bundle_signer_mismatch`. Android and iOS configuration errors can still throw. Dart cannot recover from a native process crash. Enforce sensitive operations on the server.

## Measuring a local build

The Mobile packaged scan workflow checks two deliberately incorrect identities, then restarts with the generated host ID and, on Android, the debug APK certificate. Weekly jobs run 20 matching starts and keep the app foregrounded for 30 minutes. Manual runs accept `soak_minutes` from 3 to 30. Download `mobile-samples-*` for JSON lines with process RSS, latency, health and reason codes. Android `rssBytes` comes from `/proc/self/status`, with `dartRssBytes` retained for comparison on 16 KiB devices. `scanReports` counts native reports, including degraded scans, and resets on stop. These controls cover identity errors only. Emulator warnings and process memory do not establish fleet false-positive rates or power consumption.

Run `bash tools/package.sh` on Linux in a clean checkout to assemble and checksum the SDK, verifier and HAR in `dist/release`. Native CI replaces the checked-in Android, desktop and Apple libraries with the workflow builds before packaging. Only version tags can create a draft release.

From the repository root, run `python tools/benchmark.py tsinbei_rasp/prebuilt/x64/rasp_core.dll` on Windows or `python3 tools/benchmark.py tsinbei_rasp/prebuilt/x64/librasp_core.so` on Linux. Use the library matching your Python architecture. The JSON records library loading and initialization, first scan, 30 warm scans, CPU time and process RSS in bytes. Timings include FFI and JSON decoding. The test checks a matching Python executable hash and an intentionally incorrect one. These measurements include the host process and do not measure app launch time or battery use.

In a generated Android or iOS example host, run `flutter test integration_test/scan_test.dart -d DEVICE_ID --dart-define=SCAN_RUNS=10 -r expanded`. Each `RASP_SAMPLE` records start and terminal health latency from the same origin in microseconds, process RSS and reason codes. Restarts reuse the same process. The mismatched application ID is intentional.

[中文接入说明](README.zh-CN.md) · [Flutter example](tsinbei_rasp/example/lib/main.dart) · [Attribution](THIRD-PARTY-NOTICES.md)

Rust runtime risk checks with a Flutter API. No analytics SDK, GMS, remote license or Talsec service is required. Mobile time checks may contact NTP servers. Use a pinned Git revision and `path: tsinbei_rasp`. The optional analytics adapter lives in [aptabase_flutter](https://github.com/ClosedHarmony/aptabase_flutter). The old `aptabase-integration` snapshot is for 0.1 only.

```dart
final engine = Rasp.instance;
final health = engine.healthChanges.listen((s) => debugPrint(s.name));
final findings = engine.events.listen((e) => debugPrint(e.threat.name));
await engine.start(config); // supply your own signing identities as in the example
// At teardown
engine.stop();
await health.cancel();
await findings.cancel();
```

Read `engine.health` for the current state. A mobile `start` can return during `scanning`. `noFindings` means the configured scan completed without reported findings. Individual probes can be unavailable. `findings` persists for the scan session. `failed`, `unsupported`, `degraded`, `stopped` and `uninitialized` give no assurance. Never authorize from client events. Keep raw details local.

## Evidence

The independent [Node.js verifier](verifier/README.md) handles Android Key Attestation and Apple App Attest enrollment and assertions. Tests exercise untrusted certificates, software signatures and replay rejection. Successful hardware proofs remain unverified.

`attestApple` requires the App Attest entitlement and a supported iOS device. Supply a server-issued challenge and a `verifyOnServer` callback. Enroll once without `keyId`, then use the server-accepted key ID for assertions. The server verifies Apple's attestation chain, app identity, environment and challenge binding at enrollment, then verifies each assertion over the new challenge and enforces an increasing counter. Do not enroll on every launch. Neither adapter grants local privileges or supplies a hosted verifier.

`isFresh` requires a completed scan within five minutes and a current `findings` or `noFindings` state. This local indicator cannot establish server trust. Mobile network time checks default to off. Supply up to three `mobileNtpHosts` to opt in. Drift comparisons use a process-local monotonic clock, so a previous process's timestamps are never restored.

`attestAndroid(issueChallenge: ..., verifyOnServer: ...)` requests a 16–128 byte challenge from your host and passes a leaf-first DER certificate chain to your backend callback. The temporary key is deleted. This supplies no persistent proof of possession. On the server validate the chain against maintained trust anchors and revocation data, app package and signing identity, hardware security level and verified boot. Check freshness and atomically consume the challenge bound to account, session and action. Enforce authorization on that server. Missing proof stays unverified. No certificate or challenge belongs in analytics.

## Build and validation

Run `cargo test --locked --manifest-path rust/rasp-core/Cargo.toml` and `flutter test` inside the plugin. For native Flutter tests add the matching `prebuilt` directory to the loader path and use `--dart-define=RASP_NATIVE=true`.

| Platform | Build | Local verification |
|---|---|---|
| Windows | `./build-desktop.ps1` | Packaged x64 Flutter app tested, ARM64 cross-built in CI, no ARM64 device test |
| Linux | `bash build-desktop.sh` | Packaged x64 Flutter app tested under Xvfb, ARM64 Rust ABI in CI |
| Android | `./build-android.ps1` with cargo-ndk | 3 ABIs built. API 35 x86_64 emulator passed package and certificate controls and 30 minutes of foreground scans. Hardware proof unverified on devices |
| macOS | `bash build-desktop.sh` on Mac | Universal dylib. Packaged Flutter app detected an executable hash mismatch on a macOS CI runner without DYLD_LIBRARY_PATH |
| iOS | `bash build-ios.sh` on Mac | ARM64 device and universal simulator libraries built. Simulator passed bundle ID controls and 30 minutes of foreground scans. No physical device validation |
| HarmonyOS NEXT | `./build-ohos.ps1 -FlutterHar /path/to/flutter.har -OutputDirectory artifacts/ohos` | ARM64 Rust + unsigned release HAR compiled, no device run. Shared Unix probes are limited by sandbox access. Use `DesktopConfig.expectedSigner` for the bundle certificate SHA-256 fingerprint. |
| Web | No engine | Unsupported |

The HAR build requires Windows PowerShell Core 7, `ohpm`, `hvigorw`, `OHOS_HOME` pointing to the OpenHarmony SDK directory and the Rust `aarch64-unknown-linux-ohos` target with the SDK linker and sysroot. The host provides `@ohos/flutter_ohos`. The [unsigned HAR](artifacts/ohos/tsinbei_rasp.har) excludes the Flutter runtime. CI checks its entry point and native library against the checkout. Review device results before tagging.

[Mobile run 53024090564](https://github.com/ClosedHarmony/tsinbei_rasp/actions/runs/53024090564) at `073b168` recorded two intentional mismatches, 20 matching starts and 60 foreground samples per platform. Android returned `degraded` with 14 periodic reports. iOS returned `findings` with 15. Both hosts retained emulator and runtime warnings.

`blockScreenCapture` requests Android window protection. iOS supports capture notifications only. Enabling blocking on other platforms throws `UnsupportedPlatformException`.
