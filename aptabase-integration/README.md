# Archived integration for 0.1

For current projects use [ClosedHarmony/aptabase_flutter](https://github.com/ClosedHarmony/aptabase_flutter) and `Aptabase.rasp`. The historical patch below overwrites SDK files. Do not apply it to a current checkout.

此目录仅保留 0.1 版集成记录。新项目请直接使用独立的 `aptabase_flutter` 仓库。

RASP ships inside the forked Aptabase SDK ([ClosedHarmony/aptabase_flutter]) as a facade over
this package. The dependency chain is:

```
app ──▶ aptabase_flutter (ClosedHarmony fork) ──▶ tsinbei_rasp (this package)
```

`aptabase_flutter` stays a pure Dart package on Android / iOS / desktop / web; the detection
engine is pulled in as an ordinary plugin dependency.

## Apply to a checkout of `aptabase_flutter`

```powershell
pwsh ./aptabase-integration/apply.ps1 -Checkout E:\path\to\aptabase_flutter `
    -RaspUrl https://github.com/ClosedHarmony/tsinbei_rasp.git -RaspRef v0.1.0 -Version 0.6.0
```

* `-RaspUrl` + `-RaspRef` record a git dependency pinned to a tag (the package lives in the
  `tsinbei_rasp/` subdirectory of its repository; the script sets `path:` accordingly).
* Omit both to use a `path:` dependency on the sibling `tsinbei_rasp/` tree instead — that is
  for local validation only.
* `-Version` rewrites the pubspec version; omit it to keep the current one.

The script is idempotent and preserves the checkout's line endings.

### What it changes

| File | Change |
|---|---|
| `lib/rasp.dart` (new) | `AptabaseRasp`: starts the engine and forwards each detection through `Aptabase.instance.trackEvent` |
| `test/rasp_test.dart` (new) | 3 tests: forwarding shape, throttling, no-op on an unsupported platform |
| `lib/aptabase_flutter.dart` | +4 lines: import, export, `static AptabaseRasp get rasp` |
| `pubspec.yaml` | +2 lines: the `tsinbei_rasp` dependency (and the version, if given) |

`example/pubspec.lock` and the generated plugin registrants change as a consequence.

## API

```dart
import 'package:aptabase_flutter/aptabase_flutter.dart';

await Aptabase.instance.init('A-XXXXXXXX');
await Aptabase.instance.rasp.start(
  RaspConfig(androidConfig: AndroidConfig(...), iosConfig: IOSConfig(...)),
);
Aptabase.instance.rasp.events.listen((e) => debugPrint('${e.threat.name} ${e.reason}'));
```

* Forwarding goes through `trackEvent`, so it obeys the Aptabase consent gate; detection itself
  is local and keeps running.
* A finding with the same `(threat, reason, details)` is forwarded once per `repeatInterval`
  (default 30 min; `Duration.zero` forwards every re-report).
* `start` on a platform without an engine (web, HarmonyOS) is a no-op that logs once.
* `attachListener(ThreatCallback)` keeps the freeRASP-style callback API on the same engine.
* `stop()` stops forwarding; `stop(stopEngine: true)` also stops detection.

Each detection is tracked as `rasp_<threat>` with the flat string properties of
`RaspEvent.analyticsProperties()` (`reason`, `severity`, `stage`, plus the finding's details).
The server side — queries and the Security page — lives in the [ClosedHarmony/aptabase] fork
(`etc/clickhouse/queries/rasp_*.liquid`, `etc/tinybird/endpoints/rasp_*.pipe`,
`src/webapp/features/analytics/RaspPage.tsx`).

## HarmonyOS builds are not affected

The fork's only native module is `ohos/`.

* Build time: the OHOS Flutter toolchain builds its per-platform plugin list in
  `flutter_tools/lib/src/flutter_plugins.dart` (`_resolvePluginImplementations`), and
  `_filterMethodChannelPlugins` returns `false` for a plugin without an entry for the platform
  key. `tsinbei_rasp` declares android / ios / macos / windows / linux only, so it is skipped
  for HarmonyOS builds, not an error.
* Run time: on OHOS `Platform.operatingSystem == "ohos"`, so `Platform.isLinux / isAndroid /
  isMacOS` are all false; `Rasp.start()` falls through to `UnsupportedPlatformException`, which
  `AptabaseRasp.start` catches. Nothing touches `dart:ffi` unless `start` is called.

## Verified

* Applied to the fork with the git dependency (`-RaspRef v0.1.0`): `flutter pub get` fetches
  `tsinbei_rasp 0.1.0` from GitHub, `flutter test` 18/18 (15 existing + 3 new), `flutter
  analyze` no error / warning. The fork's `main` carries the integration as of `2772b45`
  (`aptabase_flutter 0.6.0`).
* `apply.ps1` run twice: the second run patches nothing; patched files keep CRLF.
* A real HarmonyOS build of an app that depends on the merged fork has not been run yet; make
  that the first smoke test after switching.

[ClosedHarmony/aptabase_flutter]: https://github.com/ClosedHarmony/aptabase_flutter
[ClosedHarmony/aptabase]: https://github.com/ClosedHarmony/aptabase
