import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

// procfs reports a zero file length. readAsStringSync would allocate two
// 64 KiB blocks per sample, including the final read to detect EOF.
final _statusBuffer = Uint8List(4096);
final _rssLine = RegExp(r'^VmRSS:\s+(\d+)\s+kB$', multiLine: true);

int androidRssBytes() {
  final file = File('/proc/self/status').openSync();
  try {
    var used = 0;
    while (used < _statusBuffer.length) {
      final count = file.readIntoSync(_statusBuffer, used);
      if (count == 0) break;
      used += count;
      final rss =
          _rssLine.firstMatch(String.fromCharCodes(_statusBuffer, 0, used));
      if (rss != null) return int.parse(rss[1]!) * 1024;
    }
    throw StateError('Missing kernel RSS sample');
  } finally {
    file.closeSync();
  }
}

// Android may use 16 KiB pages. Read the kernel's KiB measurement directly
// instead of relying on the page-size conversion in the Dart runtime.
Map<String, int> memorySample() {
  final dartRss = ProcessInfo.currentRss;
  if (!Platform.isAndroid) return {'rssBytes': dartRss};
  return {'rssBytes': androidRssBytes(), 'dartRssBytes': dartRss};
}

void report(String line) {
  if (Platform.isIOS) {
    File('${Directory.systemTemp.path}/rasp-scan.log')
        .writeAsStringSync('$line\n', mode: FileMode.append, flush: true);
  }
  print(line);
}

void main() {
  report('RASP_STAGE main');
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  var scansCompleted = false;
  if (Platform.isIOS) {
    // Let the platform initialize accessibility before testWidgets records its
    // baseline of outstanding handles. Keep the end-of-test check intact.
    setUpAll(() async {
      // No WidgetTester is available to pump frames during setUpAll.
      final previous = binding.framePolicy;
      binding.framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;
      try {
        runApp(const SizedBox.shrink());
        await binding.waitUntilFirstFrameRasterized
            .timeout(const Duration(seconds: 30));
      } finally {
        binding.framePolicy = previous;
      }
      report('RASP_STAGE first frame semantics=${binding.semanticsEnabled}');
    });
    binding.allTestsPassed.future.then((passed) {
      // The binding can report success with no registered results if setup fails.
      report('RASP_TEST_RESULT ${passed && scansCompleted ? 'PASS' : 'FAIL'}');
    });
  }
  testWidgets('native adapter checks the running bundle and can restart',
      (tester) async {
    final engine = Rasp.instance;
    final findings = <RaspEvent>[];
    final sub = engine.liveEvents.listen(findings.add);
    addTearDown(sub.cancel);
    addTearDown(engine.stop);
    // Deliberate negative control. The generated test host has a different ID.
    final mismatch = RaspConfig(
      isProd: false,
      androidConfig: AndroidConfig(
          packageName: 'invalid.test.mismatch',
          certificateHashes: const [
            'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
          ]),
      iosConfig: IOSConfig(
          appBundleIds: const ['invalid.test.mismatch'],
          appTeamId: 'INVALID123'),
    );
    const runs = int.fromEnvironment('SCAN_RUNS', defaultValue: 2);
    const host = String.fromEnvironment('SCAN_HOST');
    const pin = String.fromEnvironment('SCAN_CERT');
    const minutes = int.fromEnvironment('SOAK_MINUTES');
    expect(runs, inInclusiveRange(2, 100));
    expect(minutes, inInclusiveRange(0, 30));
    if (minutes > 0) expect(host, isNotEmpty);
    if (host.isNotEmpty && Platform.isAndroid)
      expect(base64Decode(pin), hasLength(32));
    final matching = host.isEmpty
        ? null
        : RaspConfig(
            isProd: false,
            androidConfig: Platform.isAndroid
                ? AndroidConfig(packageName: host, certificateHashes: [pin])
                : null,
            iosConfig: Platform.isIOS
                ? IOSConfig(appBundleIds: [host], appTeamId: 'SIMULATOR0')
                : null,
          );
    void checkIdentity() {
      final reasons = findings.map((e) => e.reason).toSet();
      expect(
          reasons.intersection(const {
            'bundle_id_mismatch',
            'package_name_mismatch',
            'signature_mismatch',
            'signature_spoofed',
            'signing_certificates_unavailable',
            'certificate_hashes_not_configured',
          }),
          isEmpty);
    }

    final total = runs + (matching == null ? 0 : 2);
    for (var i = 0; i < total; i++) {
      final control = matching == null || i < 2;
      findings.clear();
      final finished = engine.healthChanges.firstWhere(
          (s) => s != RaspHealth.scanning && s != RaspHealth.stopped);
      report('RASP_STAGE starting ${i + 1}');
      final timer = Stopwatch()..start();
      await engine.start(control ? mismatch : matching);
      final startUs = timer.elapsedMicroseconds;
      report('RASP_STAGE awaiting report ${i + 1}');
      final state = await finished.timeout(const Duration(seconds: 60));
      timer.stop();
      report('RASP_SAMPLE ${jsonEncode({
            'run': i + 1,
            'control': control ? 'mismatch' : 'matching',
            'os': Platform.operatingSystem,
            'startUs': startUs,
            'terminalUs': timer.elapsedMicroseconds,
            ...memorySample(),
            'health': state.name,
            'reasons': findings.map((e) => e.reason).toSet().toList()..sort(),
          })}');
      expect(engine.scanReports, greaterThan(0));
      expect(
          state,
          anyOf(
              RaspHealth.findings, RaspHealth.degraded, RaspHealth.noFindings));
      if (control) {
        final reasons = findings.map((event) => event.reason);
        expect(
            reasons,
            contains(Platform.isIOS
                ? 'bundle_id_mismatch'
                : 'package_name_mismatch'));
        if (Platform.isAndroid) expect(reasons, contains('signature_mismatch'));
      } else {
        checkIdentity();
      }
      if (i == total - 1 && minutes > 0) {
        final baseline = memorySample()['rssBytes']!;
        final initial = engine.scanReports;
        for (var tick = 1; tick <= minutes * 2; tick++) {
          await Future<void>.delayed(const Duration(seconds: 30));
          checkIdentity();
          expect(engine.health,
              isNot(anyOf(RaspHealth.failed, RaspHealth.stopped)));
          final reports = engine.scanReports - initial;
          final memory = memorySample();
          report('RASP_SOAK ${jsonEncode({
                'seconds': tick * 30,
                'periodic': reports,
                ...memory,
                'deltaBytes': memory['rssBytes']! - baseline,
                'health': engine.health.name
              })}');
          expect(reports, inInclusiveRange((tick - 1) ~/ 4, tick ~/ 4 + 1));
        }
      }
      engine.stop();
      expect(engine.scanReports, 0);
      expect(engine.health, RaspHealth.stopped);
      expect(engine.isFresh, isFalse);
    }
    scansCompleted = true;
  },
      semanticsEnabled: !Platform.isIOS,
      timeout: const Timeout(Duration(minutes: 40)));
}
