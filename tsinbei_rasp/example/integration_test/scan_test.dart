import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('native adapter checks the running bundle and can restart',
      (tester) async {
    final engine = Rasp.instance;
    final findings = <RaspEvent>[];
    final sub = engine.liveEvents.listen(findings.add);
    addTearDown(sub.cancel);
    addTearDown(engine.stop);
    // Deliberate negative control. The generated test host has a different ID.
    final config = RaspConfig(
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
    expect(runs, inInclusiveRange(2, 30));
    for (var i = 0; i < runs; i++) {
      findings.clear();
      final finished = engine.healthChanges.firstWhere(
          (s) => s != RaspHealth.scanning && s != RaspHealth.stopped);
      final timer = Stopwatch()..start();
      await engine.start(config);
      final startUs = timer.elapsedMicroseconds;
      final state = await finished.timeout(const Duration(seconds: 60));
      timer.stop();
      print('RASP_SAMPLE ${jsonEncode({
        'run': i + 1,
        'os': Platform.operatingSystem,
        'startUs': startUs,
        'terminalUs': timer.elapsedMicroseconds,
        'rssBytes': ProcessInfo.currentRss,
        'health': state.name,
        'reasons': findings.map((e) => e.reason).toSet().toList()..sort(),
      })}');
      expect(state, anyOf(RaspHealth.findings, RaspHealth.degraded));
      final reason =
          Platform.isIOS ? 'bundle_id_mismatch' : 'package_name_mismatch';
      expect(findings.map((event) => event.reason), contains(reason));
      engine.stop();
      expect(engine.health, RaspHealth.stopped);
      expect(engine.isFresh, isFalse);
    }
  });
}
