import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tsinbei_rasp/src/rasp.dart' show createRaspForTesting;
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('unavailable or malformed bundle signer preserves native findings',
      () async {
    const channel = MethodChannel('com.tsinbei.rasp/methods');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final engine = createRaspForTesting(
        channel, const EventChannel('events'), const EventChannel('execution'),
        usesBundleSigner: true);
    addTearDown(engine.stop);
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final config = RaspConfig(
        desktopConfig: DesktopConfig(
            expectedBinaryHash: '0' * 64, expectedSigner: 'a' * 64));
    for (final value in [null, 'z' * 64, 'b' * 64]) {
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (value == null) throw PlatformException(code: 'unavailable');
        return value;
      });
      final reasons = <String>[];
      final subscription =
          engine.liveEvents.listen((e) => reasons.add(e.reason));
      await engine.start(config);
      await Future<void>.delayed(Duration.zero);
      await subscription.cancel();
      expect(reasons, contains('binary_hash_mismatch'));
      final mismatch = value == 'b' * 64;
      expect(reasons.contains('bundle_signer_mismatch'), mismatch);
      expect(
          engine.health, mismatch ? RaspHealth.findings : RaspHealth.degraded);
      expect(engine.isFresh, mismatch);
      engine.stop();
    }
  }, skip: !const bool.fromEnvironment('RASP_NATIVE'));
  test('desktop never claims window capture protection', () async {
    final engine = Rasp.instance;
    expect(await engine.isScreenCaptureBlocked(), isFalse);
    await expectLater(engine.blockScreenCapture(enabled: true),
        throwsA(isA<UnsupportedPlatformException>()));
    await engine.blockScreenCapture(enabled: false);
  });
  test('mobile network time checks require explicit hosts', () {
    expect(RaspConfig.fromJson({}).mobileNtpHosts, isEmpty);
    final config = RaspConfig(mobileNtpHosts: ['time.example.org']);
    expect(RaspConfig.fromJson(config.toJson()).mobileNtpHosts,
        config.mobileNtpHosts);
  });
  test('invalid reports are never decoded as a successful empty scan', () {
    expect(() => RaspScanReport.fromJson({'events': <Object>[]}),
        throwsA(isA<TypeError>()));
    expect(() => RaspScanReport.fromJson({'duration_ms': 0}),
        throwsA(isA<TypeError>()));
  });

  test('bundled native library reports an incorrect executable pin', () async {
    final engine = Rasp.instance;
    final live = <RaspEvent>[];
    final findings = engine.liveEvents.listen(live.add);
    addTearDown(findings.cancel);
    final states = <RaspHealth>[];
    final subscription = engine.healthChanges.listen(states.add);
    addTearDown(subscription.cancel);
    addTearDown(engine.stop);
    expect(engine.health, RaspHealth.uninitialized);
    expect(engine.isFresh, isFalse);
    await engine.start(
        RaspConfig(desktopConfig: DesktopConfig(expectedBinaryHash: '0' * 64)));
    expect(engine.health, RaspHealth.findings);
    expect(engine.isFresh, isTrue);
    expect(engine.adapter, 'ffi');
    await Future<void>.delayed(Duration.zero);
    expect(live.where((e) => e.reason == 'binary_hash_mismatch'), hasLength(1));
    expect(engine.lastScan!.events.any((e) => e.threat == Threat.appIntegrity),
        isTrue);
    expect(await engine.events.first, isA<RaspEvent>());
    expect(engine.lastCompletedAt, isNotNull);
    engine.stop();
    await Future<void>.delayed(Duration.zero);
    expect(
        states, [RaspHealth.scanning, RaspHealth.findings, RaspHealth.stopped]);
    expect(engine.lastScan, isNull);
    expect(engine.lastCompletedAt, isNull);
    expect(engine.isFresh, isFalse);
    final interrupted = engine.start(RaspConfig());
    engine.stop();
    await engine.start(
        RaspConfig(desktopConfig: DesktopConfig(expectedBinaryHash: '0' * 64)));
    await interrupted;
    expect(engine.health, RaspHealth.findings);
    expect(engine.lastScan!.events.map((e) => e.reason),
        contains('binary_hash_mismatch'));
  }, skip: !const bool.fromEnvironment('RASP_NATIVE'));
}
