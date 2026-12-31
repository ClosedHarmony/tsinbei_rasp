import 'package:flutter_test/flutter_test.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

void main() {
  test('invalid reports are never decoded as a successful empty scan', () {
    expect(() => RaspScanReport.fromJson({'events': []}),
        throwsA(isA<TypeError>()));
    expect(() => RaspScanReport.fromJson({'duration_ms': 0}),
        throwsA(isA<TypeError>()));
  });

  test('bundled native library reports an incorrect executable pin', () async {
    final engine = Rasp.instance;
    final states = <RaspHealth>[];
    final subscription = engine.healthChanges.listen(states.add);
    addTearDown(subscription.cancel);
    addTearDown(engine.stop);
    expect(engine.health, RaspHealth.uninitialized);
    await engine.start(
        RaspConfig(desktopConfig: DesktopConfig(expectedBinaryHash: '0' * 64)));
    expect(engine.health, RaspHealth.findings);
    expect(engine.lastScan!.events.any((e) => e.threat == Threat.appIntegrity),
        isTrue);
    expect(await engine.events.first, isA<RaspEvent>());
    engine.stop();
    await Future<void>.delayed(Duration.zero);
    expect(
        states, [RaspHealth.scanning, RaspHealth.findings, RaspHealth.stopped]);
    expect(engine.lastScan, isNull);
  }, skip: !const bool.fromEnvironment('RASP_NATIVE'));
}
