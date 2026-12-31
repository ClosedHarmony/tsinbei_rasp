import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('packaged desktop app loads the core and checks its executable',
      (tester) async {
    final engine = Rasp.instance;
    addTearDown(engine.stop);
    await engine.start(
        RaspConfig(desktopConfig: DesktopConfig(expectedBinaryHash: '0' * 64)));
    expect(engine.health, RaspHealth.findings);
    expect(engine.lastScan!.events.map((event) => event.reason),
        contains('binary_hash_mismatch'));
  });
}
