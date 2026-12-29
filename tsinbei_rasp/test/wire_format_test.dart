import 'package:flutter_test/flutter_test.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

void main() {
  group('Threat wire names', () {
    test('accept the core camel-case spelling and the freeRASP aliases', () {
      expect(ThreatX.fromName('hooks'), Threat.hooks);
      expect(ThreatX.fromName('systemVpn'), Threat.systemVPN);
      expect(ThreatX.fromName('unsecureWifi'), Threat.unsecureWifi);
      expect(ThreatX.fromName('adbEnabled'), Threat.adbEnabled);
      expect(ThreatX.fromName('functionHook'), Threat.functionHook);
      expect(() => ThreatX.fromName('nope'), throwsArgumentError);
    });

    test('keep the freeRASP integer codes for the first 22 entries', () {
      expect(ThreatX.toInt(Threat.debug), 1268968002);
      expect(ThreatX.toInt(Threat.bootloader), 1651076936);
      expect(ThreatX.fromInt(209533833), Threat.hooks);
      expect(ThreatX.fromInt(700100007), Threat.suspiciousApp);
      expect(ThreatX.fromName('suspiciousApp'), Threat.suspiciousApp);
    });
  });

  group('RaspEvent', () {
    test('parses the Rust / Kotlin payload shape', () {
      final event = RaspEvent.fromJson({
        'threat': 'systemVpn',
        'severity': 'info',
        'reason': 'tunnel_interface',
        'details': {'interfaces': 'tun0', 'count': 2},
        'timestampMs': 1700000000000,
        'stage': 'fast',
      });
      expect(event.threat, Threat.systemVPN);
      expect(event.details['count'], '2');
      expect(event.eventName, 'rasp_systemVPN');
      expect(event.threatCode, 659382561);
      expect(event.analyticsProperties()['reason'], 'tunnel_interface');
      expect(RaspScanReport.fromJson({'events': [event.toJson()], 'durationMs': 0}).events.single.threat, Threat.systemVPN);
    });
  });

  group('DesktopConfig', () {
    test('round-trips and defaults harden to off', () {
      const cfg = DesktopConfig(expectedSigner: 'ABCD', harden: true);
      final json = cfg.toJson();
      expect(json['harden'], isTrue);
      expect(json.containsKey('expectedBinaryHash'), isFalse);
      expect(DesktopConfig.fromJson(json).expectedSigner, 'ABCD');
      expect(DesktopConfig.fromJson(const {}).harden, isFalse);
    });
  });
}