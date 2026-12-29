// Minimal integration of the freeRASP fork.
//
// * Mobile: the Kotlin / Swift adapters run the checks and stream `RaspEvent`s over the
//   `com.tsinbei.rasp/events` channel (the legacy `ThreatCallback` keeps working).
// * Desktop: the Rust core is called through dart:ffi; the same event stream is used.
// * Aptabase: `AptabaseRasp.attach()` turns every event into a `rasp_<threat>` analytics event.
import 'dart:io';

import 'package:aptabase_flutter/aptabase_flutter.dart';
import 'package:aptabase_rasp/aptabase_rasp.dart';
import 'package:flutter/material.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // Replace with your Aptabase app id; comment out to run without analytics.
  await Aptabase.init('A-XXXXXXXX');
  await Rasp.instance.start(_config());
  await AptabaseRasp.attach();
  runApp(const ExampleApp());
}

RaspConfig _config() {
  // Replace with your signing certificate SHA-256 (base64) and package / bundle ids.
  const certificateHashes = ['1AubHwFQIhpZNoSDco6ksT0SIlk0dV56FTVAbxt0Rqc='];
  return RaspConfig(
    watcherMail: 'security@example.com',
    isProd: true,
    androidConfig: AndroidConfig(
      packageName: 'example.freerasp',
      certificateHashes: certificateHashes,
      supportedAlternativeStores: const ['com.android.vending'],
    ),
    iosConfig: IOSConfig(
      appBundleIds: const ['example.freerasp'],
      appTeamId: 'YOURTEAMID',
    ),
    desktopConfig: const DesktopConfig(
      ntpHosts: ['pool.ntp.org'],
      disabledThreats: ['virtualization'],
    ),
  );
}

class ExampleApp extends StatefulWidget {
  const ExampleApp({super.key});

  @override
  State<ExampleApp> createState() => _ExampleAppState();
}

class _ExampleAppState extends State<ExampleApp> {
  final List<RaspEvent> _events = [];
  final List<Threat> _callbackThreats = [];

  @override
  void initState() {
    super.initState();
    Rasp.instance.events.listen((event) => setState(() => _events.insert(0, event)));
    Rasp.instance.attachListener(
      ThreatCallback(
        onHooks: () => _flag(Threat.hooks),
        onDebug: () => _flag(Threat.debug),
        onPrivilegedAccess: () => _flag(Threat.privilegedAccess),
        onAppIntegrity: () => _flag(Threat.appIntegrity),
        onObfuscationIssues: () => _flag(Threat.obfuscationIssues),
        onBootloader: () => _flag(Threat.bootloader),
        onInjection: () => _flag(Threat.injection),
        onElevation: () => _flag(Threat.elevation),
        onVirtualization: () => _flag(Threat.virtualization),
        onSignatureInvalid: () => _flag(Threat.signatureInvalid),
      ),
    );
  }

  void _flag(Threat threat) => setState(() => _callbackThreats.add(threat));

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        appBar: AppBar(title: const Text('freeRASP fork')),
        body: ListView(
          children: [
            if (_callbackThreats.isNotEmpty)
              ListTile(title: Text('callbacks: ${_callbackThreats.map((t) => t.name).join(', ')}')),
            for (final e in _events)
              ListTile(
                leading: Icon(switch (e.severity) {
                  RaspSeverity.critical => Icons.error,
                  RaspSeverity.warning => Icons.warning_amber,
                  RaspSeverity.info => Icons.info_outline,
                }),
                title: Text('${e.threat.name}: ${e.reason}'),
                subtitle: Text('${e.severity.name} · ${e.stage}' + (Platform.isAndroid || Platform.isIOS ? '' : ' · ${e.details}')),
              ),
            if (_events.isEmpty) const ListTile(title: Text('No detections so far')),
          ],
        ),
      ),
    );
  }
}
