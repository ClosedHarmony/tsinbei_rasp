// Minimal integration of the freeRASP fork.
//
// * Mobile: the Kotlin / Swift adapters run the checks and stream `RaspEvent`s over the
//   `com.tsinbei.rasp/events` channel (the legacy `ThreatCallback` keeps working).
// * Desktop: the Rust core is called through dart:ffi; the same event stream is used.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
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
    desktopConfig: const DesktopConfig(),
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
  late final StreamSubscription<RaspEvent> _subscription;

  @override
  void initState() {
    super.initState();
    _subscription = Rasp.instance.events
        .listen((event) => setState(() => _events.insert(0, event)));
    _start();
  }

  Future<void> _start() async {
    await Rasp.instance.attachListener(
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
    if (!mounted) return;
    try {
      await Rasp.instance.start(_config());
    } on Object catch (error) {
      debugPrint('Scan unavailable ($error)');
    }
  }

  @override
  void dispose() {
    _subscription.cancel();
    Rasp.instance.detachListener();
    Rasp.instance.stop();
    super.dispose();
  }

  void _flag(Threat threat) => setState(() => _callbackThreats.add(threat));

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        appBar: AppBar(title: const Text('Tsinbei RASP')),
        body: ListView(
          children: [
            StreamBuilder<RaspHealth>(
                stream: Rasp.instance.healthChanges,
                initialData: Rasp.instance.health,
                builder: (_, state) =>
                    ListTile(title: Text(state.requireData.name))),
            if (_callbackThreats.isNotEmpty)
              ListTile(
                  title: Text(
                      'callbacks: ${_callbackThreats.map((t) => t.name).join(', ')}')),
            for (final e in _events)
              ListTile(
                leading: Icon(switch (e.severity) {
                  RaspSeverity.critical => Icons.error,
                  RaspSeverity.warning => Icons.warning_amber,
                  RaspSeverity.info => Icons.info_outline,
                }),
                title: Text('${e.threat.name}: ${e.reason}'),
                subtitle: Text('${e.severity.name} · ${e.stage}' +
                    (Platform.isAndroid || Platform.isIOS
                        ? ''
                        : ' · ${e.details}')),
              ),
            if (_events.isEmpty)
              const ListTile(title: Text('No detections so far')),
          ],
        ),
      ),
    );
  }
}
