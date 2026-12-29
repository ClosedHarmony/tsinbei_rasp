/// Threat identifiers. The first 22 entries and their integer codes are
/// identical to freeRASP so apps migrating from it keep their handling; the
/// desktop-only entries are appended.
enum Threat {
  hooks,
  debug,
  passcode,
  deviceID,
  simulator,
  appIntegrity,
  obfuscationIssues,
  deviceBinding,
  unofficialStore,
  privilegedAccess,
  secureHardwareNotAvailable,
  systemVPN,
  devMode,
  adbEnabled,
  screenshot,
  screenRecording,
  multiInstance,
  unsecureWifi,
  timeSpoofing,
  locationSpoofing,
  automation,
  bootloader,

  // --- desktop and hardening additions of this fork ---
  /// Unknown library injected into the process (LD_PRELOAD, DYLD_INSERT_LIBRARIES, manual mapping).
  injection,

  /// IAT/GOT/inline hook detected on a critical function.
  functionHook,

  /// Running with elevated privileges (root / admin).
  elevation,

  /// VM / container / sandbox.
  virtualization,

  /// Code signature of the executable or a bundled library is invalid.
  signatureInvalid,

  /// DevTools / inspector attached.
  inspector,

  /// A catalogued tool is installed (root manager, hook framework, app hider, repack
  /// tool, Xposed module, virtualization host ...). Reported separately from [hooks]
  /// and [privilegedAccess]: an installed tool is not an active hook in this process.
  suspiciousApp,
}

extension ThreatX on Threat {
  static Threat fromInt(int code) {
    switch (code) {
      case 1268968002:
        return Threat.debug;
      case 209533833:
        return Threat.hooks;
      case 1293399086:
        return Threat.passcode;
      case 1514211414:
        return Threat.deviceID;
      case 477190884:
        return Threat.simulator;
      case 1115787534:
        return Threat.appIntegrity;
      case 1001443554:
        return Threat.obfuscationIssues;
      case 1806586319:
        return Threat.deviceBinding;
      case 629780916:
        return Threat.unofficialStore;
      case 44506749:
        return Threat.privilegedAccess;
      case 1564314755:
        return Threat.secureHardwareNotAvailable;
      case 659382561:
        return Threat.systemVPN;
      case 45291047:
        return Threat.devMode;
      case 379769839:
        return Threat.adbEnabled;
      case 705651459:
        return Threat.screenshot;
      case 64690214:
        return Threat.screenRecording;
      case 859307284:
        return Threat.multiInstance;
      case 363588890:
        return Threat.unsecureWifi;
      case 189105221:
        return Threat.timeSpoofing;
      case 653273273:
        return Threat.locationSpoofing;
      case 298453120:
        return Threat.automation;
      case 1651076936:
        return Threat.bootloader;
      case 700100001:
        return Threat.injection;
      case 700100002:
        return Threat.functionHook;
      case 700100003:
        return Threat.elevation;
      case 700100004:
        return Threat.virtualization;
      case 700100005:
        return Threat.signatureInvalid;
      case 700100006:
        return Threat.inspector;
      case 700100007:
        return Threat.suspiciousApp;
      default:
        throw ArgumentError('Unknown threat code: $code');
    }
  }

  static int toInt(Threat threat) {
    switch (threat) {
      case Threat.debug:
        return 1268968002;
      case Threat.hooks:
        return 209533833;
      case Threat.passcode:
        return 1293399086;
      case Threat.deviceID:
        return 1514211414;
      case Threat.simulator:
        return 477190884;
      case Threat.appIntegrity:
        return 1115787534;
      case Threat.obfuscationIssues:
        return 1001443554;
      case Threat.deviceBinding:
        return 1806586319;
      case Threat.unofficialStore:
        return 629780916;
      case Threat.privilegedAccess:
        return 44506749;
      case Threat.secureHardwareNotAvailable:
        return 1564314755;
      case Threat.systemVPN:
        return 659382561;
      case Threat.devMode:
        return 45291047;
      case Threat.adbEnabled:
        return 379769839;
      case Threat.screenshot:
        return 705651459;
      case Threat.screenRecording:
        return 64690214;
      case Threat.multiInstance:
        return 859307284;
      case Threat.unsecureWifi:
        return 363588890;
      case Threat.timeSpoofing:
        return 189105221;
      case Threat.locationSpoofing:
        return 653273273;
      case Threat.automation:
        return 298453120;
      case Threat.bootloader:
        return 1651076936;
      case Threat.injection:
        return 700100001;
      case Threat.functionHook:
        return 700100002;
      case Threat.elevation:
        return 700100003;
      case Threat.virtualization:
        return 700100004;
      case Threat.signatureInvalid:
        return 700100005;
      case Threat.inspector:
        return 700100006;
      case Threat.suspiciousApp:
        return 700100007;
    }
  }

  /// Wire name shared with the Rust core (`Threat::name`, serde camel-case). Only
  /// `systemVPN` differs from the core's spelling (`systemVpn`).
  static Threat fromName(String name) {
    final alias = switch (name) {
      'systemVpn' => 'systemVPN',
      _ => name,
    };
    return Threat.values.firstWhere(
      (t) => t.name == alias,
      orElse: () => throw ArgumentError('Unknown threat: $name'),
    );
  }
}
