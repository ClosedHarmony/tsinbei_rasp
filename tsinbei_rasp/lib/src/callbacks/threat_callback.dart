import 'package:tsinbei_rasp/src/typedefs.dart';

/// Callbacks invoked when a threat is detected. The first 22 callbacks match
/// freeRASP 1:1; the desktop additions fire on Windows / Linux / macOS (and on
/// mobile where the same check applies, e.g. [onInjection]).
class ThreatCallback {
  ThreatCallback({
    this.onHooks,
    this.onDebug,
    this.onPasscode,
    this.onDeviceID,
    this.onSimulator,
    this.onAppIntegrity,
    this.onObfuscationIssues,
    this.onDeviceBinding,
    this.onUnofficialStore,
    this.onPrivilegedAccess,
    this.onSecureHardwareNotAvailable,
    this.onSystemVPN,
    this.onDevMode,
    this.onAdbEnabled,
    this.onMalware,
    this.onScreenshot,
    this.onScreenRecording,
    this.onMultiInstance,
    this.onUnsecureWifi,
    this.onTimeSpoofing,
    this.onLocationSpoofing,
    this.onAutomation,
    this.onBootloader,
    this.onOngoingCall,
    this.onInjection,
    this.onFunctionHook,
    this.onElevation,
    this.onVirtualization,
    this.onSignatureInvalid,
    this.onInspector,
    this.onSuspiciousApp,
  });

  final VoidCallback? onHooks;
  final VoidCallback? onDebug;
  final VoidCallback? onPasscode;
  final VoidCallback? onDeviceID;
  final VoidCallback? onSimulator;
  final VoidCallback? onAppIntegrity;
  final VoidCallback? onObfuscationIssues;
  final VoidCallback? onDeviceBinding;
  final VoidCallback? onUnofficialStore;
  final VoidCallback? onPrivilegedAccess;
  final VoidCallback? onSecureHardwareNotAvailable;
  final VoidCallback? onSystemVPN;
  final VoidCallback? onDevMode;
  final VoidCallback? onAdbEnabled;
  final VoidCallback? onScreenshot;
  final VoidCallback? onScreenRecording;
  final VoidCallback? onMultiInstance;
  final VoidCallback? onUnsecureWifi;
  final VoidCallback? onTimeSpoofing;
  final VoidCallback? onLocationSpoofing;
  final VoidCallback? onAutomation;
  final VoidCallback? onBootloader;
  final MalwareCallback? onMalware;
  final OngoingCallCallback? onOngoingCall;

  // --- desktop and hardening additions ---
  final VoidCallback? onInjection;
  final VoidCallback? onFunctionHook;
  final VoidCallback? onElevation;
  final VoidCallback? onVirtualization;
  final VoidCallback? onSignatureInvalid;
  final VoidCallback? onInspector;

  /// A catalogued tool is installed on the device. The [events] stream carries the
  /// package, category and how it was observed (`details`).
  final VoidCallback? onSuspiciousApp;
}
