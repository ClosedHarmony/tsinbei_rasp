import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:tsinbei_rasp/src/desktop_rasp_binding.dart';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

/// Creates a [Rasp] instance that communicates over the given channels.
///
/// For tests of this package only; it is not exported from
/// `package:tsinbei_rasp/tsinbei_rasp.dart`.
@visibleForTesting
Rasp createRaspForTesting(
  MethodChannel methodChannel,
  EventChannel eventChannel,
  EventChannel executionStateChannel,
) =>
    Rasp._(methodChannel, eventChannel, executionStateChannel);

/// A class which maintains all security related operations.
///
/// To get started, you can obtain the singleton instance of [Rasp] by
/// calling the [instance] getter. Once you have a reference to the Rasp
/// singleton, you can use it to access the various methods and streams
/// provided by the class.
///
/// ```dart
/// Rasp.instance;
/// ```
///
/// The freeRASP communicates with the Rasp
/// security system using a combination of [MethodChannel]s and [EventChannel]s.
///
/// Note that the Rasp singleton is initialized **lazily**, so it won't be
/// created until it's actually needed. This means that the first time you call
/// the [instance] getter, there may be a short delay while the Rasp
/// singleton is initialized. However, subsequent calls to the instance getter
/// will return the same singleton instance without any additional delay.
class Rasp {
  Rasp._(
    this._methodChannel,
    this._eventChannel,
    this._executionStateChannel,
  );

  /// Named channel used to communicate with platform plugins.
  ///
  /// When threat is detected on platform side, [int] is sent which is then
  /// transformed into [Threat] using [ThreatX.fromInt].
  static const EventChannel _defaultEventChannel =
      EventChannel('com.tsinbei.rasp/events');

  /// Named channel used to communicate with platform plugins.
  ///
  /// Transforms data and function calls such as [start].
  static const MethodChannel _defaultMethodChannel =
      MethodChannel('com.tsinbei.rasp/methods');

  /// Named channel used to communicate with platform plugins.
  ///
  /// Stream of execution state events.
  static const EventChannel _defaultExecutionStateChannel =
      EventChannel('com.tsinbei.rasp/execution_state');

  /// Private [Rasp] variable which holds current instance of class.
  static final _instance = Rasp._(
    _defaultMethodChannel,
    _defaultEventChannel,
    _defaultExecutionStateChannel,
  );

  /// Initialize Rasp lazily/obtain current instance of Rasp.
  static Rasp get instance => _instance;

  /// [MethodChannel] used to interact with native platform.
  final MethodChannel _methodChannel;

  /// [EventChannel] used to receive Threats from the native platform.
  final EventChannel _eventChannel;

  /// [EventChannel] used to receive execution state events from the native
  /// platform.
  final EventChannel _executionStateChannel;

  StreamSubscription<Object?>? _streamSubscription;
  StreamSubscription<RaspExecutionState>? _executionStateSubscription;

  Stream<Object?>? _events;
  Stream<Threat>? _onThreatDetected;
  Stream<RaspExecutionState>? _onRaspExecutionState;

  /// Returns a broadcast stream. When security is compromised
  /// [onThreatDetected] receives what type of Threat caused it.
  ///
  /// To receive updates about threats, listen to the stream:
  ///
  /// ```dart
  /// final subscription = Rasp.instance.onThreatDetected.listen((threat) {
  ///   // Handle threat
  /// });
  /// ```
  ///
  /// When you're finished listening for threats, don't forget to cancel stream:
  ///
  /// ```dart
  /// subscription.cancel();
  /// ```
  ///
  /// **Implementation note:**
  ///
  /// [onThreatDetected] is internally used by [attachListener] which turns
  /// stream events into function callbacks. While [onThreatDetected] is a
  /// broadcast stream (and hence can have a multiple receivers) it is not
  /// recommended to use both approaches at the same time.
  Stream<Threat> get onThreatDetected {
    if (_onThreatDetected != null) {
      return _onThreatDetected!;
    }

    _onThreatDetected = _threatEvents
        .where((event) => event is int)
        .cast<int>()
        .map((code) => _decodeOrAbort(code, ThreatX.fromInt));

    return _onThreatDetected!;
  }

  /// Broadcast stream of all events of the threat channel: an [int] threat
  /// code, or a map with the payload of a malware or ongoing call detection.
  Stream<Object?> get _threatEvents => _events ??= (_isDesktop
      ? _eventController.stream.map<Object?>((e) => e.threatCode)
      : _eventChannel
          .receiveBroadcastStream()
          .handleError(_handleStreamError)
          .map<Object?>((payload) {
          // Adapters send either a legacy threat code or a full RaspEvent map.
          if (payload is Map && payload['threat'] is String) {
            final event = RaspEvent.fromJson(payload.cast<String, dynamic>());
            _emit(event);
            return event.threatCode;
          }
          return payload;
        }));

  /// Returns a broadcast stream. When RASP execution state changes
  /// [onRaspExecutionState] receives what state it is.
  Stream<RaspExecutionState> get onRaspExecutionState {
    if (_onRaspExecutionState != null) {
      return _onRaspExecutionState!;
    }

    _onRaspExecutionState = _executionStateChannel
        .receiveBroadcastStream()
        .cast<int>()
        .map((code) => _decodeOrAbort(code, RaspExecutionStateX.fromInt))
        .handleError(_handleStreamError);

    return _onRaspExecutionState!;
  }

  /// Starts freeRASP with configuration provided in [config].
  ///
  /// Throws a [ConfigurationException] when the config for the current
  /// platform is missing, or a [RaspException] when the start fails.
  Future<void> start(RaspConfig config) async {
    _checkConfig(config);
    if (_isDesktop) return _startDesktop(config);
    try {
      await _methodChannel.invokeMethod<void>(
        'start',
        {'config': jsonEncode(config.toJson())},
      );
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  /// Adds [packageName] to the whitelist.
  ///
  /// Once added, the package will be excluded from the list of blocklisted
  /// packages and won't appear in the list of suspicious applications in
  /// the future detections.
  ///
  /// **Adding package is one-way process** - to remove the package from the
  /// whitelist, you need to remove application data or reinstall the
  /// application.
  Future<void> addToWhitelist(String packageName) async {
    _checkAndroid();
    try {
      await _methodChannel.invokeMethod<void>(
        'addToWhitelist',
        {'packageName': packageName},
      );
    } on PlatformException catch (e) {
      throw MalwareFailureException.fromPlatformException(e);
    }
  }

  /// Prevents the screen from being captured.
  ///
  /// This method secures current application screen, preventing screenshots
  /// and screen recording. This protection is passive - instead of actively
  /// blocking capture attempts, the captured content to appears black.
  ///
  /// **Limitation:** Behavior may vary across devices and Android
  /// manufacturers.
  ///
  Future<void> blockScreenCapture({required bool enabled}) async {
    try {
      await _methodChannel
          .invokeMethod('blockScreenCapture', {'enable': enabled});
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  /// Checks status of screen capture protection.
  ///
  /// For more details about screen capture protection, see the
  /// [blockScreenCapture] method.
  ///
  /// Returns `true` if screen capture protection is active, `false` otherwise.
  ///
  Future<bool> isScreenCaptureBlocked() async {
    try {
      final result =
          await _methodChannel.invokeMethod<bool>('isScreenCaptureBlocked');

      if (result is! bool) {
        throw const RaspException(message: 'Screen capture state failed.');
      }

      return result;
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  /// Prevents accessibility services from reading or controlling the current
  /// application screen.
  ///
  /// Accessibility services are commonly abused by malware to read screen
  /// content and perform actions on behalf of the user.
  ///
  /// Android only
  Future<void> blockScreenControl({required bool enabled}) async {
    _checkAndroid();
    try {
      await _methodChannel
          .invokeMethod<void>('blockScreenControl', {'enable': enabled});
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  /// Checks status of screen control protection.
  ///
  /// For more details about screen control protection, see the
  /// [blockScreenControl] method.
  ///
  /// Returns `true` if screen control protection is active, `false`
  /// otherwise.
  ///
  /// Android only
  Future<bool> isScreenControlBlocked() {
    _checkAndroid();
    return _invokeBoolMethod('isScreenControlBlocked');
  }

  /// Hides overlay windows of other applications over the current application
  /// screen.
  ///
  /// Requires Android 12 (API 31) or newer and the
  /// `android.permission.HIDE_OVERLAY_WINDOWS` permission in the app's
  /// `AndroidManifest.xml`.
  ///
  /// Returns `true` if the request was applied, `false` otherwise (e.g. on an
  /// older Android version or when the permission is missing).
  ///
  /// Android only
  Future<bool> blockOverlayWindows({required bool enabled}) {
    _checkAndroid();
    return _invokeBoolMethod('blockOverlayWindows', {'enable': enabled});
  }

  /// Checks whether overlay windows of other applications are hidden over the
  /// current application screen.
  ///
  /// For more details, see the [blockOverlayWindows] method.
  ///
  /// Android only
  Future<bool> isOverlayWindowsBlocked() {
    _checkAndroid();
    return _invokeBoolMethod('isOverlayWindowsBlocked');
  }

  /// Starts the ongoing call detection (cellular and VoIP calls) for the
  /// current application screen.
  ///
  /// Call state changes are reported through [ThreatCallback.onOngoingCall].
  /// If a call is already in progress when the detection starts, it is
  /// reported as [CallState.ongoing].
  ///
  /// Android only
  Future<void> startOngoingCallDetection() async {
    _checkAndroid();
    try {
      await _methodChannel.invokeMethod<void>('startOngoingCallDetection');
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  /// Stops the ongoing call detection started by [startOngoingCallDetection].
  ///
  /// Android only
  Future<void> stopOngoingCallDetection() async {
    _checkAndroid();
    try {
      await _methodChannel.invokeMethod<void>('stopOngoingCallDetection');
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  Future<bool> _invokeBoolMethod(
    String method, [
    Map<String, Object?>? arguments,
  ]) async {
    try {
      final result = await _methodChannel.invokeMethod<bool>(method, arguments);

      if (result is! bool) {
        throw RaspException(message: '$method returned no result.');
      }

      return result;
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  void _checkAndroid() {
    if (!Platform.isAndroid) {
      throw UnsupportedPlatformException(
        message: 'Platform is not supported: $defaultTargetPlatform',
      );
    }
  }

  /// Sends given [data] to the backend. Each call overwrites data stored in
  /// the backend.
  ///
  /// Throws a [ExternalIdFailureException] when storing failed.
  String? _externalId;

  /// Stores an external ID (e.g. an analytics install ID) alongside the detections.
  /// Mobile platforms persist it natively; on desktop it is kept for the process lifetime.
  Future<void> storeExternalId(String data) async {
    if (_isDesktop) {
      _externalId = data;
      return;
    }
    try {
      await _methodChannel
          .invokeMethod<void>('storeExternalId', {'data': data});
    } on PlatformException catch (e) {
      throw ExternalIdFailureException.fromPlatformException(e);
    }
  }

  /// Returns the stored external ID, or `null` when none was stored.
  Future<String?> getExternalId() async {
    if (_isDesktop) return _externalId;
    try {
      return await _methodChannel.invokeMethod<String>('getExternalId');
    } on PlatformException catch (e) {
      throw RaspException.fromPlatformException(e);
    }
  }

  /// Stops the periodic desktop scan (mobile detection is tied to the activity lifecycle).
  void stop() {
    _periodicTimer?.cancel();
    _periodicTimer = null;
  }

  /// Decrypts packed [data], which is data protected with a key bound to your
  /// app. The key is kept inside the freeRASP SDK.
  ///
  /// Returns the decrypted bytes. This method can be called before [start].
  ///
  /// Throws a [PackedDataFailureException] when the input is invalid, the key
  /// decryption failed or the data failed authentication.
  ///
  /// Android only
  Future<Uint8List> decryptPackedData(Uint8List data) async {
    _checkAndroid();
    try {
      final result = await _methodChannel
          .invokeMethod<Uint8List>('decryptPackedData', {'data': data});
      if (result == null) {
        throw const RaspException(
          message: 'decryptPackedData returned no result.',
        );
      }
      return result;
    } on PlatformException catch (e) {
      if (e.code == 'packed-data-failure') {
        throw PackedDataFailureException.fromPlatformException(e);
      }
      throw RaspException.fromPlatformException(e);
    }
  }

  /// Removes the external ID.
  ///
  /// Throws a [ExternalIdFailureException] when removing failed.
  Future<void> removeExternalId() async {
    if (_isDesktop) {
      _externalId = null;
      return;
    }
    try {
      await _methodChannel.invokeMethod<void>('removeExternalId');
    } on PlatformException catch (e) {
      throw ExternalIdFailureException.fromPlatformException(e);
    }
  }

  void _checkConfig(RaspConfig config) {
    if (defaultTargetPlatform == TargetPlatform.android) {
      if (config.androidConfig == null) {
        throw const ConfigurationException(
          message: 'Android config is required for Android platform',
        );
      }
      return;
    }
    if (defaultTargetPlatform == TargetPlatform.iOS) {
      if (config.iosConfig == null) {
        throw const ConfigurationException(
          message: 'iOS config is required for iOS platform',
        );
      }
      return;
    }
    if (_isDesktop) {
      // Desktop config is optional: without pins the integrity checks are skipped
      // and only environment checks (debugger, hooks, injection, VPN, drift) run.
      return;
    }
    throw UnsupportedPlatformException(
      message: 'Platform is not supported: $defaultTargetPlatform',
    );
  }

  // ---------------------------------------------------------------------------
  // Desktop (Windows / Linux / macOS): the Rust core is called directly through
  // dart:ffi; mobile platforms go through the platform channel adapters.
  // ---------------------------------------------------------------------------

  static bool get _isDesktop =>
      Platform.isWindows || Platform.isLinux || Platform.isMacOS;

  /// Full detection events (threat, severity, reason, details). Use this stream
  /// for analytics forwarding; [onThreatDetected] stays available for the
  /// freeRASP-style callback API.
  ///
  /// Detections found before a listener attaches (the startup scan) are
  /// buffered and replayed to every new listener, so attaching a sink after
  /// `start` loses nothing — whether it is the first listener or a later one.
  Stream<RaspEvent> get events => Stream<RaspEvent>.multi((controller) {
        for (final event in List<RaspEvent>.of(_eventBuffer)) {
          controller.addSync(event);
        }
        final subscription = _eventController.stream.listen(
          controller.add,
          onDone: controller.close,
        );
        controller.onCancel = subscription.cancel;
      });

  /// Startup findings kept for late listeners. Bounded; only distinct findings are ever
  /// emitted, so in practice it stays at the number of different findings on the device.
  static const int _eventBufferLimit = 200;
  final List<RaspEvent> _eventBuffer = [];

  void _emit(RaspEvent event) {
    _eventController.add(event);
    if (_eventBuffer.length >= _eventBufferLimit) _eventBuffer.removeAt(0);
    _eventBuffer.add(event);
  }

  /// Result of the most recent scan (null before the first scan completed).
  RaspScanReport? get lastScan => _lastScan;
  RaspScanReport? _lastScan;

  final StreamController<RaspEvent> _eventController =
      StreamController<RaspEvent>.broadcast();
  Timer? _periodicTimer;

  Future<void> _startDesktop(RaspConfig config) async {
    final binding = DesktopRaspBinding.instance;
    if (binding == null) {
      // The core is not bundled (prebuilt library missing): report once, skip detection.
      debugPrint('freerasp: native core not found; desktop detection disabled. '
          'Run build-desktop.ps1 / build-desktop.sh in the rasp-sdk directory.');
      return;
    }
    binding.init(config.desktopConfig ?? DesktopConfig());
    await _scanDesktop();
    // Postponed phase: environment can change while the app runs (debugger attach, frida start, VPN on).
    _periodicTimer?.cancel();
    _periodicTimer = Timer.periodic(const Duration(minutes: 2), (_) => _scanDesktop());
  }

  Future<void> _scanDesktop() async {
    final binding = DesktopRaspBinding.instance;
    if (binding == null) return;
    final report = binding.scan();
    _lastScan = report;
    // The periodic scan re-reports every persistent finding; emit each distinct
    // finding once (the buffer keeps the first occurrence for late listeners).
    for (final e in report.events) {
      if (_seenFindings.add('${e.threat.name}|${e.reason}|${e.details}')) {
        _emit(e);
      }
    }
  }

  final Set<String> _seenFindings = {};

  /// Attaches instance of [ThreatCallback] to Rasp. If [ThreatCallback] is
  /// already attached, current one will be detached and replaced with
  /// [callback].
  ///
  /// When invoked, functions starts listening to the threat events and turns
  /// them into function callbacks of [ThreatCallback], in the order in which
  /// they were detected.
  ///
  /// When threat is detected, respective callback of [ThreatCallback] is
  /// invoked.
  Future<void> attachListener(ThreatCallback callback) async {
    await detachListener();
    _streamSubscription ??= _threatEvents.listen(
      (event) => _dispatchThreatEvent(callback, event),
    );
  }

  void _dispatchThreatEvent(ThreatCallback callback, Object? event) {
    switch (event) {
      case final int code:
        _dispatchThreat(callback, _decodeOrAbort(code, ThreatX.fromInt));
      case final Map<Object?, Object?> payload:
        _dispatchPayload(callback, payload);
      default:
        // Unknown data came from the native platform.
        exit(127);
    }
  }

  /// Delivers a malware or ongoing call detection.
  ///
  /// An unexpected payload is handled like an unknown threat code.
  void _dispatchPayload(
    ThreatCallback callback,
    Map<Object?, Object?> payload,
  ) {
    final void Function() deliver;
    try {
      switch (payload['type']) {
        case 'malware':
          final apps = (payload['suspiciousApps']! as List<Object?>)
              .map((app) => SuspiciousAppInfo.fromMap(app! as Map))
              .toList();
          deliver = () => callback.onMalware?.call(apps);
        case 'ongoingCall':
          final state = CallState.values.byName(payload['state']! as String);
          deliver = () => callback.onOngoingCall?.call(state);
        default:
          exit(127);
      }
    } on Object {
      exit(127);
    }
    deliver();
  }

  void _dispatchThreat(ThreatCallback callback, Threat threat) {
    switch (threat) {
      case Threat.hooks:
        callback.onHooks?.call();
      case Threat.debug:
        callback.onDebug?.call();
      case Threat.passcode:
        callback.onPasscode?.call();
      case Threat.deviceID:
        callback.onDeviceID?.call();
      case Threat.simulator:
        callback.onSimulator?.call();
      case Threat.appIntegrity:
        callback.onAppIntegrity?.call();
      case Threat.obfuscationIssues:
        callback.onObfuscationIssues?.call();
      case Threat.deviceBinding:
        callback.onDeviceBinding?.call();
      case Threat.unofficialStore:
        callback.onUnofficialStore?.call();
      case Threat.privilegedAccess:
        callback.onPrivilegedAccess?.call();
      case Threat.secureHardwareNotAvailable:
        callback.onSecureHardwareNotAvailable?.call();
      case Threat.systemVPN:
        callback.onSystemVPN?.call();
      case Threat.devMode:
        callback.onDevMode?.call();
      case Threat.adbEnabled:
        callback.onAdbEnabled?.call();
      case Threat.screenshot:
        callback.onScreenshot?.call();
      case Threat.screenRecording:
        callback.onScreenRecording?.call();
      case Threat.multiInstance:
        callback.onMultiInstance?.call();
      case Threat.unsecureWifi:
        callback.onUnsecureWifi?.call();
      case Threat.timeSpoofing:
        callback.onTimeSpoofing?.call();
      case Threat.locationSpoofing:
        callback.onLocationSpoofing?.call();
      case Threat.automation:
        callback.onAutomation?.call();
      case Threat.bootloader:
        callback.onBootloader?.call();
      case Threat.injection:
        callback.onInjection?.call();
      case Threat.functionHook:
        callback.onFunctionHook?.call();
      case Threat.elevation:
        callback.onElevation?.call();
      case Threat.virtualization:
        callback.onVirtualization?.call();
      case Threat.signatureInvalid:
        callback.onSignatureInvalid?.call();
      case Threat.inspector:
        callback.onInspector?.call();
      case Threat.suspiciousApp:
        callback.onSuspiciousApp?.call();
    }
  }

  /// Removes instance of latest [ThreatCallback]. Also cancels
  /// [StreamSubscription] for that [ThreatCallback].
  ///
  /// If no callback was attached earlier, it has no effect.
  Future<void> detachListener() async {
    await _streamSubscription?.cancel();
    _streamSubscription = null;
  }

  /// Decodes a [code] received from the native platform.
  ///
  /// An unknown code means that the communication with the native platform was
  /// tampered with, so the app is terminated, like in the other freeRASP
  /// plugins.
  static T _decodeOrAbort<T>(int code, T Function(int) decode) {
    try {
      return decode(code);
      // fromInt reports an unknown code with an ArgumentError.
      // ignore: avoid_catching_errors
    } on ArgumentError {
      exit(127);
    }
  }

  void _handleStreamError(Object error) {
    if (error is PlatformException) {
      throw RaspException.fromPlatformException(error);
    }
    // For any other type of error, rethrow it.
    // ignore: only_throw_errors
    throw error;
  }

  /// Attaches instance of [RaspExecutionStateCallback] to Rasp.
  Future<void> attachExecutionStateListener(
    RaspExecutionStateCallback callback,
  ) async {
    await detachExecutionStateListener();
    _executionStateSubscription ??= onRaspExecutionState.listen((event) {
      switch (event) {
        case RaspExecutionState.fastChecksFinished:
          callback.onFastChecksFinished?.call();
        case RaspExecutionState.criticalChecksFinished:
          callback.onCriticalChecksFinished?.call();
        case RaspExecutionState.postponedChecksFinished:
          callback.onPostponedChecksFinished?.call();
      }
    });
  }

  /// Detaches instance of latest [RaspExecutionStateCallback].
  Future<void> detachExecutionStateListener() async {
    await _executionStateSubscription?.cancel();
    _executionStateSubscription = null;
  }

  /// Retrieves the app icon for the given [packageName] as base64 string.
  ///
  /// Throws a [RaspException] with error message description if
  /// the app with given package name couldn't be obtained.
  Future<String> getAppIcon(String packageName) async {
    _checkAndroid();
    try {
      return await _getAppIcon(packageName);
    } on PlatformException catch (e) {
      throw MalwareFailureException.fromPlatformException(e);
    }
  }

  Future<String> _getAppIcon(String packageName) async {
    final args = {'packageName': packageName};
    final result = await _methodChannel.invokeMethod<String>(
      'getAppIcon',
      args,
    );

    if (result is! String) {
      throw const MalwareFailureException(message: 'Malware App icon is null.');
    }

    return result;
  }
}
