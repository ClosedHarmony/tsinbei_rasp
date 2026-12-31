import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'desktop_unsupported.dart'
    if (dart.library.ffi) 'desktop_rasp_binding.dart';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:tsinbei_rasp/tsinbei_rasp.dart';

/// Local observation only. A completed scan never proves device integrity.
enum RaspHealth {
  uninitialized,
  scanning,
  failed,
  degraded,
  noFindings,
  findings,
  unsupported,
  stopped
}

/// Creates a [Rasp] instance that communicates over the given channels.
///
/// For tests of this package only; it is not exported from
/// `package:tsinbei_rasp/tsinbei_rasp.dart`.
@visibleForTesting
Rasp createRaspForTesting(
  MethodChannel methodChannel,
  EventChannel eventChannel,
  EventChannel executionStateChannel, {
  bool? usesBundleSigner,
}) =>
    Rasp._(methodChannel, eventChannel, executionStateChannel,
        usesBundleSigner: usesBundleSigner);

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
    this._executionStateChannel, {
    bool? usesBundleSigner,
  }) : _usesBundleSigner = usesBundleSigner ??
            (!kIsWeb && Platform.operatingSystem == 'ohos');

  final bool _usesBundleSigner;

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

  /// Enroll once per installation. Persist the server-accepted key ID in the
  /// host and pass it back for assertions over new server challenges.
  Future<T> attestApple<T>({
    String? keyId,
    required Future<Uint8List> Function() issueChallenge,
    required Future<T> Function(String keyId, Uint8List proof) verifyOnServer,
  }) async {
    if (kIsWeb || !Platform.isIOS) {
      throw UnsupportedPlatformException(message: 'iOS App Attest required');
    }
    final challenge = await issueChallenge();
    if (challenge.length < 16 || challenge.length > 128) {
      throw ArgumentError('Expected 16 to 128 challenge bytes');
    }
    final result = await _methodChannel.invokeMapMethod<String, Object>(
      keyId == null ? 'appAttest' : 'appAssertion',
      keyId == null ? challenge : {'keyId': keyId, 'challenge': challenge},
    );
    final id = result?['keyId'];
    final proof = result?['proof'];
    if (id is! String ||
        id.isEmpty ||
        (keyId != null && keyId != id) ||
        proof is! Uint8List ||
        proof.isEmpty) {
      throw StateError('Missing or inconsistent App Attest response');
    }
    return verifyOnServer(id, proof);
  }

  /// Sends DER certificates to a host-supplied backend. The ephemeral key is
  /// discarded. Only the backend can establish trust or grant access.
  Future<T> attestAndroid<T>({
    required Future<Uint8List> Function() issueChallenge,
    required Future<T> Function(List<Uint8List> chain) verifyOnServer,
  }) async {
    if (kIsWeb || !Platform.isAndroid) {
      throw UnsupportedPlatformException(
          message: 'Android Key Attestation required');
    }
    final challenge = await issueChallenge();
    if (challenge.length < 16 || challenge.length > 128) {
      throw ArgumentError('Expected 16 to 128 challenge bytes');
    }
    final chain =
        await _methodChannel.invokeListMethod<Uint8List>('attest', challenge);
    if (chain == null || chain.length < 2 || chain.any((der) => der.isEmpty)) {
      throw StateError('Missing certificate chain');
    }
    return verifyOnServer(chain);
  }

  /// [MethodChannel] used to interact with native platform.
  final MethodChannel _methodChannel;

  /// [EventChannel] used to receive Threats from the native platform.
  final EventChannel _eventChannel;

  /// [EventChannel] used to receive execution state events from the native
  /// platform.
  final EventChannel _executionStateChannel;

  StreamSubscription<Object?>? _streamSubscription;
  StreamSubscription<RaspExecutionState>? _executionStateSubscription;

  final _legacy = StreamController<Object?>.broadcast();
  final _health = StreamController<RaspHealth>.broadcast();
  RaspHealth _status = RaspHealth.uninitialized;
  RaspHealth get health => _status;
  Stream<RaspHealth> get healthChanges => _health.stream;

  /// The adapter in use, independent of any particular scan succeeding.
  String get adapter => kIsWeb
      ? 'unsupported'
      : Platform.isAndroid
          ? 'jni'
          : Platform.isIOS
              ? 'swift'
              : _isDesktop
                  ? 'ffi'
                  : 'unsupported';
  DateTime? _lastCompletedAt;
  DateTime? get lastCompletedAt => _lastCompletedAt;
  int _scanReports = 0;

  /// Reports received since start, including degraded scans. This measures
  /// engine activity even when consecutive reports have identical health.
  int get scanReports => _scanReports;
  final _age = Stopwatch();
  bool get isFresh =>
      _age.isRunning &&
      (health == RaspHealth.findings || health == RaspHealth.noFindings) &&
      _age.elapsed < const Duration(minutes: 5);
  void _completed() {
    _lastCompletedAt = DateTime.now();
    _age
      ..reset()
      ..start();
  }

  StreamSubscription<dynamic>? _mobile;
  Timer? _deadline;
  int _generation = 0;
  bool _degraded = false;

  void _setHealth(RaspHealth next) {
    if (next != RaspHealth.scanning) _deadline?.cancel();
    if (_status == next) return;
    _status = next;
    _health.add(next);
  }

  void _receive(dynamic payload) {
    try {
      if (payload is Map && payload['type'] == 'health') {
        _scanReports++;
        if (payload['complete'] == true) _completed();
        _degraded |= payload['complete'] != true;
        _setHealth(_degraded
            ? RaspHealth.degraded
            : _eventBuffer.isEmpty
                ? RaspHealth.noFindings
                : RaspHealth.findings);
      } else if (payload is Map && payload['threat'] is String) {
        final event = RaspEvent.fromJson(payload.cast<String, dynamic>());
        _emit(event);
        _legacy.add(event.threatCode);
        if (_status == RaspHealth.noFindings) _setHealth(RaspHealth.findings);
      } else if (payload is int ||
          payload is Map &&
              (payload['type'] == 'malware' ||
                  payload['type'] == 'ongoingCall')) {
        if (payload is int) ThreatX.fromInt(payload);
        _legacy.add(payload);
        if (payload is int || payload['type'] == 'malware') {
          _degraded = true;
          _setHealth(RaspHealth.degraded);
        }
      } else {
        throw const FormatException('Unknown native payload');
      }
    } on Object {
      _degraded = true;
      _setHealth(RaspHealth.degraded);
    }
  }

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
        .map((code) => _decode(code, ThreatX.fromInt));

    return _onThreatDetected!;
  }

  /// Broadcast stream of all events of the threat channel: an [int] threat
  /// code, or a map with the payload of a malware or ongoing call detection.
  Stream<Object?> get _threatEvents => _isDesktop
      ? _eventController.stream.map<Object?>((e) => e.threatCode)
      : _legacy.stream;

  /// Returns a broadcast stream. When RASP execution state changes
  /// [onRaspExecutionState] receives what state it is.
  Stream<RaspExecutionState> get onRaspExecutionState {
    if (_onRaspExecutionState != null) {
      return _onRaspExecutionState!;
    }

    _onRaspExecutionState = _executionStateChannel
        .receiveBroadcastStream()
        .cast<int>()
        .map((code) => _decode(code, RaspExecutionStateX.fromInt))
        .handleError(_handleStreamError);

    return _onRaspExecutionState!;
  }

  /// Starts detection. Inspect [health] after awaiting this call. Missing FFI
  /// libraries and failed native scans leave the engine in [RaspHealth.failed].
  ///
  /// Throws a [ConfigurationException] when the config for the current
  /// platform is missing, or a [RaspException] when the start fails.
  Future<void> start(RaspConfig config) async {
    final generation = ++_generation;
    _periodicTimer?.cancel();
    _deadline?.cancel();
    _eventBuffer.clear();
    _seenFindings.clear();
    _lastScan = null;
    _degraded = false;
    _scanReports = 0;
    _lastCompletedAt = null;
    _age.stop();
    _setHealth(RaspHealth.scanning);
    _deadline =
        Timer(const Duration(seconds: 45), () => _setHealth(RaspHealth.failed));
    try {
      _checkConfig(config);
      if (_isDesktop) {
        await _startDesktop(config, generation);
        return;
      }
      await _mobile?.cancel();
      if (generation != _generation) return;
      _mobile = _eventChannel.receiveBroadcastStream().listen(_receive,
          onError: (Object _) => _setHealth(RaspHealth.failed),
          onDone: () => _setHealth(RaspHealth.failed));
      await _methodChannel.invokeMethod<void>(
        'start',
        {'config': jsonEncode(config.toJson())},
      );
    } on Object catch (e) {
      if (generation == _generation) {
        _setHealth(e is UnsupportedPlatformException
            ? RaspHealth.unsupported
            : RaspHealth.failed);
        await _mobile?.cancel();
        if (generation == _generation) _mobile = null;
      }
      if (_isDesktop || e is UnsupportedPlatformException) return;
      if (e is PlatformException) throw RaspException.fromPlatformException(e);
      rethrow;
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

  /// Requests Android window protection. iOS can report capture events but
  /// cannot guarantee capture prevention for a Flutter window.
  ///
  Future<void> blockScreenCapture({required bool enabled}) async {
    if (kIsWeb || !Platform.isAndroid) {
      if (!enabled) return;
      throw const UnsupportedPlatformException(
          message: 'Screen capture blocking requires Android');
    }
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
    if (kIsWeb || !Platform.isAndroid) return false;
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

  /// Stops collection. Existing stream listeners remain attached for a restart.
  void stop() {
    ++_generation;
    _deadline?.cancel();
    if (_mobile != null) {
      unawaited(_mobile?.cancel());
      _mobile = null;
      unawaited(
          _methodChannel.invokeMethod<void>('stop').catchError((Object _) {}));
    }
    _eventBuffer.clear();
    _lastScan = null;
    _lastCompletedAt = null;
    _age.stop();
    _seenFindings.clear();
    _setHealth(RaspHealth.stopped);
    _scanReports = 0;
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
    if (kIsWeb)
      throw UnsupportedPlatformException(
          message: 'Web has no native RASP engine');
    if (_isDesktop) return;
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
    throw UnsupportedPlatformException(
      message: 'Platform is not supported: $defaultTargetPlatform',
    );
  }

  // ---------------------------------------------------------------------------
  // Desktop (Windows / Linux / macOS): the Rust core is called directly through
  // dart:ffi; mobile platforms go through the platform channel adapters.
  // ---------------------------------------------------------------------------

  static bool get _isDesktop =>
      !kIsWeb &&
      (Platform.isWindows ||
          Platform.isLinux ||
          Platform.isMacOS ||
          Platform.operatingSystem == 'ohos');

  /// Live events only. Analytics subscribers must not replay pre-consent data.
  Stream<RaspEvent> get liveEvents => _eventController.stream;

  /// Full local detection events. Analytics should subscribe to [liveEvents]
  /// only while consent is active.
  ///
  /// Detections found before a listener attaches (the startup scan) are
  /// replayed to each new listener, up to the last 200 events in this session.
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

  Future<void> _startDesktop(RaspConfig config, int generation) async {
    final previous = _nativeScanPending;
    if (previous != null) {
      await previous.timeout(const Duration(seconds: 45));
      if (generation != _generation) return;
    }
    final binding = DesktopRaspBinding.instance;
    if (binding == null) {
      throw StateError('Native RASP library missing');
    }
    binding.init(config.desktopConfig ?? DesktopConfig());
    if (_usesBundleSigner) {
      final expected = config.desktopConfig?.expectedSigner;
      if (expected != null) {
        String normalize(String s) => s.replaceAll(':', '').toLowerCase();
        final fingerprint = RegExp(r'^[0-9a-f]{64}$');
        if (!fingerprint.hasMatch(normalize(expected))) {
          throw ArgumentError(
              'Expected a SHA-256 signing certificate fingerprint');
        }
        try {
          final signer = await _methodChannel
              .invokeMethod<String>('signer')
              .timeout(const Duration(seconds: 3));
          if (generation != _generation) return;
          if (signer == null || !fingerprint.hasMatch(normalize(signer))) {
            _degraded = true;
          } else if (normalize(signer) != normalize(expected)) {
            _emit(RaspEvent(
                threat: Threat.appIntegrity,
                severity: RaspSeverity.critical,
                reason: 'bundle_signer_mismatch',
                timestampMs: DateTime.now().millisecondsSinceEpoch));
          }
        } on Object {
          if (generation != _generation) return;
          _degraded = true;
        }
      }
    }
    await _scanDesktop(generation);
    if (generation != _generation) return;
    // Postponed phase: environment can change while the app runs (debugger attach, frida start, VPN on).
    _periodicTimer?.cancel();
    _periodicTimer = Timer.periodic(const Duration(minutes: 2), (_) async {
      if (_status == RaspHealth.scanning) return;
      try {
        await _scanDesktop(generation);
      } on Object {
        if (generation == _generation) _setHealth(RaspHealth.failed);
      }
    });
  }

  static RaspScanReport _readNative() => DesktopRaspBinding.instance!.scan();

  Future<void>? _nativeScanPending;

  Future<void> _scanDesktop(int generation) async {
    _setHealth(RaspHealth.scanning);
    // A timeout cannot interrupt FFI. Keep a stuck scan from spawning more
    // isolates on every timer tick, and discard its eventual result.
    if (_nativeScanPending != null) throw StateError('Native scan still running');
    final scan = Isolate.run(_readNative);
    _nativeScanPending = scan.then<void>((_) {}, onError: (Object _) {})
        .whenComplete(() => _nativeScanPending = null);
    final report = await scan.timeout(const Duration(seconds: 45));
    if (generation != _generation) return;
    _lastScan = report;
    _scanReports++;
    _completed();
    // The periodic scan re-reports every persistent finding; emit each distinct
    // finding once (the buffer keeps the first occurrence for late listeners).
    for (final e in report.events) {
      if (_seenFindings.length >= _eventBufferLimit)
        _seenFindings.remove(_seenFindings.first);
      if (_seenFindings.add('${e.threat.name}|${e.reason}|${e.details}')) {
        _emit(e);
      }
    }
    _setHealth(_degraded
        ? RaspHealth.degraded
        : _eventBuffer.isEmpty
            ? RaspHealth.noFindings
            : RaspHealth.findings);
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
        _dispatchThreat(callback, _decode(code, ThreatX.fromInt));
      case final Map<Object?, Object?> payload:
        _dispatchPayload(callback, payload);
      default:
        // Unknown data came from the native platform.
        _setHealth(RaspHealth.degraded);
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
          throw const FormatException('Unknown native payload type');
      }
    } on Object {
      _setHealth(RaspHealth.degraded);
      return;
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
  /// Unknown codes can indicate a version mismatch.
  T _decode<T>(int code, T Function(int) decode) {
    try {
      return decode(code);
      // fromInt reports an unknown code with an ArgumentError.
      // ignore: avoid_catching_errors
    } on ArgumentError {
      _setHealth(RaspHealth.degraded);
      throw FormatException('Unknown native event code $code');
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
