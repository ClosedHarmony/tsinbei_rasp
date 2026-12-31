import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import 'models/models.dart';

/// `rasp_init(config_json) -> 0 ok | 1 parse error | 2 null`.
typedef _InitNative = Int32 Function(Pointer<Utf8>);
typedef _InitDart = int Function(Pointer<Utf8>);

/// `rasp_scan() -> JSON ScanReport` (Rust-allocated; freed with `rasp_string_free`).
typedef _ScanNative = Pointer<Utf8> Function();
typedef _ScanDart = Pointer<Utf8> Function();

/// `rasp_string_free(ptr)`.
typedef _FreeNative = Void Function(Pointer<Utf8>);
typedef _FreeDart = void Function(Pointer<Utf8>);

/// `rasp_version() -> static UTF-8 string` (not owned by the caller).
typedef _VersionNative = Pointer<Utf8> Function();
typedef _VersionDart = Pointer<Utf8> Function();

/// Desktop binding to the Rust core through `dart:ffi`. The library is built from
/// `rust/rasp-core` by `build-desktop.ps1` / `build-desktop.sh` and bundled by the
/// plugin's CMake / podspec shells next to the executable:
///   Windows: rasp_core.dll   Linux: lib/librasp_core.so   macOS: librasp_core.dylib
/// Mobile platforms do not use this class; they go through the platform-channel adapters.
class DesktopRaspBinding {
  DesktopRaspBinding._(this._lib);

  static DesktopRaspBinding? _instance;

  /// Loads the core once; `null` when the library is not bundled with the app, in which
  /// case desktop detection is skipped instead of crashing the host.
  static DesktopRaspBinding? get instance => _instance ??= _tryLoad();

  static DesktopRaspBinding? _tryLoad() {
    final name = Platform.isWindows
        ? 'rasp_core.dll'
        : Platform.isMacOS
            ? 'librasp_core.dylib'
            : 'librasp_core.so';
    final dir = File(Platform.resolvedExecutable).parent.path;
    for (final candidate in [
      if (Platform.isMacOS) '$dir/../Frameworks/$name',
      '$dir${Platform.pathSeparator}$name', // Windows bundle
      '$dir${Platform.pathSeparator}lib${Platform.pathSeparator}$name', // Linux bundle
    ]) {
      try {
        return DesktopRaspBinding._(DynamicLibrary.open(candidate));
      } on ArgumentError {
        continue;
      }
    }
    try {
      return DesktopRaspBinding._(DynamicLibrary.open(name));
    } on ArgumentError {
      return null;
    }
  }

  final DynamicLibrary _lib;

  late final _init = _lib.lookupFunction<_InitNative, _InitDart>('rasp_init');
  late final _scan = _lib.lookupFunction<_ScanNative, _ScanDart>('rasp_scan');
  late final _free = _lib.lookupFunction<_FreeNative, _FreeDart>(
    'rasp_string_free',
  );
  late final _version = _lib.lookupFunction<_VersionNative, _VersionDart>(
    'rasp_version',
  );

  /// Version string of the native core (`CARGO_PKG_VERSION`).
  String get version => _version().toDartString();

  void init(DesktopConfig cfg) {
    final c = jsonEncode(cfg.toJson()).toNativeUtf8();
    try {
      final rc = _init(c);
      if (rc != 0) {
        throw StateError('rasp_init failed with code $rc');
      }
    } finally {
      malloc.free(c);
    }
  }

  RaspScanReport scan() {
    final p = _scan();
    if (p == nullptr) {
      throw StateError('Native scan unavailable or failed');
    }
    try {
      return RaspScanReport.fromJson(
        jsonDecode(p.toDartString()) as Map<String, dynamic>,
      );
    } finally {
      _free(p);
    }
  }
}
