import 'package:json_annotation/json_annotation.dart';

part 'desktop_config.g.dart';

/// Desktop (Windows / Linux / macOS) configuration. There is no store or signing
/// authority common to all three platforms, so the integrity pins are supplied
/// explicitly; anything left `null` disables that particular check.
@JsonSerializable(includeIfNull: false)
class DesktopConfig {
  /// Creates a desktop configuration.
  const DesktopConfig({
    this.expectedBinaryHash,
    this.expectedSigner,
    this.ntpHosts = const [],
    this.timeDriftThresholdMs = 120000,
    this.extraHookPorts = const [],
    this.disabledThreats = const [],
    this.extraHookIndicators = const [],
    this.harden = false,
  });

  /// Decodes a desktop configuration from [json].
  factory DesktopConfig.fromJson(Map<String, dynamic> json) =>
      _$DesktopConfigFromJson(json);

  /// Encodes this configuration to JSON.
  Map<String, dynamic> toJson() => _$DesktopConfigToJson(this);

  /// SHA-256 (hex) of the main executable. Verified on every scan.
  final String? expectedBinaryHash;

  /// Expected code-signing identity: Apple team id, Windows Authenticode
  /// thumbprint or subject fragment, Linux package signer (not yet checked).
  final String? expectedSigner;

  /// NTP hosts used for clock-drift detection (empty disables the network check).
  final List<String> ntpHosts;

  /// Milliseconds of tolerated clock drift (default 2 minutes).
  final int timeDriftThresholdMs;

  /// Extra local ports scanned for instrumentation servers (27042 always).
  final List<int> extraHookPorts;

  /// Threat wire names to skip, e.g. `['virtualization']` on CI images.
  /// Names use the core's camel-case spelling (`systemVpn`, `unsecureWifi`).
  final List<String> disabledThreats;

  /// Extra library / image name fragments treated as hook indicators.
  final List<String> extraHookIndicators;

  /// Active hardening: `PR_SET_DUMPABLE 0` (Linux), `PT_DENY_ATTACH` (macOS,
  /// release builds only), process mitigation policies (Windows). Off by default
  /// because it also blocks legitimate debuggers and crash reporters.
  final bool harden;
}
