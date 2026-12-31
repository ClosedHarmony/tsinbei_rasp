import 'package:json_annotation/json_annotation.dart';

import 'android_config.dart';
import 'desktop_config.dart';
import 'ios_config.dart';

part 'rasp_config.g.dart';

@JsonSerializable(explicitToJson: true, includeIfNull: false)
class RaspConfig {
  RaspConfig({
    this.watcherMail = '',
    this.isProd = true,
    this.mobileNtpHosts = const [],
    this.killOnBypass = false,
    this.androidConfig,
    this.iosConfig,
    this.desktopConfig,
  });

  factory RaspConfig.fromJson(Map<String, dynamic> json) =>
      _$RaspConfigFromJson(json);
  Map<String, dynamic> toJson() => _$RaspConfigToJson(this);

  final AndroidConfig? androidConfig;
  final IOSConfig? iosConfig;
  final DesktopConfig? desktopConfig;

  /// Kept for API compatibility with freeRASP. This fork reports to your own
  /// Aptabase instance instead of Talsec's backend, so the address is unused
  /// except as an optional operator contact attached to events.
  final String watcherMail;
  final bool isProd;
  /// External clock queries on Android and iOS are opt-in.
  final List<String> mobileNtpHosts;

  /// Kept for API compatibility. The host app decides how to react to threats;
  /// the SDK never terminates the process on its own.
  final bool killOnBypass;
}
