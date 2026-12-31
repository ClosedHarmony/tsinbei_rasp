// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'rasp_config.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

RaspConfig _$RaspConfigFromJson(Map<String, dynamic> json) => RaspConfig(
      watcherMail: json['watcherMail'] as String? ?? '',
      isProd: json['isProd'] as bool? ?? true,
      mobileNtpHosts:
          (json['mobileNtpHosts'] as List<dynamic>?)?.cast<String>() ??
              const [],
      killOnBypass: json['killOnBypass'] as bool? ?? false,
      androidConfig: json['androidConfig'] == null
          ? null
          : AndroidConfig.fromJson(
              json['androidConfig'] as Map<String, dynamic>),
      iosConfig: json['iosConfig'] == null
          ? null
          : IOSConfig.fromJson(json['iosConfig'] as Map<String, dynamic>),
      desktopConfig: json['desktopConfig'] == null
          ? null
          : DesktopConfig.fromJson(
              json['desktopConfig'] as Map<String, dynamic>),
    );

Map<String, dynamic> _$RaspConfigToJson(RaspConfig instance) =>
    <String, dynamic>{
      'watcherMail': instance.watcherMail,
      'isProd': instance.isProd,
      'mobileNtpHosts': instance.mobileNtpHosts,
      'killOnBypass': instance.killOnBypass,
      'androidConfig': instance.androidConfig,
      'iosConfig': instance.iosConfig,
      'desktopConfig': instance.desktopConfig,
    }..removeWhere((key, value) => value == null);
