// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'desktop_config.dart';

// ***************************************************************************
// JsonSerializableGenerator
// ***************************************************************************

DesktopConfig _$DesktopConfigFromJson(Map<String, dynamic> json) => DesktopConfig(
      expectedBinaryHash: json['expectedBinaryHash'] as String?,
      expectedSigner: json['expectedSigner'] as String?,
      ntpHosts: (json['ntpHosts'] as List<dynamic>?)?.cast<String>() ?? [],
      timeDriftThresholdMs:
          (json['timeDriftThresholdMs'] as num?)?.toInt() ?? 120000,
      extraHookPorts: (json['extraHookPorts'] as List<dynamic>?)
              ?.map((e) => (e as num).toInt())
              .toList() ??
          [],
      disabledThreats:
          (json['disabledThreats'] as List<dynamic>?)?.cast<String>() ?? [],
      extraHookIndicators: (json['extraHookIndicators'] as List<dynamic>?)
              ?.cast<String>() ??
          [],
      harden: (json['harden'] as bool?) ?? false,
    );

Map<String, dynamic> _$DesktopConfigToJson(DesktopConfig instance) =>
    <String, dynamic>{
      'expectedBinaryHash': instance.expectedBinaryHash,
      'expectedSigner': instance.expectedSigner,
      'ntpHosts': instance.ntpHosts,
      'timeDriftThresholdMs': instance.timeDriftThresholdMs,
      'extraHookPorts': instance.extraHookPorts,
      'disabledThreats': instance.disabledThreats,
      'extraHookIndicators': instance.extraHookIndicators,
      'harden': instance.harden,
    }..removeWhere((key, value) => value == null);
