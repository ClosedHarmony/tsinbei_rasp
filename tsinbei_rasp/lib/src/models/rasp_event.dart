import '../enums/threat.dart';

/// Severity attached to every detection. freeRASP leaves severity to the app;
/// this fork recommends one so analytics dashboards can prioritise.
enum RaspSeverity {
  /// Environment fact, not an attack (developer mode, VM).
  info,

  /// Could be benign (unlocked bootloader, beta ROM).
  warning,

  /// Device or app is compromised.
  critical,
}

/// A single detection produced by a check. Serializable so it can be forwarded
/// verbatim to an analytics sink (see [RaspEvent.analyticsProperties]).
class RaspEvent {
  const RaspEvent({
    required this.threat,
    required this.severity,
    required this.reason,
    this.details = const {},
    required this.timestampMs,
    this.stage = 'fast',
  });

  factory RaspEvent.fromJson(Map<String, dynamic> json) => RaspEvent(
        threat: ThreatX.fromName(json['threat'] as String),
        severity: RaspSeverity.values.byName(json['severity'] as String),
        reason: json['reason'] as String,
        details: (json['details'] as Map<String, dynamic>? ?? {})
            .map((k, v) => MapEntry(k, v.toString())),
        timestampMs: (json['timestampMs'] as num).toInt(),
        stage: json['stage'] as String? ?? 'fast',
      );
  Map<String, dynamic> toJson() => <String, dynamic>{
        'threat': threat.name,
        'severity': severity.name,
        'reason': reason,
        'details': details,
        'timestampMs': timestampMs,
        'stage': stage,
      };

  /// FreeRASP-compatible threat enum (shared with mobile and desktop).
  final Threat threat;
  final RaspSeverity severity;

  /// Short machine-readable reason, e.g. `frida_port_open`, `root_binary`.
  final String reason;
  final Map<String, String> details;
  final int timestampMs;

  /// `fast` (startup) or `postponed` (delayed / periodic), mirroring freeRASP phases.
  final String stage;

  /// Aptabase event name: `rasp_<threat>`.
  String get eventName => 'rasp_${threat.name}';

  /// Flat string properties for analytics (Aptabase only accepts string/number props).
  Map<String, String> analyticsProperties() => {
        'reason': reason,
        'severity': severity.name,
        'stage': stage,
        ...details,
      };

  /// Legacy event-channel code, so the existing `ThreatCallback` dispatch keeps working.
  int get threatCode => ThreatX.toInt(threat);
}

/// A full scan result (`rasp_scan` output).
class RaspScanReport {
  const RaspScanReport({required this.events, required this.durationMs});
  factory RaspScanReport.fromJson(Map<String, dynamic> json) => RaspScanReport(
        events: ((json['events'] as List?) ?? const [])
            .map((e) => RaspEvent.fromJson(e as Map<String, dynamic>))
            .toList(),
        durationMs: ((json['durationMs'] as num?) ?? 0).toInt(),
      );
  Map<String, dynamic> toJson() => {
        'events': events.map((e) => e.toJson()).toList(),
        'durationMs': durationMs,
      };
  final List<RaspEvent> events;
  final int durationMs;
}
