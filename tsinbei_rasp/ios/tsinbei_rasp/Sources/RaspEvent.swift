import Foundation

/// Severity attached to every detection; the host app decides how to react.
enum Severity: String, Codable {
    case info, warning, critical
}

/// Threat identifiers. Raw values are the wire names shared with the Rust core and the Dart
/// `Threat` enum; `code` is the freeRASP integer so the legacy callback dispatch keeps working.
enum Threat: String, Codable, CaseIterable {
    case debug, hooks, passcode, deviceID = "deviceID", simulator, appIntegrity, obfuscationIssues
    case deviceBinding, unofficialStore, privilegedAccess, secureHardwareNotAvailable, systemVpn = "systemVpn"
    case devMode, adbEnabled, screenshot, screenRecording, multiInstance, unsecureWifi = "unsecureWifi"
    case timeSpoofing, locationSpoofing, automation, bootloader
    case injection, functionHook, elevation, virtualization, signatureInvalid, inspector
    case suspiciousApp

    var code: Int {
        switch self {
        case .debug: return 1268968002
        case .hooks: return 209533833
        case .passcode: return 1293399086
        case .deviceID: return 1514211414
        case .simulator: return 477190884
        case .appIntegrity: return 1115787534
        case .obfuscationIssues: return 1001443554
        case .deviceBinding: return 1806586319
        case .unofficialStore: return 629780916
        case .privilegedAccess: return 44506749
        case .secureHardwareNotAvailable: return 1564314755
        case .systemVpn: return 659382561
        case .devMode: return 45291047
        case .adbEnabled: return 379769839
        case .screenshot: return 705651459
        case .screenRecording: return 64690214
        case .multiInstance: return 859307284
        case .unsecureWifi: return 363588890
        case .timeSpoofing: return 189105221
        case .locationSpoofing: return 653273273
        case .automation: return 298453120
        case .bootloader: return 1651076936
        case .injection: return 700100001
        case .functionHook: return 700100002
        case .elevation: return 700100003
        case .virtualization: return 700100004
        case .signatureInvalid: return 700100005
        case .inspector: return 700100006
        case .suspiciousApp: return 700100007
        }
    }
}

/// One detection; `details` is a flat string map so it can be forwarded verbatim as analytics properties.
struct RaspEvent: Codable {
    let threat: Threat
    let severity: Severity
    let reason: String
    var details: [String: String]
    var timestampMs: Int64
    var stage: String

    init(threat: Threat, severity: Severity, reason: String, details: [String: String] = [:], stage: String = "fast") {
        self.threat = threat
        self.severity = severity
        self.reason = reason
        self.details = details
        self.timestampMs = Int64(Date().timeIntervalSince1970 * 1000)
        self.stage = stage
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        threat = try container.decode(Threat.self, forKey: .threat)
        severity = try container.decode(Severity.self, forKey: .severity)
        reason = try container.decode(String.self, forKey: .reason)
        // The core omits `details` when empty and `stage` is optional on the wire.
        details = try container.decodeIfPresent([String: String].self, forKey: .details) ?? [:]
        timestampMs = try container.decodeIfPresent(Int64.self, forKey: .timestampMs) ?? Int64(Date().timeIntervalSince1970 * 1000)
        stage = try container.decodeIfPresent(String.self, forKey: .stage) ?? "fast"
    }

    /// Identity used to suppress repeats of the same finding within a session.
    var dedupeKey: String { "\(threat.rawValue)|\(reason)|\(details.sorted { $0.key < $1.key })" }

    func toFlutterMap() -> [String: Any] {
        [
            "threat": threat.rawValue,
            "severity": severity.rawValue,
            "reason": reason,
            "details": details,
            "timestampMs": timestampMs,
            "stage": stage,
        ]
    }

    /// Parses the core's `ScanReport` JSON (`{"events": [...], "durationMs": n}`).
    static func parse(_ json: String) -> [RaspEvent]? {
        struct Report: Decodable { let events: [RaspEvent] }
        guard let data = json.data(using: .utf8),
              let report = try? JSONDecoder().decode(Report.self, from: data) else { return nil }
        return report.events
    }
}
