import Foundation

/// The JSON produced by `RaspConfig.toJson()` on the Dart side.
struct FlutterRaspConfig: Decodable {
    let watcherMail: String
    let iosConfig: IOSConfig
    let isProd: Bool

    struct IOSConfig: Decodable {
        let appBundleIds: [String]
        let appTeamId: String
    }

    /**
     * JSON consumed by the Rust core (`RaspConfig` in event.rs). [withNtp] keeps the fast
     * phase offline; the postponed phase enables the network drift check.
     *
     * The NTP hosts are tried in order and the first one that answers decides; the defaults
     * are reachable from mainland China as well as elsewhere and need no Google services.
     */
    func toNativeConfig(withNtp: Bool) -> String {
        var object: [String: Any] = [
            "expectedSigner": iosConfig.appTeamId,
            "allowedInstallSources": iosConfig.appBundleIds,
            "timeDriftThresholdMs": 120_000,
            "extraHookPorts": [Int](),
            "disabledThreats": [String](),
            "extraHookIndicators": [String](),
        ]
        object["ntpHosts"] = withNtp ? RaspConfigDefaults.ntpHosts : []
        guard let data = try? JSONSerialization.data(withJSONObject: object),
              let json = String(data: data, encoding: .utf8) else { return "{}" }
        return json
    }
}

enum RaspConfigDefaults {
    static let ntpHosts = ["ntp.aliyun.com", "ntp.tencent.com", "pool.ntp.org"]
}
