import CFNetwork
import Foundation
import LocalAuthentication
import Security
import UIKit

/// Inputs shared by the Swift-only checks (one per start).
struct RaspContext {
    let config: FlutterRaspConfig
    let bundle: Bundle
    let defaults: UserDefaults
}

/// Everything that needs UIKit / LocalAuthentication / Keychain. The Rust core covers the
/// rest (dyld images, Frida port, csops flags, jailbreak paths, NTP drift, injected threads).
enum IosChecks {
    typealias Check = (RaspContext) -> [RaspEvent]

    static let fast: [Check] = [bundleIdentity, simulator, passcode, systemVpn, unofficialStore, deviceIdentifier, jailbreakURLSchemes]
    static let critical: [Check] = [secureEnclave, deviceBinding]

    enum Keys {
        static let idfv = "com.tsinbei.rasp.idfv"
        static let bindingCreated = "com.tsinbei.rasp.bindingCreated"
        static let externalId = "com.tsinbei.rasp.externalId"
    }

    private static let jailbreakSchemes = ["cydia://", "sileo://", "zbra://", "filza://", "undecimus://", "dopamine://", "palera1n://"]

    // MARK: fast

    static func bundleIdentity(_ ctx: RaspContext) -> [RaspEvent] {
        guard let id = ctx.bundle.bundleIdentifier, ctx.config.iosConfig.appBundleIds.contains(id) else {
            return [RaspEvent(threat: .appIntegrity, severity: .critical, reason: "bundle_id_mismatch")]
        }
        return []
    }

    static func simulator(_: RaspContext) -> [RaspEvent] {
        #if targetEnvironment(simulator)
        return [RaspEvent(threat: .simulator, severity: .info, reason: "simulator_build")]
        #else
        let env = ProcessInfo.processInfo.environment
        let inSimulator = env["SIMULATOR_DEVICE_NAME"] != nil || env["SIMULATOR_MODEL_IDENTIFIER"] != nil
        return inSimulator ? [RaspEvent(threat: .simulator, severity: .info, reason: "simulator_runtime")] : []
        #endif
    }

    /// `deviceOwnerAuthentication` is unsatisfiable without a device passcode.
    static func passcode(_: RaspContext) -> [RaspEvent] {
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) { return [] }
        guard let failure = error, failure.code == LAError.passcodeNotSet.rawValue else { return [] }
        return [RaspEvent(threat: .passcode, severity: .warning, reason: "passcode_not_set")]
    }

    /// Scoped proxy entries and `ppp*` / `ipsec*` interfaces. Stock iOS always has `utun0-2`,
    /// so interface names alone are not evidence; the proxy scope is.
    static func systemVpn(_: RaspContext) -> [RaspEvent] {
        var out = [RaspEvent]()
        let tunnelPrefixes = ["tun", "tap", "ppp", "ipsec", "utun", "l2tp", "pptp"]
        if let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] {
            let scoped = settings["__SCOPED__"] as? [String: Any] ?? [:]
            let tunnels = scoped.keys.filter { name in tunnelPrefixes.contains { name.lowercased().hasPrefix($0) } }
            if !tunnels.isEmpty {
                out.append(RaspEvent(threat: .systemVpn, severity: .info, reason: "vpn_scoped_proxy",
                                     details: ["interfaces": tunnels.sorted().joined(separator: ",")]))
            }
        }
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifaddr) == 0, let first = ifaddr {
            defer { freeifaddrs(ifaddr) }
            var names = Set<String>()
            for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
                let name = String(cString: ptr.pointee.ifa_name).lowercased()
                if name.hasPrefix("ppp") || name.hasPrefix("ipsec") { names.insert(name) }
            }
            if !names.isEmpty {
                out.append(RaspEvent(threat: .systemVpn, severity: .info, reason: "vpn_interface",
                                     details: ["interfaces": names.sorted().joined(separator: ",")]))
            }
        }
        return out
    }

    /// App Store and TestFlight builds carry a signed receipt and no provisioning profile;
    /// sideloaded (AltStore, Sideloadly, TrollStore) builds carry `embedded.mobileprovision`.
    static func unofficialStore(_ ctx: RaspContext) -> [RaspEvent] {
        guard ctx.config.isProd else { return [] }
        #if targetEnvironment(simulator)
        return []
        #else
        if let receipt = ctx.bundle.appStoreReceiptURL,
           FileManager.default.fileExists(atPath: receipt.path), receipt.lastPathComponent == "receipt" {
            return []
        }
        let profile = ctx.bundle.bundleURL.appendingPathComponent("embedded.mobileprovision")
        if FileManager.default.fileExists(atPath: profile.path) {
            return [RaspEvent(threat: .unofficialStore, severity: .warning, reason: "provisioning_profile_embedded")]
        }
        return [RaspEvent(threat: .unofficialStore, severity: .warning, reason: "app_store_receipt_missing")]
        #endif
    }

    /// `identifierForVendor` changes on reinstall / device change (freeRASP `onDeviceID`).
    static func deviceIdentifier(_ ctx: RaspContext) -> [RaspEvent] {
        guard ctx.config.isProd, let idfv = UIDevice.current.identifierForVendor?.uuidString else { return [] }
        if let stored = ctx.defaults.string(forKey: Keys.idfv) {
            return stored == idfv ? [] : [RaspEvent(threat: .deviceID, severity: .warning, reason: "identifier_for_vendor_changed")]
        }
        ctx.defaults.set(idfv, forKey: Keys.idfv)
        return []
    }

    /// Only answers once the app declares the schemes in `LSApplicationQueriesSchemes`.
    static func jailbreakURLSchemes(_ ctx: RaspContext) -> [RaspEvent] {
        let declared = Set(ctx.bundle.object(forInfoDictionaryKey: "LSApplicationQueriesSchemes") as? [String] ?? [])
        let open = jailbreakSchemes.filter { value in
            guard let url = URL(string: value), let scheme = url.scheme, declared.contains(scheme) else { return false }
            return UIApplication.shared.canOpenURL(url)
        }
        return open.isEmpty ? [] : [
            RaspEvent(threat: .privilegedAccess, severity: .critical, reason: "jailbreak_url_scheme",
                      details: ["schemes": open.joined(separator: ",")]),
        ]
    }

    // MARK: critical

    /// A Secure Enclave key cannot be created without the SEP (simulators, most VMs).
    static func secureEnclave(_: RaspContext) -> [RaspEvent] {
        #if targetEnvironment(simulator)
        return []
        #else
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: false],
        ]
        var error: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else {
            let code = error.map { CFErrorGetCode($0.takeRetainedValue()) } ?? -1
            return [RaspEvent(threat: .secureHardwareNotAvailable, severity: .warning, reason: "secure_enclave_unavailable",
                              details: ["error": "\(code)"])]
        }
        return []
        #endif
    }

    /// Keychain item bound to this device (`ThisDeviceOnly`); preferences outlive a restore, the item does not.
    static func deviceBinding(_ ctx: RaspContext) -> [RaspEvent] {
        guard ctx.config.isProd else { return [] }
        let service = "com.tsinbei.rasp.binding"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "device",
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecSuccess {
            ctx.defaults.set(true, forKey: Keys.bindingCreated)
            return []
        }
        guard status == errSecItemNotFound else {
            return [RaspEvent(threat: .deviceBinding, severity: .info, reason: "keychain_unavailable")]
        }
        if status == errSecItemNotFound, ctx.defaults.bool(forKey: Keys.bindingCreated) {
            return [RaspEvent(threat: .deviceBinding, severity: .critical, reason: "keychain_binding_missing")]
        }
        var add = query
        add[kSecValueData as String] = UUID().uuidString.data(using: .utf8)!
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        if SecItemAdd(add as CFDictionary, nil) == errSecSuccess {
            ctx.defaults.set(true, forKey: Keys.bindingCreated)
        } else {
            return [RaspEvent(threat: .deviceBinding, severity: .info, reason: "keychain_unavailable")]
        }
        return []
    }
}
