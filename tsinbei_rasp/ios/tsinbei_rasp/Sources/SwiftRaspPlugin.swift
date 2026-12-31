import Flutter
import DeviceCheck
import CryptoKit
import UIKit

/// Method channel `com.tsinbei.rasp/methods` and event channel `com.tsinbei.rasp/events`.
/// Same surface as upstream freeRASP; detections arrive as full event maps.
public class SwiftRaspPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {
    static let instance = SwiftRaspPlugin()
    private override init() {}

    public static func register(with registrar: FlutterPluginRegistrar) {
        let messenger = registrar.messenger()
        let eventChannel = FlutterEventChannel(name: "com.tsinbei.rasp/events", binaryMessenger: messenger)
        eventChannel.setStreamHandler(instance)
        let executionStateChannel = FlutterEventChannel(name: "com.tsinbei.rasp/execution_state", binaryMessenger: messenger)
        executionStateChannel.setStreamHandler(ExecutionStreamHandler.shared)
        let methodChannel = FlutterMethodChannel(name: "com.tsinbei.rasp/methods", binaryMessenger: messenger)
        registrar.addMethodCallDelegate(instance, channel: methodChannel)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let args = call.arguments as? [String: Any] ?? [:]
        switch call.method {
        case "start":
            start(configJson: args["config"] as? String, result: result)
        case "stop":
            RaspManager.shared.stop()
            result(nil)
        case "appAttest":
            guard let challenge = call.arguments as? FlutterStandardTypedData,
                  (16...128).contains(challenge.data.count), DCAppAttestService.shared.isSupported else {
                result(FlutterError(code: "unavailable", message: "App Attest unavailable", details: nil))
                return
            }
            let hash = Data(SHA256.hash(data: challenge.data))
            let service = DCAppAttestService.shared
            service.generateKey { key, _ in
                guard let key else {
                    DispatchQueue.main.async { result(FlutterError(code: "key_failed", message: "App Attest key generation failed", details: nil)) }
                    return
                }
                service.attestKey(key, clientDataHash: hash) { proof, _ in
                    DispatchQueue.main.async {
                        guard let proof else {
                            result(FlutterError(code: "proof_failed", message: "App Attest proof unavailable", details: nil))
                            return
                        }
                        result(["keyId": key, "proof": FlutterStandardTypedData(bytes: proof)])
                    }
                }
            }
        case "appAssertion":
            guard let key = args["keyId"] as? String, !key.isEmpty,
                  let challenge = args["challenge"] as? FlutterStandardTypedData,
                  (16...128).contains(challenge.data.count), DCAppAttestService.shared.isSupported else {
                result(FlutterError(code: "unavailable", message: "App Attest unavailable", details: nil))
                return
            }
            let hash = Data(SHA256.hash(data: challenge.data))
            DCAppAttestService.shared.generateAssertion(key, clientDataHash: hash) { proof, _ in
                DispatchQueue.main.async {
                    guard let proof else {
                        result(FlutterError(code: "assertion_failed", message: "App assertion unavailable", details: nil))
                        return
                    }
                    result(["keyId": key, "proof": FlutterStandardTypedData(bytes: proof)])
                }
            }
        case "blockScreenCapture":
            if args["enable"] as? Bool == false {
                result(nil)
            } else {
                result(FlutterError(code: "unsupported-platform", message: "iOS does not support blocking capture of the entire app window", details: nil))
            }
        case "isScreenCaptureBlocked":
            result(false)
        case "storeExternalId":
            storeExternalId(data: args["data"] as? String, result: result)
        case "removeExternalId":
            removeExternalId(result: result)
        case "getExternalId":
            result(RaspManager.shared.externalId)
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private func start(configJson: String?, result: @escaping FlutterResult) {
        guard let data = configJson?.data(using: .utf8),
              let flutterConfig = try? JSONDecoder().decode(FlutterRaspConfig.self, from: data) else {
            result(FlutterError(code: "configuration-exception", message: "Unable to decode configuration", details: nil))
            return
        }
        RaspManager.shared.start(flutterConfig)
        result(nil)
    }

    private func storeExternalId(data: String?, result: @escaping FlutterResult) {
        if let data {
            RaspManager.shared.storeExternalId(data)
        } else {
            RaspManager.shared.removeExternalId()
        }
        result(nil)
    }

    private func removeExternalId(result: @escaping FlutterResult) {
        RaspManager.shared.removeExternalId()
        result(nil)
    }

    public func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        ThreatDispatcher.shared.listener = { events($0) }
        return nil
    }

    public func onCancel(withArguments arguments: Any?) -> FlutterError? {
        ThreatDispatcher.shared.listener = nil
        return nil
    }
}
