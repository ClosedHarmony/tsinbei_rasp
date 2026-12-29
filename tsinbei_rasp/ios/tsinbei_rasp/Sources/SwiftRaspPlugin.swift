import Flutter
import UIKit

/// Method channel `com.tsinbei.rasp/methods` and event channel `com.tsinbei.rasp/events`.
/// Same surface as upstream freeRASP; detections arrive as full event maps.
public class SwiftRaspPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {
    static let instance = SwiftRaspPlugin()
    private let startQueue = DispatchQueue(label: "com.tsinbei.rasp/start", qos: .userInitiated)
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
        case "blockScreenCapture":
            blockScreenCapture(enable: args["enable"] as? Bool, result: result)
        case "isScreenCaptureBlocked":
            isScreenCaptureBlocked(result: result)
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
        startQueue.async {
            RaspManager.shared.start(flutterConfig)
            DispatchQueue.main.async { result(nil) }
        }
    }

    private func blockScreenCapture(enable: Bool?, result: @escaping FlutterResult) {
        guard let enableSafe = enable else {
            result(FlutterError(code: "block-screen-capture-failure", message: "Couldn't process data.", details: nil))
            return
        }
        getProtectedWindow { window in
            if let window {
                RaspManager.shared.blockScreenCapture(enable: enableSafe, window: window)
                result(nil)
            } else {
                result(FlutterError(code: "block-screen-capture-failure", message: "No windows found to block screen capture", details: nil))
            }
        }
    }

    private func isScreenCaptureBlocked(result: @escaping FlutterResult) {
        getProtectedWindow { window in
            if window != nil {
                result(RaspManager.shared.isScreenCaptureBlocked())
            } else {
                result(FlutterError(code: "is-screen-capture-blocked-failure", message: "Error while checking if screen capture is blocked", details: nil))
            }
        }
    }

    private func getProtectedWindow(completion: @escaping (UIWindow?) -> Void) {
        DispatchQueue.main.async {
            if let windowScene = UIApplication.shared.connectedScenes.first as? UIWindowScene {
                completion(windowScene.windows.first)
            } else {
                completion(nil)
            }
        }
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
