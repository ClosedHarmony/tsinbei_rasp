import Flutter
import Foundation
import UIKit

/// Orchestrates the pipeline on iOS: Rust core scan plus the Swift-only checks, in the
/// freeRASP phases `fast` → `critical` → `postponed`, with a postponed re-run while active.
final class RaspManager {
    static let shared = RaspManager()
    private let queue = DispatchQueue(label: "com.tsinbei.rasp/checks", qos: .utility)
    private var timer: Timer?
    private var generation = 0
    private var complete = true // accessed on queue only
    private var observers: [NSObjectProtocol] = []
    private(set) var config: FlutterRaspConfig?

    func start(_ cfg: FlutterRaspConfig) {
        stop()
        config = cfg
        ThreatDispatcher.shared.reset()
        ExecutionStateDispatcher.shared.reset()
        let session = generation
        registerObservers()
        queue.async {
            self.complete = RaspCore.initialize(configJson: cfg.toNativeConfig(withNtp: false)) == 0
            self.restoreAnchor()
            self.runPhase(.fast, cfg, session)
            ExecutionStateDispatcher.shared.dispatch(event: .fastChecksFinished)
            self.runPhase(.critical, cfg, session)
            ExecutionStateDispatcher.shared.dispatch(event: .criticalChecksFinished)
            self.runPhase(.postponed, cfg, session)
            ExecutionStateDispatcher.shared.dispatch(event: .postponedChecksFinished)
            DispatchQueue.main.async { if session == self.generation { self.schedulePeriodic() } }
        }
    }

    func stop() {
        generation += 1
        config = nil
        timer?.invalidate()
        timer = nil
        observers.forEach { NotificationCenter.default.removeObserver($0) }
        observers.removeAll()
    }

    /// Foreground again: re-run the postponed checks right away instead of waiting for the timer.
    func resume() {
        guard let cfg = config else { return }
        let session = generation
        queue.async {
            self.runPhase(.postponed, cfg, session)
            DispatchQueue.main.async { if session == self.generation { self.schedulePeriodic() } }
        }
    }

    func suspend() {
        timer?.invalidate()
        timer = nil
    }

    private enum Phase {
        case fast, critical, postponed

        var stage: String {
            switch self {
            case .fast: return "fast"
            case .critical: return "critical"
            case .postponed: return "postponed"
            }
        }
    }

    private func runPhase(_ phase: Phase, _ cfg: FlutterRaspConfig, _ session: Int) {
        guard DispatchQueue.main.sync(execute: { self.generation == session }) else { return }
        var events = [RaspEvent]()
        // Rust core: images, ports, csops, jailbreak paths, injected threads, drift.
        if phase == .postponed && RaspCore.initialize(configJson: cfg.toNativeConfig(withNtp: true)) != 0 { complete = false }
        if phase != .critical {
            if let native = RaspCore.scan() { events += native } else { complete = false }
        }
        // Swift-only checks touch UIKit / Keychain and run on the main thread; they are cheap.
        let swiftChecks: [IosChecks.Check] = phase == .fast ? IosChecks.fast : phase == .critical ? IosChecks.critical : []
        if !swiftChecks.isEmpty {
            DispatchQueue.main.sync {
                let ctx = RaspContext(config: cfg, bundle: .main, defaults: .standard)
                swiftChecks.forEach { events += $0(ctx) }
            }
        }
        if events.contains(where: { $0.reason == "keychain_unavailable" }) { complete = false }
        DispatchQueue.main.sync {
            guard self.generation == session else { return }
            for var event in events {
                event.stage = phase.stage
                ThreatDispatcher.shared.dispatch(event)
            }
            if phase == .postponed {
                ThreatDispatcher.shared.dispatch(["type": "health", "complete": self.complete], key: "health")
            }
        }
        persistAnchor()
    }

    private func schedulePeriodic() {
        guard let cfg = config, UIApplication.shared.applicationState == .active else { return }
        let session = generation
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 120, repeats: true) { [weak self] _ in
            guard let self else { return }
            self.queue.async { self.runPhase(.postponed, cfg, session) }
        }
    }

    private func registerObservers() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.resume()
        })
        observers.append(center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.suspend()
        })
        observers.append(center.addObserver(forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: nil) { _ in
            // Every screenshot is its own event (the timestamp keeps it unique).
            ThreatDispatcher.shared.dispatch(RaspEvent(threat: .screenshot, severity: .warning, reason: "screenshot_taken",
                                                       details: ["at": "\(Int(Date().timeIntervalSince1970 * 1000))"], stage: "postponed"))
        })
        observers.append(center.addObserver(forName: UIScreen.capturedDidChangeNotification, object: nil, queue: nil) { _ in
            guard UIScreen.main.isCaptured else { return }
            ThreatDispatcher.shared.dispatch(RaspEvent(threat: .screenRecording, severity: .warning, reason: "screen_recording_active",
                                                       details: ["at": "\(Int(Date().timeIntervalSince1970 * 1000))"], stage: "postponed"))
        })
    }

    // MARK: time-drift anchor (persisted so the drift check survives relaunches)

    private func restoreAnchor() {
        let wall = UserDefaults.standard.double(forKey: IosChecks.Keys.anchorWall)
        let mono = UserDefaults.standard.double(forKey: IosChecks.Keys.anchorMono)
        if wall > 0, mono > 0 { RaspCore.setAnchor(wallMs: UInt64(wall), monoMs: UInt64(mono)) }
    }

    private func persistAnchor() {
        guard let anchor = RaspCore.anchor() else { return }
        UserDefaults.standard.set(Double(anchor.wallMs), forKey: IosChecks.Keys.anchorWall)
        UserDefaults.standard.set(Double(anchor.monoMs), forKey: IosChecks.Keys.anchorMono)
    }

    // MARK: external id (operator correlation id, e.g. an Aptabase install id)

    func storeExternalId(_ data: String) { UserDefaults.standard.set(data, forKey: IosChecks.Keys.externalId) }
    func removeExternalId() { UserDefaults.standard.removeObject(forKey: IosChecks.Keys.externalId) }
    var externalId: String? { UserDefaults.standard.string(forKey: IosChecks.Keys.externalId) }

    // MARK: screen capture blocking

    private final class ScreenCaptureGuard {
        static var field: UITextField?
        static var canvas: CALayer?

        /// Moves a secure text field's canvas layer on top of the window: the system blacks it
        /// out in screenshots and recordings (public API, same technique as freeRASP).
        static func setBlocked(_ blocked: Bool, window: UIWindow) {
            if blocked {
                guard field == nil else { return }
                let view = UITextField()
                view.isSecureTextEntry = true
                view.isUserInteractionEnabled = false
                window.addSubview(view)
                window.sendSubviewToBack(view)
                if let layer = view.layer.sublayers?.first {
                    window.layer.addSublayer(layer)
                    layer.frame = window.bounds
                    canvas = layer
                }
                field = view
            } else {
                canvas?.removeFromSuperlayer()
                canvas = nil
                field?.removeFromSuperview()
                field = nil
            }
        }

        static var isBlocked: Bool { field != nil }
    }

    func blockScreenCapture(enable: Bool, window: UIWindow) {
        ScreenCaptureGuard.setBlocked(enable, window: window)
    }

    func isScreenCaptureBlocked() -> Bool { ScreenCaptureGuard.isBlocked }
}
