import Foundation

/// Bridges the pipeline and the Flutter event channel: de-duplicates per session and
/// caches payloads until Dart listens.
final class ThreatDispatcher {
    static let shared = ThreatDispatcher()
    private var cache: [[String: Any]] = []
    private var seen = Set<String>()
    private let lock = NSLock()

    var listener: (([String: Any]) -> Void)? {
        didSet {
            if listener != nil { flushCache() }
        }
    }

    func reset() {
        lock.lock()
        seen.removeAll()
        cache.removeAll()
        lock.unlock()
    }

    func dispatch(_ event: RaspEvent) {
        dispatch(event.toFlutterMap(), key: event.dedupeKey)
    }

    func dispatch(_ payload: [String: Any], key: String) {
        lock.lock()
        if seen.count >= 256 { seen.removeAll() }
        let isNew = key == "health" || seen.insert(key).inserted
        lock.unlock()
        guard isNew else { return }
        if let listener {
            DispatchQueue.main.async { listener(payload) }
        } else {
            lock.lock()
            if cache.count < 256 { cache.append(payload) }
            lock.unlock()
        }
    }

    private func flushCache() {
        lock.lock()
        let pending = cache
        cache.removeAll()
        lock.unlock()
        guard let listener else { return }
        DispatchQueue.main.async { pending.forEach { listener($0) } }
    }
}
