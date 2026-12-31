import Foundation

class ExecutionStateDispatcher {
    static let shared = ExecutionStateDispatcher()
    // Ordered, so a listener attached late still receives the states in the order they occurred
    private var cache: [RaspExecutionStates] = []
    private let lock = NSLock()

    func reset() {
        lock.lock()
        cache.removeAll()
        lock.unlock()
    }
    
    var listener: ((RaspExecutionStates) -> Void)? {
        didSet {
            if listener != nil {
                flushCache()
            }
        }
    }

    func dispatch(event: RaspExecutionStates) {
        lock.lock()
        if let listener = listener {
            lock.unlock()
            listener(event)
            return
        }
        if !cache.contains(event) { cache.append(event) }
        lock.unlock()
    }

    private func flushCache() {
        lock.lock()
        let events = cache
        cache.removeAll()
        lock.unlock()
        
        events.forEach { listener?($0) }
    }
}
