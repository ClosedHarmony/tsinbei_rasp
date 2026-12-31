import Foundation
import rasp_core

/// Thin wrapper over the Rust core's C ABI (`rust/rasp-core/include/rasp_core.h`).
enum RaspCore {
    /// Semantic version of the native core (`CARGO_PKG_VERSION`).
    static var version: String { String(cString: rasp_version()) }

    /// 0 = ok, 1 = parse error, 2 = null.
    @discardableResult
    static func initialize(configJson: String) -> Int32 {
        configJson.withCString { rasp_init($0) }
    }

    /// Every event the core finds in one pass (dyld images, Frida port, csops flags, jailbreak paths ...).
    @discardableResult
    static func scan() -> [RaspEvent]? {
        guard let pointer = rasp_scan() else { return nil }
        defer { rasp_string_free(pointer) }
        return RaspEvent.parse(String(cString: pointer))
    }

    static func setAnchor(wallMs: UInt64, monoMs: UInt64) {
        rasp_time_anchor_set(wallMs, monoMs)
    }

    static func anchor() -> (wallMs: UInt64, monoMs: UInt64)? {
        let wall = rasp_time_anchor_wall()
        let mono = rasp_time_anchor_mono()
        guard wall >= 0, mono >= 0 else { return nil }
        return (UInt64(wall), UInt64(mono))
    }
}
