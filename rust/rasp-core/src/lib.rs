//! Cross-platform RASP core.
//!
//! Detection primitives shared by every platform. Platform-specific probing is
//! supplied through the [`platform::PlatformProbe`] trait so the check logic
//! (what to look for, how to interpret it, how to report it) lives here once.

pub mod checks;
pub mod event;
pub mod ffi;
#[cfg(target_os = "android")]
pub mod jni;
pub mod platform;
pub mod threat;

pub use event::{RaspConfig, ThreatEvent};
pub use threat::{Severity, Threat};

/// Result of one detection pass.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ScanReport {
    pub events: Vec<ThreatEvent>,
    pub duration_ms: u64,
}

/// Runs every check available on the current platform and returns the events
/// sorted by severity (critical first), so the host can react to the worst first.
pub fn scan(probe: &dyn platform::PlatformProbe, cfg: &RaspConfig) -> ScanReport {
    let start = std::time::Instant::now();
    let ctx = checks::CheckContext::new(probe, cfg);
    let mut events = Vec::new();
    macro_rules! run {
        ($($f:path),* $(,)?) => {$(
            events.extend($f(&ctx));
        )*};
    }
    run!(
        checks::debug::check,
        checks::hook::check,
        checks::privileged::check,
        checks::emulator::check,
        checks::vpn::check,
        checks::time::check,
        checks::tamper::check,
        checks::environment::check,
    );
    #[cfg(any(target_os = "android", target_os = "linux"))]
    events.extend(checks::native::check(&ctx));
    events.sort_by_key(|a| std::cmp::Reverse(a.severity));
    ScanReport { events, duration_ms: start.elapsed().as_millis() as u64 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{hook_ports, matches_hook_indicator};
    use crate::threat::Severity;

    #[test]
    fn config_defaults_and_lenient_disabled_threats() {
        let cfg: RaspConfig = serde_json::from_str(
            r#"{"disabledThreats":["virtualization","notAThreat","elevation"],"extraHookPorts":[27043,27042]}"#,
        )
        .unwrap();
        assert_eq!(cfg.disabled_threats, vec![Threat::Virtualization, Threat::Elevation]);
        assert!(!cfg.enabled(Threat::Virtualization));
        assert!(cfg.enabled(Threat::Debug));
        assert_eq!(hook_ports(&cfg), vec![27042, 27043]);
    }

    #[test]
    fn event_json_roundtrip_matches_dart_model() {
        let ev = ThreatEvent::new(Threat::Hooks, Severity::Critical, "frida_port_open")
            .with("port", "27042")
            .at_stage("postponed");
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains(r#""threat":"hooks""#));
        assert!(json.contains(r#""severity":"critical""#));
        assert!(json.contains(r#""stage":"postponed""#));
        assert!(json.contains(r#""timestampMs""#), "wire key must match the Dart model");
        let back: ThreatEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back.reason, "frida_port_open");
        assert_eq!(back.details.get("port").map(String::as_str), Some("27042"));
        let props = ev.analytics_properties();
        assert_eq!(props.get("severity").map(String::as_str), Some("critical"));
        assert_eq!(props.get("port").map(String::as_str), Some("27042"));
    }

    #[test]
    fn wire_names_match_free_rasp_spellings() {
        // serde camel-case names are the wire format shared with Dart and Kotlin.
        assert_eq!(serde_json::to_value(Threat::SystemVpn).unwrap(), "systemVpn");
        assert_eq!(serde_json::to_value(Threat::UnsecureWifi).unwrap(), "unsecureWifi");
        assert_eq!(serde_json::to_value(Threat::AdbEnabled).unwrap(), "adbEnabled");
        assert_eq!(serde_json::to_value(Threat::DeviceBinding).unwrap(), "deviceBinding");
    }

    #[test]
    fn hook_indicator_matching_is_substring_and_case_insensitive() {
        assert_eq!(matches_hook_indicator("libFRIDA-gadget.so", &[]).as_deref(), Some("frida"));
        assert_eq!(matches_hook_indicator("FridaGadget.dylib", &[]).as_deref(), Some("frida"));
        assert_eq!(matches_hook_indicator("libsqlite3.so", &["sqlite".into()]).as_deref(), Some("sqlite"));
        assert!(matches_hook_indicator("libflutter_engine.so", &[]).is_none());
    }

    #[test]
    fn hook_indicators_match_the_file_name_only() {
        // A WebView install directory with "Riru" inside its random token is not a loader.
        assert!(matches_hook_indicator(
            "/data/app/com.google.android.webview-abcRiruXYZ-123==/base.apk",
            &[],
        )
        .is_none());
        // An unlinked Zygisk loader still mapped into the process is.
        assert_eq!(
            matches_hook_indicator("/data/adb/modules/zygisk-next/libzygisk.so (deleted)", &[]).as_deref(),
            Some("zygisk"),
        );
        assert_eq!(matches_hook_indicator("/system/bin/magisk64", &[]).as_deref(), Some("magisk"));
    }

    #[test]
    fn scan_report_serialises_with_events_and_duration() {
        let report = ScanReport { events: vec![], duration_ms: 7 };
        let json = serde_json::to_string(&report).unwrap();
        assert_eq!(json, r#"{"events":[],"duration_ms":7}"#);
    }
}
