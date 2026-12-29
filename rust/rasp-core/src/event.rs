//! Event model shared with Dart and with the analytics sink (Aptabase).

use crate::threat::{Severity, Threat};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Static configuration supplied once by the host platform (Dart -> native).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RaspConfig {
    /// Expected SHA-256 of the main executable / app bundle (lowercase hex).
    pub expected_binary_hash: Option<String>,
    /// Expected code-signing identity (team id on Apple, signer thumbprint on Windows,
    /// signing-certificate SHA-256 on Android).
    pub expected_signer: Option<String>,
    /// Allowed installer / store package names (Android) or bundle sources.
    pub allowed_install_sources: Vec<String>,
    /// NTP hosts used for time-drift checks.
    pub ntp_hosts: Vec<String>,
    /// Milliseconds of tolerated clock drift (default 120_000).
    pub time_drift_threshold_ms: u64,
    /// Ports scanned for Frida servers in addition to the default 27042-27047.
    pub extra_hook_ports: Vec<u16>,
    /// Disable checks that are too noisy in a given distribution channel. Unknown names
    /// are ignored so a newer host cannot break an older core (and vice versa).
    #[serde(default, deserialize_with = "lenient_threats")]
    pub disabled_threats: Vec<Threat>,
    /// Name of the hook/injection indicator libraries to look for (extends built-in list).
    pub extra_hook_indicators: Vec<String>,
    /// Opt-in active hardening: `PR_SET_DUMPABLE 0` (Linux/Android), `PT_DENY_ATTACH` (Apple,
    /// release builds only), process mitigation policies (Windows). Off by default because it
    /// also blocks legitimate debuggers, profilers and crash reporters.
    pub harden: bool,
}

impl RaspConfig {
    pub fn enabled(&self, t: Threat) -> bool {
        !self.disabled_threats.contains(&t)
    }
}

fn lenient_threats<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Threat>, D::Error> {
    let raw = Vec::<serde_json::Value>::deserialize(d)?;
    Ok(raw.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect())
}

/// A single detection. `details` is a flat string map so it can be forwarded
/// verbatim as analytics properties.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatEvent {
    pub threat: Threat,
    pub severity: Severity,
    /// Short machine-readable reason, e.g. `frida_port_27042`.
    pub reason: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
    /// Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Free-form check stage (`fast` / `postponed`) for parity with freeRASP phases.
    pub stage: String,
}

impl ThreatEvent {
    pub fn new(threat: Threat, severity: Severity, reason: impl Into<String>) -> Self {
        Self {
            threat,
            severity,
            reason: reason.into(),
            details: BTreeMap::new(),
            timestamp_ms: unix_ms_now(),
            stage: "fast".into(),
        }
    }
    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
    pub fn at_stage(mut self, stage: &str) -> Self {
        self.stage = stage.into();
        self
    }
    /// Aptabase event name (events are `rasp_<threat>`; properties carry reason/details).
    pub fn event_name(&self) -> String {
        format!("rasp_{}", self.threat.name())
    }
    /// Flat properties map for analytics: `reason`, `severity`, `stage`, plus `details.*`.
    pub fn analytics_properties(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("reason".into(), self.reason.clone());
        m.insert("severity".into(), format!("{:?}", self.severity).to_lowercase());
        m.insert("stage".into(), self.stage.clone());
        for (k, v) in &self.details {
            m.insert(k.clone(), v.clone());
        }
        m
    }
}

pub fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
