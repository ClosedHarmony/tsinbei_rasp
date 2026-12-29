//! Detection checks. Each check is a pure function of the collected `HostFacts` and the
//! configuration, and returns zero or more `ThreatEvent`s. Platform APIs that need the
//! host runtime (PackageManager, KeyStore attestation, Settings.Secure, LAContext ...) stay in
//! the Kotlin/Swift adapters and are merged into the same event stream on the Dart side.

use crate::event::RaspConfig;
use crate::platform::{HostFacts, Os, PlatformProbe};

pub mod debug;
pub mod emulator;
pub mod environment;
pub mod hook;
/// Native (libc / linker) hook detection; only compiled where `/proc` and `dladdr` exist.
#[cfg(any(target_os = "android", target_os = "linux"))]
pub mod native;
pub mod privileged;
pub mod tamper;
pub mod time;
pub mod vpn;

pub struct CheckContext {
    pub facts: HostFacts,
    pub cfg: RaspConfig,
}

impl CheckContext {
    pub fn new(probe: &dyn PlatformProbe, cfg: &RaspConfig) -> Self {
        Self { facts: probe.collect(cfg), cfg: cfg.clone() }
    }
    pub fn os(&self) -> Option<Os> { self.facts.os }
    pub fn enabled(&self, t: crate::threat::Threat) -> bool { self.cfg.enabled(t) }
}

/// Ports scanned for instrumentation servers: 27042 is the only Frida default
/// (gadget `listen` mode / frida-server); higher ports belong to manual
/// multi-instance setups and are covered by `extra_hook_ports`.
pub fn hook_ports(cfg: &RaspConfig) -> Vec<u16> {
    let mut v: Vec<u16> = vec![27042];
    v.extend(cfg.extra_hook_ports.iter().copied());
    v.sort_unstable();
    v.dedup();
    v
}

/// Library / image names that indicate an instrumentation framework. Matched on the base
/// name only, so a random install-directory suffix cannot trigger them (a WebView path
/// containing "Riru" in its random token was a reported false positive).
pub const HOOK_INDICATORS: &[&str] = &[
    "frida", "gadget", "gum-js", "xposed", "lsposed", "lspd", "edxposed", "lspatch", "substrate", "libsubstitute", "cycript",
    "sandhook", "yahfa", "epic", "whale", "pine", "flex", "shadow", "hmpl", "hidemyapplist", "mocklocation", "fishhook",
    "detours", "minhook", "easyhook", "dllexport", "injector", "frida-agent", "frida-server",
    // Zygisk / Magisk / KernelSU loaders that unload but stay mapped
    "zygisk", "riru", "magisk", "ksud", "libapd", "libkptools", "libkpatch", "shamiko", "sukisu", "bakasu",
];

pub fn matches_hook_indicator(name: &str, extra: &[String]) -> Option<String> {
    // Only the file name counts: random install-directory tokens and legitimate parent
    // directories must not turn into a hit.
    let base = std::path::Path::new(name.trim_end_matches(" (deleted)"))
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| name.to_string());
    let l = base.to_lowercase();
    for k in HOOK_INDICATORS.iter().copied().chain(extra.iter().map(|s| s.as_str())) {
        if l.contains(&k.to_lowercase()) { return Some(k.to_string()); }
    }
    None
}
