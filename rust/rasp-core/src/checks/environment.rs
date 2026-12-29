//! Environment facts that are not attacks by themselves but change the risk picture:
//! developer mode / ADB (Android), adbd liveness, custom ROM and kernel markers, ptrace
//! policy and containers (Linux), hypervisor and compatibility layers (Windows / macOS).

use super::CheckContext;
use crate::event::ThreatEvent;
use crate::platform::Os;
use crate::threat::{Severity, Threat};

/// Community ROM version properties (LineageOS, crDroid, Paranoid Android ...).
const CUSTOM_ROM_PROPS: &[(&str, &str)] = &[
    ("ro.modversion", "custom"),
    ("ro.cm.version", "LineageOS"),
    ("ro.lineage.version", "LineageOS"),
    ("ro.resurrection.version", "ResurrectionRemix"),
    ("ro.pa.version", "ParanoidAndroid"),
    ("ro.aospa.version", "ParanoidAndroid"),
    ("ro.crdroid.version", "crDroid"),
    ("ro.pixelexperience.version", "PixelExperience"),
    ("ro.evolution.version", "Evolution-X"),
    ("ro.havoc.version", "Havoc-OS"),
];

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    let f = &ctx.facts;
    let mut out = Vec::new();
    if let Some(Os::Android) = f.os {
        if ctx.enabled(Threat::DevMode) {
            for k in ["persist.sys.usb.config", "sys.usb.config"] {
                if let Some(v) = f.system_properties.get(k) {
                    if v.contains("adb") {
                        out.push(ThreatEvent::new(Threat::AdbEnabled, Severity::Warning, "usb_adb_enabled").with("property", k).with("value", v.clone()));
                    }
                }
            }
            if f.system_properties.get("ro.build.type").is_some_and(|v| v == "userdebug" || v == "eng") {
                out.push(ThreatEvent::new(Threat::DevMode, Severity::Info, "engineering_build"));
            }
            // adbd answers independently of the `adb_enabled` setting some ROMs hide.
            if f.system_properties.get("init.svc.adbd").is_some_and(|v| v == "running") {
                out.push(ThreatEvent::new(Threat::AdbEnabled, Severity::Warning, "adbd_running"));
            }
            for k in ["service.adb.tcp.port", "persist.adb.tcp.port"] {
                if let Some(port) = f.system_properties.get(k).and_then(|v| v.parse::<u16>().ok()).filter(|p| *p > 0) {
                    out.push(ThreatEvent::new(Threat::AdbEnabled, Severity::Warning, "network_adb_port").with("property", k).with("port", port.to_string()));
                }
            }
            for (k, name) in CUSTOM_ROM_PROPS {
                if let Some(v) = f.system_properties.get(*k) {
                    out.push(ThreatEvent::new(Threat::DevMode, Severity::Info, "custom_rom").with("rom", *name).with("version", v.chars().take(32).collect::<String>()));
                }
            }
        }
    }
    if ctx.enabled(Threat::DevMode) {
        for (k, v) in &f.environment_facts {
            match k.as_str() {
                "yama_ptrace_scope" if v == "0" => out.push(ThreatEvent::new(Threat::Debug, Severity::Info, "yama_ptrace_scope_open")),
                "perf_event_paranoid" if v.parse::<i32>().is_ok_and(|n| n <= 1) => out.push(ThreatEvent::new(Threat::Debug, Severity::Info, "perf_open_to_user")),
                "compat_layer" => out.push(ThreatEvent::new(Threat::DevMode, Severity::Info, "compatibility_layer").with("layer", v.clone())),
                _ => {}
            }
        }
    }
    // Kernel identity: a module that rewrites one source (uname, /proc/version, osrelease)
    // leaves the others disagreeing; community kernels brand their build string.
    for (k, v) in &f.debug_signals {
        match k.as_str() {
            "kernel_identity_mismatch" => out.push(ThreatEvent::new(Threat::AppIntegrity, Severity::Warning, k.clone()).with("value", v.clone())),
            "custom_kernel_marker" => out.push(ThreatEvent::new(Threat::DevMode, Severity::Info, k.clone()).with("value", v.clone())),
            _ => {}
        }
    }
    if ctx.enabled(Threat::Virtualization) {
        for (k, v) in &f.environment_facts {
            match k.as_str() {
                "container" => out.push(ThreatEvent::new(Threat::Virtualization, Severity::Info, "container").with("kind", v.clone())),
                "rosetta" => out.push(ThreatEvent::new(Threat::Virtualization, Severity::Info, "rosetta_translated")),
                "hypervisor" => out.push(ThreatEvent::new(Threat::Virtualization, Severity::Info, "hypervisor_present").with("vendor", v.clone())),
                _ => {}
            }
        }
    }
    out
}
