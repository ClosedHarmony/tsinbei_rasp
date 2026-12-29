//! Emulator / simulator detection.

use super::CheckContext;
use crate::event::ThreatEvent;
use crate::platform::Os;
use crate::threat::{Severity, Threat};

/// Build property values that identify an emulator (case-insensitive substrings).
const EMULATOR_VALUES: &[&str] = &[
    "generic", "goldfish", "ranchu", "sdk_gphone", "sdk_gphone64", "emu", "emu64a", "android sdk built for", "vbox", "vbox86", "genymotion",
    "geny", "nox", "bluestacks", "beyondbox", "chromebook", "braswell", "pc", "aws", "virtualbox", "x86", "x86_64",
];

/// (property, exact value) pairs of known device-spoofing profiles (freeRASP `fakeDeviceProfile`).
const FAKE_PROFILES: &[(&str, &str)] = &[
    ("ro.product.model", "Pixel 6 Pro"), ("ro.product.model", "LGM-V300K"), ("ro.product.model", "WW_I001D"),
    ("ro.product.model", "SM-G9810"), ("ro.product.model", "SM-G973N"), ("ro.product.model", "SM-G955N"),
];

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::Simulator) { return vec![]; }
    let f = &ctx.facts;
    let mut out = Vec::new();
    match f.os {
        Some(Os::Android) => {
            let mut hits: Vec<(String, String)> = Vec::new();
            for key in ["ro.product.model", "ro.product.device", "ro.product.name", "ro.product.brand", "ro.product.manufacturer",
                        "ro.board.platform", "ro.hardware", "ro.product.cpu.abi", "ro.product.cpu.abilist", "ro.build.fingerprint",
                        "ro.build.flavor", "ro.dalvik.vm.isa.arm", "ro.hardware.audio.primary"] {
                if let Some(v) = f.system_properties.get(key) {
                    let lv = v.to_lowercase();
                    if EMULATOR_VALUES.iter().any(|e| lv.contains(e)) { hits.push((key.to_string(), v.clone())); }
                }
            }
            // "x86" alone is not an emulator on Chromebooks; require the generic/goldfish family or a known vendor.
            let strong = hits.iter().any(|(k, v)| {
                let lv = v.to_lowercase();
                ["goldfish", "ranchu", "generic", "sdk_gphone", "vbox", "genymotion", "nox", "bluestacks", "android sdk built for"].iter().any(|e| lv.contains(e))
                    || (k == "ro.hardware" && lv == "ranchu")
            });
            if strong {
                let mut ev = ThreatEvent::new(Threat::Simulator, Severity::Warning, "emulator_build_props");
                for (k, v) in &hits { ev = ev.with(k.clone(), v.clone()); }
                out.push(ev);
            }
            for (k, v) in FAKE_PROFILES {
                if f.system_properties.get(*k).map(|x| x == *v).unwrap_or(false) {
                    out.push(ThreatEvent::new(Threat::Simulator, Severity::Warning, "spoofed_device_profile").with(*k, *v));
                }
            }
            if let Ok(c) = std::fs::read_to_string("/proc/cpuinfo") {
                let l = c.to_lowercase();
                if l.contains("hypervisor") || l.contains("vbox") || l.contains("qemu") { out.push(ThreatEvent::new(Threat::Simulator, Severity::Warning, "cpuinfo_hypervisor")); }
            }
            if let Ok(m) = std::fs::read_to_string("/proc/mounts") {
                if m.contains("vboxsf") { out.push(ThreatEvent::new(Threat::Simulator, Severity::Warning, "vbox_mount")); }
            }
            // A native bridge (houdini / ndk_translation) runs apps of another ABI: emulators,
            // x86 tablets and Chromebooks; `ro.product.cpu.abilist` not starting with the
            // process's own ABI says the same from the property side.
            if let Some(bridge) = f.system_properties.get("ro.dalvik.vm.native.bridge") {
                if bridge != "0" && !bridge.is_empty() {
                    out.push(ThreatEvent::new(Threat::Simulator, Severity::Info, "native_bridge").with("bridge", bridge.clone()));
                }
            }
        }
        Some(Os::Ios) if f.simulator == Some(true) => {
            out.push(ThreatEvent::new(Threat::Simulator, Severity::Info, "simulator_build"));
        }
        _ => {}
    }
    if let Some(v) = &f.virtualization {
        out.push(ThreatEvent::new(Threat::Virtualization, Severity::Info, "virtualized_environment").with("hint", v.clone()));
    }
    out
}
