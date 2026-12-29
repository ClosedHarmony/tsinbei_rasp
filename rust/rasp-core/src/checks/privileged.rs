//! Privileged access: root (Android/Linux), jailbreak (iOS), SIP (macOS), elevation (desktop).

use super::CheckContext;
use crate::event::ThreatEvent;
use crate::platform::Os;
use crate::threat::{Severity, Threat};

/// Android: binaries that grant a root shell.
const SU_BINARIES: &[&str] = &[
    "/system/app/Superuser.apk", "/system/xbin/su", "/system/bin/su", "/system/xbin/daemonsu", "/system/bin/.ext/.su", "/system/bin/.ext/su",
    "/system/sd/xbin/su", "/system/xbin/mu", "/system/xbin/which", "/system/bin/failsafe/su", "/system/sd/xbin/which", "/system/bin/which",
    "/system/usr/we-need-root/su-backup", "/system/usr/we-need-root/su", "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su",
    "/sbin/su", "/su/bin/su", "/vendor/bin/su", "/cache/su", "/data/adb/magisk", "/sbin/.magisk", "/data/adb/ksu",
    "/data/adb/ap", "/data/adb/apatch", "/system/bin/busybox", "/system/xbin/busybox", "/data/local/xbin/busybox", "/data/local/bin/busybox",
    "/etc/security/otacerts.zip", "/system/etc/init.d/99SuperSUDaemon",
];

/// iOS: jailbreak artefacts (rootful, rootless and roothide).
const IOS_JAILBREAK_PATHS: &[&str] = &[
    "/Applications/Cydia.app", "/Library/MobileSubstrate/MobileSubstrate.dylib", "/bin/bash", "/bin/sh", "/usr/sbin/sshd", "/usr/bin/sshd",
    "/etc/apt", "/usr/libexec/sftp-server", "/usr/libexec/cydia", "/var/jb", "/private/var/jb", "/private/var/lib/apt", "/private/var/lib/dpkg",
    "/private/var/Users", "/private/var/stash", "/var/lib/apt", "/var/lib/dpkg", "/var/log/syslog", "/Applications/Sileo.app",
    "/Applications/Zebra.app", "/Applications/Installer.app", "/Applications/Filza.app", "/Applications/Dopamine.app",
    "/Applications/palera1nLoader.app", "/Library/MobileSubstrate", "/usr/lib/TweakInject", "/usr/lib/libhooker.dylib", "/usr/lib/substrate",
    "/usr/lib/libsubstitute.dylib", "/usr/lib/pspawn_hook.dylib", "/usr/lib/ellekit", "/jb", "/.bootstrapped_electra", "/.installed_unc0ver",
    "/var/Liy/.procursus_strapped", "/usr/sbin/frida-server", "/usr/lib/libcycript.dylib", "/usr/lib/ABDYLD.dylib", "/usr/lib/ABSubLoader.dylib",
    "/System/Library/LaunchDaemons/com.saurik.Cydia.Start.plist", "/System/Library/LaunchDaemons/com.openssh.sshd.plist",
];

/// Properties indicating a privileged / debuggable Android build.
const ANDROID_ROOT_PROPS: &[(&str, &str)] = &[
    ("ro.debuggable", "1"), ("ro.secure", "0"), ("ro.build.tags", "test-keys"), ("ro.build.type", "userdebug"), ("ro.build.selinux", "0"),
    ("ro.kernel.qemu", "1"),
];

/// macOS SIP bits that mean "weakened" (`csrutil disable` sets the first seven).
const CSR_DISABLE_MASK: u32 = 0x7F;

/// Residue left by device-identity / integrity-spoofing modules (Play Integrity Fix and
/// derivatives). Read from the local property area only; no Google service is involved.
/// Lives here because both the Android probe (collection) and this check (interpretation) use it.
pub const SPOOF_MODULE_PROPS: &[&str] = &[
    "persist.sys.spoof.gms",
    "persist.sys.pihooks.disable.gms",
    "persist.sys.pihooks_ID",
    "persist.sys.pihooks_DEVICE_INIT",
    "persist.sys.pixelprops.pi",
    "persist.sys.pixelprops.gms",
    "persist.sys.pixelprops.gapps",
    "persist.sys.pixelprops.google",
    "persist.sys.pihooks_BRAND",
    "persist.sys.pihooks_MODEL",
    "persist.sys.pihooks_DEVICE",
    "persist.sys.pihooks_PRODUCT",
    "persist.sys.pihooks_MANUFACTURE",
    "persist.sys.pihooks_MANUFACTURER",
    "persist.sys.pihooks_RELEASE",
    "persist.sys.pihooks_SDK_INT",
    "persist.sys.pihooks_FINGERPRINT",
    "persist.sys.pihooks_SECURITY_PA",
    "persist.sys.pihooks_SECURITY_PATCH",
];

/// Boot-chain properties that need no attestation: an all-zeros/empty-input vbmeta digest,
/// disabled verity, a tripped Samsung fuse. Spoofable, so they stay one level below attested state.
fn bootloader_props(props: &std::collections::BTreeMap<String, String>) -> Vec<ThreatEvent> {
    let mut out = Vec::new();
    // SHA-256 and SHA-512 of empty input: libavb always hashes loaded vbmeta images, so these
    // values can only come from something other than verified boot (a resetprop script).
    const EMPTY_DIGESTS: &[&str] = &[
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    ];
    if let Some(d) = props.get("ro.boot.vbmeta.digest") {
        if EMPTY_DIGESTS.iter().any(|e| d.eq_ignore_ascii_case(e)) {
            out.push(ThreatEvent::new(Threat::Bootloader, Severity::Critical, "vbmeta_digest_empty_input"));
        }
    }
    if let Some(v) = props.get("ro.boot.veritymode") {
        if !v.eq_ignore_ascii_case("enforcing") {
            out.push(ThreatEvent::new(Threat::Bootloader, Severity::Warning, "veritymode").with("value", v.clone()));
        }
    }
    if let Some(v) = props.get("partition.system.verified") {
        if !v.eq_ignore_ascii_case("yes") {
            out.push(ThreatEvent::new(Threat::Bootloader, Severity::Warning, "partition_not_verified").with("value", v.clone()));
        }
    }
    // Samsung: a permanent e-fuse trips on any unofficial boot image; Knox mirrors it.
    for k in ["ro.boot.warranty_bit", "ro.warranty_bit"] {
        if props.get(k).map(String::as_str) == Some("1") {
            out.push(ThreatEvent::new(Threat::Bootloader, Severity::Warning, "samsung_warranty_bit_tripped").with("property", k));
        }
    }
    if props.get("ro.boot.knox.state").is_some_and(|v| v != "0") {
        out.push(ThreatEvent::new(Threat::Bootloader, Severity::Warning, "samsung_knox_tripped").with("value", props["ro.boot.knox.state"].clone()));
    }
    out
}

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::PrivilegedAccess) {
        return vec![];
    }
    let f = &ctx.facts;
    let mut out = Vec::new();
    match f.os {
        Some(Os::Android) => {
            for p in SU_BINARIES {
                if std::path::Path::new(p).exists() {
                    out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "root_binary").with("path", *p));
                }
            }
            for (k, bad) in ANDROID_ROOT_PROPS {
                if let Some(v) = f.system_properties.get(*k) {
                    if v == *bad {
                        out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Warning, "system_property").with("property", *k).with("value", v.clone()));
                    }
                }
            }
            if f.elevated == Some(true) {
                out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "process_uid_root"));
            }
            // Magisk / KernelSU leave a signature in the kernel version and the mount table.
            if let Ok(v) = std::fs::read_to_string("/proc/version") {
                let l = v.to_lowercase();
                if l.contains("magisk") || l.contains("ksu") || l.contains("sukisu") {
                    out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "kernel_root_marker").with("version", v.trim()));
                }
            }
            if let Ok(m) = std::fs::read_to_string("/proc/self/mounts") {
                let l = m.to_lowercase();
                if l.contains("magisk") || l.contains("/sbin/.magisk") || l.contains("ksu") {
                    out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "magisk_mount"));
                }
            }
            for k in ["ro.boot.verifiedbootstate", "ro.boot.flash.locked", "ro.boot.vbmeta.device_state"] {
                if let Some(v) = f.system_properties.get(k) {
                    let lv = v.to_lowercase();
                    if lv == "orange" || lv == "unlocked" || lv == "red" {
                        out.push(ThreatEvent::new(Threat::Bootloader, Severity::Warning, "verified_boot").with("property", k).with("value", v.clone()));
                    }
                }
            }
            out.extend(bootloader_props(&f.system_properties));
            // Identity-spoofing modules (Play Integrity Fix and derivatives) are Magisk modules
            // that persist their configuration as system properties; finding one is root evidence.
            for (k, v) in &f.system_properties {
                if SPOOF_MODULE_PROPS.contains(&k.as_str()) {
                    out.push(
                        ThreatEvent::new(Threat::PrivilegedAccess, Severity::Warning, "integrity_spoof_module")
                            .with("property", k.clone())
                            .with("value", v.chars().take(48).collect::<String>()),
                    );
                }
            }
            out.extend(f.debug_signals.iter().filter(|(k, _)| k == "seccomp_filter_missing").map(|(k, v)| {
                ThreatEvent::new(Threat::MultiInstance, Severity::Warning, k.clone()).with("value", v.clone())
            }));
        }
        Some(Os::Ios) => {
            for p in IOS_JAILBREAK_PATHS {
                if std::path::Path::new(p).exists() {
                    out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "jailbreak_path").with("path", *p));
                }
            }
            // roothide mints a `.jbroot` symlink in every directory that holds a Mach-O, ours included.
            if let Some(exec) = &f.executable_path {
                let dir = std::path::Path::new(exec).parent();
                if let Some(dir) = dir {
                    let jbroot = dir.join(".jbroot");
                    if let Ok(target) = std::fs::read_link(&jbroot) {
                        out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "roothide_jbroot").with("target", target.to_string_lossy().to_string()));
                    }
                }
            }
            if let Ok(target) = std::fs::read_link("/var/jb") {
                out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "rootless_jb_symlink").with("target", target.to_string_lossy().to_string()));
            }
            if f.fork_succeeds == Some(true) {
                out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Critical, "fork_allowed").with("note", "stock sandbox forbids fork"));
            }
            for (k, _) in &f.environment_facts {
                if k == "developer_disk_image" {
                    out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Warning, "developer_disk_image_mounted"));
                }
            }
        }
        Some(Os::Macos) => {
            if f.elevated == Some(true) {
                out.push(ThreatEvent::new(Threat::Elevation, Severity::Warning, "running_as_root"));
            }
            if let Some((_, sip)) = f.environment_facts.iter().find(|(k, _)| k == "sip_config") {
                if let Ok(bits) = u32::from_str_radix(sip.trim_start_matches("0x"), 16) {
                    if bits & CSR_DISABLE_MASK != 0 {
                        out.push(ThreatEvent::new(Threat::PrivilegedAccess, Severity::Warning, "sip_weakened").with("config", sip.clone()));
                    }
                }
            }
        }
        Some(Os::Linux) => {
            if f.elevated == Some(true) {
                out.push(ThreatEvent::new(Threat::Elevation, Severity::Warning, "running_as_root"));
            }
        }
        Some(Os::Windows) if f.elevated == Some(true) => {
            out.push(ThreatEvent::new(Threat::Elevation, Severity::Info, "running_elevated").with("integrity", f.integrity_level.clone().unwrap_or_default()));
        }
        _ => {}
    }
    out
}
