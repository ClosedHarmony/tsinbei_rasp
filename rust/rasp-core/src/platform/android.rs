//! Android probe: system properties through `__system_property_get`, `/proc` signals.

use super::*;

const PROPS: &[&str] = &[
    "ro.build.fingerprint",
    "ro.product.model",
    "ro.product.device",
    "ro.product.name",
    "ro.product.brand",
    "ro.product.manufacturer",
    "ro.board.platform",
    "ro.hardware",
    "ro.build.tags",
    "ro.build.type",
    "ro.debuggable",
    "ro.secure",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.build.version.incremental",
    "ro.product.cpu.abilist",
    "ro.product.cpu.abilist64",
    "ro.product.cpu.abi",
    "ro.dalvik.vm.isa.arm",
    "ro.build.flavor",
    "ro.hardware.audio.primary",
    "ro.build.display.id",
    "ro.build.id",
    "ro.build.host",
    // verified boot / bootloader lock
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.boot.vbmeta.device_state",
    "ro.boot.vbmeta.digest",
    "ro.boot.vbmeta.hash_alg",
    "ro.boot.veritymode",
    "ro.boot.secureboot",
    "partition.system.verified",
    "ro.oem_unlock_supported",
    "sys.oem_unlock_allowed",
    "ro.boot.warranty_bit",
    "ro.warranty_bit",
    "ro.boot.knox.state",
    "ro.build.selinux",
    "ro.kernel.qemu",
    "init.svc.qemu-props",
    "ro.boot.qemu",
    "persist.sys.usb.config",
    "sys.usb.config",
    // adb runtime
    "init.svc.adbd",
    "service.adb.tcp.port",
    "persist.adb.tcp.port",
    "ro.bootmode",
    "ro.boot.mode",
    // translation / native bridge
    "ro.dalvik.vm.native.bridge",
    // custom ROM markers
    "ro.modversion",
    "ro.cm.version",
    "ro.lineage.version",
    "ro.resurrection.version",
    "ro.pa.version",
    "ro.aospa.version",
    "ro.crdroid.version",
    "ro.pixelexperience.version",
    "ro.evolution.version",
    "ro.havoc.version",
    "ro.bootloader",
    "ro.baseband",
    "gsm.version.baseband",
];

pub(crate) fn getprop(name: &str) -> Option<String> {
    use std::ffi::{CStr, CString};
    unsafe {
        let name = CString::new(name).ok()?;
        let mut buf = [0u8; libc::PROP_VALUE_MAX as usize];
        // `c_char` is `u8` on aarch64 and `i8` on x86 Android targets.
        let len = libc::__system_property_get(name.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char);
        if len <= 0 {
            return None;
        }
        Some(CStr::from_bytes_until_nul(&buf[..len as usize]).ok()?.to_string_lossy().to_string())
    }
}

pub struct AndroidProbe;

impl PlatformProbe for AndroidProbe {
    fn os(&self) -> Os {
        Os::Android
    }

    fn collect(&self, _cfg: &RaspConfig) -> HostFacts {
        let mut props = std::collections::BTreeMap::new();
        for k in PROPS.iter().copied().chain(crate::checks::privileged::SPOOF_MODULE_PROPS.iter().copied()) {
            if let Some(v) = getprop(k) {
                props.insert(k.to_string(), v);
            }
        }
        HostFacts {
            os: Some(Os::Android),
            executable_path: std::fs::read_link("/proc/self/exe").ok().map(|p| p.to_string_lossy().to_string()),
            uid: Some(unix_common::uid()),
            elevated: Some(unix_common::euid() == 0),
            tracer_pid: unix_common::tracer_pid(),
            images: unix_common::mapped_images(),
            thread_names: unix_common::thread_names(),
            injection_env: unix_common::injection_env(),
            vpn_interfaces: unix_common::tunnel_interfaces(),
            unknown_exec_regions: unix_common::unknown_exec_regions(),
            parent_name: unix_common::parent_comm(),
            debug_signals: debug_signals(),
            system_properties: props,
            ..Default::default()
        }
    }
}

/// Kernel identity from three sources; a module that rewrites one path leaves the others
/// disagreeing. Also the kernel build string's community markers, and the zygote seccomp mode.
fn debug_signals() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut release: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut release) } == 0 {
        let uname_release = unsafe { std::ffi::CStr::from_ptr(release.release.as_ptr()) }.to_string_lossy().to_string();
        let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default();
        if !uname_release.is_empty() && !osrelease.is_empty() && uname_release != osrelease {
            out.push(("kernel_identity_mismatch".to_string(), format!("uname={uname_release} osrelease={osrelease}")));
        }
    }
    if let Ok(version) = std::fs::read_to_string("/proc/version") {
        // Scripts beyond Latin/Greek/Cyrillic (CJK, emoji) or community handles never appear
        // in a vendor release string; custom kernels brand themselves.
        let custom = version.chars().any(|c| (c as u32) > 0x2E7F)
            || ["t.me/", "telegram", "tg://", "linux.do"].iter().any(|k| version.to_lowercase().contains(k));
        if custom {
            out.push(("custom_kernel_marker".to_string(), version.trim().chars().take(96).collect()));
        }
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        // Zygote installs a seccomp filter on every app process; mode 0 means this process did
        // not come through zygote's specialization (virtual container) or the filter was removed.
        if unix_common::status_value(&status, "Seccomp").as_deref() == Some("0") {
            out.push(("seccomp_filter_missing".to_string(), "0".to_string()));
        }
    }
    out
}
