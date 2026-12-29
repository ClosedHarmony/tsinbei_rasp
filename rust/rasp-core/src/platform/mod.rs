//! Platform abstraction. Each OS supplies the primitives it can; the checks consume the
//! resulting [`HostFacts`] and never touch platform APIs themselves.

use crate::event::RaspConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Android,
    Ios,
    Macos,
    Linux,
    Windows,
}

#[derive(Debug, Clone)]
pub struct ImageInfo {
    /// Base name, e.g. `libfrida-gadget.so`, `frida-agent.dll`, `substrate.dylib`.
    pub name: String,
    pub path: String,
}

/// Process code-signing flags reported by `csops(CS_OPS_STATUS)` on Apple platforms
/// (xnu `bsd/kern/cs_blobs.h`). Defined here so the checks can reference them on every target.
#[allow(dead_code)]
pub mod cs {
    pub const CS_VALID: u32 = 0x0000_0001;
    pub const CS_ADHOC: u32 = 0x0000_0002;
    pub const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
    pub const CS_HARD: u32 = 0x0000_0100;
    pub const CS_KILL: u32 = 0x0000_0200;
    pub const CS_RESTRICT: u32 = 0x0000_0800;
    pub const CS_REQUIRE_LV: u32 = 0x0000_2000;
    pub const CS_RUNTIME: u32 = 0x0001_0000;
    pub const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
    /// Sticky: set by the kernel once a ptrace attach was allowed; never cleared afterwards.
    pub const CS_DEBUGGED: u32 = 0x1000_0000;
}

/// What the platform layer has already established about the host environment.
#[derive(Debug, Clone, Default)]
pub struct HostFacts {
    pub os: Option<Os>,
    pub executable_path: Option<String>,
    pub uid: Option<u32>,
    pub elevated: Option<bool>,
    /// Linux / Android: tracer pid of any thread (ptrace is per thread).
    pub tracer_pid: Option<u32>,
    /// Platform verdict that a debugger is attached (IsDebuggerPresent, P_TRACED, CS_DEBUGGED ...).
    pub debugger_attached: Option<bool>,
    pub simulator: Option<bool>,
    /// VM / hypervisor / WSL hint, when one is detected.
    pub virtualization: Option<String>,
    pub images: Vec<ImageInfo>,
    pub thread_names: Vec<String>,
    pub injection_env: Vec<(String, String)>,
    pub vpn_interfaces: Vec<String>,
    /// Apple: team identifier from the kernel (`csops`); Windows: Authenticode thumbprint.
    pub signer: Option<String>,
    /// Android: `key -> value` of system properties read through `__system_property_get`.
    pub system_properties: std::collections::BTreeMap<String, String>,

    // ---- structured signals the checks interpret ----
    /// Apple: `csops(CS_OPS_STATUS)` flags (CS_VALID, CS_DEBUGGED, CS_REQUIRE_LV, ...).
    pub code_signature_flags: Option<u32>,
    /// Apple: exception masks with a handler registered on the task (debugserver, crash SDKs).
    pub exception_port_masks: Vec<u32>,
    /// Apple: `LC_LOAD_DYLIB` entries of the main executable pointing outside the bundle and system.
    pub suspicious_load_commands: Vec<String>,
    /// iOS: the stock sandbox forbids `fork()`; success means the sandbox is gone.
    pub fork_succeeds: Option<bool>,
    /// Executable memory not backed by any loaded module (manual mapping, shellcode, JIT).
    pub unknown_exec_regions: Vec<String>,
    /// Image name / comm of the parent process, when readable.
    pub parent_name: Option<String>,
    /// Windows: integrity level of the token (Low / Medium / High / System).
    pub integrity_level: Option<String>,
    /// Running analysis / hooking tools (frida-server, x64dbg, ida, lldb ...) visible to us.
    pub analysis_processes: Vec<String>,
    /// Packaging / environment facts (flatpak, snap, appimage, wsl, container, rosetta, sip ...).
    pub environment_facts: Vec<(String, String)>,
    /// Other debugger heuristics as `name -> value` (aslr_disabled, nt_global_flag, debug_registers ...).
    pub debug_signals: Vec<(String, String)>,
}

pub trait PlatformProbe {
    fn os(&self) -> Os;
    fn collect(&self, cfg: &RaspConfig) -> HostFacts;
}

#[cfg(target_os = "android")]
pub use android::AndroidProbe;
#[cfg(target_os = "android")]
pub fn platform() -> Box<dyn PlatformProbe> {
    Box::new(AndroidProbe)
}

#[cfg(target_os = "ios")]
pub fn platform() -> Box<dyn PlatformProbe> {
    Box::new(apple::AppleProbe::ios())
}
#[cfg(target_os = "macos")]
pub fn platform() -> Box<dyn PlatformProbe> {
    Box::new(apple::AppleProbe::macos())
}
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub use apple::AppleProbe;

#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_os = "macos")))]
pub use linux::LinuxProbe;
#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_os = "macos")))]
pub fn platform() -> Box<dyn PlatformProbe> {
    Box::new(LinuxProbe)
}

#[cfg(target_os = "windows")]
pub use windows::WindowsProbe;
#[cfg(target_os = "windows")]
pub fn platform() -> Box<dyn PlatformProbe> {
    Box::new(WindowsProbe)
}

/// Opt-in active hardening (`RaspConfig.harden`), applied once from `rasp_init`. Every step is
/// best effort: a failure is ignored because the detection side reports what is missing.
pub fn harden(cfg: &RaspConfig) {
    if !cfg.harden {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unix_common::harden();
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    apple::harden();
    #[cfg(target_os = "windows")]
    windows::harden();
}

#[cfg(target_os = "android")]
pub mod android;
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub mod apple;
#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_os = "macos")))]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod windows;

pub mod unix_common {
    //! Shared *nix primitives over `/proc`.
    #[cfg(unix)]
    use super::ImageInfo;

    /// ptrace is per thread: any thread with a tracer means a debugger is attached.
    #[cfg(unix)]
    pub fn tracer_pid() -> Option<u32> {
        let entries = std::fs::read_dir("/proc/self/task").ok()?;
        for e in entries.flatten() {
            if let Ok(status) = std::fs::read_to_string(e.path().join("status")) {
                if let Some(t) = status_value(&status, "TracerPid").and_then(|v| v.parse::<u32>().ok()) {
                    if t != 0 {
                        return Some(t);
                    }
                }
            }
        }
        Some(0)
    }

    /// `Name:` style single-value lookup in a `/proc/<pid>/status` body.
    pub fn status_value(status: &str, key: &str) -> Option<String> {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .map(|l| l[key.len()..].trim().to_string())
            .filter(|v| !v.is_empty())
    }

    #[cfg(unix)]
    fn maps() -> Vec<String> {
        std::fs::read_to_string("/proc/self/maps").map(|s| s.lines().map(str::to_string).collect()).unwrap_or_default()
    }

    /// Raw `/proc/self/maps` lines (Android / Linux): for residue scans that need the deleted
    /// and pseudo-path entries the image list drops.
    #[cfg(unix)]
    pub fn maps_lines() -> Vec<String> {
        maps()
    }

    /// A `/proc/self/maps` line: `(range, perms, path)`; `path` is empty for anonymous mappings.
    #[cfg(unix)]
    fn parse_map(line: &str) -> Option<(&str, &str, &str)> {
        let mut it = line.split_whitespace();
        let range = it.next()?;
        let perms = it.next()?;
        let path = line.split_whitespace().nth(5).unwrap_or("");
        Some((range, perms, path))
    }

    /// File-backed mappings (deduplicated by path); anonymous and pseudo paths are skipped.
    #[cfg(unix)]
    pub fn mapped_images() -> Vec<ImageInfo> {
        let mut out: Vec<ImageInfo> = Vec::new();
        for line in maps() {
            let Some((_, _, path)) = parse_map(&line) else { continue };
            if path.is_empty() || path.starts_with('[') || path.starts_with("memfd:") {
                continue;
            }
            if out.iter().any(|i| i.path == path) {
                continue;
            }
            let name = std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            out.push(ImageInfo { name, path: path.to_string() });
        }
        out
    }

    /// Executable mappings without a module behind them. `memfd:` and `(deleted)` entries are
    /// the strong signals (Frida's `linjector` maps its agent through a memfd); plain anonymous
    /// regions are common with JIT engines and are left for the checks to weigh.
    #[cfg(unix)]
    pub fn unknown_exec_regions() -> Vec<String> {
        let mut out = Vec::new();
        for line in maps() {
            let Some((range, perms, path)) = parse_map(&line) else { continue };
            if !perms.contains('x') {
                continue;
            }
            let strong = path.starts_with("memfd:") || path.ends_with("(deleted)");
            let anonymous = path.is_empty() || path.starts_with('[');
            if strong || anonymous {
                let size = range.split_once('-').and_then(|(a, b)| {
                    usize::from_str_radix(a, 16).ok().zip(usize::from_str_radix(b, 16).ok()).map(|(a, b)| b - a)
                }).unwrap_or(0);
                out.push(format!("{path}|{size}"));
            }
        }
        out
    }

    /// Thread names (comm) for every thread of this process.
    #[cfg(unix)]
    pub fn thread_names() -> Vec<String> {
        let mut v = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc/self/task") {
            for e in rd.flatten() {
                if let Ok(n) = std::fs::read_to_string(e.path().join("comm")) {
                    v.push(n.trim().to_string());
                }
            }
        }
        v
    }

    /// Injection-relevant environment variables (loader paths, preload, audit, dyld). On
    /// Windows the `LD_*` family is inert (the loader uses `PATH`), so nothing is reported.
    #[cfg(not(target_os = "windows"))]
    pub fn injection_env() -> Vec<(String, String)> {
        const KEYS: &[&str] = &[
            "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_SHOW_AUXV", "DYLD_INSERT_LIBRARIES",
            "DYLD_FRAMEWORK_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_PRINT_APIS",
            "DYLD_PRINT_LIBRARIES", "DYLD_IMAGE_SUFFIX", "DYLD_SHARED_REGION", "DYLD_ROOT_PATH",
        ];
        let mut out = Vec::new();
        for k in KEYS {
            if let Ok(v) = std::env::var(k) {
                if !v.is_empty() {
                    out.push((k.to_string(), v));
                }
            }
        }
        out
    }

    #[cfg(target_os = "windows")]
    pub fn injection_env() -> Vec<(String, String)> {
        Vec::new()
    }

    /// Interface names that look like tunnels (tun/tap/ppp/wg/vpn/utun).
    #[cfg(unix)]
    pub fn tunnel_interfaces() -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                let l = n.to_lowercase();
                if ["tun", "tap", "ppp", "wg", "vpn", "utun", "ipsec", "tunnel"].iter().any(|p| l.starts_with(p)) {
                    out.push(n);
                }
            }
        }
        out
    }

    /// Process uid / euid (Unix only).
    #[cfg(unix)]
    pub fn uid() -> u32 {
        unsafe { libc::getuid() }
    }
    #[cfg(unix)]
    pub fn euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    /// `comm` of the parent process, when it is readable (same user or world-visible).
    #[cfg(all(unix, not(target_os = "ios"), not(target_os = "macos")))]
    pub fn parent_comm() -> Option<String> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let ppid = status_value(&status, "PPid")?;
        let comm = std::fs::read_to_string(format!("/proc/{ppid}/comm")).ok()?;
        let comm = comm.trim().to_string();
        if comm.is_empty() {
            None
        } else {
            Some(comm)
        }
    }

    /// `PR_SET_DUMPABLE 0` blocks `PTRACE_ATTACH`, `process_vm_readv/writev`, `pidfd_getfd` and
    /// `/proc/<pid>/mem` writes from same-uid processes without `CAP_SYS_PTRACE`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn harden() {
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            #[cfg(not(target_os = "android"))]
            libc::prctl(libc::PR_SET_PTRACER, 0, 0, 0, 0);
        }
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
pub(crate) use apple::code_signing_team;
#[cfg(not(any(target_os = "ios", target_os = "macos")))]
pub(crate) fn code_signing_team(_path: &str) -> Option<String> {
    None
}
