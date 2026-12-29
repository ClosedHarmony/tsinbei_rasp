//! Linux desktop probe: `/proc` debugger signals, loader-injection hints, container / VM
//! detection, analysis-tool processes. GTK-based Flutter apps load many legitimate modules
//! and GLib threads, so the noisy heuristics are collected as facts and weighed by the checks.

use super::*;

pub struct LinuxProbe;

impl PlatformProbe for LinuxProbe {
    fn os(&self) -> Os {
        Os::Linux
    }

    fn collect(&self, _cfg: &RaspConfig) -> HostFacts {
        HostFacts {
            os: Some(Os::Linux),
            executable_path: std::fs::read_link("/proc/self/exe").ok().map(|p| p.to_string_lossy().to_string()),
            uid: Some(unix_common::uid()),
            elevated: Some(unix_common::euid() == 0),
            tracer_pid: unix_common::tracer_pid(),
            virtualization: virtualization(),
            images: unix_common::mapped_images(),
            thread_names: unix_common::thread_names(),
            injection_env: unix_common::injection_env(),
            vpn_interfaces: unix_common::tunnel_interfaces(),
            unknown_exec_regions: unix_common::unknown_exec_regions(),
            parent_name: unix_common::parent_comm(),
            analysis_processes: analysis_processes(),
            environment_facts: environment_facts(),
            debug_signals: debug_signals(),
            ..Default::default()
        }
    }
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// VM vendor hints (systemd `detect_vm` order): DMI strings, then the `hypervisor` cpu flag,
/// then device-tree on arm64. Containers and WSL are reported separately.
fn virtualization() -> Option<String> {
    const DMI: &[(&str, &[&str])] = &[
        ("/sys/class/dmi/id/sys_vendor", &["KVM", "OpenStack", "KubeVirt", "Alibaba Cloud", "Amazon EC2", "QEMU", "VMware", "VMW", "innotek GmbH", "VirtualBox", "Oracle Corporation", "Xen", "Bochs", "Parallels", "BHYVE", "Hyper-V", "Apple Virtualization", "Google Compute Engine", "Microsoft Corporation"]),
        ("/sys/class/dmi/id/product_name", &["KVM", "QEMU", "VMware", "VirtualBox", "Parallels", "Virtual Machine", "HVM domU", "Virtual Platform", "VirtualApple"]),
        ("/sys/class/dmi/id/board_vendor", &["VirtualBox", "Oracle Corporation", "Parallels"]),
        ("/sys/class/dmi/id/bios_vendor", &["Xen", "innotek GmbH", "Parallels Software", "QEMU", "VirtualBox", "Bochs", "Google Compute Engine"]),
    ];
    for (file, needles) in DMI {
        if let Some(v) = read(file) {
            if needles.iter().any(|n| v.contains(n)) {
                return Some(v.chars().take(48).collect());
            }
        }
    }
    if std::path::Path::new("/proc/xen").exists() {
        return Some("xen".into());
    }
    if read("/proc/device-tree/hypervisor/compatible").is_some() {
        return Some("devicetree-hypervisor".into());
    }
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        if cpuinfo.contains("hypervisor") {
            return Some("hypervisor-cpu-flag".into());
        }
    }
    None
}

fn container_kind() -> Option<&'static str> {
    const CGROUP_MARKERS: &[(&str, &str)] = &[
        ("docker", "docker"),
        ("containerd", "containerd"),
        ("kubepods", "kubernetes"),
        ("libpod", "podman"),
        ("lxc", "lxc"),
        ("crio", "crio"),
        ("machine.slice", "podman-machine"),
    ];
    for file in ["/proc/self/cgroup", "/proc/1/cgroup"] {
        if let Ok(c) = std::fs::read_to_string(file) {
            for (marker, kind) in CGROUP_MARKERS {
                if c.contains(marker) {
                    return Some(kind);
                }
            }
            if c.contains("app-flatpak") {
                return Some("flatpak");
            }
            if c.contains(".scope") && c.contains("snap.") {
                return Some("snap");
            }
        }
    }
    if std::path::Path::new("/.dockerenv").exists() {
        return Some("docker");
    }
    if std::path::Path::new("/run/.containerenv").exists() {
        return Some("podman");
    }
    if std::path::Path::new("/run/systemd/container").exists() {
        return Some("systemd-container");
    }
    None
}

fn environment_facts() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(kind) = container_kind() {
        out.push(("container".into(), kind.into()));
    }
    for (var, key) in [("FLATPAK_ID", "flatpak"), ("SNAP", "snap"), ("APPIMAGE", "appimage"), ("Container", "container-env")] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                out.push((key.into(), v.chars().take(64).collect()));
            }
        }
    }
    if read("/etc/ld.so.preload").is_some() {
        out.push(("ld_so_preload".into(), "present".into()));
    }
    if let Some(v) = read("/proc/sys/kernel/yama/ptrace_scope") {
        out.push(("yama_ptrace_scope".into(), v));
    }
    if let Some(v) = read("/proc/sys/kernel/randomize_va_space") {
        out.push(("randomize_va_space".into(), v));
    }
    if let Some(v) = read("/proc/sys/kernel/perf_event_paranoid") {
        out.push(("perf_event_paranoid".into(), v));
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for key in ["Seccomp", "NoNewPrivs"] {
            if let Some(v) = unix_common::status_value(&status, key) {
                out.push((key.to_lowercase(), v));
            }
        }
    }
    out
}

/// Debugger heuristics that are cheap and low-noise.
fn debug_signals() -> Vec<(String, String)> {
    let mut out = Vec::new();
    unsafe {
        // `setarch -R` / gdb disable ASLR for the inferior.
        let persona = libc::personality(0xffffffff as libc::c_ulong) as libc::c_int;
        if persona >= 0 && persona & 0x0040_0000 != 0 {
            out.push(("aslr_disabled".into(), "1".into()));
        }
        // gdb leaves an `int3` on the loader's shared-object event hook while stepping libraries.
        let sym = libc::dlsym(libc::RTLD_DEFAULT, c"_dl_debug_state".as_ptr());
        if !sym.is_null() && *(sym as *const u8) == 0xCC {
            out.push(("loader_breakpoint".into(), "int3".into()));
        }
    }
    if let Some(p) = unix_common::parent_comm() {
        let l = p.to_lowercase();
        if ["gdb", "lldb", "strace", "ltrace", "r2", "radare2", "rizin", "frida", "qemu", "valgrind"].iter().any(|k| l.contains(k)) {
            out.push(("debugger_parent".into(), p));
        }
    }
    out
}

/// Debugger / hooking / analysis tools visible in `/proc` (comm is world-readable).
fn analysis_processes() -> Vec<String> {
    const TOOLS: &[&str] = &[
        "frida-server", "frida-helper", "frida-inject", "gdb", "lldb", "lldb-server", "strace", "ltrace", "radare2", "r2",
        "rizin", "ida", "idat", "x64dbg", "x32dbg", "ollydbg", "ghidra", "valgrind", "dtrace", "sysdig",
    ];
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return out };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.parse::<u32>().is_err() {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) {
            let comm = comm.trim().to_string();
            if TOOLS.iter().any(|t| comm.starts_with(t)) && !out.contains(&comm) {
                out.push(comm);
            }
        }
    }
    out
}
