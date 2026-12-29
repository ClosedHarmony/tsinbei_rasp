//! Hook / injection detection: instrumentation frameworks loaded into the process,
//! Frida servers listening locally, injected threads, manual-mapped code, loader-level
//! injection. Signals come from the platform layer; interpretation lives here.

use super::{matches_hook_indicator, CheckContext};
use crate::event::ThreatEvent;
use crate::threat::{Severity, Threat};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Thread names that only instrumentation runtimes create.
const CRITICAL_THREADS: &[&str] = &["gum-js-loop", "pool-frida", "frida", "xposed", "lsposed", "lspatch", "substrate", "sandhook", "yahfa"];
/// GLib worker threads: created by Frida's agent, but also by any GLib-based plugin
/// (GStreamer, media_kit) — reported, not judged.
const GLIB_THREADS: &[&str] = &["gmain", "gdbus", "glib-worker"];

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::Hooks) {
        return vec![];
    }
    let f = &ctx.facts;
    let mut out = Vec::new();

    // 1. Loaded images carrying framework names.
    for img in &f.images {
        if let Some(k) = matches_hook_indicator(&img.name, &ctx.cfg.extra_hook_indicators) {
            let sev = if ["frida", "xposed", "lsposed", "substrate", "cycript", "lspatch"].iter().any(|x| k.contains(x)) {
                Severity::Critical
            } else {
                Severity::Warning
            };
            out.push(ThreatEvent::new(Threat::Hooks, sev, "hook_library_loaded").with("indicator", k).with("image", img.path.clone()));
        }
    }

    // 2. Framework threads.
    for t in &f.thread_names {
        let l = t.to_lowercase();
        if CRITICAL_THREADS.iter().any(|h| l.contains(h)) {
            out.push(ThreatEvent::new(Threat::Hooks, Severity::Critical, "hook_thread").with("thread", t.clone()));
        } else if GLIB_THREADS.iter().any(|h| l == *h) {
            out.push(ThreatEvent::new(Threat::Hooks, Severity::Info, "glib_thread").with("thread", t.clone()));
        }
    }

    // 3. Loader-level injection through the environment.
    for (k, v) in &f.injection_env {
        out.push(loader_injection(f, k, v));
    }

    // 4. Executable memory that no module accounts for.
    for region in &f.unknown_exec_regions {
        if region.starts_with("memfd:") || region.ends_with(")(deleted)") || region.contains("(deleted)|") {
            out.push(ThreatEvent::new(Threat::Injection, Severity::Critical, "memfd_executable_mapping").with("region", region.clone()));
        } else if region.starts_with("private-pe-image") || region.starts_with("manual-mapped-image") {
            out.push(ThreatEvent::new(Threat::Injection, Severity::Critical, "manual_mapped_image").with("region", region.clone()));
        }
    }
    let anonymous = f.unknown_exec_regions.iter().filter(|r| r.starts_with("private-exec") || r.starts_with('|')).count();
    if anonymous > 8 {
        // JIT engines and GPU drivers create anonymous executable pages; a large count is a
        // warning on Android and merely a fact on desktop GTK / Flutter hosts.
        let sev = if f.os == Some(crate::platform::Os::Android) { Severity::Warning } else { Severity::Info };
        out.push(ThreatEvent::new(Threat::Injection, sev, "anonymous_exec_mappings").with("count", anonymous.to_string()));
    }

    // 5. Apple: `LC_LOAD_DYLIB` entries of our own binary that point at hooks or outside the bundle.
    if !f.suspicious_load_commands.is_empty() {
        out.push(
            ThreatEvent::new(Threat::Hooks, Severity::Critical, "suspicious_load_command")
                .with("commands", f.suspicious_load_commands.join(", ")),
        );
    }

    // 6. Frida server / gadget listening on the default port (plus user extras).
    for port in super::hook_ports(&ctx.cfg) {
        if port_open(port) {
            out.push(ThreatEvent::new(Threat::Hooks, Severity::Critical, "frida_port_open").with("port", port.to_string()));
        }
    }

    // 7. Analysis / hooking tools running on the machine (desktop context, reported).
    if !f.analysis_processes.is_empty() {
        out.push(
            ThreatEvent::new(Threat::Hooks, Severity::Warning, "analysis_tool_running")
                .with("processes", f.analysis_processes.join(", ")),
        );
    }
    // 8. Loader residue: Zygisk / Riru / Magisk files that stay mapped or open after their
    //    framework unloaded, including `(deleted)` paths the image list does not carry.
    for (kind, path) in loader_residue(&f.images) {
        let indicator = matches_hook_indicator(&path, &ctx.cfg.extra_hook_indicators).unwrap_or_default();
        out.push(
            ThreatEvent::new(Threat::Hooks, Severity::Critical, "loader_residue")
                .with("indicator", indicator)
                .with("kind", kind)
                .with("path", path),
        );
    }
    for (k, v) in &f.environment_facts {
        match k.as_str() {
            "ld_so_preload" => out.push(ThreatEvent::new(Threat::Hooks, Severity::Warning, "ld_so_preload_present")),
            "ifeo_debugger" => out.push(ThreatEvent::new(Threat::Hooks, Severity::Critical, "ifeo_debugger").with("debugger", v.clone())),
            "appinit_dlls" => out.push(ThreatEvent::new(Threat::Hooks, Severity::Info, "appinit_dlls_configured")),
            _ => {}
        }
    }
    out
}

/// Severity of a loader-injection variable depends on what it points at: Snap, AppImage and
/// Flatpak set library paths legitimately; `/tmp`, `$HOME` and `DYLD_*` do not.
fn loader_injection(f: &crate::platform::HostFacts, key: &str, value: &str) -> ThreatEvent {
    let packaging = ["flatpak", "snap", "appimage"].iter().any(|k| f.environment_facts.iter().any(|(fk, _)| fk == k));
    let benign_prefixes = ["$SNAP", "/snap/", "/app", "$APPDIR", "/usr/", "/lib", "/opt/", "$ORIGIN"];
    let tmp_like = value.split(':').any(|p| p.starts_with("/tmp") || p.starts_with("/var/tmp") || p.starts_with("/dev/shm") || p.starts_with("/home") || p.starts_with("/Users"));
    let severity = match key {
        k if k.starts_with("DYLD_") => Severity::Critical,
        "LD_PRELOAD" => if tmp_like { Severity::Critical } else { Severity::Warning },
        "LD_AUDIT" | "LD_DEBUG" => Severity::Warning,
        "LD_LIBRARY_PATH" if packaging || benign_prefixes.iter().any(|p| value.contains(p)) => Severity::Info,
        "LD_LIBRARY_PATH" => Severity::Warning,
        _ => Severity::Warning,
    };
    ThreatEvent::new(Threat::Injection, severity, "loader_injection_env").with("variable", key.to_string()).with("value", value.to_string())
}

/// Connect with a short timeout; a listening frida-server accepts immediately.
pub fn port_open(port: u16) -> bool {
    let Ok(mut addrs) = (format!("127.0.0.1:{port}")).to_socket_addrs() else { return false };
    let Some(addr) = addrs.next() else { return false };
    TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok()
}

/// Loader residue in `/proc/self/maps` and `/proc/self/fd`: library files carrying a hook or
/// root-framework indicator that the regular image list does not carry (deleted, unlinked).
/// Only library-shaped names count, so an app file called `shadow.png` cannot match.
#[cfg(unix)]
fn loader_residue(images: &[crate::platform::ImageInfo]) -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let library_like = |path: &str| {
        let base = std::path::Path::new(path.trim_end_matches(" (deleted)"))
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        (base.starts_with("lib") || base.contains(".so")) && matches_hook_indicator(&base, &[]).is_some()
    };
    let mut push = |kind: &str, path: String, out: &mut Vec<(String, String)>| {
        if seen.insert(format!("{kind}:{path}")) {
            out.push((kind.to_string(), path));
        }
    };
    for line in crate::platform::unix_common::maps_lines() {
        let path = line.split_whitespace().nth(5).unwrap_or("");
        if path.is_empty() || path.starts_with('[') || images.iter().any(|i| i.path == path) {
            continue;
        }
        if library_like(path) {
            push("mapping", path.to_string(), &mut out);
        }
    }
    if let Ok(fd) = std::fs::read_dir("/proc/self/fd") {
        for e in fd.flatten() {
            if let Ok(target) = std::fs::read_link(e.path()) {
                let path = target.to_string_lossy().to_string();
                if library_like(&path) {
                    push("fd", path, &mut out);
                }
            }
        }
    }
    out
}

#[cfg(not(unix))]
fn loader_residue(_images: &[crate::platform::ImageInfo]) -> Vec<(String, String)> {
    Vec::new()
}
