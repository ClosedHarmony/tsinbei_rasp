//! Tamper / integrity: executable hash against a pin, code-signing identity of the main
//! binary and of bundled frameworks (Apple), Authenticode of the executable and bundled
//! DLLs (Windows), Flutter AOT snapshot hygiene. Android signature verification stays in
//! the Kotlin adapter (APK signing block + attestation) and merges on the Dart side.

use super::CheckContext;
use crate::event::ThreatEvent;
use crate::platform::Os;
use crate::threat::{Severity, Threat};
use sha2::{Digest, Sha256};

pub fn sha256_file(path: &str) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 1 << 16];
    use std::io::Read;
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex(&h.finalize()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::AppIntegrity) {
        return vec![];
    }
    let f = &ctx.facts;
    let mut out = Vec::new();
    let path = f.executable_path.clone().or_else(|| std::env::current_exe().ok().map(|p| p.to_string_lossy().to_string()));

    if let (Some(p), Some(expected)) = (&path, &ctx.cfg.expected_binary_hash) {
        match sha256_file(p) {
            Some(actual) if actual.eq_ignore_ascii_case(expected) => {}
            Some(actual) => out.push(
                ThreatEvent::new(Threat::AppIntegrity, Severity::Critical, "binary_hash_mismatch")
                    .with("expected", expected.clone())
                    .with("actual", actual),
            ),
            None => out.push(ThreatEvent::new(Threat::AppIntegrity, Severity::Warning, "binary_unreadable").with("path", p.clone())),
        }
    }

    // Kernel-reported signer (Apple: csops team id; Windows: Authenticode thumbprint).
    if let (Some(signer), Some(expected)) = (&f.signer, &ctx.cfg.expected_signer) {
        if !signer.eq_ignore_ascii_case(expected) && !signer.contains(expected.as_str()) {
            out.push(
                ThreatEvent::new(Threat::SignatureInvalid, Severity::Critical, "signer_mismatch")
                    .with("expected", expected.clone())
                    .with("actual", signer.clone()),
            );
        }
    }

    match f.os {
        Some(Os::Ios) | Some(Os::Macos) => {
            // Every framework loaded from the app bundle must be signed by the same team.
            if let Some(team) = &f.signer {
                for img in &f.images {
                    if img.path.contains(".app/") && img.path.contains("/Frameworks/") && !img.path.starts_with("/System") && !img.path.starts_with("/usr/lib") {
                        if let Some(t) = crate::platform::code_signing_team(&img.path) {
                            if !t.eq_ignore_ascii_case(team) {
                                out.push(
                                    ThreatEvent::new(Threat::Injection, Severity::Critical, "framework_team_mismatch")
                                        .with("image", img.path.clone())
                                        .with("team", t),
                                );
                            }
                        }
                    }
                }
            }
            // A debug / re-signed build is `get-task-allow` or ad-hoc; both are reported by checks::debug.
        }
        Some(Os::Windows) => {
            #[cfg(target_os = "windows")]
            let _ = windows_integrity(f, &ctx.cfg.expected_signer, &mut out);
            #[cfg(not(target_os = "windows"))]
            let _ = (&f, &ctx.cfg.expected_signer);
        }
        _ => {}
    }
    // Flutter: the AOT snapshot must be obfuscated and no debug kernel may ship.
    if let Some(p) = &path {
        let dir = std::path::Path::new(p).parent().map(|d| d.to_path_buf()).unwrap_or_default();
        for rel in ["data/flutter_assets", "App.framework", "Frameworks/App.framework", "flutter_assets"] {
            let d = dir.join(rel);
            if d.is_dir() {
                let obf = obfuscation_markers(&d);
                if !obf.obfuscated {
                    out.push(ThreatEvent::new(Threat::ObfuscationIssues, Severity::Warning, "aot_snapshot_not_obfuscated").with("path", d.to_string_lossy().to_string()));
                }
            }
        }
    }
    out
}

/// Authenticode of the executable and of every non-system DLL loaded from the app directory.
#[cfg(target_os = "windows")]
fn windows_integrity(f: &crate::platform::HostFacts, expected: &Option<String>, out: &mut Vec<ThreatEvent>) -> Option<()> {
    let Some(exe) = &f.executable_path else { return None };
    let expected = expected.as_ref()?;
    let exe_dir = std::path::Path::new(exe).parent().map(|d| d.to_path_buf());
    let mut unsigned = Vec::new();
    for (path, is_exe) in std::iter::once((exe.as_str(), true))
        .chain(f.images.iter().filter(|i| i.path != *exe && exe_dir.as_ref().is_some_and(|d| std::path::Path::new(&i.path).starts_with(d))).map(|i| (i.path.as_str(), false)))
    {
        match crate::platform::windows::authenticode(path) {
            Some(sig) => {
                let matches = sig.thumbprint.eq_ignore_ascii_case(expected) || sig.subject.contains(expected.as_str());
                if !matches {
                    out.push(
                        ThreatEvent::new(Threat::SignatureInvalid, Severity::Critical, if is_exe { "signer_mismatch" } else { "dll_signer_mismatch" })
                            .with("file", path.to_string())
                            .with("signer", sig.subject)
                            .with("thumbprint", sig.thumbprint),
                    );
                }
            }
            None if is_exe => out.push(
                ThreatEvent::new(Threat::SignatureInvalid, Severity::Critical, "executable_unsigned").with("file", path.to_string()),
            ),
            None => unsigned.push(path.to_string()),
        }
    }
    if !unsigned.is_empty() {
        out.push(ThreatEvent::new(Threat::AppIntegrity, Severity::Info, "unsigned_modules").with("count", unsigned.len().to_string()).with("modules", unsigned.join(", ")));
    }
    Some(())
}

pub struct Obfuscation {
    pub obfuscated: bool,
    pub reason: String,
}

/// Heuristic: an obfuscated Dart AOT snapshot no longer carries the app's `package:` URIs in
/// its string table, while unobfuscated ones keep them for stack traces.
pub fn obfuscation_markers(dir: &std::path::Path) -> Obfuscation {
    let candidates = [dir.join("libapp.so"), dir.join("App.framework/App"), dir.join("Versions/A/App"), dir.join("flutter_assets/kernel_blob.bin")];
    for c in candidates {
        if let Ok(b) = std::fs::read(&c) {
            let debug_kernel = c.file_name().is_some_and(|n| n == "kernel_blob.bin");
            if debug_kernel {
                return Obfuscation { obfuscated: false, reason: c.to_string_lossy().to_string() };
            }
            let plain = b.windows(8).filter(|w| *w == b"package:").count() >= 3;
            return Obfuscation { obfuscated: !plain, reason: c.to_string_lossy().to_string() };
        }
    }
    Obfuscation { obfuscated: true, reason: "no snapshot".into() }
}
