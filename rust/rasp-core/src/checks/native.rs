//! Native hook detection inside our own process (Android / Linux): where libc symbols
//! actually resolve, whether the bytes at their entry branch out of the owning image, and
//! whether signal handlers point into anonymous memory.
//!
//! PLT/GOT engines (LSPlt, BreZygisk `plti`) move a symbol out of libc; inline trampolines
//! (Frida Interceptor, Dobby, Substrate) rewrite the entry bytes. A branch that stays inside
//! the owning image is a legitimate forwarder (bionic's `open` → `openat`, libdl → linker)
//! and is not reported.

use super::CheckContext;
use crate::event::ThreatEvent;
use crate::threat::{Severity, Threat};
use std::ffi::{CStr, CString, c_void};

/// libc symbols that hooking frameworks intercept most often.
const LIBC_SYMBOLS: &[&str] = &[
    "ptrace", "prctl", "syscall", "open", "openat", "read", "write", "mmap", "mprotect", "stat", "fstat", "lstat", "fstatat",
    "connect", "socket", "getpriority", "process_vm_readv", "kill", "sigaction", "fork", "execve",
    "dlopen", "dlsym", "dlclose", "dl_iterate_phdr",
];

/// Symbols that legitimately live in libdl and tail-call into the dynamic linker.
const LOADER_SYMBOLS: &[&str] = &["dlopen", "dlsym", "dlclose", "dl_iterate_phdr", "dlerror", "dladdr"];

struct Image {
    start: usize,
    end: usize,
    path: String,
}

#[allow(dead_code)] // only the variants of the host architecture are constructed
enum Decode {
    /// No control transfer at the entry.
    Plain,
    /// Entry hands execution to this address (relative or absolute).
    Target(usize, &'static str),
    /// A breakpoint instruction was planted at the entry.
    Breakpoint(&'static str, String),
}

fn base_name(path: &str) -> String {
    std::path::Path::new(path.trim_end_matches(" (deleted)"))
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// File-backed executable images (merged per path) and every executable range.
fn exec_layout() -> (Vec<Image>, Vec<(usize, usize)>) {
    let mut images: Vec<Image> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for line in crate::platform::unix_common::maps_lines() {
        let mut it = line.split_whitespace();
        let Some(range) = it.next() else { continue };
        let Some(perms) = it.next() else { continue };
        if !perms.contains('x') {
            continue;
        }
        let Some((a, b)) = range.split_once('-') else { continue };
        let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16)) else { continue };
        ranges.push((a, b));
        let path = line.split_whitespace().nth(5).unwrap_or("").trim_end_matches(" (deleted)").to_string();
        if path.is_empty() || path.starts_with('[') {
            continue;
        }
        match images.iter_mut().find(|i| i.path == path) {
            Some(img) => {
                img.start = img.start.min(a);
                img.end = img.end.max(b);
            }
            None => images.push(Image { start: a, end: b, path }),
        }
    }
    (images, ranges)
}

fn within(ranges: &[(usize, usize)], addr: usize) -> bool {
    ranges.iter().any(|&(a, b)| addr >= a && addr < b)
}

fn owner_of(addr: usize) -> Option<(String, usize)> {
    unsafe {
        let mut info: libc::Dl_info = std::mem::zeroed();
        if libc::dladdr(addr as *const c_void, &mut info) == 0 || info.dli_fname.is_null() {
            return None;
        }
        let name = CStr::from_ptr(info.dli_fname).to_string_lossy().to_string();
        Some((name, info.dli_fbase as usize))
    }
}

fn resolve(sym: &str) -> Option<usize> {
    unsafe {
        let c = CString::new(sym).ok()?;
        let p = libc::dlsym(libc::RTLD_DEFAULT, c.as_ptr());
        (!p.is_null()).then(|| p as usize)
    }
}

fn expected_owner(sym: &str, owner: &str) -> bool {
    let b = base_name(owner);
    if LOADER_SYMBOLS.contains(&sym) {
        // libdl.so / libdl.so.2 forward to the linker's weak `__loader_*` symbols; glibc >= 2.34 keeps them in libc.
        b.starts_with("libc") || b.starts_with("libdl") || b.starts_with("linker") || b.starts_with("ld-")
    } else {
        // libc.so (bionic, musl), libc.so.6, libc-2.3x.so (glibc)
        b.starts_with("libc.so") || b.starts_with("libc-")
    }
}

#[allow(dead_code)] // unused on architectures without an entry decoder
unsafe fn read_u64(addr: usize) -> u64 {
    (addr as *const u64).read_unaligned()
}

#[cfg(target_arch = "aarch64")]
fn decode_entry(addr: usize, bytes: &[u8]) -> Decode {
    let i0 = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let i1 = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if i0 == 0x5800_0050 && i1 == 0xD61F_0200 {
        // LDR X16, #8 ; BR X16 — the classic inline-hook trampoline
        return Decode::Target(unsafe { read_u64(addr + 8) } as usize, "ldr_br_x16");
    }
    if i0 == 0x5800_004B && i1 == 0xD61F_0220 {
        return Decode::Target(unsafe { read_u64(addr + 8) } as usize, "ldr_br_x17");
    }
    if i0 & 0xFC00_0000 == 0x1400_0000 {
        let imm = ((i0 << 6) as i32) >> 4; // sign-extended imm26 * 4
        return Decode::Target((addr as i64 + imm as i64) as usize, "b");
    }
    if i0 & 0xFFE0_001F == 0xD420_0000 {
        return Decode::Breakpoint("brk_at_entry", format!("BRK #{:#x}", (i0 >> 5) & 0xFFFF));
    }
    Decode::Plain
}

#[cfg(target_arch = "x86_64")]
fn decode_entry(addr: usize, bytes: &[u8]) -> Decode {
    if bytes[0] == 0xE9 {
        let rel = i32::from_le_bytes(bytes[1..5].try_into().unwrap());
        return Decode::Target((addr as i64 + 5 + rel as i64) as usize, "jmp_rel32");
    }
    if bytes[0] == 0xFF && bytes[1] == 0x25 {
        let disp = i32::from_le_bytes(bytes[2..6].try_into().unwrap());
        return Decode::Target(unsafe { read_u64((addr as i64 + 6 + disp as i64) as usize) } as usize, "jmp_indirect");
    }
    if bytes[0] == 0x48 && bytes[1] == 0xB8 && bytes[10] == 0xFF && bytes[11] == 0xE0 {
        return Decode::Target(unsafe { read_u64(addr + 2) } as usize, "mov_rax_jmp_rax");
    }
    if bytes[0] == 0xCC {
        return Decode::Breakpoint("int3_at_entry", "INT3".into());
    }
    Decode::Plain
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn decode_entry(_addr: usize, _bytes: &[u8]) -> Decode {
    Decode::Plain
}

/// `Some((reason, detail))` when the entry hands execution to code outside the image.
fn prologue_verdict(sym: &str, addr: usize, owner: &str, images: &[Image], ranges: &[(usize, usize)]) -> Option<(&'static str, String)> {
    let bytes = unsafe { std::slice::from_raw_parts(addr as *const u8, 16) };
    let (target, kind) = match decode_entry(addr, bytes) {
        Decode::Plain => return None,
        Decode::Breakpoint(reason, detail) => return Some((reason, format!("{sym} starts with {detail}"))),
        Decode::Target(target, kind) => (target, kind),
    };
    if images.iter().any(|img| img.path == owner && target >= img.start && target < img.end) {
        return None; // forwarder inside the same image (bionic `open` → `openat`, ...)
    }
    if LOADER_SYMBOLS.contains(&sym)
        && images.iter().any(|img| {
            let b = base_name(&img.path);
            (b.starts_with("linker") || b.starts_with("ld-") || b.starts_with("libdl") || b.starts_with("libc"))
                && target >= img.start
                && target < img.end
        })
    {
        return None; // libdl forwarding into the linker
    }
    let where_to = if within(ranges, target) { "executable memory" } else { "non-executable memory" };
    Some(("inline_hook_prologue", format!("{sym} ({kind}) branches to {target:#x} ({where_to})")))
}

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::FunctionHook) {
        return vec![];
    }
    let (images, ranges) = exec_layout();
    let mut out = Vec::new();
    for sym in LIBC_SYMBOLS {
        let Some(addr) = resolve(sym) else { continue };
        match owner_of(addr) {
            None => out.push(
                ThreatEvent::new(Threat::FunctionHook, Severity::Critical, "symbol_in_anonymous_memory")
                    .with("symbol", *sym)
                    .with("address", format!("{addr:#x}")),
            ),
            Some((owner, _)) => {
                if !expected_owner(sym, &owner) {
                    out.push(
                        ThreatEvent::new(Threat::FunctionHook, Severity::Critical, "symbol_resolved_outside_libc")
                            .with("symbol", *sym)
                            .with("owner", owner.clone()),
                    );
                }
                if let Some((reason, detail)) = prologue_verdict(sym, addr, &owner, &images, &ranges) {
                    let severity = if reason == "inline_hook_prologue" { Severity::Critical } else { Severity::Warning };
                    out.push(ThreatEvent::new(Threat::FunctionHook, severity, reason).with("detail", detail));
                }
            }
        }
    }
    out.extend(signal_handlers(&ranges));
    out
}

/// Handlers for crash signals that point into anonymous executable memory: instrumentation
/// runtimes route crashes through their own handlers; crash reporters live in a file-backed
/// library and are not reported.
fn signal_handlers(ranges: &[(usize, usize)]) -> Vec<ThreatEvent> {
    const SIGNALS: &[(libc::c_int, &str)] = &[
        (libc::SIGSEGV, "SIGSEGV"),
        (libc::SIGBUS, "SIGBUS"),
        (libc::SIGABRT, "SIGABRT"),
        (libc::SIGFPE, "SIGFPE"),
        (libc::SIGILL, "SIGILL"),
        (libc::SIGTRAP, "SIGTRAP"),
    ];
    let mut out = Vec::new();
    unsafe {
        for (sig, name) in SIGNALS {
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(*sig, std::ptr::null(), &mut old) != 0 {
                continue;
            }
            // `sighandler_t` is a `size_t` field on every Linux / Android target in libc 0.2.19x.
            let handler = old.sa_sigaction as usize;
            if handler == libc::SIG_DFL as usize || handler == libc::SIG_IGN as usize {
                continue;
            }
            if owner_of(handler).is_some() {
                continue;
            }
            out.push(
                ThreatEvent::new(Threat::FunctionHook, Severity::Warning, "signal_handler_anonymous_memory")
                    .with("signal", *name)
                    .with("address", format!("{handler:#x}"))
                    .with("executable", within(ranges, handler).to_string()),
            );
        }
    }
    out
}
