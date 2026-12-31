//! Apple probe (iOS + macOS): kernel code-signing facts through `csops`, `P_TRACED` through
//! `sysctl`, Mach exception ports and thread names, dyld image + load-command enumeration,
//! jailbreak-specific probes (`fork()`), and macOS SIP / VM hints.
//!
//! Every signal here comes from the kernel or from the loader, not from an Objective-C or
//! Swift API that a tweak could swizzle. The Security framework is only used for the
//! per-image team identifier, and its result is cross-checked against `csops`.

use super::*;
use super::cs::CS_DEBUGGED;
use std::ffi::CStr;

pub struct AppleProbe {
    macos: bool,
}

impl AppleProbe {
    pub fn ios() -> Self {
        Self { macos: false }
    }
    pub fn macos() -> Self {
        Self { macos: true }
    }
}

// ---- csops: kernel code-signing state (xnu bsd/sys/codesign.h, bsd/kern/cs_blobs.h) ----

extern "C" {
    fn csops(pid: u32, ops: u32, useraddr: *mut libc::c_void, usersize: usize) -> libc::c_int;
}

pub const CS_OPS_STATUS: u32 = 0;
pub const CS_OPS_CDHASH: u32 = 5;
pub const CS_OPS_IDENTITY: u32 = 11;
pub const CS_OPS_TEAMID: u32 = 14;
pub const CS_OPS_VALIDATION_CATEGORY: u32 = 17;

pub(crate) fn csops_flags(pid: u32) -> Option<u32> {
    unsafe {
        let mut flags: u32 = 0;
        let r = csops(pid, CS_OPS_STATUS, &mut flags as *mut u32 as *mut libc::c_void, std::mem::size_of::<u32>());
        if r != 0 {
            return None;
        }
        Some(flags)
    }
}

fn csops_string(pid: u32, ops: u32) -> Option<String> {
    let mut buf = [0u8; 256];
    let r = unsafe { csops(pid, ops, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if r != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned()).filter(|s| !s.is_empty())
}

// ---- P_TRACED through sysctl (libc has no kinfo_proc for iOS; prefix of xnu `extern_proc`) ----

#[repr(C)]
struct ExternProcPrefix {
    p_un: [u64; 2],
    p_vmspace: *mut libc::c_void,
    p_sigacts: *mut libc::c_void,
    p_flag: libc::c_int,
    p_stat: libc::c_char,
    p_pid: libc::c_int,
}

const P_TRACED: libc::c_int = 0x0000_0800;

/// `sysctl(KERN_PROC_PID)` on ourselves: the kernel's view of whether a tracer attached.
pub(crate) fn is_traced() -> Option<bool> {
    unsafe {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, libc::getpid()];
        let mut kp: ExternProcPrefix = std::mem::zeroed();
        let mut len = std::mem::size_of::<ExternProcPrefix>();
        if libc::sysctl(mib.as_mut_ptr(), 4, &mut kp as *mut _ as *mut libc::c_void, &mut len, std::ptr::null_mut(), 0) != 0 {
            return None;
        }
        (kp.p_pid == libc::getpid()).then(|| kp.p_flag & P_TRACED != 0)
    }
}

// ---- Mach: exception ports and thread names ----

#[repr(C)]
struct ThreadExtendedInfo {
    pth_user_time: u64,
    pth_system_time: u64,
    pth_cpu_usage: i32,
    pth_policy: i32,
    pth_run_state: i32,
    pth_flags: i32,
    pth_sleep_time: i32,
    pth_curpri: i32,
    pth_priority: i32,
    pth_maxpriority: i32,
    pth_name: [libc::c_char; 64],
}

extern "C" {
    fn task_get_exception_ports(
        task: mach2::mach_types::task_t,
        exception_mask: u32,
        masks: *mut u32,
        masks_cnt: *mut u32,
        old_handlers: *mut u32,
        old_behaviors: *mut u32,
        old_flavors: *mut u32,
    ) -> libc::c_int;
    fn thread_info(
        target_act: mach2::mach_types::thread_act_t,
        flavor: libc::c_int,
        thread_info_out: *mut libc::c_void,
        thread_info_out_cnt: *mut u32,
    ) -> libc::c_int;
}

const THREAD_EXTENDED_INFO: libc::c_int = 5;
const EXC_MASK_ALL: u32 = 0xFFC;

/// Exception masks with a handler registered on the task. A debugger's `debugserver` and
/// crash-reporting SDKs both register here, so this is reported, not judged.
pub(crate) fn exception_masks() -> Vec<u32> {
    use mach2::mach_port::mach_port_deallocate;
    use mach2::traps::mach_task_self;
    let mut masks = [0u32; 32];
    let mut handlers = [0u32; 32];
    let mut behaviors = [0u32; 32];
    let mut flavors = [0u32; 32];
    let mut count = 32u32;
    let kr = unsafe {
        task_get_exception_ports(mach_task_self(), EXC_MASK_ALL, masks.as_mut_ptr(), &mut count, handlers.as_mut_ptr(), behaviors.as_mut_ptr(), flavors.as_mut_ptr())
    };
    if kr != 0 {
        return Vec::new();
    }
    count = count.min(32);
    for h in handlers.iter().take(count as usize).filter(|h| **h != 0) {
        unsafe {
            mach_port_deallocate(mach_task_self(), *h);
        }
    }
    masks.into_iter().zip(handlers).take(count as usize)
        .filter_map(|(mask, handler)| (handler != 0 && mask != 0).then_some(mask)).collect()
}

/// Thread names through `task_threads` + `thread_info(THREAD_EXTENDED_INFO)`.
pub(crate) fn thread_names() -> Vec<String> {
    use mach2::task::task_threads;
    use mach2::traps::mach_task_self;
    use mach2::vm::mach_vm_deallocate;
    let mut threads: mach2::mach_types::thread_act_array_t = std::ptr::null_mut();
    let mut count: u32 = 0;
    if unsafe { task_threads(mach_task_self(), &mut threads, &mut count) } != 0 {
        return Vec::new();
    }
    let mut names = Vec::new();
    for i in 0..count as usize {
        let thread = unsafe { *threads.add(i) };
        let mut info: ThreadExtendedInfo = unsafe { std::mem::zeroed() };
        let mut n = (std::mem::size_of::<ThreadExtendedInfo>() / 4) as u32;
        let kr = unsafe { thread_info(thread, THREAD_EXTENDED_INFO, &mut info as *mut _ as *mut libc::c_void, &mut n) };
        if kr == 0 {
            let bytes = info.pth_name.map(|b| b as u8);
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            let name = String::from_utf8_lossy(&bytes[..end]).into_owned();
            if !name.is_empty() {
                names.push(name);
            }
        }
        unsafe {
            mach2::mach_port::mach_port_deallocate(mach_task_self(), thread);
        }
    }
    unsafe {
        mach_vm_deallocate(mach_task_self(), threads as u64, count as u64 * 4);
    }
    names
}

// ---- dyld: loaded images and the main executable's load commands ----

pub(crate) fn dyld_images() -> Vec<ImageInfo> {
    use mach2::dyld::{_dyld_get_image_name, _dyld_image_count};
    let mut v = Vec::new();
    unsafe {
        let n = _dyld_image_count();
        for i in 0..n {
            let p = _dyld_get_image_name(i);
            if p.is_null() {
                continue;
            }
            let path = CStr::from_ptr(p).to_string_lossy().to_string();
            let name = std::path::Path::new(&path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            v.push(ImageInfo { name, path });
        }
    }
    v
}

const LC_LOAD_DYLIB: u32 = 0x0c;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;

/// `LC_LOAD_DYLIB` entries of the main executable that point outside the app bundle and the
/// system, or that carry hook-framework names. A repacked IPA adds `@rpath/FridaGadget.dylib`
/// or a `.jbroot` path here; the kernel does not need to be involved for dyld to load it.
pub(crate) fn suspicious_load_commands(bundle_prefix: &str) -> Vec<String> {
    use mach2::dyld::_dyld_get_image_header;
    let images = dyld_images();
    let mut out = Vec::new();
    unsafe {
        let header = _dyld_get_image_header(0) as *const u8;
        if header.is_null() {
            return out;
        }
        // mach_header_64 / mach_header: ncmds at +16 (magic, cputype, cpusubtype, filetype)
        let ncmds = (header.add(16) as *const u32).read_unaligned();
        let mut remaining = (header.add(20) as *const u32).read_unaligned() as usize;
        let is64 = (header as *const u32).read_unaligned() == 0xfeed_facf;
        let mut p = header.add(if is64 { 32 } else { 28 });
        for _ in 0..ncmds {
            if remaining < 8 { break; }
            let cmd = (p as *const u32).read_unaligned();
            let size = (p.add(4) as *const u32).read_unaligned();
            if size < 8 || size as usize > remaining {
                break;
            }
            remaining -= size as usize;
            if size >= 24 && [LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB].contains(&cmd) {
                let offset = (p.add(8) as *const u32).read_unaligned() as usize;
                if offset >= 8 && offset < size as usize {
                    let bytes = std::slice::from_raw_parts(p.add(offset), size as usize - offset);
                    let name = String::from_utf8_lossy(bytes.split(|b| *b == 0).next().unwrap_or_default());
                    if let Some(reason) = classify(&name, bundle_prefix, &images) {
                        out.push(format!("{name} ({reason})"));
                    }
                }
            }
            p = p.add(size as usize);
        }
    }
    out
}

fn classify(name: &str, bundle_prefix: &str, images: &[ImageInfo]) -> Option<&'static str> {
    let l = name.to_lowercase();
    if [".jbroot", "/var/jb", "frida", "gadget", "substrate", "hooker", "libhook", "cycript", "inject"].iter().any(|k| l.contains(k)) {
        return Some("hook-framework");
    }
    if name.starts_with("/System/") || name.starts_with("/usr/lib/") || name.starts_with(bundle_prefix) {
        return None;
    }
    // `@rpath/...` and `@executable_path/...` are legitimate for frameworks inside the bundle;
    // what matters is where the loader actually resolved them.
    if name.starts_with("@rpath/") || name.starts_with("@executable_path/") || name.starts_with("@loader_path/") {
        let base = name.rsplit('/').next().unwrap_or(name);
        return match images.iter().find(|i| i.name == base) {
            Some(img) if img.path.starts_with(bundle_prefix) || img.path.starts_with("/System/") || img.path.starts_with("/usr/lib/") => None,
            Some(_) => Some("resolved-outside-bundle"),
            None => None,
        };
    }
    Some("absolute-path-outside-bundle")
}

// ---- jailbreak / environment probes ----

/// Stock iOS forbids `fork()` in third-party apps; a working fork means the sandbox is gone.
#[cfg(target_os = "ios")]
pub(crate) fn fork_succeeds() -> Option<bool> {
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            libc::_exit(0);
        }
        if pid > 0 {
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            return Some(true);
        }
        Some(false)
    }
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut len = 0usize;
    unsafe {
        if libc::sysctlbyname(cname.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) != 0 || len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len];
        if libc::sysctlbyname(cname.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, &mut len, std::ptr::null_mut(), 0) != 0 {
            return None;
        }
        buf.pop();
        Some(String::from_utf8_lossy(&buf).into_owned()).filter(|s| !s.is_empty())
    }
}

/// macOS: `kern.hv_vmm_present`, `hw.model` and Rosetta.
#[cfg(target_os = "macos")]
fn macos_virtualization() -> Option<String> {
    if sysctl_string("kern.hv_vmm_present").as_deref() == Some("1") {
        return Some("hypervisor".into());
    }
    let model = sysctl_string("hw.model")?;
    const VMS: &[&str] = &["VirtualMac", "VMware", "Parallels", "VirtualBox", "QEMU", "VirtualApple"];
    VMS.iter().find(|m| model.contains(*m)).map(|m| (*m).to_string())
}

#[cfg(not(target_os = "macos"))]
fn macos_virtualization() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
extern "C" {
    #[link_name = "csr_get_active_config"]
    fn csr_get_active_config(cfg: *mut u32) -> libc::c_int;
}

/// macOS: System Integrity Protection configuration bits (0 = fully enabled).
#[cfg(target_os = "macos")]
fn sip_config() -> Option<u32> {
    let mut cfg: u32 = 0;
    let r = unsafe { csr_get_active_config(&mut cfg) };
    if r != 0 {
        None
    } else {
        Some(cfg)
    }
}

#[cfg(target_os = "macos")]
fn parent_name() -> Option<String> {
    use std::ffi::CString;
    let ppid = unsafe { libc::getppid() };
    let cname = CString::new("proc_name").ok()?;
    type ProcName = unsafe extern "C" fn(libc::c_int, *mut libc::c_void, u32) -> libc::c_int;
    let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, cname.as_ptr()) };
    if sym.is_null() {
        return None;
    }
    let f: ProcName = unsafe { std::mem::transmute(sym) };
    let mut buf = [0u8; 64];
    let n = unsafe { f(ppid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n > 0 {
        return Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned());
    }
    None
}

// ---- Security framework (C ABI): team identifier of an arbitrary image on disk ----

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecStaticCodeCreateWithPath(path: *const libc::c_void, flags: u32, code: *mut *mut libc::c_void) -> libc::c_int;
    fn SecCodeCopySigningInformation(code: *const libc::c_void, flags: u32, info: *mut *const libc::c_void) -> libc::c_int;
    fn CFURLCreateFromFileSystemRepresentation(allocator: *const libc::c_void, path: *const u8, len: isize, is_directory: u8) -> *const libc::c_void;
    fn CFDictionaryGetValue(dict: *const libc::c_void, key: *const libc::c_void) -> *const libc::c_void;
    fn CFStringGetCString(s: *const libc::c_void, buf: *mut libc::c_char, size: isize, encoding: u32) -> u8;
    fn CFRelease(cf: *const libc::c_void);
    static kSecCodeInfoTeamIdentifier: *const libc::c_void;
}

#[cfg(target_os = "macos")]
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

/// Team identifier recorded in an image's code signature, read by the Security framework.
/// Used for frameworks loaded from the app bundle (library-validation style checks).
#[cfg(target_os = "macos")]
pub(crate) fn code_signing_team(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.contains(&0) {
        return None;
    }
    unsafe {
        let url = CFURLCreateFromFileSystemRepresentation(std::ptr::null(), bytes.as_ptr(), bytes.len() as isize, 0);
        if url.is_null() {
            return None;
        }
        let mut code: *mut libc::c_void = std::ptr::null_mut();
        let rc = SecStaticCodeCreateWithPath(url, 0, &mut code);
        CFRelease(url);
        if rc != 0 || code.is_null() {
            return None;
        }
        let mut info: *const libc::c_void = std::ptr::null();
        let rc = SecCodeCopySigningInformation(code, 0, &mut info);
        CFRelease(code);
        if rc != 0 || info.is_null() {
            return None;
        }
        let team = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
        let mut out = None;
        if !team.is_null() {
            let mut buf = [0 as libc::c_char; 64];
            if CFStringGetCString(team, buf.as_mut_ptr(), buf.len() as isize, K_CF_STRING_ENCODING_UTF8) != 0 {
                out = Some(CStr::from_ptr(buf.as_ptr()).to_string_lossy().to_string());
            }
        }
        CFRelease(info);
        out
    }
}

/// Bundle directory of the main executable's `.app` (used as the "trusted image" prefix).
fn bundle_prefix(exec: &str) -> String {
    exec.rfind(".app/").map(|i| exec[..i + 5].to_string()).unwrap_or_else(|| {
        std::path::Path::new(exec).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
    })
}

// ---- active hardening ----

/// `PT_DENY_ATTACH`: sets `P_LNOATTACH`, after which a debugger's `ptrace(PT_ATTACHEXC)`
/// receives `SIGSEGV` instead of attaching (and DTrace's pid provider is refused). Skipped in
/// debug builds, where Xcode attaches on purpose.
pub fn harden() {
    if cfg!(debug_assertions) {
        return;
    }
    const PT_DENY_ATTACH: libc::c_int = 31;
    unsafe {
        #[cfg(target_os = "macos")]
        {
            libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut::<libc::c_char>(), 0);
        }
        #[cfg(target_os = "ios")]
        {
            // `ptrace` is not in the public iOS headers; resolve it, else go through `syscall`.
            type Ptrace = unsafe extern "C" fn(libc::c_int, libc::pid_t, *mut libc::c_char, libc::c_int) -> libc::c_int;
            let sym = libc::dlsym(libc::RTLD_DEFAULT, c"ptrace".as_ptr());
            if !sym.is_null() {
                let f: Ptrace = std::mem::transmute(sym);
                f(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
            } else {
                libc::syscall(26 /* ptrace */, PT_DENY_ATTACH, 0, 0, 0);
            }
        }
    }
}

impl PlatformProbe for AppleProbe {
    fn os(&self) -> Os {
        if self.macos {
            Os::Macos
        } else {
            Os::Ios
        }
    }

    fn collect(&self, _cfg: &RaspConfig) -> HostFacts {
        let pid = std::process::id();
        let flags = csops_flags(pid);
        let exec = std::env::current_exe().ok().map(|p| p.to_string_lossy().to_string());
        let prefix = exec.as_deref().map(bundle_prefix).unwrap_or_default();
        let mut environment_facts = Vec::new();
        if let Some(identity) = csops_string(pid, CS_OPS_IDENTITY) {
            environment_facts.push(("identity".into(), identity));
        }
        if let Some(category) = flags.and_then(|_| csops_string(pid, CS_OPS_VALIDATION_CATEGORY)) {
            environment_facts.push(("validationCategory".into(), category));
        }
        let mut debug_signals = Vec::new();
        let ppid = unsafe { libc::getppid() };
        #[allow(unused_mut)]
        let mut parent_name = None;
        #[cfg(target_os = "macos")]
        {
            if let Some(sip) = sip_config() {
                environment_facts.push(("sip_config".into(), format!("{sip:#x}")));
            }
            if let Some(rosetta) = sysctl_string("sysctl.proc_translated") {
                if rosetta == "1" {
                    environment_facts.push(("rosetta".into(), "1".into()));
                }
            }
            if let Some(p) = self::parent_name() {
                let l = p.to_lowercase();
                if ["lldb", "debugserver", "gdb", "frida", "dtrace", "swift-debugserver"].iter().any(|k| l.contains(k)) {
                    debug_signals.push(("debugger_parent".into(), p.clone()));
                }
                parent_name = Some(p);
            }
        }
        // iOS apps are launched by launchd; anything else spawned us (frida, debugserver).
        #[cfg(target_os = "ios")]
        if ppid != 1 {
            debug_signals.push(("parent_not_launchd".into(), ppid.to_string()));
        }
        #[cfg(target_os = "ios")]
        if std::path::Path::new("/Developer").exists() {
            environment_facts.push(("developer_disk_image".into(), "mounted".into()));
        }

        HostFacts {
            os: Some(self.os()),
            executable_path: exec,
            uid: Some(unix_common::uid()),
            elevated: Some(unix_common::euid() == 0),
            debugger_attached: Some(is_traced().unwrap_or(false) || flags.is_some_and(|f| f & CS_DEBUGGED != 0)),
            simulator: (!self.macos).then(|| {
                std::env::var("SIMULATOR_DEVICE_NAME").is_ok() || std::env::var("SIMULATOR_MODEL_IDENTIFIER").is_ok()
            }),
            virtualization: if self.macos { macos_virtualization() } else { None },
            images: dyld_images(),
            thread_names: thread_names(),
            injection_env: unix_common::injection_env(),
            vpn_interfaces: tunnel_interfaces(),
            signer: csops_string(pid, CS_OPS_TEAMID),
            code_signature_flags: flags,
            exception_port_masks: exception_masks(),
            suspicious_load_commands: suspicious_load_commands(&prefix),
            #[cfg(target_os = "ios")]
            fork_succeeds: fork_succeeds(),
            #[cfg(target_os = "macos")]
            fork_succeeds: None,
            parent_name,
            environment_facts,
            debug_signals,
            ..Default::default()
        }
    }
}

/// `getifaddrs`: interface names that look like tunnels. Stock iOS always has `utun0-2`, so
/// the checks only trust `ppp*` / `ipsec*` / `tun*` here; the Swift adapter adds proxy scope.
fn tunnel_interfaces() -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let mut ifaddr: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifaddr) != 0 {
            return out;
        }
        for ifa in crate::platform::apple::ifaddrs_iter(ifaddr) {
            let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().to_string();
            let l = name.to_lowercase();
            if ["ppp", "ipsec", "tun", "tap"].iter().any(|p| l.starts_with(p)) && !out.contains(&name) {
                out.push(name);
            }
        }
        libc::freeifaddrs(ifaddr);
    }
    out
}

/// Safe iterator over a `getifaddrs` list.
unsafe fn ifaddrs_iter(mut cur: *mut libc::ifaddrs) -> impl Iterator<Item = &'static libc::ifaddrs> {
    std::iter::from_fn(move || {
        if cur.is_null() {
            None
        } else {
            let item = &*cur;
            cur = item.ifa_next;
            Some(item)
        }
    })
}
