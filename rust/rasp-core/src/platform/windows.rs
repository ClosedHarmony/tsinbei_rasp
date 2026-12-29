//! Windows probe: NT debugger queries and PEB flags, hardware debug registers, module
//! enumeration cross-checked against the address space (manual mapping), token elevation and
//! integrity level, VM hints, running analysis tools, Authenticode signer, and opt-in
//! process mitigation policies.

use super::*;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::Diagnostics::Debug::{CheckRemoteDebuggerPresent, IsDebuggerPresent};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW, MODULEENTRY32W, PROCESSENTRY32W,
    TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub struct WindowsProbe;

const PROCESS_BASIC_INFORMATION: u32 = 0;
const PROCESS_DEBUG_PORT: u32 = 0x07;
const PROCESS_DEBUG_OBJECT_HANDLE: u32 = 0x1e;
const PROCESS_DEBUG_FLAGS: u32 = 0x1f;

unsafe fn nt_query(cls: u32, buf: *mut libc::c_void, len: u32) -> bool {
    windows_sys::Wdk::System::Threading::NtQueryInformationProcess(
        GetCurrentProcess(),
        cls as i32,
        buf,
        len,
        std::ptr::null_mut(),
    ) == 0
}

/// `(BeingDebugged, NtGlobalFlag)` read straight from the PEB (x64 and arm64 share the offsets).
fn peb_flags() -> Option<(u8, u32)> {
    use windows_sys::Win32::System::Threading::PROCESS_BASIC_INFORMATION;
    unsafe {
        let mut pbi: PROCESS_BASIC_INFORMATION = std::mem::zeroed();
        if !nt_query(PROCESS_BASIC_INFORMATION, &mut pbi as *mut _ as *mut libc::c_void, std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32) {
            return None;
        }
        let peb = pbi.PebBaseAddress as *const u8;
        if peb.is_null() {
            return None;
        }
        let being_debugged = *peb.add(0x02);
        let nt_global_flag = (peb.add(0xBC) as *const u32).read_unaligned();
        Some((being_debugged, nt_global_flag))
    }
}

/// `(debug port present, NoDebugInherit clear, debug object handle present)`.
fn nt_debug_signals() -> (Option<bool>, Option<bool>, Option<bool>) {
    unsafe {
        let mut port: usize = 0;
        let a = nt_query(PROCESS_DEBUG_PORT, &mut port as *mut _ as *mut libc::c_void, 4).then_some(port != 0);
        let mut flags: u32 = 0;
        let b = nt_query(PROCESS_DEBUG_FLAGS, &mut flags as *mut _ as *mut libc::c_void, 4).then_some(flags == 0);
        let mut obj: usize = 0;
        let c = nt_query(PROCESS_DEBUG_OBJECT_HANDLE, &mut obj as *mut _ as *mut libc::c_void, 4).then_some(obj != 0);
        if c == Some(true) && obj != 0 {
            CloseHandle(obj as HANDLE);
        }
        (a, b, c)
    }
}

/// Hardware breakpoints in DR0-DR3 / DR7 of the other threads (the current thread cannot be
/// queried while running). x64 only: the arm64 CONTEXT has no debug registers.
#[cfg(target_arch = "x86_64")]
fn hardware_breakpoints() -> Option<bool> {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{Thread32First, Thread32Next, THREADENTRY32, TH32CS_SNAPTHREAD};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread, SuspendThread, THREAD_GET_CONTEXT,
        THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME,
    };
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let me = GetCurrentProcessId();
        let mut hit = false;
        let mut more = Thread32First(snap, &mut te);
        while more != 0 {
            if te.th32OwnerProcessID == me && te.th32ThreadID != GetCurrentThreadId() {
                let h = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, 0, te.th32ThreadID);
                if !h.is_null() {
                    let prev = SuspendThread(h);
                    if prev != u32::MAX {
                        let mut ctx: CONTEXT = std::mem::zeroed();
                        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
                        if GetThreadContext(h, &mut ctx) != 0 {
                            hit |= ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0 || (ctx.Dr7 & 0xFF) != 0;
                        }
                        ResumeThread(h);
                    }
                    CloseHandle(h);
                }
            }
            more = Thread32Next(snap, &mut te);
        }
        CloseHandle(snap);
        Some(hit)
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn hardware_breakpoints() -> Option<bool> {
    None
}

/// Module list through the loader. Manual-mapped DLLs are invisible here; `unknown_exec_regions`
/// finds them by walking the address space instead.
pub(crate) fn loaded_modules() -> Vec<(ImageInfo, usize)> {
    let mut out = Vec::new();
    unsafe {
        // ToolHelp can fail with ERROR_BAD_LENGTH while modules are loading; retry briefly.
        let mut attempts = 0;
        let snap = loop {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0);
            if snap != INVALID_HANDLE_VALUE || attempts >= 5 {
                break snap;
            }
            attempts += 1;
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut me: MODULEENTRY32W = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut more = Module32FirstW(snap, &mut me);
        while more != 0 {
            let path = String::from_utf16_lossy(&me.szExePath).trim_end_matches('\0').to_string();
            let name = String::from_utf16_lossy(&me.szModule).trim_end_matches('\0').to_string();
            out.push((ImageInfo { name, path }, me.modBaseAddr as usize));
            me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
            more = Module32NextW(snap, &mut me);
        }
        CloseHandle(snap);
    }
    out
}

/// Public for the `modules` debug example.
pub fn loaded_modules_for_debug() -> Vec<(ImageInfo, usize)> {
    loaded_modules()
}

/// Public for the `modules` debug example.
pub fn unknown_exec_regions_for_debug(modules: &[(ImageInfo, usize)]) -> Vec<String> {
    unknown_exec_regions(modules)
}

/// Executable memory that no loaded module accounts for. Images that resolve to a file under
/// the Windows directory are loader-managed system DLLs even when the snapshot missed them;
/// only unattributed images and PE headers in private memory are reported.
fn unknown_exec_regions(modules: &[(ImageInfo, usize)]) -> Vec<String> {
    use windows_sys::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };
    use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
    let bases: Vec<usize> = modules.iter().map(|(_, b)| *b).collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    unsafe {
        let process = GetCurrentProcess();
        let mut addr = 0usize;
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            if VirtualQuery(addr as *const libc::c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 {
                break;
            }
            let base = addr;
            let size = mbi.RegionSize;
            let executable = mbi.State == MEM_COMMIT
                && [PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY].contains(&(mbi.Protect & 0xFF));
            if executable {
                let mut name = [0u16; 512];
                let len = GetMappedFileNameW(process, mbi.AllocationBase, name.as_mut_ptr(), name.len() as u32) as usize;
                let file = String::from_utf16_lossy(&name[..len]).to_lowercase();
                let system_image = file.contains("\\windows\\") && (file.starts_with("\\device\\") || file.contains("\\system32\\") || file.contains("\\syswow64\\") || file.contains("\\winsxs\\") || file.contains("\\driverstore\\"));
                match mbi.Type {
                    MEM_IMAGE => {
                        if !bases.contains(&(mbi.AllocationBase as usize)) && !system_image {
                            out.push(format!("manual-mapped-image|{base:#x}|{size}|{}", file.replace('\\', "/")));
                        }
                    }
                    MEM_PRIVATE | MEM_MAPPED => {
                        let alloc = mbi.AllocationBase as *const u8;
                        let pe = !alloc.is_null() && *(alloc as *const u16) == 0x5A4D; // "MZ"
                        out.push(format!("{}|{base:#x}|{size}", if pe { "private-pe-image" } else { "private-exec" }));
                    }
                    _ => {}
                }
            }
            match base.checked_add(size) {
                Some(next) if next > addr => addr = next,
                _ => break,
            }
        }
    }
    // Adjacent regions of the same allocation are reported once per allocation base.
    out.into_iter()
        .filter(|r| {
            let key = r.split('|').take(3).collect::<Vec<_>>().join("|");
            seen.insert(key)
        })
        .collect()
}

fn token_elevation() -> (bool, Option<String>) {
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenElevation, TokenIntegrityLevel, TOKEN_ELEVATION,
        TOKEN_MANDATORY_LABEL,
    };
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return (false, None);
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret = 0u32;
        let elevated = GetTokenInformation(tok, TokenElevation, &mut elev as *mut _ as *mut libc::c_void, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut ret) != 0
            && elev.TokenIsElevated != 0;
        let mut level = None;
        let mut label: TOKEN_MANDATORY_LABEL = std::mem::zeroed();
        if GetTokenInformation(tok, TokenIntegrityLevel, &mut label as *mut _ as *mut libc::c_void, std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32, &mut ret) != 0 {
            let sid = label.Label.Sid;
            if !sid.is_null() {
                let count = *GetSidSubAuthorityCount(sid);
                if count > 0 {
                    let rid = *GetSidSubAuthority(sid, (count - 1) as u32);
                    level = Some(match rid {
                        0..=0x0FFF => "low",
                        0x1000..=0x1FFF => "medium",
                        0x2000..=0x2FFF => "high",
                        _ => "system",
                    }.to_string());
                }
            }
        }
        CloseHandle(tok);
        (elevated, level)
    }
}

fn reg_value(subkey: &str, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_SZ};
    let subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let rc = unsafe { RegGetValueW(windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE, subkey.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr() as *mut libc::c_void, &mut len) };
    if rc != 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1).min(buf.len())]);
    if s.is_empty() { None } else { Some(s) }
}

fn reg_dword(subkey: &str, value: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD};
    let subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let mut data: u32 = 0;
    let mut len = 4u32;
    let rc = unsafe { RegGetValueW(windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE, subkey.as_ptr(), value.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), &mut data as *mut u32 as *mut libc::c_void, &mut len) };
    (rc == 0).then_some(data)
}

/// VM hints. A hypervisor bit alone is not a VM on Windows 11 (VBS/HVCI is on by default),
/// so only named vendors from firmware / registry count here; the hypervisor itself is an
/// environment fact.
#[cfg(target_arch = "x86_64")]
fn hypervisor_vendor() -> Option<String> {
    let leaf = core::arch::x86_64::__cpuid_count(0x4000_0000, 0);
    let bytes = [leaf.ebx.to_le_bytes(), leaf.ecx.to_le_bytes(), leaf.edx.to_le_bytes()].concat();
    let s = String::from_utf8_lossy(&bytes).trim_end_matches('\0').trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(not(target_arch = "x86_64"))]
fn hypervisor_vendor() -> Option<String> {
    None
}

fn virtualization() -> Option<String> {
    let key = r"HARDWARE\DESCRIPTION\System\BIOS";
    let vendor = reg_value(key, "SystemManufacturer").or_else(|| reg_value(key, "SystemBiosVersion"))?;
    let v = vendor.to_lowercase();
    if ["vmware", "virtualbox", "qemu", "xen", "innotek", "parallels", "bhyve", "kvm", "google compute engine", "amazon ec2"]
        .iter()
        .any(|k| v.contains(*k))
    {
        Some(vendor.chars().take(48).collect())
    } else {
        None
    }
}

fn environment_facts() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(vendor) = hypervisor_vendor() {
        out.push(("hypervisor".into(), vendor));
    }
    if let Ok(v) = std::env::var("__COMPAT_LAYER") {
        out.push(("compat_layer".into(), v));
    }
    let windows_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    // Secure Boot disables AppInit DLLs; only an enabled, non-empty list is worth reporting.
    if reg_dword(windows_key, "LoadAppInit_DLLs") == Some(1) && reg_value(windows_key, "AppInit_DLLs").is_some() {
        out.push(("appinit_dlls".into(), "enabled".into()));
    }
    let exe = std::env::current_exe().ok();
    let exe_name = exe.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_string());
    if let Some(debugger) = exe_name.as_ref().and_then(|exe| reg_value(&format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exe}"), "Debugger")) {
        out.push(("ifeo_debugger".into(), debugger));
    }
    if let Some(level) = token_elevation().1 {
        out.push(("integrity_level".into(), level));
    }
    out
}

/// Debugger / hooking / analysis tools that are currently running (scored by the checks).
fn analysis_processes() -> Vec<String> {
    const TOOLS: &[&str] = &[
        "frida", "x64dbg", "x32dbg", "ollydbg", "idaq", "ida64", "idat", "cheatengine", "processhacker", "systeminformer",
        "wireshark", "fiddler", "httpdebugger", "scyllahide", "dnspy", "ghidra", "windbg", "ollydbg", "de4dot",
    ];
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut pe);
        while more != 0 {
            let name = String::from_utf16_lossy(&pe.szExeFile).trim_end_matches('\0').to_lowercase();
            if TOOLS.iter().any(|t| name.starts_with(t)) && !out.contains(&name) {
                out.push(name);
            }
            more = Process32NextW(snap, &mut pe);
        }
        CloseHandle(snap);
    }
    out
}

// ---- Authenticode (WinVerifyTrust) ----

/// Subject and SHA-1 thumbprint of the signer of a signed PE file.
pub(crate) struct Authenticode {
    pub subject: String,
    pub thumbprint: String,
}

pub(crate) fn authenticode(path: &str) -> Option<Authenticode> {
    use windows_sys::Win32::Security::Cryptography::{
        CertGetCertificateContextProperty, CertGetNameStringW, CERT_HASH_PROP_ID, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut file = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: wide.as_ptr(), hFile: 0 as HANDLE, pgKnownSubject: std::ptr::null_mut() };
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = 0x1000; // WTD_CACHE_ONLY_URL_RETRIEVAL: offline, no revocation network calls
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let hr = WinVerifyTrust(0 as _, &mut action, &mut data as *mut _ as *mut libc::c_void);
        let mut result = None;
        if hr == 0 {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let signer = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
                if !signer.is_null() {
                    let cert = WTHelperGetProvCertFromChain(signer, 0);
                    if !cert.is_null() && !(*cert).pCert.is_null() {
                        let ctx = (*cert).pCert;
                        let mut subject = [0u16; 256];
                        let n = CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), subject.as_mut_ptr(), subject.len() as u32);
                        let subject = String::from_utf16_lossy(&subject[..(n as usize).saturating_sub(1)]);
                        let mut hash = [0u8; 64];
                        let mut len = hash.len() as u32;
                        if CertGetCertificateContextProperty(ctx, CERT_HASH_PROP_ID, hash.as_mut_ptr() as *mut libc::c_void, &mut len) != 0 && len > 0 {
                            result = Some(Authenticode {
                                subject: subject.trim().to_string(),
                                thumbprint: hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect(),
                            });
                        }
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(0 as _, &mut action, &mut data as *mut _ as *mut libc::c_void);
        result
    }
}

// ---- active hardening ----

/// `ProcessExtensionPointDisablePolicy` (no AppInit DLLs / WinEvent hooks) and
/// `ProcessImageLoadPolicy` (no remote or low-integrity images, System32 preferred). Both are
/// safe for Flutter; ACG and MicrosoftSignedOnly are not (JIT, IME DLLs) and are left off.
pub fn harden() {
    use windows_sys::Win32::System::Threading::{SetProcessMitigationPolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy};
    // The policies are single `u32` bitfields: DisableExtensionPoints = bit 0;
    // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images = bits 0-2.
    const EXTENSION_POINT_DISABLE: u32 = 0x1;
    const IMAGE_LOAD: u32 = 0x7;
    unsafe {
        SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &EXTENSION_POINT_DISABLE as *const u32 as *const libc::c_void, 4);
        SetProcessMitigationPolicy(ProcessImageLoadPolicy, &IMAGE_LOAD as *const u32 as *const libc::c_void, 4);
    }
}

impl PlatformProbe for WindowsProbe {
    fn os(&self) -> Os {
        Os::Windows
    }

    fn collect(&self, _cfg: &RaspConfig) -> HostFacts {
        let (port, no_debug_inherit_clear, debug_object) = nt_debug_signals();
        let peb = peb_flags();
        let win32_debugger = unsafe {
            let mut remote = 0i32;
            CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote);
            IsDebuggerPresent() != 0 || remote != 0
        };
        let hw = hardware_breakpoints();
        let mut debug_signals = Vec::new();
        if let Some((being, global)) = peb {
            if being != 0 {
                debug_signals.push(("peb_being_debugged".into(), "1".into()));
            }
            if global & 0x70 != 0 {
                debug_signals.push(("nt_global_flag".into(), format!("{global:#x}")));
            }
        }
        if debug_object == Some(true) {
            debug_signals.push(("debug_object_handle".into(), "present".into()));
        }
        if hw == Some(true) {
            debug_signals.push(("debug_registers".into(), "set".into()));
        }
        let modules = loaded_modules();
        // Walk the address space before any later probe (WinVerifyTrust, ToolHelp) maps more DLLs.
        let unknown_regions = unknown_exec_regions(&modules);
        let (elevated, integrity_level) = token_elevation();
        let executable_path = std::env::current_exe().ok().map(|p| p.to_string_lossy().to_string());
        let signer = executable_path.as_deref().and_then(authenticode).map(|a| a.thumbprint);
        let mut environment_facts = environment_facts();
        if let Some(level) = &integrity_level {
            environment_facts.retain(|(k, _)| k != "integrity_level");
            environment_facts.push(("integrity_level".into(), level.clone()));
        }
        HostFacts {
            os: Some(Os::Windows),
            executable_path,
            uid: Some(std::process::id()),
            elevated: Some(elevated),
            debugger_attached: Some(win32_debugger || port.unwrap_or(false) || no_debug_inherit_clear.unwrap_or(false) || debug_object.unwrap_or(false) || hw.unwrap_or(false)),
            virtualization: virtualization(),
            images: modules.iter().map(|(i, _)| i.clone()).collect(),
            injection_env: super::unix_common::injection_env(),
            signer,
            integrity_level,
            analysis_processes: analysis_processes(),
            environment_facts,
            debug_signals,
            unknown_exec_regions: unknown_regions,
            ..Default::default()
        }
    }
}
