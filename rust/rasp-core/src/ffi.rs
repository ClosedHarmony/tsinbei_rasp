//! C ABI consumed by Dart through `dart:ffi` (iOS / desktop) and by the Kotlin adapter through JNI
//! (Android). All strings are UTF-8 JSON; the caller frees them with `rasp_string_free`.
#![allow(clippy::not_unsafe_ptr_arg_deref)] // these are FFI entry points by design

use crate::event::{RaspConfig, ThreatEvent};
use crate::platform;
use crate::threat::Threat;
use once_cell::sync::Lazy;
use std::ffi::{c_char, CStr, CString};
use std::sync::Mutex;

static CONFIG: Lazy<Mutex<Option<RaspConfig>>> = Lazy::new(|| Mutex::new(None));

#[no_mangle]
pub extern "C" fn rasp_version() -> *const c_char {
    static V: Lazy<CString> = Lazy::new(|| CString::new(env!("CARGO_PKG_VERSION")).unwrap());
    V.as_ptr()
}

/// Initialise with a JSON `RaspConfig`. Returns 0 on success, 1 on a parse error, 2 on a null pointer.
#[no_mangle]
pub extern "C" fn rasp_init(config_json: *const c_char) -> i32 {
    let Ok(mut config) = CONFIG.lock() else { return 3 };
    *config = None;
    if config_json.is_null() { return 2; }
    let s: String = unsafe { CStr::from_ptr(config_json) }.to_string_lossy().into_owned();
    match serde_json::from_str::<RaspConfig>(&s) {
        Ok(c) => {
            platform::harden(&c);
            *config = Some(c);
            0
        }
        Err(_) => 1,
    }
}

/// Run every check and return a JSON `ScanReport`. Never panics across the boundary.
#[no_mangle]
pub extern "C" fn rasp_scan() -> *mut c_char {
    std::panic::catch_unwind(|| {
        let cfg = CONFIG.lock().ok()?.clone()?;
        let report = crate::scan(&*platform::platform(), &cfg);
        serde_json::to_string(&report).ok().map(to_c_string)
    }).ok().flatten().unwrap_or(std::ptr::null_mut())
}

/// Merge events produced by the platform adapter (Kotlin/Swift) into the same schema so the
/// Dart layer deals with one stream. `events_json` is a JSON array of `ThreatEvent`.
#[no_mangle]
pub extern "C" fn rasp_normalize_events(events_json: *const c_char) -> *mut c_char {
    if events_json.is_null() { return std::ptr::null_mut(); }
    let s: String = unsafe { CStr::from_ptr(events_json) }.to_string_lossy().into_owned();
    match serde_json::from_str::<Vec<ThreatEvent>>(&s) {
        Ok(v) => to_c_string(serde_json::to_string(&v).unwrap()),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Aptabase-ready properties for an event (JSON object, flat strings only).
#[no_mangle]
pub extern "C" fn rasp_event_properties(event_json: *const c_char) -> *mut c_char {
    if event_json.is_null() { return std::ptr::null_mut(); }
    let s: String = unsafe { CStr::from_ptr(event_json) }.to_string_lossy().into_owned();
    match serde_json::from_str::<ThreatEvent>(&s) {
        Ok(e) => to_c_string(serde_json::to_string(&e.analytics_properties()).unwrap()),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Persist the time-drift anchor (wall_ms, monotonic_ms) across launches.
#[no_mangle]
pub extern "C" fn rasp_time_anchor_set(wall_ms: u64, mono_ms: u64) { crate::checks::time::set_anchor(wall_ms, mono_ms) }

/// Returns the anchor as "wall,mono" or null when none exists yet.
#[no_mangle]
pub extern "C" fn rasp_time_anchor_get() -> *mut AnchorPair {
    let a = crate::checks::time::anchor();
    Box::into_raw(Box::new(match a { Some((w, m)) => AnchorPair { a: w as i64, b: m as i64 }, None => AnchorPair { a: -1, b: -1 } }))
}

/// (wall_ms, monotonic_ms) or (-1, -1) when no anchor exists.
#[repr(C)]
pub struct AnchorPair { pub a: i64, pub b: i64 }

#[no_mangle]
pub extern "C" fn rasp_time_anchor_free(p: *mut AnchorPair) { if !p.is_null() { unsafe { drop(Box::from_raw(p)) } } }

#[no_mangle]
pub extern "C" fn rasp_string_free(s: *mut c_char) { if !s.is_null() { unsafe { drop(CString::from_raw(s)) } } }

#[no_mangle]
pub extern "C" fn rasp_threat_name(t: i32) -> *const c_char {
    // Ordinal-stable names for the Dart side (see threat.rs ordering).
    static NAMES: &[&str] = &["privilegedAccess","debug","hooks","passcode","passcodeChange","simulator","appIntegrity","obfuscationIssues",
        "deviceBinding","unofficialStore","secureHardwareNotAvailable","systemVPN","devMode","adbEnabled","screenshot","screenRecording",
        "multiInstance","unsecureWiFi","timeSpoofing","locationSpoofing","automation","bootloader","injection","functionHook","elevation",
        "virtualization","signatureInvalid","inspector"];
    static CACHE: Lazy<Vec<CString>> = Lazy::new(|| NAMES.iter().map(|n| CString::new(*n).unwrap()).collect());
    let i = t.max(0) as usize;
    if i < CACHE.len() { CACHE[i].as_ptr() } else { std::ptr::null() }
}

fn to_c_string(s: String) -> *mut c_char { CString::new(s).map(|c| c.into_raw()).unwrap_or(std::ptr::null_mut()) }

/// Convenience for Kotlin: is the given threat enabled in the current config?
#[allow(dead_code)]
pub fn enabled(t: Threat) -> bool { CONFIG.lock().is_ok_and(|cfg| cfg.as_ref().is_some_and(|c| c.enabled(t))) }
