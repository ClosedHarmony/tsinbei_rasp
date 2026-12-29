//! JNI entry points for the Kotlin adapter (`com.tsinbei.rasp.core.NativeCore`).
//!
//! Only compiled for Android. The Kotlin side degrades gracefully when the
//! library is missing for an ABI (Kotlin-only checks keep running), so every
//! entry point tolerates a null/invalid argument and never unwinds.
#![allow(clippy::not_unsafe_ptr_arg_deref)] // these are FFI entry points by design

use crate::ffi;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use std::ffi::{CStr, CString};

/// Move a Rust-allocated C string into a fresh Java string and free the original.
fn take_string(env: &mut JNIEnv, p: *mut std::os::raw::c_char) -> jstring {
    if p.is_null() {
        return std::ptr::null_mut();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    ffi::rasp_string_free(p);
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn read_string(env: &mut JNIEnv, s: &JString) -> Option<String> {
    env.get_string(s).ok().map(|j| j.to_string_lossy().into_owned())
}

/// `rasp_init` → 0 ok, 1 parse error, 2 null argument.
#[no_mangle]
pub extern "C" fn Java_com_tsinbei_rasp_core_NativeCore_raspInit<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config: JString<'local>,
) -> jint {
    let Some(json) = read_string(&mut env, &config) else { return 2 };
    let Ok(c) = CString::new(json) else { return 1 };
    ffi::rasp_init(c.as_ptr())
}

/// `rasp_scan` → JSON `ScanReport`, or null when no config was initialised.
#[no_mangle]
pub extern "C" fn Java_com_tsinbei_rasp_core_NativeCore_raspScan<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    take_string(&mut env, ffi::rasp_scan())
}

/// Version string of the core.
#[no_mangle]
pub extern "C" fn Java_com_tsinbei_rasp_core_NativeCore_raspVersion<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    // `rasp_version` returns a static pointer: copy it, do not free.
    let p = ffi::rasp_version();
    if p.is_null() {
        return std::ptr::null_mut();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// `__system_property_get` from inside the process: the Kotlin adapter compares the framework's
/// `Build.*` view against this native view (identity-spoofing modules often hook only one of them).
#[no_mangle]
pub extern "C" fn Java_com_tsinbei_rasp_core_NativeCore_raspGetProp<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    name: JString<'local>,
) -> jstring {
    let Some(prop) = read_string(&mut env, &name) else { return std::ptr::null_mut() };
    match crate::platform::android::getprop(&prop) {
        Some(value) => env.new_string(value).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        None => std::ptr::null_mut(),
    }
}

/// Persist the time-drift anchor across launches (the host stores the pair).
#[no_mangle]
pub extern "C" fn Java_com_tsinbei_rasp_core_NativeCore_raspTimeAnchorSet<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    wall_ms: jlong,
    mono_ms: jlong,
) {
    if wall_ms >= 0 && mono_ms >= 0 {
        ffi::rasp_time_anchor_set(wall_ms as u64, mono_ms as u64);
    }
}

/// Wall-clock part of the anchor, or -1 when none exists.
#[no_mangle]
pub extern "C" fn Java_com_tsinbei_rasp_core_NativeCore_raspTimeAnchorWall<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jlong {
    crate::checks::time::anchor().map(|a| a.0).unwrap_or(0) as jlong
}

/// Monotonic part of the anchor, or -1 when none exists.
#[no_mangle]
pub extern "C" fn Java_com_tsinbei_rasp_core_NativeCore_raspTimeAnchorMono<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jlong {
    crate::checks::time::anchor().map(|a| a.1).unwrap_or(0) as jlong
}
