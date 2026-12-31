use rasp_core::ffi::{rasp_init, rasp_scan, rasp_string_free};
use std::ffi::CStr;

#[test]
fn invalid_initialization_cannot_reuse_a_previous_scan_configuration() {
    assert!(rasp_scan().is_null());
    assert_eq!(rasp_init(c"{}".as_ptr()), 0);
    let report = rasp_scan();
    assert!(!report.is_null());
    let data: serde_json::Value = unsafe {
        serde_json::from_slice(CStr::from_ptr(report).to_bytes()).unwrap()
    };
    rasp_string_free(report);
    assert!(data["events"].is_array());
    assert!(data["duration_ms"].is_u64());
    assert_ne!(rasp_init(c"{".as_ptr()), 0);
    assert!(rasp_scan().is_null());
}
