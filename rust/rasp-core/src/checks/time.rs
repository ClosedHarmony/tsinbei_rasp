//! Time spoofing: wall clock vs. monotonic clock drift since the first launch, and
//! an optional NTP cross-check. Mirrors freeRASP `TimeSpoofingDetector`
//! (`lastStoredDate`, `lastSystemUptime`, `driftThreshold`, `ntpThreshold`).

use super::CheckContext;
use crate::event::{unix_ms_now, ThreatEvent};
use crate::threat::{Severity, Threat};
use once_cell::sync::Lazy;
use std::sync::Mutex;

/// Persisted anchor: (wall_ms at anchor, monotonic_ms at anchor). The host persists this
/// through the FFI (`rasp_time_anchor_*`) so the drift survives restarts.
pub static ANCHOR: Lazy<Mutex<Option<(u64, u64)>>> = Lazy::new(|| Mutex::new(None));

pub fn monotonic_ms() -> u64 {
    use std::time::Instant;
    static START: Lazy<Instant> = Lazy::new(Instant::now);
    START.elapsed().as_millis() as u64
}

pub fn set_anchor(wall_ms: u64, mono_ms: u64) { *ANCHOR.lock().unwrap() = Some((wall_ms, mono_ms)); }
pub fn anchor() -> Option<(u64, u64)> { *ANCHOR.lock().unwrap() }

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::TimeSpoofing) { return vec![]; }
    let mut out = Vec::new();
    let wall = unix_ms_now();
    let mono = monotonic_ms();
    if let Some((w0, m0)) = anchor() {
        // Elapsed according to each clock. The monotonic clock pauses while the device sleeps on some
        // platforms, so only a *large* wall-clock lead (clock moved forward) or any backward jump counts.
        let dw = wall as i128 - w0 as i128;
        let dm = mono as i128 - m0 as i128;
        let th = ctx.cfg.time_drift_threshold_ms.max(120_000) as i128;
        if dw < 0 || (dw - dm).abs() > th {
            out.push(ThreatEvent::new(Threat::TimeSpoofing, Severity::Warning, "clock_drift")
                .with("wallDeltaMs", dw.to_string()).with("monoDeltaMs", dm.to_string()));
        }
    }
    if !ctx.cfg.ntp_hosts.is_empty() {
        // Try the configured hosts in order; the first one that answers decides.
        if let Some((host, offset)) = ctx
            .cfg
            .ntp_hosts
            .iter()
            .find_map(|host| ntp_offset_ms(host).map(|offset| (host.clone(), offset)))
        {
            let th = ctx.cfg.time_drift_threshold_ms.max(120_000) as i64;
            if offset.abs() > th {
                out.push(ThreatEvent::new(Threat::TimeSpoofing, Severity::Warning, "ntp_drift").with("host", host).with("offsetMs", offset.to_string()));
            }
        }
    }
    if out.is_empty() { set_anchor(wall, mono); }
    out
}

/// Minimal SNTP v4 client over UDP (port 123). Returns (server - local) offset in ms.
pub fn ntp_offset_ms(host: &str) -> Option<i64> {
    use std::net::UdpSocket;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(800))).ok()?;
    sock.connect((host, 123)).ok()?;
    let mut pkt = [0u8; 48];
    pkt[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
    let t1 = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs_f64() * 1000.0;
    sock.send(&pkt).ok()?;
    let mut buf = [0u8; 48];
    if sock.recv(&mut buf).is_err() { return None; }
    let t4 = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs_f64() * 1000.0;
    let recv = u64::from_be_bytes(buf[32..40].try_into().ok()?);
    let send = u64::from_be_bytes(buf[40..48].try_into().ok()?);
    let secs = |v: u64| -> f64 { let s = (v >> 32) as f64; let f = (v & 0xffff_ffff) as f64 / 4294967296.0; (s - 2208988800.0) * 1000.0 + f * 1000.0 };
    let t2 = secs(recv);
    let t3 = secs(send);
    Some((((t2 - t1) + (t3 - t4)) / 2.0) as i64)
}
