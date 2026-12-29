//! VPN / tunnel detection at the interface level. Android's `TRANSPORT_VPN` and
//! iOS `NEVPNStatus` are checked by the platform adapters.

use super::CheckContext;
use crate::event::ThreatEvent;
use crate::threat::{Severity, Threat};

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::SystemVpn) { return vec![]; }
    let f = &ctx.facts;
    if f.vpn_interfaces.is_empty() { return vec![]; }
    let mut ev = ThreatEvent::new(Threat::SystemVpn, Severity::Info, "tunnel_interface");
    for i in &f.vpn_interfaces { ev = ev.with(i.clone(), "present"); }
    vec![ev]
}
