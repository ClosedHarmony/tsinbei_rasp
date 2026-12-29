//! Debugger detection (process level). The platform layer supplies kernel-true signals
//! (`TracerPid`, `csops` flags, `P_TRACED`, NT debug port, DR registers ...); this module
//! only interprets and reports them.

use super::CheckContext;
use crate::event::ThreatEvent;
use crate::platform::cs::{CS_ADHOC, CS_DEBUGGED, CS_GET_TASK_ALLOW, CS_REQUIRE_LV, CS_RUNTIME, CS_VALID};
use crate::threat::{Severity, Threat};

pub fn check(ctx: &CheckContext) -> Vec<ThreatEvent> {
    if !ctx.enabled(Threat::Debug) {
        return vec![];
    }
    let f = &ctx.facts;
    let mut out = Vec::new();

    if let Some(tracer) = f.tracer_pid.filter(|t| *t != 0) {
        out.push(ThreatEvent::new(Threat::Debug, Severity::Critical, "tracer_pid").with("tracerPid", tracer.to_string()));
        if let Some(parent) = &f.parent_name {
            // On Linux the parent is not the tracer; keep the name for attribution only when it looks like one.
            let l = parent.to_lowercase();
            if ["gdb", "lldb", "strace", "ltrace", "r2", "radare2", "rizin", "frida", "proot", "qemu"].iter().any(|k| l.contains(k)) {
                out.push(ThreatEvent::new(Threat::Debug, Severity::Warning, "debugger_parent").with("parent", parent.clone()));
            }
        }
    }

    // Apple: the kernel's code-signing view of this process.
    if let Some(flags) = f.code_signature_flags {
        if flags & CS_DEBUGGED != 0 {
            out.push(ThreatEvent::new(Threat::Debug, Severity::Critical, "cs_debugged").with("flags", format!("{flags:#x}")));
        }
        if flags & CS_VALID == 0 {
            out.push(ThreatEvent::new(Threat::AppIntegrity, Severity::Critical, "code_signature_invalid"));
        }
        if flags & CS_ADHOC != 0 {
            out.push(ThreatEvent::new(Threat::SignatureInvalid, Severity::Warning, "adhoc_signature"));
        }
        if flags & CS_GET_TASK_ALLOW != 0 {
            out.push(ThreatEvent::new(Threat::Debug, Severity::Warning, "get_task_allow").with("note", "debug or re-signed build"));
        }
        if flags & CS_RUNTIME != 0 && flags & CS_REQUIRE_LV == 0 {
            out.push(ThreatEvent::new(Threat::Injection, Severity::Warning, "library_validation_disabled"));
        }
        // P_TRACED without CS_DEBUGGED means a tracer is attached right now.
        if f.debugger_attached == Some(true) && flags & CS_DEBUGGED == 0 {
            out.push(ThreatEvent::new(Threat::Debug, Severity::Critical, "ptraced"));
        }
    } else if f.debugger_attached == Some(true) && f.tracer_pid.unwrap_or(0) == 0 {
        out.push(ThreatEvent::new(Threat::Debug, Severity::Critical, "debugger_attached"));
    }

    for (signal, value) in &f.debug_signals {
        let severity = match signal.as_str() {
            "debug_registers" | "debug_object_handle" | "peb_being_debugged" | "loader_breakpoint" => Severity::Critical,
            "aslr_disabled" | "nt_global_flag" | "debugger_parent" | "parent_not_launchd" => Severity::Warning,
            _ => Severity::Info,
        };
        out.push(ThreatEvent::new(Threat::Debug, severity, signal.clone()).with("value", value.clone()));
    }

    // Mach exception ports: registered by debugserver and by crash-reporting SDKs alike.
    if !f.exception_port_masks.is_empty() {
        let mut ev = ThreatEvent::new(Threat::Debug, Severity::Info, "exception_ports_registered");
        for m in &f.exception_port_masks {
            ev = ev.with(format!("mask_{m:#x}"), "registered");
        }
        out.push(ev);
    }
    out
}
