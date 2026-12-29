//! Threat taxonomy. Names match the freeRASP Flutter `Threat` enum where a
//! counterpart exists, so an app migrating from freeRASP keeps its mapping.
//! Desktop-only threats are appended with a `desktop.` style prefix-free name.

use serde::{Deserialize, Serialize};

/// Severity drives the app's reaction policy (freeRASP leaves this to the app;
/// we attach a recommended severity so Aptabase dashboards can prioritise).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational: environment fact, not an attack (e.g. developer mode).
    Info = 0,
    /// Advisory: could be benign (unlocked bootloader, beta ROM).
    Warning = 1,
    /// Threat: the device or app is compromised.
    Critical = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Threat {
    // --- freeRASP-compatible set ---
    /// Root (Android) or jailbreak (iOS).
    PrivilegedAccess,
    /// Debugger attached to the process.
    Debug,
    /// Hooking / injection framework present (Frida, Xposed, LSPosed, Substrate, fishhook ...).
    Hooks,
    /// Device passcode not set.
    Passcode,
    /// Device passcode changed since last launch.
    PasscodeChange,
    /// Emulator / simulator.
    Simulator,
    /// App binary, signature or resources tampered.
    AppIntegrity,
    /// Build hygiene: Dart AOT snapshot not obfuscated.
    ObfuscationIssues,
    /// App data cloned to another device.
    DeviceBinding,
    /// Installed from an unofficial store (Android).
    UnofficialStore,
    /// Hardware-backed key storage unavailable (Secure Enclave / StrongBox).
    SecureHardwareNotAvailable,
    /// System-wide VPN active.
    SystemVpn,
    /// Developer mode / developer options enabled.
    DevMode,
    /// ADB enabled (Android).
    AdbEnabled,
    /// Screenshot taken while app in foreground.
    Screenshot,
    /// Screen being recorded.
    ScreenRecording,
    /// App installed multiple times / parallel space.
    MultiInstance,
    /// Connected to an unencrypted Wi-Fi network.
    UnsecureWifi,
    /// Clock manipulated (local vs NTP drift).
    TimeSpoofing,
    /// Mock location provider active.
    LocationSpoofing,
    /// UI automation driver attached (Appium / Accessibility abuse).
    Automation,
    /// Bootloader unlocked or verified boot compromised.
    Bootloader,
    // --- desktop additions ---
    /// Unknown library injected into the process (manual mapping, LD_PRELOAD, DYLD_INSERT_LIBRARIES ...).
    Injection,
    /// IAT/GOT/inline hook detected on a critical function.
    FunctionHook,
    /// Running with elevated privileges (root / admin).
    Elevation,
    /// Running inside a VM / container / sandbox.
    Virtualization,
    /// Code signature / integrity of the executable or its libraries invalid.
    SignatureInvalid,
    /// DevTools / inspector attached (Flutter desktop `--observe`, web devtools).
    Inspector,
    /// A known tool from the built-in catalog is installed (root manager, hook framework,
    /// app hider, repack tool ...). Dedicated channel so hosts do not treat an installed
    /// tool like an active hook in this process.
    SuspiciousApp,
}

impl Threat {
    pub fn name(&self) -> &'static str {
        match self {
            Threat::PrivilegedAccess => "privilegedAccess",
            Threat::Debug => "debug",
            Threat::Hooks => "hooks",
            Threat::Passcode => "passcode",
            Threat::PasscodeChange => "passcodeChange",
            Threat::Simulator => "simulator",
            Threat::AppIntegrity => "appIntegrity",
            Threat::ObfuscationIssues => "obfuscationIssues",
            Threat::DeviceBinding => "deviceBinding",
            Threat::UnofficialStore => "unofficialStore",
            Threat::SecureHardwareNotAvailable => "secureHardwareNotAvailable",
            Threat::SystemVpn => "systemVPN",
            Threat::DevMode => "devMode",
            Threat::AdbEnabled => "adbEnabled",
            Threat::Screenshot => "screenshot",
            Threat::ScreenRecording => "screenRecording",
            Threat::MultiInstance => "multiInstance",
            Threat::UnsecureWifi => "unsecureWiFi",
            Threat::TimeSpoofing => "timeSpoofing",
            Threat::LocationSpoofing => "locationSpoofing",
            Threat::Automation => "automation",
            Threat::Bootloader => "bootloader",
            Threat::Injection => "injection",
            Threat::FunctionHook => "functionHook",
            Threat::Elevation => "elevation",
            Threat::Virtualization => "virtualization",
            Threat::SignatureInvalid => "signatureInvalid",
            Threat::Inspector => "inspector",
            Threat::SuspiciousApp => "suspiciousApp",
        }
    }
}
