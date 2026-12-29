package com.tsinbei.rasp.core

import org.json.JSONObject

/** Check phases, mirroring the freeRASP execution states reported to Dart. */
object Stage {
    const val FAST = "fast"
    const val CRITICAL = "critical"
    const val POSTPONED = "postponed"
}

/** Recommended severity; the host app decides how to react. */
enum class Severity { INFO, WARNING, CRITICAL }

/**
 * Threat identifiers. Wire names are shared with the Rust core (`Threat` in threat.rs,
 * serde camel-case) and the Dart `Threat` enum; codes are the freeRASP integers so the
 * legacy callback dispatch on the Dart side keeps working unchanged.
 */
enum class Threat(val code: Int, val wireName: String) {
    Debug(1268968002, "debug"),
    Hooks(209533833, "hooks"),
    Passcode(1293399086, "passcode"),
    Simulator(477190884, "simulator"),
    AppIntegrity(1115787534, "appIntegrity"),
    ObfuscationIssues(1001443554, "obfuscationIssues"),
    DeviceBinding(1806586319, "deviceBinding"),
    UnofficialStore(629780916, "unofficialStore"),
    PrivilegedAccess(44506749, "privilegedAccess"),
    SecureHardwareNotAvailable(1564314755, "secureHardwareNotAvailable"),
    SystemVPN(659382561, "systemVpn"),
    DevMode(45291047, "devMode"),
    ADBEnabled(379769839, "adbEnabled"),
    Screenshot(705651459, "screenshot"),
    ScreenRecording(64690214, "screenRecording"),
    MultiInstance(859307284, "multiInstance"),
    UnsecureWiFi(363588890, "unsecureWifi"),
    TimeSpoofing(189105221, "timeSpoofing"),
    LocationSpoofing(653273273, "locationSpoofing"),
    Automation(298453120, "automation"),
    Bootloader(1651076936, "bootloader"),
    Injection(700100001, "injection"),
    FunctionHook(700100002, "functionHook"),
    Elevation(700100003, "elevation"),
    Virtualization(700100004, "virtualization"),
    SignatureInvalid(700100005, "signatureInvalid"),
    Inspector(700100006, "inspector"),
    /** A catalogued tool is installed (root manager, hook framework, app hider, repack tool ...). */
    SuspiciousApp(700100007, "suspiciousApp");

    companion object {
        fun fromWireName(name: String): Threat? = entries.firstOrNull { it.wireName == name }
    }
}

/**
 * One detection. [details] is a flat string map so the event can be forwarded verbatim
 * as analytics properties (`rasp_<threat>` events in Aptabase).
 */
data class RaspEvent(
    val threat: Threat,
    val severity: Severity,
    val reason: String,
    val details: Map<String, String> = emptyMap(),
    val timestampMs: Long = System.currentTimeMillis(),
    val stage: String = Stage.FAST,
) {
    fun toFlutterMap(): Map<String, Any?> = mapOf(
        "threat" to threat.wireName,
        "severity" to severity.name.lowercase(),
        "reason" to reason,
        "details" to details,
        "timestampMs" to timestampMs,
        "stage" to stage,
    )

    /** Identity used to suppress repeats of the same finding within a session. */
    fun dedupeKey(): String = "${threat.wireName}|$reason|${details.toSortedMap()}"

    companion object {
        /** Parse an event produced by the Rust core (`ThreatEvent` JSON). */
        fun fromJson(json: JSONObject): RaspEvent? {
            val threat = Threat.fromWireName(json.optString("threat")) ?: return null
            val details = LinkedHashMap<String, String>()
            json.optJSONObject("details")?.let { d ->
                d.keys().forEach { k -> details[k] = d.optString(k) }
            }
            val severity = runCatching {
                Severity.valueOf(json.optString("severity").uppercase())
            }.getOrDefault(Severity.WARNING)
            return RaspEvent(
                threat = threat,
                severity = severity,
                reason = json.optString("reason", "unknown"),
                details = details,
                timestampMs = json.optLong("timestampMs", System.currentTimeMillis()),
                stage = json.optString("stage", Stage.FAST),
            )
        }
    }
}
