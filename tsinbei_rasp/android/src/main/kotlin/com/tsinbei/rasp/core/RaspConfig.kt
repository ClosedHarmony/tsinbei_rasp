package com.tsinbei.rasp.core

import org.json.JSONArray
import org.json.JSONObject

/** Which packages the suspicious-app scan covers (freeRASP `ScopeType`). */
enum class ScopeType(val wireName: String) {
    SIDELOADED_ONLY("sideloadedOnly"),
    SIDELOADED_AND_SYSTEM_EXCLUDE_OEM("sideloadedAndSystemExcludeOem"),
    SIDELOADED_AND_OEM("sideloadedAndOem"),
    SIDELOADED_AND_SYSTEM_AND_OEM("sideloadedAndSystemAndOem"),
    ALL("all");

    companion object {
        fun fromWire(name: String): ScopeType = entries.firstOrNull { it.wireName == name } ?: SIDELOADED_ONLY
    }
}

/** Whether every matching reason or only the first is reported. */
enum class ReasonMode(val wireName: String) {
    ALL("all"),
    HIGHEST_CONFIDENCE("highestConfidence");

    companion object {
        fun fromWire(name: String): ReasonMode = entries.firstOrNull { it.wireName == name } ?: HIGHEST_CONFIDENCE
    }
}

/** Where an app may legitimately have been installed from. */
class ScanScope(json: JSONObject) {
    val scopeType: ScopeType = ScopeType.fromWire(json.optString("scopeType"))
    val trustedInstallSources: List<String> = json.extractStrings("trustedInstallSources")
}

/** freeRASP `SuspiciousAppDetectionConfig`. */
class SuspiciousAppConfig(json: JSONObject) {
    val packageNames: Set<String> = json.extractStrings("packageNames").toSet()
    val hashes: Set<String> = json.extractStrings("hashes").toSet()
    val requestedPermissions: List<Set<String>> = json.extractStringSets("requestedPermissions")
    val grantedPermissions: List<Set<String>> = json.extractStringSets("grantedPermissions")
    val scanScope: ScanScope = ScanScope(json.optJSONObject("scanScope") ?: JSONObject())
    val reasonMode: ReasonMode = ReasonMode.fromWire(json.optString("reasonMode"))
}

/**
 * Parsed `RaspConfig` (the JSON produced by `RaspConfig.toJson()` on the Dart side).
 * Only the Android section is consumed here; `watcherMail` is kept as an operator contact.
 */
class RaspConfig(json: JSONObject) {
    private val android: JSONObject = json.getJSONObject("androidConfig")

    val packageName: String = android.getString("packageName")

    /** SHA-256 of every acceptable signing certificate, base64 (freeRASP convention) or hex. */
    val certificateHashes: List<String> = android.extractStrings("certificateHashes")

    /** Installer package names the app is legitimately distributed through. */
    val supportedAlternativeStores: List<String> = android.extractStrings("supportedAlternativeStores")

    val suspiciousApps: SuspiciousAppConfig? =
        android.optJSONObject("suspiciousAppDetectionConfig")?.let { SuspiciousAppConfig(it) }

    val isProd: Boolean = json.optBoolean("isProd", true)
    val watcherMail: String = json.optString("watcherMail")

    /** Installers that count as "official": Google Play, AppGallery (as in freeRASP) + user list. */
    val trustedInstallSources: List<String> =
        (listOf("com.android.vending", "com.huawei.appmarket") + supportedAlternativeStores).distinct()

    /**
     * JSON consumed by the Rust core (`RaspConfig` in event.rs). [withNtp] controls the
     * network time check so the fast phase stays offline and the postponed phase does it.
     *
     * NTP hosts are tried in order; the defaults are reachable from mainland China and
     * need no Google services.
     */
    fun toNativeJson(withNtp: Boolean): JSONObject = JSONObject()
        .put("allowedInstallSources", JSONArray(trustedInstallSources))
        .put("ntpHosts", JSONArray(if (withNtp) DEFAULT_NTP_HOSTS else emptyList<String>()))
        .put("timeDriftThresholdMs", TIME_DRIFT_THRESHOLD_MS)
        .put("extraHookPorts", JSONArray())
        .put("disabledThreats", JSONArray())
        .put("extraHookIndicators", JSONArray())

    companion object {
        val DEFAULT_NTP_HOSTS = listOf("ntp.aliyun.com", "ntp.tencent.com", "pool.ntp.org")
        const val TIME_DRIFT_THRESHOLD_MS = 120_000L
    }
}

// ---- JSON helpers (org.json has no typed accessors) --------------------------------

internal fun JSONObject.extractStrings(key: String): List<String> =
    optJSONArray(key)?.let { a -> (0 until a.length()).mapNotNull { a.optString(it).takeIf(String::isNotBlank) } }
        ?: emptyList()

internal fun JSONObject.extractStringSets(key: String): List<Set<String>> =
    optJSONArray(key)?.let { a ->
        (0 until a.length()).map { i ->
            val inner = a.optJSONArray(i) ?: return@map emptySet()
            (0 until inner.length()).mapNotNull { inner.optString(it).takeIf(String::isNotBlank) }.toSet()
        }
    } ?: emptyList()
