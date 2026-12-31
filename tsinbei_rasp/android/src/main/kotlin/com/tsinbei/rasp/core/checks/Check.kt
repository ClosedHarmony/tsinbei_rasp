package com.tsinbei.rasp.core.checks

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import com.tsinbei.rasp.core.RaspConfig
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Threat

private const val TAG = "RaspCheck"

/** Shared inputs for one detection pass; cheap to build, reused by every check in a phase. */
internal class RaspContext(val context: Context, val config: RaspConfig) {
    var complete = true
    val pm: PackageManager get() = context.packageManager
    val packageName: String get() = context.packageName

    val app: ApplicationInfo by lazy { pm.getApplicationInfo(packageName, 0) }

    /** Debuggable builds are development builds; build-hygiene findings are suppressed for them. */
    val isDebugBuild: Boolean get() = (app.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    /** Installer of record (API 30+: installing package; older platforms: installer package). */
    fun installerOf(pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(pkg)
        }
    }.getOrNull()

    /** Lowercase SHA-256 (hex) of every signing certificate of [pkg] as reported by PackageManager. */
    fun signatureHashesOf(pkg: String): List<String> {
        val info = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            }
        }.getOrNull() ?: return emptyList()
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && info.signingInfo != null) {
            val si = info.signingInfo!!
            if (si.hasMultipleSigners()) si.apkContentsSigners.toList() else si.signingCertificateHistory.toList()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.toList() ?: emptyList()
        }
        return signatures.map { ApkSigningBlock.sha256Hex(it.toByteArray()) }
    }

    fun event(
        stage: String,
        threat: Threat,
        severity: Severity,
        reason: String,
        vararg details: Pair<String, String>,
    ): RaspEvent = RaspEvent(threat, severity, reason, details.toMap(), stage = stage)
}

/** One detection. Checks are pure functions of the context and never mutate shared state. */
internal interface Check {
    fun run(ctx: RaspContext): List<RaspEvent>
}

/** A check must never throw into the scan pipeline: failures are logged and skipped. */
internal inline fun safely(stage: String, check: Check, ctx: RaspContext): List<RaspEvent> =
    try {
        check.run(ctx)
    } catch (t: Throwable) {
        ctx.complete = false
        Log.d(TAG, "${check.javaClass.simpleName} failed during $stage stage", t)
        emptyList()
    }

/** Files under `/proc` are tiny; read them fully in one go. */
internal fun readProc(vararg path: String): String? =
    runCatching { java.io.File(path.joinToString("/")).readText() }.getOrNull()

/** `Name:` style single-value lookup in a `/proc/<pid>/status` body. */
internal fun statusValue(status: String, key: String): String? =
    status.lineSequence().firstOrNull { it.startsWith(key) }?.substringAfter(':')?.trim()
