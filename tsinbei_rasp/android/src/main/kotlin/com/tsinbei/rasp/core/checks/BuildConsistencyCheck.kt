package com.tsinbei.rasp.core.checks

import android.os.Build
import com.tsinbei.rasp.core.NativeCore
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat

/**
 * The framework's `Build.*` view against the native property area. Identity-spoofing
 * modules (改机 / 机型伪装) usually hook the Java side or reset properties after boot, so
 * the two readers disagree on model, fingerprint or patch level. OEM per-app model
 * spoofing shows up here too, which is why identity fields are info and build-type
 * fields (tags, type, security patch, fingerprint) are warnings.
 */
internal object BuildConsistencyCheck : Check {
    private data class Comparison(val field: String, val framework: String, val property: String, val severity: Severity)

    private val comparisons: List<Comparison> = listOf(
        Comparison("Build.MODEL", Build.MODEL, "ro.product.model", Severity.INFO),
        Comparison("Build.DEVICE", Build.DEVICE, "ro.product.device", Severity.INFO),
        Comparison("Build.PRODUCT", Build.PRODUCT, "ro.product.name", Severity.INFO),
        Comparison("Build.BRAND", Build.BRAND, "ro.product.brand", Severity.INFO),
        Comparison("Build.MANUFACTURER", Build.MANUFACTURER, "ro.product.manufacturer", Severity.INFO),
        Comparison("Build.FINGERPRINT", Build.FINGERPRINT, "ro.build.fingerprint", Severity.WARNING),
        Comparison("Build.DISPLAY", Build.DISPLAY, "ro.build.display.id", Severity.WARNING),
        Comparison("Build.ID", Build.ID, "ro.build.id", Severity.INFO),
        Comparison("Build.TAGS", Build.TAGS, "ro.build.tags", Severity.WARNING),
        Comparison("Build.TYPE", Build.TYPE, "ro.build.type", Severity.WARNING),
        Comparison("Build.HARDWARE", Build.HARDWARE, "ro.hardware", Severity.INFO),
        Comparison("Build.BOARD", Build.BOARD, "ro.board.platform", Severity.INFO),
        Comparison("Build.BOOTLOADER", Build.BOOTLOADER, "ro.bootloader", Severity.INFO),
        Comparison("Build.VERSION.RELEASE", Build.VERSION.RELEASE, "ro.build.version.release", Severity.WARNING),
        Comparison("Build.VERSION.SDK_INT", Build.VERSION.SDK_INT.toString(), "ro.build.version.sdk", Severity.WARNING),
        Comparison("Build.VERSION.SECURITY_PATCH", Build.VERSION.SECURITY_PATCH, "ro.build.version.security_patch", Severity.WARNING),
        Comparison("Build.SUPPORTED_ABIS", Build.SUPPORTED_ABIS.joinToString(","), "ro.product.cpu.abilist", Severity.INFO),
    )

    override fun run(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        for (c in comparisons) {
            val native = NativeCore.getProp(c.property) ?: continue
            if (native.isEmpty() || c.framework == "unknown" || native == "unknown") continue
            if (c.framework != native) {
                out += RaspEvent(
                    Threat.AppIntegrity, c.severity, "build_property_mismatch",
                    mapOf("field" to c.field, "framework" to c.framework.take(96), "native" to native.take(96)),
                    stage = Stage.FAST,
                )
            }
        }
        return out
    }
}
