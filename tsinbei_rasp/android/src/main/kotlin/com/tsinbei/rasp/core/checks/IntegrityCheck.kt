package com.tsinbei.rasp.core.checks

import android.content.pm.PackageManager
import android.os.Build
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat
import java.io.File
import java.util.Base64

/**
 * App integrity: the running package must be the configured one, signed by a pinned
 * certificate, and `PackageManager`'s answer must agree with the APK on disk.
 */
internal object IntegrityCheck : Check {
    override fun run(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()

        if (ctx.packageName != ctx.config.packageName) {
            out += ctx.event(
                Stage.FAST, Threat.AppIntegrity, Severity.CRITICAL, "package_name_mismatch",
                "expected" to ctx.config.packageName, "actual" to ctx.packageName,
            )
        }

        val expected = ctx.config.certificateHashes.map(::normalizeHash).toSet()
        if (expected.isEmpty()) {
            out += ctx.event(Stage.FAST, Threat.AppIntegrity, Severity.WARNING, "certificate_hashes_not_configured")
        }

        val fromPm = signatureHashesFromPackageManager(ctx)
        val fromApk = ApkSigningBlock.certificateHashes(File(ctx.app.sourceDir))

        if (fromPm.isEmpty()) {
            ctx.complete = false
            out += ctx.event(Stage.FAST, Threat.AppIntegrity, Severity.WARNING, "signing_certificates_unavailable")
        } else if (fromPm.none { it in expected }) {
            out += mismatch(ctx, expected, fromPm, "packageManager")
        }

        // Signature-bypass hooks make PackageManager report the original certificate while the
        // APK on disk carries another; any disagreement is a hook, and a disk hash outside the
        // pin list is a repack.
        if (fromApk.isNotEmpty()) {
            val spoofed = fromPm.isNotEmpty() && fromPm.none { it in fromApk }
            if (spoofed) {
                out += ctx.event(
                    Stage.FAST, Threat.Hooks, Severity.CRITICAL, "signature_spoofed",
                    "packageManager" to fromPm.joinToString(","), "apk" to fromApk.joinToString(","),
                )
            }
            if ((spoofed || fromPm.isEmpty()) && fromApk.none { it in expected }) {
                out += mismatch(ctx, expected, fromApk, "apk")
            }
        }
        return out
    }

    private fun mismatch(ctx: RaspContext, expected: Set<String>, actual: List<String>, source: String) =
        ctx.event(
            Stage.FAST, Threat.AppIntegrity, Severity.CRITICAL, "signature_mismatch",
            "expected" to expected.joinToString(","), "actual" to actual.joinToString(","), "source" to source,
        )

    /** Lowercase hex of every acceptable certificate (freeRASP accepts base64 or hex). */
    fun normalizeHash(hash: String): String {
        val trimmed = hash.trim()
        if (trimmed.matches(Regex("[0-9a-fA-F]{64}"))) return trimmed.lowercase()
        return runCatching {
            Base64.getDecoder().decode(trimmed).joinToString("") { "%02x".format(it) }
        }.getOrDefault(trimmed.lowercase())
    }

    /** Hashes as reported by `PackageManager` (all signers, including rotation history). */
    fun signatureHashesFromPackageManager(ctx: RaspContext): List<String> =
        runCatching {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                @Suppress("DEPRECATION")
                ctx.pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                @Suppress("DEPRECATION")
                ctx.pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNATURES)
            }
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && info.signingInfo != null) {
                val si = info.signingInfo!!
                if (si.hasMultipleSigners()) si.apkContentsSigners.toList() else si.signingCertificateHistory.toList()
            } else {
                @Suppress("DEPRECATION")
                info.signatures?.toList() ?: emptyList()
            }
            signatures.map { ApkSigningBlock.sha256Hex(it.toByteArray()) }
        }.getOrDefault(emptyList())
}
