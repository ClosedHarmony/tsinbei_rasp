package com.tsinbei.rasp.core.checks

import android.os.Build
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat

/**
 * Installation source. The installer must be one of the trusted stores / installers; an
 * unknown installer is reported (Luotopia treats it as an analytics signal, not a block).
 */
internal object StoreCheck : Check {
    override fun run(ctx: RaspContext): List<RaspEvent> {
        val trusted = ctx.config.trustedInstallSources.toSet()
        val installer = installerPackage(ctx)
        val initiator = initiatingPackage(ctx)
        val originator = originatingPackage(ctx)

        val known = listOfNotNull(installer, initiator, originator)
        val details = buildMap {
            put("installer", installer ?: "null")
            put("initiator", initiator ?: "null")
            put("originator", originator ?: "null")
        }
        return when {
            known.isEmpty() -> listOf(
                ctx.event(Stage.FAST, Threat.UnofficialStore, Severity.WARNING, "unknown_installer", *details.toList().toTypedArray()),
            )
            known.none { it in trusted } -> listOf(
                ctx.event(Stage.FAST, Threat.UnofficialStore, Severity.WARNING, "untrusted_installer", *details.toList().toTypedArray()),
            )
            else -> emptyList()
        }
    }

    private fun installerPackage(ctx: RaspContext): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            ctx.pm.getInstallSourceInfo(ctx.packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            ctx.pm.getInstallerPackageName(ctx.packageName)
        }
    }.getOrNull()

    private fun initiatingPackage(ctx: RaspContext): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            ctx.pm.getInstallSourceInfo(ctx.packageName).initiatingPackageName
        } else {
            null
        }
    }.getOrNull()

    private fun originatingPackage(ctx: RaspContext): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            ctx.pm.getInstallSourceInfo(ctx.packageName).originatingPackageName
        } else {
            null
        }
    }.getOrNull()
}
