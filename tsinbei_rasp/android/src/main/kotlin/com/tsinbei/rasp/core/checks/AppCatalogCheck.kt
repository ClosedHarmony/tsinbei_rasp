package com.tsinbei.rasp.core.checks

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.LauncherApps
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat
import com.tsinbei.rasp.core.catalog.AppCatalog
import com.tsinbei.rasp.core.catalog.AppCategory
import com.tsinbei.rasp.core.catalog.CatalogApp
import com.tsinbei.rasp.core.catalog.CertFingerprint
import com.tsinbei.rasp.core.catalog.RootManagerCatalog
import com.tsinbei.rasp.core.catalog.RootManagerFamily
import com.tsinbei.rasp.core.catalog.VirtualizationHostCatalog
import java.io.File
import java.io.IOException
import java.security.MessageDigest

/**
 * Catalog scan: is a known tool installed, and through which independent path was it seen.
 *
 * PackageManager alone is subject to package-visibility filtering and to hiding modules
 * (Hide My Applist and friends), so every entry is also probed through channels those do
 * not control: a bare `stat` on `/data/data/<pkg>` (ENOENT means absent, a permission error
 * means installed), files only the tool creates, our own process paths, launcher entries
 * of other profiles, and the package-change history since boot.
 *
 * Hits are reported as [Threat.SuspiciousApp], never as hooks or root in this process.
 */
internal object AppCatalogCheck : Check {
    private enum class PathState { PRESENT, PRESENT_DENIED, ABSENT, UNKNOWN }

    private class Hit(val packageName: String, val appName: String, val category: AppCategory) {
        val methods = mutableSetOf<String>()
        var otherProfile = false
    }

    override fun run(ctx: RaspContext): List<RaspEvent> {
        val whitelist = ctx.context
            .getSharedPreferences(MalwareScanCheck.PREFS, Context.MODE_PRIVATE)
            .getStringSet(MalwareScanCheck.KEY_WHITELIST, emptySet()).orEmpty()
        val hits = LinkedHashMap<String, Hit>()
        val managers = LinkedHashMap<String, Pair<RootManagerFamily, MutableSet<String>>>()
        val myProfile = Process.myUid() / 100_000

        fun hit(pkg: String, name: String, category: AppCategory, method: String, otherProfile: Boolean = false) {
            if (pkg in whitelist) return
            val h = hits.getOrPut(pkg) { Hit(pkg, name, category) }
            h.methods += method
            h.otherProfile = h.otherProfile || otherProfile
        }

        fun inspect(ai: ApplicationInfo, signatures: Array<Signature>?, method: String, otherProfile: Boolean) {
            AppCatalog.byPackage[ai.packageName]?.let { hit(it.packageName, it.appName, it.category, method, otherProfile) }
            VirtualizationHostCatalog.byPackage[ai.packageName]?.let { hit(ai.packageName, it, AppCategory.VIRTUALIZATION_HOST, method, otherProfile) }
            RootManagerCatalog.byPackageName(ai.packageName)?.let { family ->
                managers.getOrPut(ai.packageName) { family to mutableSetOf(method) }.second += anchors(family, ai, signatures)
            }
            // A renamed manager still carries its signing key, Application class or daemon.
            if (ai.packageName !in RootManagerCatalog.allPackageNames) {
                for (family in RootManagerCatalog.families) {
                    val found = anchors(family, ai, signatures)
                    if ("cert" in found || "class" in found || found.any { it.startsWith("payload") }) {
                        managers.getOrPut(ai.packageName) { family to mutableSetOf() }.second += found
                    }
                }
            }
        }

        // 1. PackageManager inventory of this profile (visibility-filtered).
        val installed = runCatching {
            @Suppress("DEPRECATION")
            ctx.pm.getInstalledPackages(PackageManager.GET_SIGNING_CERTIFICATES)
        }.getOrDefault(emptyList())
        for (pi in installed) {
            val ai = pi.applicationInfo ?: continue
            inspect(ai, signingCertificates(pi), "packageManager", otherProfile = false)
        }

        // 2. Other profiles (work profile, clones): their launchable activities are public.
        runCatching {
            val launcher = ctx.context.getSystemService(Context.LAUNCHER_APPS_SERVICE) as? LauncherApps
            for (profile in launcher?.profiles.orEmpty()) {
                val other = profile.hashCode() != myProfile
                val activities = launcher?.let { runCatching { it.getActivityList(null, profile) }.getOrDefault(emptyList()) }.orEmpty()
                for (activity in activities) {
                    val ai = activity.applicationInfo
                    if (ai.packageName == ctx.packageName || ai.packageName == "android") continue
                    inspect(ai, null, "launcher", other)
                }
            }
        }

        // 3. Data directory of every catalogued package: the filesystem does not filter.
        val virtualizationApps = VirtualizationHostCatalog.targets.map { (pkg, name) -> CatalogApp(pkg, name, AppCategory.VIRTUALIZATION_HOST) }
        for (app in AppCatalog.apps + virtualizationApps) {
            if (app.packageName in hits) continue
            when (pathState("/data/data/${app.packageName}")) {
                PathState.PRESENT, PathState.PRESENT_DENIED -> hit(app.packageName, app.appName, app.category, "dataDir")
                else -> {}
            }
        }

        // 4. Files only the tool creates.
        for ((path, pkg) in AppCatalog.specialPaths) {
            if (pathState(path) != PathState.ABSENT) AppCatalog.byPackage[pkg]?.let { hit(pkg, it.appName, it.category, "specialPath") }
        }
        for ((path, pkg) in VirtualizationHostCatalog.specialPaths) {
            if (pathState(path) != PathState.ABSENT) VirtualizationHostCatalog.byPackage[pkg]?.let { hit(pkg, it, AppCategory.VIRTUALIZATION_HOST, "specialPath") }
        }

        // 5. Our own paths: inside a host, the host's package appears in them.
        var hostPackage: String? = null
        val ownPaths = buildList {
            add(ctx.context.filesDir.path)
            add(ctx.context.packageCodePath)
            add(ctx.context.cacheDir.path)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) add(ctx.context.dataDir.path)
        }
        for (path in ownPaths) {
            VirtualizationHostCatalog.hostInPath(path)?.let { (pkg, name) ->
                hostPackage = pkg
                hit(pkg, name, AppCategory.VIRTUALIZATION_HOST, "ownPath")
            }
        }

        // 6. Package changes since boot: a catalogued package that was installed and removed
        //    still shows up here; history only, never counts as current installation.
        val history = runCatching { ctx.pm.getChangedPackages(0)?.packageNames.orEmpty() }
            .getOrDefault(emptyList())
            .filter { it in AppCatalog.byPackage && it !in hits && it !in whitelist }

        // 7. OPPO / OnePlus / realme keep the packages of debug installs in a secure setting.
        val debugRecord = runCatching { Settings.Secure.getString(ctx.context.contentResolver, "debug_package") }
            .getOrNull()
            ?.split(',')
            ?.map { it.trim() }
            ?.filter { it in AppCatalog.byPackage && it !in whitelist }
            .orEmpty()

        val out = mutableListOf<RaspEvent>()
        for (h in hits.values) {
            out += RaspEvent(
                Threat.SuspiciousApp, h.category.severity, "app_catalog",
                mapOf(
                    "package" to h.packageName,
                    "app" to h.appName,
                    "category" to h.category.id,
                    "methods" to h.methods.sorted().joinToString(","),
                    "otherProfile" to h.otherProfile.toString(),
                ),
                stage = Stage.FAST,
            )
        }
        for ((pkg, pair) in managers) {
            val (family, anchors) = pair
            val severity = when {
                "cert" in anchors || "packageManager" in anchors || "launcher" in anchors -> Severity.CRITICAL
                "class" in anchors || anchors.any { it.startsWith("payload") } -> Severity.WARNING
                else -> Severity.INFO
            }
            out += RaspEvent(
                Threat.SuspiciousApp, severity, "root_manager",
                mapOf("package" to pkg, "family" to family.id, "anchors" to anchors.sorted().joinToString(",")),
                stage = Stage.FAST,
            )
        }
        if (history.isNotEmpty()) {
            out += RaspEvent(Threat.SuspiciousApp, Severity.INFO, "app_catalog_history", mapOf("packages" to history.joinToString(",")), stage = Stage.FAST)
        }
        if (debugRecord.isNotEmpty()) {
            out += RaspEvent(Threat.SuspiciousApp, Severity.WARNING, "debug_install_record", mapOf("packages" to debugRecord.joinToString(",")), stage = Stage.FAST)
        }
        hostPackage?.let {
            out += RaspEvent(Threat.MultiInstance, Severity.CRITICAL, "virtualization_host", mapOf("package" to it), stage = Stage.FAST)
        }
        return out
    }

    /** Signing certificates of an installed package (API 28+), or null when unavailable. */
    private fun signingCertificates(pi: PackageInfo): Array<Signature>? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        val signing = pi.signingInfo ?: return null
        return if (signing.hasMultipleSigners()) signing.apkContentsSigners else signing.signingCertificateHistory
    }

    /** Independent identity anchors of a root manager on one installed app. */
    private fun anchors(family: RootManagerFamily, ai: ApplicationInfo, signatures: Array<Signature>?): Set<String> {
        val out = mutableSetOf<String>()
        if (family.certs.isNotEmpty() && signatures != null) {
            for (signature in signatures) {
                val bytes = signature.toByteArray()
                if (CertFingerprint(bytes.size, sha256Hex(bytes)) in family.certs) out += "cert"
            }
        }
        for (payload in family.nativePayloads) {
            if (File(ai.nativeLibraryDir, payload).exists()) out += "payload:$payload"
        }
        val className = ai.className.orEmpty()
        if (family.codeNamespaces.any { className.startsWith(it) } || family.applicationClassSuffixes.any { className.endsWith(it) }) out += "class"
        return out
    }

    private fun pathState(path: String): PathState = try {
        Os.stat(path)
        PathState.PRESENT
    } catch (e: ErrnoException) {
        when (e.errno) {
            OsConstants.ENOENT -> PathState.ABSENT
            OsConstants.EACCES, OsConstants.EPERM -> PathState.PRESENT_DENIED
            else -> PathState.UNKNOWN
        }
    } catch (e: IOException) {
        PathState.UNKNOWN
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
