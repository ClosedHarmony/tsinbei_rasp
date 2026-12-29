package com.tsinbei.rasp.core.checks

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import androidx.core.content.ContextCompat
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat
import java.io.File
import java.net.NetworkInterface

/**
 * Environment facts that change the risk picture without being attacks by themselves:
 * passcode, VPN, developer options, ADB, Wi-Fi security, multi-instance containers,
 * mock location, UI automation.
 */
internal object EnvironmentCheck : Check {
    private val TUNNEL_INTERFACE = Regex("^(tun|ppp|ipsec|tap|wg|l2tp|pptp)\\d*$", RegexOption.IGNORE_CASE)
    private val AUTOMATION_PACKAGES = listOf(
        "autoinput", "tasker", "macrodroid", "automate", "hamibot", "airmirror", "appium",
        "uiautomator", "autoclicker", "clickassistant", "ansonclicker", "scrcpy", "atx-agent", "minitouch",
    )
    private val VIRTUAL_CONTAINER_LOADERS = listOf("ParallelSpace", "VirtualApp", "VirtualCore", "LSPClassLoader", "DualApp")

    override fun run(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        out += passcode(ctx)
        out += vpn(ctx)
        out += developerSettings(ctx)
        out += wifiSecurity(ctx)
        out += multiInstance(ctx)
        out += locationSpoofing(ctx)
        out += automation(ctx)
        return out
    }

    /** No device passcode: Keystore / Keychain-backed secrets are unprotected. */
    private fun passcode(ctx: RaspContext): List<RaspEvent> {
        val km = ctx.context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager ?: return emptyList()
        return if (!km.isDeviceSecure) {
            listOf(ctx.event(Stage.FAST, Threat.Passcode, Severity.WARNING, "passcode_not_set"))
        } else {
            emptyList()
        }
    }

    /** System-wide VPN: `TRANSPORT_VPN` on any network, or a tunnel interface. */
    @Suppress("DEPRECATION")
    private fun vpn(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        runCatching {
            val cm = ctx.context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val networks = listOfNotNull(cm.activeNetwork) + cm.allNetworks
            if (networks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }) {
                out += ctx.event(Stage.FAST, Threat.SystemVPN, Severity.INFO, "vpn_transport")
            }
        }
        val tunnels = runCatching {
            NetworkInterface.getNetworkInterfaces().asSequence().map { it.name }.filter { it.matches(TUNNEL_INTERFACE) }.toList()
        }.getOrDefault(emptyList())
        if (tunnels.isNotEmpty()) {
            out += ctx.event(Stage.FAST, Threat.SystemVPN, Severity.INFO, "tunnel_interface", "interfaces" to tunnels.joinToString(","))
        }
        return out
    }

    private fun developerSettings(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        val dev = Settings.Global.getInt(ctx.context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0)
        val adb = Settings.Global.getInt(ctx.context.contentResolver, Settings.Global.ADB_ENABLED, 0)
        if (dev == 1) out += ctx.event(Stage.FAST, Threat.DevMode, Severity.INFO, "developer_options_enabled")
        if (adb == 1) out += ctx.event(Stage.FAST, Threat.ADBEnabled, Severity.WARNING, "usb_debugging_enabled")
        return out
    }

    /** Connected Wi-Fi using WEP or no encryption. Needs the Wi-Fi to be the active transport. */
    @Suppress("DEPRECATION")
    private fun wifiSecurity(ctx: RaspContext): List<RaspEvent> {
        val cm = ctx.context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return emptyList()
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return emptyList()
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return emptyList()

        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            (caps.transportInfo as? WifiInfo)?.let { runCatching { it.currentSecurityType }.getOrNull() }
        } else {
            null
        }
        if (type != null) {
            val insecure = when (type) {
                WifiInfo.SECURITY_TYPE_OPEN -> "open"
                WifiInfo.SECURITY_TYPE_WEP -> "wep"
                WifiInfo.SECURITY_TYPE_OSEN -> "osen"
                else -> null
            }
            return insecure?.let {
                listOf(ctx.event(Stage.FAST, Threat.UnsecureWiFi, Severity.WARNING, "unsecure_wifi", "security" to it))
            }.orEmpty()
        }

        // Before API 33 the security type is only visible through scan results (location permission).
        if (!granted(ctx, Manifest.permission.ACCESS_FINE_LOCATION)) return emptyList()
        return runCatching {
            val wm = ctx.context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val bssid = wm.connectionInfo?.bssid
            val connected = wm.scanResults?.firstOrNull { !bssid.isNullOrBlank() && it.BSSID == bssid }
            val caps2 = connected?.capabilities ?: return emptyList()
            val insecure = when {
                caps2.contains("WEP") -> "wep"
                !caps2.contains("WPA") && !caps2.contains("RSN") && !caps2.contains("SAE") &&
                    !caps2.contains("EAP") && !caps2.contains("WAPI") -> "open"
                else -> null
            }
            insecure?.let { listOf(ctx.event(Stage.FAST, Threat.UnsecureWiFi, Severity.WARNING, "unsecure_wifi", "security" to it)) }.orEmpty()
        }.getOrDefault(emptyList())
    }

    /** Work profile / second user / virtual container hosting the app. */
    private fun multiInstance(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        val userId = Process.myUid() / 100_000
        if (userId > 0) {
            out += ctx.event(Stage.FAST, Threat.MultiInstance, Severity.INFO, "secondary_user_profile", "userId" to "$userId")
        }
        val filesPath = runCatching { ctx.context.filesDir.canonicalPath }.getOrNull()
        val expected = listOf("/data/user/0/${ctx.packageName}", "/data/data/${ctx.packageName}", "/data/user/$userId/${ctx.packageName}")
        if (filesPath != null && expected.none { filesPath.startsWith(it) }) {
            out += ctx.event(Stage.FAST, Threat.MultiInstance, Severity.WARNING, "foreign_data_dir", "path" to filesPath)
        }
        val loaders = generateSequence(ctx.context.classLoader as ClassLoader?) { it.parent }.map { it.javaClass.name }.toList()
        val container = loaders.filter { n -> VIRTUAL_CONTAINER_LOADERS.any { n.contains(it) } }
        if (container.isNotEmpty()) {
            out += ctx.event(Stage.FAST, Threat.MultiInstance, Severity.WARNING, "virtual_container", "loaders" to container.joinToString(","))
        }
        return out
    }

    /** A mock-location app selected in developer options, or a mock location fix. */
    private fun locationSpoofing(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        runCatching {
            val appOps = ctx.context.getSystemService(Context.APP_OPS_SERVICE) as android.app.AppOpsManager
            val mockApp = runCatching { ctx.pm.getInstalledApplications(0) }.getOrDefault(emptyList())
                .firstOrNull { appOps.checkOpNoThrow(android.app.AppOpsManager.OPSTR_MOCK_LOCATION, it.uid, it.packageName) == android.app.AppOpsManager.MODE_ALLOWED }
            if (mockApp != null) {
                out += ctx.event(Stage.FAST, Threat.LocationSpoofing, Severity.WARNING, "mock_location_app", "package" to mockApp.packageName)
            }
        }
        if (granted(ctx, Manifest.permission.ACCESS_FINE_LOCATION) || granted(ctx, Manifest.permission.ACCESS_COARSE_LOCATION)) {
            runCatching {
                val lm = ctx.context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
                val mock = lm.allProviders.any { p ->
                    lm.getLastKnownLocation(p)?.let { fix -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) fix.isMock else @Suppress("DEPRECATION") fix.isFromMockProvider } == true
                }
                if (mock) out += ctx.event(Stage.FAST, Threat.LocationSpoofing, Severity.WARNING, "mock_location_fix")
            }
        }
        return out
    }

    /** Accessibility services from automation suites, or a UI automation driver process. */
    private fun automation(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        runCatching {
            val am = ctx.context.getSystemService(Context.ACCESSIBILITY_SERVICE) as android.view.accessibility.AccessibilityManager
            val enabled = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            val pkgs = enabled.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                .filter { p -> AUTOMATION_PACKAGES.any { p.contains(it, ignoreCase = true) } }
                .distinct()
            if (pkgs.isNotEmpty()) {
                out += ctx.event(Stage.FAST, Threat.Automation, Severity.WARNING, "automation_accessibility_service", "packages" to pkgs.joinToString(","))
            }
        }
        val tools = runCatching {
            File("/proc").list().orEmpty()
                .filter { it.toIntOrNull() != null }
                .mapNotNull { pid -> readProc("/proc", pid, "cmdline")?.substringBefore('\u0000') }
                .filter { cmd -> AUTOMATION_PACKAGES.any { cmd.contains(it, ignoreCase = true) } }
                .distinct()
        }.getOrDefault(emptyList())
        if (tools.isNotEmpty()) {
            out += ctx.event(Stage.FAST, Threat.Automation, Severity.WARNING, "automation_tool_running", "tools" to tools.joinToString(","))
        }
        return out
    }

    private fun granted(ctx: RaspContext, permission: String): Boolean =
        ContextCompat.checkSelfPermission(ctx.context, permission) == PackageManager.PERMISSION_GRANTED
}
