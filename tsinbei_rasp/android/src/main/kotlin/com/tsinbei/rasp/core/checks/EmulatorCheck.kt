package com.tsinbei.rasp.core.checks

import android.os.Build
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat

/**
 * Emulator detection from `Build` constants and well-known files. The Rust core covers
 * `/proc/cpuinfo`, mounts and system properties; this adds the Java-only signals.
 */
internal object EmulatorCheck : Check {
    private val GENERIC_FINGERPRINTS = listOf("generic", "unknown", "android sdk built for", "wvga")
    private val GENERIC_MODELS = listOf(
        "google_sdk", "emulator", "android sdk built for", "sdk_gphone", "sdk_gphone64", "aosp on shamu",
    )
    private val GENERIC_PRODUCTS = listOf("sdk", "sdk_google_phone", "sdk_gphone", "sdk_gphone64", "google_sdk", "vbox86p", "emulator")
    private val GENERIC_HARDWARE = listOf("ranchu", "goldfish", "vbox86", "nosdcard", "generic", "generic_arm64")
    private val GENERIC_DEVICES = listOf("generic", "generic_x86", "generic_arm64", "generic_x86_64", "vbox86p", "emu64a", "emu64x")
    private val GENERIC_BOARDS = listOf("unknown", "goldfish", "ranchu", "vbox86", "generic", "generic_arm64")
    private val VENDOR_PREFIXES = listOf("genymotion", "nox", "bluestacks", "beyondbox", "mumu", "vbox", "android-x86", "chromebook", "chronebook")
    private val EMULATOR_FILES = listOf(
        "/system/lib/libc_malloc_debug_qemu.so", "/sys/qemu_trace", "/system/bin/qemu-props",
        "/dev/socket/qemud", "/dev/qemu_pipe", "/dev/goldfish_pipe",
    )

    /** Device profiles that only emulators report (freeRASP `fakeDeviceProfile`). */
    private val FAKE_PROFILES = setOf("Pixel 6 Pro", "LGM-V300K", "WW_I001D", "SM-G9810", "SM-G973N", "SM-G955N", "KB2001", "SCG02")

    override fun run(ctx: RaspContext): List<RaspEvent> {
        val hits = LinkedHashMap<String, String>()
        fun hit(key: String, value: String) {
            hits[key] = value
        }

        val fingerprint = Build.FINGERPRINT.lowercase()
        if (Build.FINGERPRINT.startsWith("generic") || GENERIC_FINGERPRINTS.any { fingerprint.contains(it) }) {
            hit("fingerprint", Build.FINGERPRINT)
        }
        if (GENERIC_MODELS.any { Build.MODEL.lowercase().contains(it) }) hit("model", Build.MODEL)
        if (Build.PRODUCT.lowercase() in GENERIC_PRODUCTS) hit("product", Build.PRODUCT)
        if (Build.HARDWARE.lowercase() in GENERIC_HARDWARE) hit("hardware", Build.HARDWARE)
        if (Build.DEVICE.lowercase() in GENERIC_DEVICES) hit("device", Build.DEVICE)
        if (Build.BOARD.lowercase() in GENERIC_BOARDS) hit("board", Build.BOARD)
        if (VENDOR_PREFIXES.any { Build.MANUFACTURER.lowercase().startsWith(it) || Build.BRAND.lowercase().startsWith(it) }) {
            hit("manufacturer", "${Build.MANUFACTURER}/${Build.BRAND}")
        }

        val files = EMULATOR_FILES.filter { java.io.File(it).exists() }
        if (files.isNotEmpty()) hit("files", files.joinToString(","))

        if (hits.isNotEmpty()) {
            return listOf(ctx.event(Stage.FAST, Threat.Simulator, Severity.WARNING, "emulator_build", *hits.toList().toTypedArray()))
        }

        // Spoofed profile: a real phone model reported together with an emulator fingerprint
        // (the Rust side contributes the property-level `ro.product.*` mismatches).
        if (Build.MODEL in FAKE_PROFILES && (fingerprint.contains("generic") || Build.PRODUCT.lowercase() in GENERIC_PRODUCTS)) {
            return listOf(
                ctx.event(
                    Stage.FAST, Threat.Simulator, Severity.WARNING, "spoofed_device_profile",
                    "model" to Build.MODEL, "fingerprint" to Build.FINGERPRINT,
                ),
            )
        }
        return emptyList()
    }
}
