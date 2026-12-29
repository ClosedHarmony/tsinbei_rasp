package com.tsinbei.rasp.core

import android.util.Log
import androidx.annotation.Keep

/**
 * Binding to the Rust core (`librasp_core.so`, see rust/rasp-core/src/jni.rs).
 *
 * The library is shipped per ABI under `src/main/jniLibs`. When it cannot be loaded the
 * Kotlin checks keep running on their own; only the native-only signals (loaded images,
 * Frida ports, kernel markers, NTP drift) are lost.
 */
@Keep
internal object NativeCore {
    private const val TAG = "RaspNative"

    @Volatile
    var available: Boolean = false
        private set

    @Volatile
    var version: String = "unavailable"
        private set

    /** Idempotent. Returns `true` when the native core is usable. */
    fun load(): Boolean {
        if (available) return true
        return try {
            System.loadLibrary("rasp_core")
            val v = raspVersion()
            if (v.isNullOrBlank()) {
                Log.w(TAG, "librasp_core.so loaded but rasp_version returned nothing")
                false
            } else {
                version = v
                available = true
                true
            }
        } catch (e: UnsatisfiedLinkError) {
            Log.w(TAG, "librasp_core.so unavailable for ${android.os.Build.SUPPORTED_ABIS.joinToString()}; Kotlin checks only")
            false
        } catch (e: Throwable) {
            Log.w(TAG, "librasp_core.so failed to load: $e")
            false
        }
    }

    /** 0 = ok, 1 = parse error, 2 = null, -1 = native core unavailable. */
    fun init(configJson: String): Int = if (available) raspInit(configJson) else -1

    /** JSON `ScanReport` or null. */
    fun scan(): String? = if (available) raspScan() else null

    fun timeAnchorSet(wallMs: Long, monoMs: Long) {
        if (available) raspTimeAnchorSet(wallMs, monoMs)
    }

    /** `null` until the first scan stored an anchor. */
    fun timeAnchor(): Pair<Long, Long>? {
        if (!available) return null
        val wall = raspTimeAnchorWall()
        val mono = raspTimeAnchorMono()
        return if (wall < 0 || mono < 0) null else wall to mono
    }

    /** `__system_property_get` read from inside the process (the native view of a property). */
    fun getProp(name: String): String? = if (available) raspGetProp(name)?.takeIf { it.isNotEmpty() } else null

    // ---- native declarations (names bound in rust/rasp-core/src/jni.rs) ----
    private external fun raspInit(configJson: String): Int
    private external fun raspScan(): String?
    private external fun raspVersion(): String?
    private external fun raspTimeAnchorSet(wallMs: Long, monoMs: Long)
    private external fun raspTimeAnchorWall(): Long
    private external fun raspTimeAnchorMono(): Long
    private external fun raspGetProp(name: String): String?
}
