package com.tsinbei.rasp.core

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.telephony.PhoneStateListener
import android.telephony.TelephonyCallback
import android.telephony.TelephonyManager
import android.util.Log
import android.view.WindowManager
import androidx.core.content.ContextCompat
import com.tsinbei.rasp.core.checks.AttestationCheck
import com.tsinbei.rasp.core.checks.AppCatalogCheck
import com.tsinbei.rasp.core.checks.ArtHookCheck
import com.tsinbei.rasp.core.checks.AdbRuntimeCheck
import com.tsinbei.rasp.core.checks.BuildConsistencyCheck
import com.tsinbei.rasp.core.checks.Check
import com.tsinbei.rasp.core.checks.DebugCheck
import com.tsinbei.rasp.core.checks.DeviceBindingCheck
import com.tsinbei.rasp.core.checks.EnvironmentCheck
import com.tsinbei.rasp.core.checks.EmulatorCheck
import com.tsinbei.rasp.core.checks.HookCheck
import com.tsinbei.rasp.core.checks.IntegrityCheck
import com.tsinbei.rasp.core.checks.MalwareScanCheck
import com.tsinbei.rasp.core.checks.NativeScanCheck
import com.tsinbei.rasp.core.checks.ObfuscationCheck
import com.tsinbei.rasp.core.checks.RaspContext
import com.tsinbei.rasp.core.checks.StoreCheck
import com.tsinbei.rasp.core.checks.safely

/** Execution-state codes consumed by the Dart `onRaspExecutionState` stream live in RaspExecutionStateEvent.kt. */

/**
 * Orchestrates the detection pipeline on a dedicated thread, mirroring the freeRASP
 * phases: `fast` → `critical` → `postponed`, each announced through [executionStateSink].
 * A periodic postponed pass catches changes while the app runs (debugger attach, VPN on,
 * Frida start). Delivery, de-duplication and background caching belong to the sinks.
 */
@SuppressLint("StaticFieldLeak")
internal object RaspManager {
    private const val TAG = "RaspManager"
    const val PREFS = "com.tsinbei.rasp.prefs"
    private const val PERIODIC_INTERVAL_MS = 2 * 60_000L
    private const val KEY_ANCHOR_WALL = "time_anchor_wall_ms"
    private const val KEY_ANCHOR_MONO = "time_anchor_mono_ms"
    private const val KEY_EXTERNAL_ID = "external_id"

    private val thread = HandlerThread("rasp-checks").apply { start() }
    private val handler = Handler(thread.looper)
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile private var appContext: Context? = null
    @Volatile private var config: RaspConfig? = null
    @Volatile var isRunning = false
        private set
    @Volatile private var resumed = false
    @Volatile private var generation = 0L
    private var complete = true // worker thread only
    @Volatile private var overlayBlocked = false

    /** `RaspEvent.toFlutterMap()` payloads (main thread). */
    @Volatile var eventSink: ((Map<String, Any?>) -> Unit)? = null

    /** [RaspExecutionStateEvent.value] codes (main thread). */
    @Volatile var executionStateSink: ((Int) -> Unit)? = null

    /** `{"type": "malware", "suspiciousApps": [...]}` payloads (main thread). */
    @Volatile var malwareSink: ((Map<String, Any?>) -> Unit)? = null

    /** `{"type": "ongoingCall", "state": ...}` payloads (main thread). */
    @Volatile var callStateSink: ((Map<String, Any?>) -> Unit)? = null

    private val fast: List<Check> = listOf(
        DebugCheck, HookCheck, ArtHookCheck, EmulatorCheck, IntegrityCheck, StoreCheck, ObfuscationCheck, EnvironmentCheck,
        BuildConsistencyCheck, AppCatalogCheck, AdbRuntimeCheck, NativeScanCheck,
    )
    private val critical: List<Check> = listOf(AttestationCheck, DeviceBindingCheck)
    private val postponed: List<Check> = listOf(DebugCheck, HookCheck, ArtHookCheck, AdbRuntimeCheck, NativeScanCheck, MalwareScanCheck)

    private val periodic = object : Runnable {
        override fun run() {
            if (!isRunning) return
            if (resumed) runPhase(Stage.POSTPONED)
            handler.postDelayed(this, PERIODIC_INTERVAL_MS)
        }
    }

    init {
        MalwareScanCheck.sink = { apps -> apps.forEach { app -> onMain { malwareSink?.invoke(app) } } }
    }

    fun start(context: Context, cfg: RaspConfig) {
        stop()
        val app = context.applicationContext
        appContext = app
        config = cfg
        NativeCore.load()
        // The fast phase stays offline; the postponed phase enables the NTP drift check.
        val session = generation
        isRunning = true
        handler.post {
            if (session != generation) return@post
            complete = NativeCore.init(cfg.toNativeJson(withNtp = false).toString()) == 0
            restoreTimeAnchor(app)
            runPhase(Stage.FAST)
            if (session != generation) return@post
            onMain { executionStateSink?.invoke(RaspExecutionStateEvent.FastChecksFinished.value) }
            runPhase(Stage.CRITICAL)
            if (session != generation) return@post
            onMain { executionStateSink?.invoke(RaspExecutionStateEvent.CriticalChecksFinished.value) }
            runPhase(Stage.POSTPONED)
            if (session != generation) return@post
            onMain { executionStateSink?.invoke(RaspExecutionStateEvent.PostponedChecksFinished.value) }
            handler.postDelayed(periodic, PERIODIC_INTERVAL_MS)
        }
    }

    fun stop() {
        isRunning = false
        generation++
        handler.removeCallbacksAndMessages(null)
        OngoingCallDetector.stop(appContext)
    }

    /** Foreground again: re-run the postponed checks immediately instead of waiting for the timer. */
    fun resume() {
        resumed = true
        if (isRunning) handler.post { runPhase(Stage.POSTPONED) }
    }

    fun suspend() {
        resumed = false
    }

    /** Runs the checks of one phase on the worker thread and forwards every event. */
    private fun runPhase(stage: String) {
        val session = generation
        if (!isRunning) return
        val app = appContext ?: return
        val cfg = config ?: return
        if (stage == Stage.POSTPONED && NativeCore.init(cfg.toNativeJson(withNtp = true).toString()) != 0) complete = false
        val ctx = RaspContext(app, cfg)
        val checks = when (stage) {
            Stage.FAST -> fast
            Stage.CRITICAL -> critical
            else -> postponed
        }
        val events = checks.flatMap { safely(stage, it, ctx) }
        complete = complete && ctx.complete
        val healthy = complete
        onMain {
            if (session != generation) return@onMain
            events.forEach { event -> eventSink?.invoke(event.copy(stage = stage).toFlutterMap()) }
            if (stage == Stage.POSTPONED) eventSink?.invoke(mapOf("type" to "health", "complete" to healthy))
        }
        persistTimeAnchor(app)
    }

    private fun onMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block() else mainHandler.post(block)
    }

    // ---- time-drift anchor (persisted so the drift check survives restarts) ----

    private fun restoreTimeAnchor(app: Context) {
        val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val wall = prefs.getLong(KEY_ANCHOR_WALL, -1)
        val mono = prefs.getLong(KEY_ANCHOR_MONO, -1)
        if (wall > 0 && mono > 0) NativeCore.timeAnchorSet(wall, mono)
    }

    private fun persistTimeAnchor(app: Context) {
        val anchor = NativeCore.timeAnchor() ?: return
        app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putLong(KEY_ANCHOR_WALL, anchor.first)
            .putLong(KEY_ANCHOR_MONO, anchor.second)
            .apply()
    }

    // ---- external id (operator-supplied correlation id, e.g. an Aptabase install id) ----

    fun storeExternalId(data: String) {
        prefs()?.edit()?.putString(KEY_EXTERNAL_ID, data)?.apply()
    }

    fun removeExternalId() {
        prefs()?.edit()?.remove(KEY_EXTERNAL_ID)?.apply()
    }

    fun externalId(): String? = prefs()?.getString(KEY_EXTERNAL_ID, null)

    private fun prefs() = appContext?.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun addToWhitelist(packageName: String) {
        appContext?.let { app ->
            val prefs = app.getSharedPreferences(MalwareScanCheck.PREFS, Context.MODE_PRIVATE)
            val set = prefs.getStringSet(MalwareScanCheck.KEY_WHITELIST, emptySet()).orEmpty().toMutableSet()
            set.add(packageName)
            prefs.edit().putStringSet(MalwareScanCheck.KEY_WHITELIST, set).apply()
        }
    }

    // ---- screen protection ----

    fun blockScreenCapture(activity: Activity, enable: Boolean) {
        onActivityThread(activity) {
            if (enable) activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            else activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    fun isScreenCaptureBlocked(activity: Activity): Boolean =
        activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    /** API 31+: hide the window from accessibility overlays (needs `HIDE_OVERLAY_WINDOWS`). */
    fun blockOverlayWindows(activity: Activity, enable: Boolean): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return false
        return runCatching {
            onActivityThread(activity) { activity.window.setHideOverlayWindows(enable) }
            overlayBlocked = enable
            true
        }.getOrElse { false }
    }

    /** The platform has no getter; we report what we last set. */
    fun isOverlayWindowsBlocked(): Boolean = overlayBlocked

    /**
     * Screen-control blocking (Android 15+). There is no public SDK API; the platform
     * method is reached reflectively and the call is a no-op when unavailable.
     */
    fun blockScreenControl(activity: Activity, enable: Boolean): Boolean =
        invokePlatform(activity, "setScreenControlBlocked", enable) != null

    fun isScreenControlBlocked(activity: Activity): Boolean =
        invokePlatform(activity, "isScreenControlBlocked") as? Boolean ?: false

    private fun invokePlatform(activity: Activity, name: String, vararg args: Any?): Any? {
        for (target in listOf(activity, activity.window)) {
            val result = runCatching {
                target.javaClass.methods
                    .firstOrNull { it.name == name && it.parameterTypes.size == args.size }
                    ?.invoke(target, *args)
            }.getOrNull()
            if (result != null) return result
        }
        return null
    }

    private fun onActivityThread(activity: Activity, block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block() else activity.runOnUiThread(block)
    }

    /** Registers a call-state listener and reports `started` / `ongoing` / `stopped`. */
    internal object OngoingCallDetector {
        @Volatile private var callback: Any? = null

        @SuppressLint("MissingPermission")
        fun start(activity: Activity): Boolean {
            val context = activity.applicationContext
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
                Log.w(TAG, "Ongoing-call detection needs READ_PHONE_STATE; call detection disabled")
                return false
            }
            stop(context)
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager ?: return false
            return runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    val cb = object : TelephonyCallback(), TelephonyCallback.CallStateListener {
                        override fun onCallStateChanged(state: Int) = dispatch(state)
                    }
                    tm.registerTelephonyCallback(context.mainExecutor, cb)
                    callback = cb
                } else {
                    @Suppress("DEPRECATION")
                    val listener = object : PhoneStateListener() {
                        @Deprecated("Deprecated in Java")
                        override fun onCallStateChanged(state: Int, phoneNumber: String?) = dispatch(state)
                    }
                    tm.listen(listener, PhoneStateListener.LISTEN_CALL_STATE)
                    callback = listener
                }
                true
            }.getOrElse {
                Log.w(TAG, "Ongoing-call detection unavailable: $it")
                false
            }
        }

        fun stop(context: Context?) {
            val cb = callback ?: return
            callback = null
            val ctx = context ?: return
            runCatching {
                val tm = ctx.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager ?: return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && cb is TelephonyCallback) {
                    tm.unregisterTelephonyCallback(cb)
                } else if (cb is PhoneStateListener) {
                    @Suppress("DEPRECATION")
                    tm.listen(cb, PhoneStateListener.LISTEN_NONE)
                }
            }
        }

        private fun dispatch(state: Int) {
            val name = when (state) {
                TelephonyManager.CALL_STATE_RINGING -> "started"
                TelephonyManager.CALL_STATE_OFFHOOK -> "ongoing"
                else -> "stopped"
            }
            val payload = mapOf<String, Any?>("type" to "ongoingCall", "state" to name)
            onMain { callStateSink?.invoke(payload) }
        }
    }
}
