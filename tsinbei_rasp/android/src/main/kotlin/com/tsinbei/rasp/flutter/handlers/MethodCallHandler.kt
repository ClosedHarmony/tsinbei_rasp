package com.tsinbei.rasp.flutter.handlers

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import com.tsinbei.rasp.core.RaspConfig
import com.tsinbei.rasp.core.RaspManager
import com.tsinbei.rasp.core.checks.AttestationCheck
import com.tsinbei.rasp.flutter.Utils
import com.tsinbei.rasp.flutter.dispatchers.ExecutionStateDispatcher
import com.tsinbei.rasp.flutter.dispatchers.ThreatDispatcher
import com.tsinbei.rasp.flutter.runResultCatching
import io.flutter.Log
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONException
import org.json.JSONObject

/** `com.tsinbei.rasp/methods` — same surface as upstream freeRASP, backed by the Rust/Kotlin core. */
internal class MethodCallHandler : MethodChannel.MethodCallHandler, LifecycleEventObserver {
    private var context: Context? = null
    private var methodChannel: MethodChannel? = null
    private val backgroundHandlerThread = HandlerThread("BackgroundThread").apply { start() }
    private val backgroundHandler = Handler(backgroundHandlerThread.looper)
    private val mainHandler = Handler(Looper.getMainLooper())
    private var isOngoingCallDetectionEnabled = false

    internal var activity: Activity? = null
        set(value) {
            if (field === value) return
            if (isOngoingCallDetectionEnabled) {
                RaspManager.OngoingCallDetector.stop(field)
                value?.let { RaspManager.OngoingCallDetector.start(it) }
            }
            field = value
        }

    companion object {
        private const val CHANNEL_NAME: String = "com.tsinbei.rasp/methods"
    }

    fun createMethodChannel(messenger: BinaryMessenger, context: Context) {
        methodChannel?.let {
            Log.i("MethodCallHandler", "Tried to create channel without disposing old one.")
            destroyMethodChannel()
        }
        methodChannel = MethodChannel(messenger, CHANNEL_NAME).also { it.setMethodCallHandler(this) }
        this.context = context
        ThreatDispatcher.install()
        ExecutionStateDispatcher.install()
    }

    fun destroyMethodChannel() {
        methodChannel?.setMethodCallHandler(null)
        methodChannel = null
        context = null
    }

    override fun onStateChanged(source: LifecycleOwner, event: Lifecycle.Event) {
        if (event == Lifecycle.Event.ON_DESTROY) backgroundHandlerThread.quitSafely()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "start" -> start(call, result)
            "attest" -> {
                val challenge = call.arguments as? ByteArray
                if (challenge == null || !backgroundHandler.post {
                    val proof = runCatching { AttestationCheck.evidence(challenge) }
                    mainHandler.post {
                        proof.fold({ result.success(it) }, { result.error("unavailable", "Key attestation unavailable", null) })
                    }
                }) result.error("unavailable", "Attestation worker unavailable", null)
            }
            "stop" -> {
                RaspManager.stop()
                ThreatDispatcher.reset()
                ExecutionStateDispatcher.reset()
                result.success(null)
            }
            "addToWhitelist" -> addToWhitelist(call, result)
            "getAppIcon" -> getAppIcon(call, result)
            "blockScreenCapture" -> blockScreenCapture(call, result)
            "isScreenCaptureBlocked" -> isScreenCaptureBlocked(result)
            "blockScreenControl" -> blockScreenControl(call, result)
            "isScreenControlBlocked" -> isScreenControlBlocked(result)
            "blockOverlayWindows" -> blockOverlayWindows(call, result)
            "isOverlayWindowsBlocked" -> isOverlayWindowsBlocked(result)
            "startOngoingCallDetection" -> startOngoingCallDetection(result)
            "stopOngoingCallDetection" -> stopOngoingCallDetection(result)
            "storeExternalId" -> storeExternalId(call, result)
            "removeExternalId" -> removeExternalId(result)
            "getExternalId" -> getExternalId(result)
            "decryptPackedData" -> decryptPackedData(result)
            else -> result.notImplemented()
        }
    }

    private fun start(call: MethodCall, result: MethodChannel.Result) = runResultCatching(result) {
        val json = call.argument<String>("config") ?: throw JSONException("Configuration is null")
        val config = RaspConfig(JSONObject(json))
        val ctx = context ?: throw IllegalStateException("Unable to start RASP - context is null")
        ThreatDispatcher.reset()
        ExecutionStateDispatcher.reset()
        RaspManager.start(ctx, config)
        result.success(null)
    }

    private fun addToWhitelist(call: MethodCall, result: MethodChannel.Result) = runResultCatching(result) {
        call.argument<String>("packageName")?.let { RaspManager.addToWhitelist(it) }
        result.success(null)
    }

    private fun getAppIcon(call: MethodCall, result: MethodChannel.Result) = runResultCatching(result) {
        val packageName = call.argument<String>("packageName") ?: throw NullPointerException("Package name cannot be null.")
        backgroundHandler.post {
            val appIcon = context?.let { Utils.parseIconBase64(it, packageName) }
            mainHandler.post { result.success(appIcon) }
        }
    }

    private fun blockScreenCapture(call: MethodCall, result: MethodChannel.Result) = runResultCatching(result) {
        val enable = call.argument<Boolean>("enable") ?: throw NullPointerException("Enable flag cannot be null.")
        RaspManager.blockScreenCapture(requireActivity("block screen capture"), enable)
        result.success(null)
    }

    private fun isScreenCaptureBlocked(result: MethodChannel.Result) = runResultCatching(result) {
        result.success(RaspManager.isScreenCaptureBlocked(requireActivity("check screen capture state")))
    }

    private fun blockScreenControl(call: MethodCall, result: MethodChannel.Result) = runResultCatching(result) {
        val enable = call.argument<Boolean>("enable") ?: throw NullPointerException("Enable flag cannot be null.")
        result.success(RaspManager.blockScreenControl(requireActivity("block screen control"), enable))
    }

    private fun isScreenControlBlocked(result: MethodChannel.Result) = runResultCatching(result) {
        result.success(RaspManager.isScreenControlBlocked(requireActivity("check screen control state")))
    }

    private fun blockOverlayWindows(call: MethodCall, result: MethodChannel.Result) = runResultCatching(result) {
        val enable = call.argument<Boolean>("enable") ?: throw NullPointerException("Enable flag cannot be null.")
        result.success(RaspManager.blockOverlayWindows(requireActivity("block overlay windows"), enable))
    }

    private fun isOverlayWindowsBlocked(result: MethodChannel.Result) = runResultCatching(result) {
        result.success(RaspManager.isOverlayWindowsBlocked())
    }

    @SuppressLint("MissingPermission")
    private fun startOngoingCallDetection(result: MethodChannel.Result) = runResultCatching(result) {
        val activity = requireActivity("start ongoing call detection")
        if (RaspManager.OngoingCallDetector.start(activity)) isOngoingCallDetectionEnabled = true
        result.success(null)
    }

    private fun stopOngoingCallDetection(result: MethodChannel.Result) = runResultCatching(result) {
        if (isOngoingCallDetectionEnabled) {
            RaspManager.OngoingCallDetector.stop(activity)
            isOngoingCallDetectionEnabled = false
        }
        result.success(null)
    }

    private fun storeExternalId(call: MethodCall, result: MethodChannel.Result) = runResultCatching(result) {
        val data = call.argument<String>("data") ?: throw NullPointerException("External ID data cannot be null.")
        RaspManager.storeExternalId(data)
        result.success(null)
    }

    private fun removeExternalId(result: MethodChannel.Result) = runResultCatching(result) {
        RaspManager.removeExternalId()
        result.success(null)
    }

    private fun getExternalId(result: MethodChannel.Result) = runResultCatching(result) {
        result.success(RaspManager.externalId())
    }

    /** Upstream packs suspicious-app data for Talsec's backend; this fork has none to unpack for. */
    private fun decryptPackedData(result: MethodChannel.Result) = runResultCatching(result) {
        result.error("packed-data-failure", "Not supported by this fork: there is no Talsec backend to unpack data for.", null)
    }

    private fun requireActivity(action: String): Activity =
        activity ?: throw IllegalStateException("Unable to $action - activity is null")
}
