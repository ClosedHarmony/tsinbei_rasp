package com.tsinbei.rasp.flutter.dispatchers

import android.os.Handler
import android.os.Looper
import com.tsinbei.rasp.core.RaspManager
import io.flutter.plugin.common.EventChannel.EventSink
import java.util.concurrent.ConcurrentHashMap

/**
 * Single bridge between the detection pipeline and the Dart event channel. The pipeline
 * hands over full event maps (`RaspEvent.toFlutterMap()`); this layer de-duplicates per
 * session, caches payloads while Dart is not listening or the app is in the background,
 * and flushes them on resume.
 */
internal object ThreatDispatcher {
    private const val MAX_CACHE = 256
    private val mainHandler = Handler(Looper.getMainLooper())
    private val seen = ConcurrentHashMap.newKeySet<String>()
    private val threatCache = mutableListOf<Map<String, Any?>>()
    private val malwareCache = mutableListOf<Map<String, Any?>>()
    private val callStateCache = mutableListOf<Map<String, Any?>>()
    private val lastCallState = java.util.concurrent.atomic.AtomicReference<String?>(null)

    @Volatile
    private var isAppInForeground = false

    @Volatile
    var eventSink: EventSink? = null
        set(value) {
            field = value
            if (value != null) {
                isAppInForeground = true
                flushCache()
            }
        }

    /** Wires the pipeline sinks once; safe to call repeatedly. */
    fun install() {
        RaspManager.eventSink = ::dispatch
        RaspManager.malwareSink = ::dispatchMalware
        RaspManager.callStateSink = ::dispatchOngoingCall
    }

    /** New session: forget what has been reported so far. */
    fun reset() {
        mainHandler.removeCallbacksAndMessages(null)
        seen.clear()
        lastCallState.set(null)
        synchronized(threatCache) { threatCache.clear() }
        synchronized(malwareCache) { malwareCache.clear() }
        synchronized(callStateCache) { callStateCache.clear() }
    }

    fun onResume() {
        isAppInForeground = true
        if (eventSink != null) flushCache()
    }

    fun onPause() {
        isAppInForeground = false
    }

    /** Threat event map from the pipeline (or from the screen protector). */
    fun dispatch(payload: Map<String, Any?>) {
        if (payload["type"] == "health") return deliver("health", payload, threatCache)
        if (seen.size >= MAX_CACHE) seen.clear()
        val key = "threat|${payload["threat"]}|${payload["reason"]}|${payload["details"]}"
        if (!seen.add(key)) return
        deliver(key, payload, threatCache)
    }

    /** `{"type": "malware", "suspiciousApps": [...]}`; an identical result set is reported once per session. */
    fun dispatchMalware(payload: Map<String, Any?>) {
        val apps = payload["suspiciousApps"] as? List<Map<String, Any?>> ?: emptyList()
        if (apps.isEmpty()) return
        val key = "malware|" + apps.mapNotNull { (it["packageInfo"] as? Map<*, *>)?.get("packageName") as? String }.sorted().joinToString(",")
        if (!seen.add(key)) return
        deliver(key, payload, malwareCache)
    }

    /** `{"type": "ongoingCall", "state": ...}`; only state changes are delivered. */
    fun dispatchOngoingCall(payload: Map<String, Any?>) {
        val state = payload["state"] as? String ?: return
        if (lastCallState.getAndSet(state) == state) return
        deliver("call|$state", payload, callStateCache)
    }

    private fun deliver(key: String, payload: Map<String, Any?>, cache: MutableList<Map<String, Any?>>) {
        val sink = eventSink
        if (isAppInForeground && sink != null) {
            mainHandler.post { sink.success(payload) }
        } else {
            synchronized(cache) { if (cache.size < MAX_CACHE) cache.add(payload) }
        }
    }

    private fun flushCache() {
        val sink = eventSink ?: return
        val pending = synchronized(threatCache) { threatCache.toList().also { threatCache.clear() } } +
            synchronized(malwareCache) { malwareCache.toList().also { malwareCache.clear() } } +
            synchronized(callStateCache) { callStateCache.toList().also { callStateCache.clear() } }
        pending.forEach { payload -> mainHandler.post { sink.success(payload) } }
    }
}
