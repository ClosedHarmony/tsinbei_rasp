package com.tsinbei.rasp.flutter.dispatchers

import android.os.Handler
import android.os.Looper
import com.tsinbei.rasp.core.RaspExecutionStateEvent
import com.tsinbei.rasp.core.RaspManager
import io.flutter.plugin.common.EventChannel.EventSink
import java.util.concurrent.ConcurrentHashMap

/** Forwards execution-state codes from the pipeline to the Dart `execution_state` channel. */
internal object ExecutionStateDispatcher {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val seen = ConcurrentHashMap.newKeySet<Int>()
    private val cache = mutableListOf<Int>()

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

    fun install() {
        RaspManager.executionStateSink = ::dispatch
    }

    fun reset() {
        mainHandler.removeCallbacksAndMessages(null)
        seen.clear()
        synchronized(cache) { cache.clear() }
    }

    fun onResume() {
        isAppInForeground = true
        if (eventSink != null) flushCache()
    }

    fun onPause() {
        isAppInForeground = false
    }

    fun dispatch(code: Int) {
        if (!seen.add(code)) return
        val sink = eventSink
        if (isAppInForeground && sink != null) {
            mainHandler.post { sink.success(code) }
        } else {
            synchronized(cache) { cache.add(code) }
        }
    }

    private fun flushCache() {
        val sink = eventSink ?: return
        val pending = synchronized(cache) { cache.toList().also { cache.clear() } }
        pending.forEach { code -> mainHandler.post { sink.success(code) } }
    }
}
