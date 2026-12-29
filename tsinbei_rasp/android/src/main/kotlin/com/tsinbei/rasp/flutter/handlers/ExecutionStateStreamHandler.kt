package com.tsinbei.rasp.flutter.handlers

import com.tsinbei.rasp.flutter.dispatchers.ExecutionStateDispatcher
import io.flutter.Log
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel

/** `com.tsinbei.rasp/execution_state` — fast / critical / postponed phase announcements. */
internal class ExecutionStateStreamHandler : EventChannel.StreamHandler {
    private var eventChannel: EventChannel? = null

    companion object {
        private const val CHANNEL_NAME: String = "com.tsinbei.rasp/execution_state"
    }

    internal fun createEventChannel(messenger: BinaryMessenger) {
        if (eventChannel != null) {
            Log.i("ExecutionStateStreamHandler", "Tried to create channel without disposing old one.")
            destroyEventChannel()
        }
        eventChannel = EventChannel(messenger, CHANNEL_NAME).also { it.setStreamHandler(this) }
    }

    internal fun destroyEventChannel() {
        eventChannel?.setStreamHandler(null)
        eventChannel = null
        ExecutionStateDispatcher.eventSink = null
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        events?.let { ExecutionStateDispatcher.eventSink = it }
    }

    override fun onCancel(arguments: Any?) {
        ExecutionStateDispatcher.eventSink = null
    }
}
