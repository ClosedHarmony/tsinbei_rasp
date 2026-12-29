package com.tsinbei.rasp.flutter.handlers

import com.tsinbei.rasp.flutter.dispatchers.ThreatDispatcher
import io.flutter.Log
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel

/** `com.tsinbei.rasp/events` — threat maps plus malware / ongoing-call payloads. */
internal class StreamHandler : EventChannel.StreamHandler {
    private var eventChannel: EventChannel? = null

    companion object {
        private const val CHANNEL_NAME: String = "com.tsinbei.rasp/events"
    }

    internal fun createEventChannel(messenger: BinaryMessenger) {
        if (eventChannel != null) {
            Log.i("StreamHandler", "Tried to create channel without disposing old one.")
            destroyEventChannel()
        }
        eventChannel = EventChannel(messenger, CHANNEL_NAME).also { it.setStreamHandler(this) }
    }

    internal fun destroyEventChannel() {
        eventChannel?.setStreamHandler(null)
        eventChannel = null
        ThreatDispatcher.eventSink = null
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        events?.let { ThreatDispatcher.eventSink = it }
    }

    override fun onCancel(arguments: Any?) {
        ThreatDispatcher.eventSink = null
    }
}
