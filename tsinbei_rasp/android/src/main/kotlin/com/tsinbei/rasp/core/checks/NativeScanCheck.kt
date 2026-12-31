package com.tsinbei.rasp.core.checks

import com.tsinbei.rasp.core.NativeCore
import com.tsinbei.rasp.core.RaspEvent
import org.json.JSONObject

/**
 * Events produced by the Rust core: loaded-image scanning, Frida port, kernel root
 * markers, system properties, anonymous executable mappings, NTP drift. The Kotlin
 * adapter only converts them to the shared event model.
 */
internal object NativeScanCheck : Check {
    override fun run(ctx: RaspContext): List<RaspEvent> {
        val events = JSONObject(checkNotNull(NativeCore.scan())).getJSONArray("events")
        return (0 until events.length()).mapNotNull { i ->
            runCatching { RaspEvent.fromJson(events.getJSONObject(i)) }.getOrNull()
                .also { if (it == null) ctx.complete = false }
        }
    }
}
