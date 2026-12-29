package com.tsinbei.rasp.core.checks

import com.tsinbei.rasp.core.NativeCore
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Stage
import org.json.JSONObject

/**
 * Events produced by the Rust core: loaded-image scanning, Frida port, kernel root
 * markers, system properties, anonymous executable mappings, NTP drift. The Kotlin
 * adapter only converts them to the shared event model.
 */
internal object NativeScanCheck : Check {
    override fun run(ctx: RaspContext): List<RaspEvent> {
        val json = NativeCore.scan() ?: return emptyList()
        return runCatching {
            val events = JSONObject(json).optJSONArray("events") ?: return emptyList()
            (0 until events.length()).mapNotNull { i ->
                events.optJSONObject(i)?.let(RaspEvent::fromJson)
            }.map { it.copy(stage = Stage.FAST) }
        }.getOrDefault(emptyList())
    }
}
