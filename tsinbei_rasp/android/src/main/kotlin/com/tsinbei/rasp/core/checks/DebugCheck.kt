package com.tsinbei.rasp.core.checks

import android.os.Debug
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat

/**
 * Debugger detection through the Java runtime plus `/proc`. Both paths are kept because
 * `Debug.isDebuggerConnected` is a trivial Frida target while `/proc` reads are not.
 * Re-run in the postponed phase so a debugger attached after start is still caught.
 */
internal object DebugCheck : Check {
    override fun run(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        if (Debug.isDebuggerConnected()) {
            out += ctx.event(Stage.FAST, Threat.Debug, Severity.CRITICAL, "debugger_connected")
        }
        if (ctx.isDebugBuild) {
            out += ctx.event(Stage.FAST, Threat.Debug, Severity.WARNING, "app_debuggable")
        }
        // ptrace is per thread: the thread-group leader's TracerPid alone misses a thread-level attach.
        tracedThreads().forEach { (tid, tracer) ->
            out += ctx.event(
                Stage.FAST, Threat.Debug, Severity.CRITICAL, "tracer_pid",
                "tid" to "$tid", "tracerPid" to "$tracer",
            )
        }
        return out
    }

    private fun tracedThreads(): List<Pair<Int, Int>> {
        val out = mutableListOf<Pair<Int, Int>>()
        val dir = java.io.File("/proc/self/task")
        val entries = runCatching { dir.list() }.getOrNull() ?: return out
        for (tid in entries) {
            val status = readProc("/proc/self/task", tid, "status") ?: continue
            val tracer = statusValue(status, "TracerPid")?.toIntOrNull() ?: continue
            val tidInt = tid.toIntOrNull() ?: continue
            if (tracer != 0) out += tidInt to tracer
        }
        return out
    }
}
