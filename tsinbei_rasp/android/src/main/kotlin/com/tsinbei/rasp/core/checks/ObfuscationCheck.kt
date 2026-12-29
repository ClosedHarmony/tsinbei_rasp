package com.tsinbei.rasp.core.checks

import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat
import java.io.File

/**
 * Build hygiene of the Flutter bundle: a release build must be obfuscated and must not
 * carry the debug-mode Dart kernel snapshot.
 */
internal object ObfuscationCheck : Check {
    /** Files only present in debug / profile builds (JIT kernel, VM service). */
    private val DEBUG_SNAPSHOTS = setOf("kernel_blob.bin", "vm_snapshot_data", "isolate_snapshot_data", "vmservice_snapshot.dill")

    /** Unobfuscated AOT snapshots keep `package:` library URIs for stack traces. */
    private val MARKER = "package:".toByteArray()
    private const val MARKER_THRESHOLD = 3

    override fun run(ctx: RaspContext): List<RaspEvent> {
        if (ctx.isDebugBuild) return emptyList()
        val out = mutableListOf<RaspEvent>()

        val assets = runCatching { ctx.context.assets.list("flutter_assets")?.toSet() }.getOrNull()
        val debugFiles = assets?.filter { it in DEBUG_SNAPSHOTS }.orEmpty()
        if (debugFiles.isNotEmpty()) {
            out += ctx.event(
                Stage.FAST, Threat.ObfuscationIssues, Severity.WARNING, "debug_snapshot_bundled",
                "files" to debugFiles.joinToString(","),
            )
        }

        val libapp = File(ctx.app.nativeLibraryDir, "libapp.so")
        if (libapp.isFile) {
            val count = countOccurrences(libapp, MARKER)
            if (count >= MARKER_THRESHOLD) {
                out += ctx.event(
                    Stage.FAST, Threat.ObfuscationIssues, Severity.WARNING, "aot_snapshot_not_obfuscated",
                    "packageUris" to "$count", "path" to libapp.path,
                )
            }
        }
        return out
    }

    private fun countOccurrences(file: File, needle: ByteArray): Int {
        if (!file.isFile || needle.isEmpty()) return 0
        var count = 0
        file.inputStream().use { input ->
            val buffer = ByteArray(1 shl 16)
            var carry = ByteArray(0)
            while (true) {
                val n = input.read(buffer)
                if (n <= 0) break
                val window = carry + buffer.copyOf(n)
                var i = 0
                while (i <= window.size - needle.size) {
                    if (matchesAt(window, i, needle)) {
                        count++
                        i += needle.size
                    } else {
                        i++
                    }
                }
                carry = window.copyOfRange(maxOf(0, window.size - needle.size + 1), window.size)
            }
        }
        return count
    }

    private fun matchesAt(buffer: ByteArray, offset: Int, needle: ByteArray): Boolean {
        for (k in needle.indices) {
            if (buffer[offset + k] != needle[k]) return false
        }
        return true
    }
}
