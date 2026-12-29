package com.tsinbei.rasp.core.catalog

/**
 * Apps that host other apps inside their own process (virtual machines, sandboxes, clones,
 * space switches). A guest app inherits the host's data directory and loses the per-app UID,
 * which is what [com.tsinbei.rasp.core.Threat.MultiInstance] reports.
 *
 * Names follow Duck Detector's `VirtualizationHostAppsCatalog` (Apache-2.0).
 */
internal object VirtualizationHostCatalog {
    val targets: List<Pair<String, String>> = listOf(
        "com.vmos.pro" to "VMOS Pro",
        "com.vmos.glb" to "VMOS",
        "com.vphonegaga.titan" to "VPhoneGaGa",
        "com.x8zs.sandbox" to "X8 Sandbox",
        "com.f1player" to "F1 VM",
        "com.lbe.parallel.intl" to "Parallel Space",
        "com.parallel.space.lite" to "Parallel Space Lite",
        "com.excean.gspace" to "GSpace",
        "io.virtualapp" to "VirtualApp",
        "io.va.exposed" to "VirtualXposed",
        "com.bly.dkplat" to "Dual Space",
        "com.genymotion.superuser" to "Genymotion",
    )

    val byPackage: Map<String, String> = targets.toMap()

    val allPackageNames: Set<String> = targets.map { it.first }.toSet()

    /** Tokens that appear in our own paths when we run inside such a host. */
    val hostTokens: Set<String> = setOf(
        "vmos", "vphonegaga", "x8zs", "f1player", "gspace", "virtualapp", "virtualxposed", "genymotion", "dkplat", "parallelspace", "dualspace",
    )

    /** Working directories the hosts leave on shared storage. */
    val specialPaths: Map<String, String> = targets.take(9).associate { (pkg, _) -> "/sdcard/Android/data/$pkg" to pkg }

    /** The host package named in one of our own paths, if any. */
    fun hostInPath(path: String): Pair<String, String>? {
        val normalized = path.lowercase()
        val collapsed = normalized.replace(Regex("[^a-z0-9]+"), "")
        return targets.firstOrNull { (pkg, name) ->
            val lower = name.lowercase()
            normalized.contains(pkg.lowercase()) || normalized.contains(lower) || collapsed.contains(lower.replace(" ", ""))
        }
    }
}
