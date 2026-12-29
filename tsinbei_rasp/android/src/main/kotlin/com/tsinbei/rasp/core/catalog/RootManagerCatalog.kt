package com.tsinbei.rasp.core.catalog

/**
 * Installed-app identity of every mainstream root manager family. The anchors survive a
 * package rename: the KernelSU family's kernel only accepts a manager signed with the key it
 * was compiled with, the daemons ship as `lib*.so` in the app's native library directory, and
 * the Application class keeps its code namespace when only the `applicationId` changes.
 *
 * Fingerprints are the defaults of each family's `kernel/Kbuild` or `manager_sign.h`, taken
 * from Duck Detector's `RootManagerCatalog` (Apache-2.0) at the revisions it documents.
 */
internal data class CertFingerprint(val sizeBytes: Int, val sha256: String)

internal data class RootManagerFamily(
    val id: String,
    val packageNames: Set<String>,
    val codeNamespaces: Set<String>,
    val applicationClassSuffixes: Set<String>,
    val labelPrefixes: Set<String>,
    val certs: Set<CertFingerprint>,
    val nativePayloads: Set<String>,
)

internal object RootManagerCatalog {
    private const val KSUD = "libksud.so"
    private const val KERNEL_SU_APPLICATION = ".KernelSUApplication"

    val families: List<RootManagerFamily> = listOf(
        RootManagerFamily(
            id = "KernelSU",
            packageNames = setOf("me.weishu.kernelsu", "io.github.a13e300.mksu"),
            codeNamespaces = setOf("me.weishu.kernelsu"),
            applicationClassSuffixes = setOf(KERNEL_SU_APPLICATION),
            labelPrefixes = setOf("KernelSU"),
            certs = setOf(
                CertFingerprint(827, "c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6"),
                CertFingerprint(885, "484fcba6e6c43b1fb09700633bf2fb4758f13cb0b2f4457b80d075084b26c588"),
            ),
            nativePayloads = setOf(KSUD),
        ),
        RootManagerFamily(
            id = "KernelSU-Next",
            packageNames = setOf("com.rifsxd.ksunext"),
            codeNamespaces = setOf("com.rifsxd.ksunext"),
            applicationClassSuffixes = setOf(KERNEL_SU_APPLICATION),
            labelPrefixes = setOf("KernelSU-Next"),
            certs = setOf(CertFingerprint(998, "79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7")),
            nativePayloads = setOf(KSUD),
        ),
        RootManagerFamily(
            id = "SukiSU",
            packageNames = setOf("com.sukisu.ultra"),
            codeNamespaces = setOf("com.sukisu.ultra"),
            applicationClassSuffixes = setOf(KERNEL_SU_APPLICATION),
            labelPrefixes = setOf("SukiSU"),
            certs = setOf(CertFingerprint(860, "947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef")),
            nativePayloads = setOf(KSUD),
        ),
        RootManagerFamily(
            id = "ReSukiSU",
            packageNames = setOf("com.resukisu.resukisu"),
            codeNamespaces = setOf("org.bakasu.bakasu", "com.resukisu.resukisu"),
            applicationClassSuffixes = setOf(KERNEL_SU_APPLICATION),
            labelPrefixes = setOf("ReSukiSU", "BakaSU"),
            certs = setOf(CertFingerprint(887, "d3469712b6214462764a1d8d3e5cbe1d6819a0b629791b9f4101867821f1df64")),
            nativePayloads = setOf(KSUD),
        ),
        RootManagerFamily(
            id = "APatch",
            packageNames = setOf("me.bmax.apatch"),
            codeNamespaces = setOf("me.bmax.apatch"),
            applicationClassSuffixes = setOf(".APApplication"),
            labelPrefixes = setOf("APatch"),
            // KernelPatch authorises the manager by its superkey, so no certificate is published.
            certs = emptySet(),
            nativePayloads = setOf("libapd.so", "libkptools.so", "libkpatch.so"),
        ),
        RootManagerFamily(
            id = "SKRoot",
            packageNames = setOf("com.linux.permissionmanager"),
            codeNamespaces = setOf("com.linux.permissionmanager"),
            applicationClassSuffixes = emptySet(),
            labelPrefixes = setOf("SKRoot"),
            certs = emptySet(),
            nativePayloads = emptySet(),
        ),
        RootManagerFamily(
            id = "Magisk",
            packageNames = setOf("com.topjohnwu.magisk", "io.github.vvb2060.magisk"),
            codeNamespaces = setOf("com.topjohnwu.magisk"),
            applicationClassSuffixes = emptySet(),
            labelPrefixes = setOf("Magisk"),
            // A repackaged (hidden) Magisk randomises package, label and class names and re-signs.
            certs = emptySet(),
            nativePayloads = setOf("libmagisk.so", "libmagiskinit.so"),
        ),
    )

    val allPackageNames: Set<String> = families.flatMap { it.packageNames }.toSet()

    fun byPackageName(pkg: String): RootManagerFamily? = families.firstOrNull { pkg in it.packageNames }
}
