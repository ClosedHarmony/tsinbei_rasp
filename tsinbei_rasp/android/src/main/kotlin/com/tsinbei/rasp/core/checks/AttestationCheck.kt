package com.tsinbei.rasp.core.checks

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate

/**
 * Hardware-backed key attestation (Android 8+). The Keymaster extension carries the
 * kernel's own view of the boot chain — verified boot state, device locked flag, patch
 * levels — which user-land hooks cannot forge, plus whether the key lives in the TEE.
 */
internal object AttestationCheck : Check {
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17"

    // AuthorizationList tags (context class, EXPLICIT)
    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_OS_VERSION = 705
    private const val TAG_OS_PATCH_LEVEL = 706
    private const val TAG_VENDOR_PATCH_LEVEL = 718
    private const val TAG_BOOT_PATCH_LEVEL = 719

    /** Keymaster SecurityLevel (attestation enum): software keys are never hardware-backed. */
    private const val LEVEL_SOFTWARE = 0L
    private const val BOOT_STATE_VERIFIED = 0L

    private data class RootOfTrust(val verifiedBootKey: String, val deviceLocked: Boolean, val verifiedBootState: Long)

    override fun run(ctx: RaspContext): List<RaspEvent> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return emptyList()
        val alias = "rasp_attestation_${System.nanoTime()}"
        val challenge = ByteArray(16).also { SecureRandom().nextBytes(it) }
        return try {
            val chain = generateAttestedKey(alias, challenge)
            parse(ctx, chain, challenge) + hardwareBacked(ctx, alias)
        } catch (t: Throwable) {
            ctx.complete = false
            listOf(
                ctx.event(
                    Stage.CRITICAL, Threat.SecureHardwareNotAvailable, Severity.INFO, "attestation_unavailable",
                    "error" to t.javaClass.simpleName,
                ),
            )
        } finally {
            runCatching { keyStore().deleteEntry(alias) }
        }
    }

    fun evidence(challenge: ByteArray): List<ByteArray> {
        require(Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && challenge.size in 16..128)
        val alias = "rasp_proof_${java.util.UUID.randomUUID()}"
        return try {
            generateAttestedKey(alias, challenge).map { it.encoded }.also { require(it.size >= 2) }
        } finally {
            keyStore().deleteEntry(alias)
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun generateAttestedKey(alias: String, challenge: ByteArray): List<X509Certificate> {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setKeySize(2048)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
            .setAttestationChallenge(challenge)
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE)
        generator.initialize(spec)
        generator.generateKeyPair()
        return keyStore().getCertificateChain(alias).map { it as X509Certificate }
    }

    private fun parse(ctx: RaspContext, chain: List<X509Certificate>, challenge: ByteArray): List<RaspEvent> {
        val leaf = chain.firstOrNull() ?: return emptyList()
        val ext = runCatching { leaf.getExtensionValue(KEY_DESCRIPTION_OID) }.getOrNull()
            ?: return emptyList() // no attestation extension
        val top = Der(ext)
        val outer = top.read() ?: return emptyList()
        val kd = top.content(outer) // OCTET STRING wrapping the KeyDescription SEQUENCE
        val seq = kd.read() ?: return emptyList()
        val d = kd.content(seq)

        // KeyDescription ::= SEQUENCE { attestationVersion, attestationSecurityLevel,
        //   keymasterVersion, keymasterSecurityLevel, attestationChallenge, uniqueId,
        //   softwareEnforced AuthorizationList, teeEnforced AuthorizationList }
        d.read() // attestationVersion
        val attestationLevel = d.read()?.let { d.intValue(it) }
        d.read() // keymasterVersion
        val keymasterLevel = d.read()?.let { d.intValue(it) }
        val attestedChallenge = d.read()?.let { d.bytes(it) }
        d.read() // uniqueId
        val softwareEnforced = d.read()
        val teeEnforced = d.read()
        val lists = listOfNotNull(teeEnforced, softwareEnforced)

        val facts = linkedMapOf<String, String>()
        attestationLevel?.let { facts["attestationSecurityLevel"] = "$it" }
        keymasterLevel?.let { facts["keymasterSecurityLevel"] = "$it" }
        facts["chainLength"] = "${chain.size}"
        lists.firstNotNullOfOrNull { d.content(it).tag(TAG_ROOT_OF_TRUST) }
            ?.let { facts["verifiedBootKey"] = d.content(it).rootOfTrust(d).verifiedBootKey }
        for (list in lists) {
            d.content(list).patchLevels(d).forEach { (k, v) -> facts.putIfAbsent(k, v) }
        }

        val rootOfTrust = lists.firstNotNullOfOrNull { l ->
            d.content(l).tag(TAG_ROOT_OF_TRUST)?.let { e -> d.content(e).rootOfTrust(d) }
        } ?: return emptyList()

        val out = mutableListOf<RaspEvent>()
        if (attestedChallenge != null && !attestedChallenge.contentEquals(challenge)) {
            out += ctx.event(Stage.CRITICAL, Threat.AppIntegrity, Severity.CRITICAL, "attestation_challenge_mismatch")
        }
        if (attestationLevel == LEVEL_SOFTWARE) {
            out += ctx.event(Stage.CRITICAL, Threat.SecureHardwareNotAvailable, Severity.WARNING, "software_attestation", *facts.toList().toTypedArray())
        }
        if (!rootOfTrust.deviceLocked) {
            out += ctx.event(Stage.CRITICAL, Threat.Bootloader, Severity.WARNING, "bootloader_unlocked", *facts.toList().toTypedArray())
        }
        if (rootOfTrust.verifiedBootState != BOOT_STATE_VERIFIED) {
            out += ctx.event(
                Stage.CRITICAL, Threat.Bootloader, Severity.WARNING, "verified_boot_state",
                *facts.toList().toTypedArray(), "state" to bootStateName(rootOfTrust.verifiedBootState),
            )
        }
        return out
    }

    /** First context-class element with the given tag number in this list. */
    private fun Der.tag(number: Int): Der.Element? {
        while (!eof()) {
            val e = read() ?: break
            if (e.isContext && e.number == number) return e
        }
        return null
    }

    /** `[704] EXPLICIT SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN, verifiedBootState ENUMERATED, ... }`. */
    private fun Der.rootOfTrust(parent: Der): RootOfTrust {
        val first = read() ?: throw IllegalArgumentException("empty RootOfTrust")
        val r = if (first.isSequence) parent.content(first) else parent.let { Der(parent.bytes(first)) }
        val bootKey = r.read()?.let { parent.bytes(it) }?.let(::hex).orEmpty()
        val locked = r.read()?.let { parent.bytes(it) }?.firstOrNull()?.let { it != 0.toByte() } ?: false
        val state = r.read()?.let { parent.intValue(it) } ?: -1L
        return RootOfTrust(bootKey, locked, state)
    }

    /** OS / patch levels are `[tag] EXPLICIT INTEGER` entries of the AuthorizationList. */
    private fun Der.patchLevels(parent: Der): List<Pair<String, String>> {
        val out = mutableListOf<Pair<String, String>>()
        while (!eof()) {
            val e = read() ?: break
            if (!e.isContext || !e.constructed) continue
            val value = runCatching { parent.content(e).read()?.let { parent.intValue(it) } }.getOrNull() ?: continue
            when (e.number) {
                TAG_OS_VERSION -> out += "osVersion" to "${value / 10000}.${(value / 100) % 100}.${value % 100}"
                TAG_OS_PATCH_LEVEL -> out += "osPatchLevel" to "%04d-%02d".format(value / 100, value % 100)
                TAG_VENDOR_PATCH_LEVEL -> out += "vendorPatchLevel" to "%04d-%02d".format(value / 100, value % 100)
                TAG_BOOT_PATCH_LEVEL -> out += "bootPatchLevel" to "%04d-%02d".format(value / 100, value % 100)
            }
        }
        return out
    }

    private fun hardwareBacked(ctx: RaspContext, alias: String): List<RaspEvent> {
        val entry = runCatching { keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry }.getOrNull()
            ?: return emptyList()
        val info = runCatching {
            KeyFactory.getInstance(entry.privateKey.algorithm, KEYSTORE).getKeySpec(entry.privateKey, KeyInfo::class.java) as KeyInfo
        }.getOrNull() ?: return emptyList()
        val out = mutableListOf<RaspEvent>()
        if (!info.isInsideSecureHardware) {
            out += ctx.event(Stage.CRITICAL, Threat.SecureHardwareNotAvailable, Severity.WARNING, "key_not_hardware_backed")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && info.securityLevel == KeyProperties.SECURITY_LEVEL_SOFTWARE) {
            out += ctx.event(Stage.CRITICAL, Threat.SecureHardwareNotAvailable, Severity.WARNING, "software_keymaster")
        }
        return out
    }

    private fun bootStateName(state: Long) = when (state) {
        0L -> "verified"
        1L -> "selfSigned"
        2L -> "unverified"
        3L -> "failed"
        else -> "unknown"
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}
