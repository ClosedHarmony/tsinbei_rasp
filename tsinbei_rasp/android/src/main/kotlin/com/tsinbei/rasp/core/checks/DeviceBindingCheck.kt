package com.tsinbei.rasp.core.checks

import android.content.Context
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.interfaces.RSAPublicKey

/**
 * Clone detection (freeRASP `deviceBinding`): an AndroidKeyStore key that cannot leave the
 * device, plus `ANDROID_ID`. Preferences survive a backup-restore while Keystore keys do not,
 * so a recorded key that is gone means the app data was copied to another device.
 */
internal object DeviceBindingCheck : Check {
    const val PREFS = "com.tsinbei.rasp.binding"
    private const val ALIAS = "rasp_device_binding"
    private const val KEY_PUBKEY_HASH = "pubkey_sha256"
    private const val KEY_ANDROID_ID = "android_id"

    override fun run(ctx: RaspContext): List<RaspEvent> {
        // freeRASP evaluates binding only in production builds; debug installs roam freely.
        if (!ctx.config.isProd) return emptyList()
        val prefs = ctx.context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val out = mutableListOf<RaspEvent>()

        val storedKey = prefs.getString(KEY_PUBKEY_HASH, null)
        val currentKey = publicKeyHash()
        when {
            storedKey != null && currentKey == null -> out += ctx.event(Stage.CRITICAL, Threat.DeviceBinding, Severity.CRITICAL, "keystore_key_missing")
            storedKey != null && currentKey != null && currentKey != storedKey -> out += ctx.event(Stage.CRITICAL, Threat.DeviceBinding, Severity.CRITICAL, "keystore_key_changed")
            else -> Unit
        }

        // Older versions stored the settings key name. Establish a new baseline once.
        val storedAndroidId = prefs.getString(KEY_ANDROID_ID, null)?.takeUnless { it == Settings.Secure.ANDROID_ID }
        val androidId = Settings.Secure.getString(ctx.context.contentResolver, Settings.Secure.ANDROID_ID)
            ?.takeIf { it.isNotBlank() }?.let { id ->
                MessageDigest.getInstance("SHA-256").digest(id.toByteArray()).joinToString("") { "%02x".format(it) }
            }
        if (androidId == null) ctx.complete = false
        if (storedAndroidId != null && androidId != null && androidId != storedAndroidId) {
            out += ctx.event(Stage.CRITICAL, Threat.DeviceBinding, Severity.WARNING, "android_id_changed")
        }

        if (storedKey == null) {
            val initial = currentKey ?: if (createKey()) publicKeyHash() else null
            if (initial == null) ctx.complete = false
            else prefs.edit().putString(KEY_PUBKEY_HASH, initial).apply()
        }
        if (storedAndroidId == null && androidId != null) {
            prefs.edit().putString(KEY_ANDROID_ID, androidId).apply()
        }
        return out
    }

    /** SHA-256 (hex) of the binding key's public modulus, or null when the key does not exist. */
    private fun publicKeyHash(): String? = runCatching {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(ALIAS)) return null
        val publicKey = ks.getCertificate(ALIAS)?.publicKey as? RSAPublicKey ?: return null
        MessageDigest.getInstance("SHA-256").digest(publicKey.modulus.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }.getOrNull()

    private fun createKey(): Boolean = runCatching {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
        generator.initialize(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build(),
        )
        generator.generateKeyPair()
        true
    }.getOrDefault(false)
}
