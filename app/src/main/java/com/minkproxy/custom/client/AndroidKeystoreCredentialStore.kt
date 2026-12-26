package com.minkproxy.custom.client

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import com.minkproxy.custom.crypto.ApiCrypto
import com.minkproxy.custom.crypto.Base64Url
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Android Keystore backed implementation of [SecureCredentialStore].
 *
 * On Android 6.0+ (API 23+), encrypts all stored credentials and the stable HWID using an
 * AES-256-GCM key held in `AndroidKeyStore` (hardware-backed when supported by TEE/StrongBox),
 * storing random-IV authenticated ciphertexts in `MODE_PRIVATE` SharedPreferences without relying
 * on deprecated `androidx.security:security-crypto`.
 *
 * On legacy Android 5.x (API 21–22, `otherLegacy` flavor), falls back cleanly to an app-private
 * AES-256-GCM key persisted inside `MODE_PRIVATE` SharedPreferences so `minSdk = 21` builds with
 * zero `NewApi` lint issues.
 */
class AndroidKeystoreCredentialStore(
    context: Context,
    prefsName: String = DEFAULT_PREFS_NAME,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : SecureCredentialStore {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences = appContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    private val lock = Any()
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    override fun getOrCreateHwid(): String = synchronized(lock) {
        readDecryptedString(KEY_HWID)?.takeIf { it.isNotBlank() }?.let { return@synchronized it }
        val fresh = generateStableHwid()
        writeEncryptedString(KEY_HWID, fresh)
        fresh
    }

    override fun loadCredentials(): StoredCredentials? = synchronized(lock) {
        val raw = readDecryptedString(KEY_CREDENTIALS) ?: return@synchronized null
        runCatching { json.decodeFromString<StoredCredentials>(raw) }.getOrNull()
    }

    override fun saveCredentials(credentials: StoredCredentials) = synchronized(lock) {
        val encoded = json.encodeToString(credentials)
        writeEncryptedString(KEY_CREDENTIALS, encoded)
    }

    override fun clearCredentials() = synchronized(lock) {
        prefs.edit()
            .remove(KEY_CREDENTIALS)
            .remove(KEY_LAST_ACKED_ALERT_AT)
            .apply()
    }

    override fun getLastAckedAlertAt(): String? = synchronized(lock) {
        readDecryptedString(KEY_LAST_ACKED_ALERT_AT)
    }

    override fun setLastAckedAlertAt(isoTimestamp: String) = synchronized(lock) {
        writeEncryptedString(KEY_LAST_ACKED_ALERT_AT, isoTimestamp)
    }

    private fun writeEncryptedString(prefKey: String, plaintext: String) {
        val secretKey = getOrCreateSecretKey()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        val iv: ByteArray
        val ciphertext: ByteArray
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            // AndroidKeyStore AES-GCM keys enforce randomized encryption (Keystore supplies the IV).
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            iv = cipher.iv
            ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        } else {
            iv = ApiCrypto.randomBytes(GCM_IV_BYTES)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        }
        val envelope = "${Base64Url.encode(iv)}.${Base64Url.encode(ciphertext)}"
        prefs.edit().putString(prefKey, envelope).apply()
    }

    private fun readDecryptedString(prefKey: String): String? {
        val envelope = prefs.getString(prefKey, null) ?: return null
        val dotIndex = envelope.indexOf('.')
        if (dotIndex <= 0 || dotIndex >= envelope.lastIndex) return null
        return runCatching {
            val iv = Base64Url.decode(envelope.substring(0, dotIndex))
            val ciphertext = Base64Url.decode(envelope.substring(dotIndex + 1))
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateSecretKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.doFinal(ciphertext).toString(Charsets.UTF_8)
        }.getOrNull()
    }

    private fun getOrCreateSecretKey(): SecretKey =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Api23KeystoreHelper.getOrCreateKey(keyAlias)
        } else {
            val existing = prefs.getString(KEY_LEGACY_MASTER, null)
            val rawKey = if (existing != null) {
                runCatching { Base64Url.decode(existing) }.getOrNull()?.takeIf { it.size == 32 }
            } else {
                null
            } ?: ApiCrypto.randomBytes(32).also { generated ->
                prefs.edit().putString(KEY_LEGACY_MASTER, Base64Url.encode(generated)).apply()
            }
            SecretKeySpec(rawKey, "AES")
        }

    @RequiresApi(Build.VERSION_CODES.M)
    private object Api23KeystoreHelper {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        fun getOrCreateKey(alias: String): SecretKey {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = keyStore.getKey(alias, null) as? SecretKey
            if (existing != null) return existing

            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
            generator.init(spec)
            return generator.generateKey()
        }
    }

    companion object {
        private const val DEFAULT_PREFS_NAME = "minkproxy_secure_store"
        private const val DEFAULT_KEY_ALIAS = "minkproxy_keystore_aes256gcm_v1"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val KEY_HWID = "hwid_enc"
        private const val KEY_CREDENTIALS = "credentials_enc"
        private const val KEY_LAST_ACKED_ALERT_AT = "last_acked_alert_enc"
        private const val KEY_LEGACY_MASTER = "legacy_app_key_v1"
    }
}
