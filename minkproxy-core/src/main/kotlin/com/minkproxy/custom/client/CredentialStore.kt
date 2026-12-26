package com.minkproxy.custom.client

import com.minkproxy.custom.crypto.ApiCrypto
import com.minkproxy.custom.crypto.Base64Url
import kotlinx.serialization.Serializable

@Serializable
data class StoredCredentials(
    val serverUrl: String,
    val fallbackApiEndpoints: List<String> = emptyList(),
    val accessToken: String,
    val refreshToken: String,
    val deviceId: String,
    val groupId: String = "",
    val expiresAt: String = "",
    val configEtag: String? = null,
    val routingMode: RoutingMode = RoutingMode.Rule,
    val standaloneMode: Boolean = false,
)

/**
 * Abstraction over secure credential & stable device HWID persistence.
 *
 * Production Android builds use Android Keystore AES-256-GCM backed storage
 * (`AndroidKeystoreCredentialStore`); JVM tests use [InMemoryCredentialStore].
 */
interface SecureCredentialStore {
    fun getOrCreateHwid(): String
    fun loadCredentials(): StoredCredentials?
    fun saveCredentials(credentials: StoredCredentials)
    fun clearCredentials()
    fun getLastAckedAlertAt(): String?
    fun setLastAckedAlertAt(isoTimestamp: String)
}

/**
 * Thread-safe in-memory implementation of [SecureCredentialStore] for pure-JVM unit tests.
 */
class InMemoryCredentialStore(
    initialHwid: String? = null,
) : SecureCredentialStore {
    private val lock = Any()
    private var hwid: String? = initialHwid?.trim()?.takeIf { it.isNotEmpty() }
    private var credentials: StoredCredentials? = null
    private var lastAckedAlertAt: String? = null

    override fun getOrCreateHwid(): String = synchronized(lock) {
        hwid ?: generateStableHwid().also { hwid = it }
    }

    override fun loadCredentials(): StoredCredentials? = synchronized(lock) {
        credentials
    }

    override fun saveCredentials(credentials: StoredCredentials) = synchronized(lock) {
        this.credentials = credentials
    }

    override fun clearCredentials() = synchronized(lock) {
        credentials = null
        lastAckedAlertAt = null
    }

    override fun getLastAckedAlertAt(): String? = synchronized(lock) {
        lastAckedAlertAt
    }

    override fun setLastAckedAlertAt(isoTimestamp: String) = synchronized(lock) {
        lastAckedAlertAt = isoTimestamp
    }
}

fun generateStableHwid(): String {
    val entropy = ApiCrypto.randomBytes(24)
    return "and-${Base64Url.encode(entropy)}"
}
