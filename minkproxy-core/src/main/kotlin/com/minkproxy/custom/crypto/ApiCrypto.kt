package com.minkproxy.custom.crypto

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

const val API_CRYPTO_PROTOCOL_VERSION = 1
const val API_CRYPTO_ALGORITHM_NAME = "X25519-AES256GCM"
const val KEY_BYTE_LENGTH = 32
const val NONCE_BYTE_LENGTH = 12
const val REQUEST_NONCE_BYTE_LENGTH = 16
private const val GCM_TAG_BITS = 128

private val REQUEST_KEY_LABEL = "minkadmin:api-crypto:v1:request".toByteArray(Charsets.UTF_8)
private val RESPONSE_KEY_LABEL = "minkadmin:api-crypto:v1:response".toByteArray(Charsets.UTF_8)

/**
 * HTTP header names matching `apps/backend/internal/consts/consts.go` & `api_crypto.go`.
 */
object ApiCryptoHeaders {
    const val VERSION = "x-crypto-version"
    const val KEY_ID = "x-crypto-key-id"
    const val CLIENT_KEY = "x-crypto-client-key"
    const val PAYLOAD = "x-crypto-payload"
    const val TIMESTAMP = "x-crypto-timestamp"
    const val NONCE = "x-crypto-nonce"
    const val ENCRYPTED = "x-crypto-encrypted"
    const val ENABLED = "x-crypto-enabled"
    const val KEY_STALE = "x-crypto-key-stale"
    const val SERVER_TIME = "x-crypto-server-time"
}

/**
 * Machine error codes returned by `apps/backend` API crypto middleware.
 */
object ApiCryptoErrorCodes {
    const val REQUIRED = "API_CRYPTO_REQUIRED"
    const val KEY_EXPIRED = "API_CRYPTO_KEY_EXPIRED"
    const val TIMESTAMP_EXPIRED = "API_CRYPTO_TIMESTAMP_EXPIRED"
    const val REPLAY_DETECTED = "API_CRYPTO_REPLAY_DETECTED"
    const val DECRYPT_FAILED = "API_CRYPTO_DECRYPT_FAILED"
}

enum class ApiCryptoDirection(val wireValue: String) {
    Request("request"),
    Response("response"),
}

@Serializable
enum class ApiCryptoMode {
    @SerialName("response")
    Response,

    @SerialName("both")
    Both,
}

@Serializable
data class PublicApiCryptoConfig(
    val enabled: Boolean = false,
    val mode: ApiCryptoMode = ApiCryptoMode.Response,
    val scopes: List<String> = emptyList(),
    val algorithm: String = API_CRYPTO_ALGORITHM_NAME,
    val version: Int = API_CRYPTO_PROTOCOL_VERSION,
    val keyId: String? = null,
    val publicKey: String? = null,
    val replayProtection: Boolean = false,
    val serverTime: Long = 0L,
)

@Serializable
data class ApiCryptoEnvelope(
    val v: Int,
    val iv: String,
    val ct: String,
)

class DerivedApiCryptoKeys(
    val clientPublicKey: ByteArray,
    val requestKey: ByteArray,
    val responseKey: ByteArray,
)

class ServerDerivedApiCryptoKeys(
    val serverPublicKey: ByteArray,
    val requestKey: ByteArray,
    val responseKey: ByteArray,
)

class ApiCryptoExchange(
    val keyId: String,
    val responseKey: ByteArray,
    val responseAad: ByteArray,
)

class PreparedEncryptedRequest(
    val headers: Map<String, String>,
    val body: String?,
    val encryptedEnvelope: ApiCryptoEnvelope?,
    val exchange: ApiCryptoExchange,
)

sealed class ApiCryptoException(message: String, cause: Throwable? = null) : RuntimeException(message, cause) {
    class InvalidKeyLength(expected: Int, actual: Int) :
        ApiCryptoException("Expected $expected-byte key, got $actual bytes")

    class InvalidIvLength(expected: Int, actual: Int) :
        ApiCryptoException("Expected $expected-byte IV, got $actual bytes")

    class EmptyKeyId : ApiCryptoException("API crypto key ID must not be empty")
    class InvalidBase64Url(message: String) : ApiCryptoException(message)
    class UnsupportedVersion(version: Int) : ApiCryptoException("Unsupported API crypto envelope version: $version")
    class LowOrderPoint(message: String) : ApiCryptoException(message)
    class EncryptionFailed(message: String, cause: Throwable? = null) : ApiCryptoException(message, cause)
    class DecryptionFailed(message: String, cause: Throwable? = null) : ApiCryptoException(message, cause)
}

/**
 * Byte-for-byte compatible `X25519 + HKDF-SHA256 + AES-256-GCM` wire protocol implementation
 * matching `packages/api-crypto/src/primitives.ts`, `apps/backend/utility/crypto/api_crypto.go`,
 * and `apps/client-desktop/crates/crypto/src/api_crypto.rs`.
 */
object ApiCrypto {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val secureRandom = SecureRandom()

    fun decodeKeyBase64Url(encoded: String): ByteArray {
        val raw = Base64Url.decode(encoded)
        if (raw.size != KEY_BYTE_LENGTH) {
            throw ApiCryptoException.InvalidKeyLength(KEY_BYTE_LENGTH, raw.size)
        }
        return raw
    }

    fun deriveDirectionalKeys(
        clientPrivateKey: ByteArray,
        serverPublicKey: ByteArray,
        keyId: String,
        engine: X25519Engine = X25519,
    ): DerivedApiCryptoKeys {
        validateKeyLength(clientPrivateKey)
        validateKeyLength(serverPublicKey)
        val trimmedKeyId = keyId.trim()
        if (trimmedKeyId.isEmpty()) {
            throw ApiCryptoException.EmptyKeyId()
        }

        val clientPublicKey = engine.derivePublicKey(clientPrivateKey)
        val sharedSecret = engine.diffieHellman(clientPrivateKey, serverPublicKey)
        return try {
            val (requestKey, responseKey) = expandDirectionalKeys(
                sharedSecret = sharedSecret,
                clientPublicKey = clientPublicKey,
                serverPublicKey = serverPublicKey,
                trimmedKeyId = trimmedKeyId,
            )
            DerivedApiCryptoKeys(
                clientPublicKey = clientPublicKey,
                requestKey = requestKey,
                responseKey = responseKey,
            )
        } finally {
            sharedSecret.fill(0)
        }
    }

    fun deriveServerDirectionalKeys(
        serverPrivateKey: ByteArray,
        clientPublicKey: ByteArray,
        keyId: String,
        engine: X25519Engine = X25519,
    ): ServerDerivedApiCryptoKeys {
        validateKeyLength(serverPrivateKey)
        validateKeyLength(clientPublicKey)
        val trimmedKeyId = keyId.trim()
        if (trimmedKeyId.isEmpty()) {
            throw ApiCryptoException.EmptyKeyId()
        }

        val serverPublicKey = engine.derivePublicKey(serverPrivateKey)
        val sharedSecret = engine.diffieHellman(serverPrivateKey, clientPublicKey)
        return try {
            val (requestKey, responseKey) = expandDirectionalKeys(
                sharedSecret = sharedSecret,
                clientPublicKey = clientPublicKey,
                serverPublicKey = serverPublicKey,
                trimmedKeyId = trimmedKeyId,
            )
            ServerDerivedApiCryptoKeys(
                serverPublicKey = serverPublicKey,
                requestKey = requestKey,
                responseKey = responseKey,
            )
        } finally {
            sharedSecret.fill(0)
        }
    }

    fun buildAdditionalData(
        direction: ApiCryptoDirection,
        keyId: String,
        timestamp: String,
        nonce: String,
    ): ByteArray {
        val aad =
            "minkadmin:v$API_CRYPTO_PROTOCOL_VERSION|${direction.wireValue}|" +
                "${keyId.trim()}|${timestamp.trim()}|${nonce.trim()}"
        return aad.toByteArray(Charsets.UTF_8)
    }

    fun sealEnvelope(
        key: ByteArray,
        plainBytes: ByteArray,
        additionalData: ByteArray,
        iv: ByteArray = randomBytes(NONCE_BYTE_LENGTH),
    ): ApiCryptoEnvelope {
        validateKeyLength(key)
        if (iv.size != NONCE_BYTE_LENGTH) {
            throw ApiCryptoException.InvalidIvLength(NONCE_BYTE_LENGTH, iv.size)
        }
        val encryptedBytes = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            if (additionalData.isNotEmpty()) {
                cipher.updateAAD(additionalData)
            }
            cipher.doFinal(plainBytes)
        } catch (cause: GeneralSecurityException) {
            throw ApiCryptoException.EncryptionFailed("AES-256-GCM encryption failed", cause)
        }
        return ApiCryptoEnvelope(
            v = API_CRYPTO_PROTOCOL_VERSION,
            iv = Base64Url.encode(iv),
            ct = Base64Url.encode(encryptedBytes),
        )
    }

    fun openEnvelope(
        key: ByteArray,
        envelope: ApiCryptoEnvelope,
        additionalData: ByteArray,
    ): ByteArray {
        if (envelope.v != API_CRYPTO_PROTOCOL_VERSION) {
            throw ApiCryptoException.UnsupportedVersion(envelope.v)
        }
        validateKeyLength(key)
        val iv = Base64Url.decode(envelope.iv)
        if (iv.size != NONCE_BYTE_LENGTH) {
            throw ApiCryptoException.InvalidIvLength(NONCE_BYTE_LENGTH, iv.size)
        }
        val cipherBytes = Base64Url.decode(envelope.ct)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            if (additionalData.isNotEmpty()) {
                cipher.updateAAD(additionalData)
            }
            cipher.doFinal(cipherBytes)
        } catch (cause: GeneralSecurityException) {
            throw ApiCryptoException.DecryptionFailed("AES-256-GCM decryption/authentication failed", cause)
        }
    }

    fun prepareEncryptedRequest(
        serverPublicKey: ByteArray,
        keyId: String,
        mode: ApiCryptoMode,
        serializedBody: String?,
        timestampMillis: Long,
        engine: X25519Engine = X25519,
    ): PreparedEncryptedRequest {
        val ephemeral = engine.generateKeyPair(secureRandom)
        val nonceBytes = randomBytes(REQUEST_NONCE_BYTE_LENGTH)
        val payloadIv = randomBytes(NONCE_BYTE_LENGTH)
        return try {
            prepareEncryptedRequestDeterministic(
                serverPublicKey = serverPublicKey,
                keyId = keyId,
                mode = mode,
                serializedBody = serializedBody,
                timestampMillis = timestampMillis,
                clientPrivateKey = ephemeral.privateKey,
                nonceBytes = nonceBytes,
                payloadIv = payloadIv,
                engine = engine,
            )
        } finally {
            ephemeral.zeroize()
        }
    }

    fun prepareEncryptedRequestDeterministic(
        serverPublicKey: ByteArray,
        keyId: String,
        mode: ApiCryptoMode,
        serializedBody: String?,
        timestampMillis: Long,
        clientPrivateKey: ByteArray,
        nonceBytes: ByteArray,
        payloadIv: ByteArray? = null,
        engine: X25519Engine = X25519,
    ): PreparedEncryptedRequest {
        val trimmedKeyId = keyId.trim()
        if (trimmedKeyId.isEmpty()) {
            throw ApiCryptoException.EmptyKeyId()
        }
        val derived = deriveDirectionalKeys(clientPrivateKey, serverPublicKey, trimmedKeyId, engine)
        val timestamp = timestampMillis.toString()
        val nonce = Base64Url.encode(nonceBytes)

        val headers = linkedMapOf(
            ApiCryptoHeaders.VERSION to API_CRYPTO_PROTOCOL_VERSION.toString(),
            ApiCryptoHeaders.KEY_ID to trimmedKeyId,
            ApiCryptoHeaders.CLIENT_KEY to Base64Url.encode(derived.clientPublicKey),
            ApiCryptoHeaders.TIMESTAMP to timestamp,
            ApiCryptoHeaders.NONCE to nonce,
        )

        var outgoingBody = serializedBody
        var encryptedEnvelope: ApiCryptoEnvelope? = null

        if (mode == ApiCryptoMode.Both && !serializedBody.isNullOrBlank()) {
            val reqAad = buildAdditionalData(ApiCryptoDirection.Request, trimmedKeyId, timestamp, nonce)
            val iv = payloadIv ?: randomBytes(NONCE_BYTE_LENGTH)
            val envelope = sealEnvelope(derived.requestKey, serializedBody.toByteArray(Charsets.UTF_8), reqAad, iv)
            encryptedEnvelope = envelope
            outgoingBody = json.encodeToString(envelope)
            headers[ApiCryptoHeaders.PAYLOAD] = "1"
        }

        val respAad = buildAdditionalData(ApiCryptoDirection.Response, trimmedKeyId, timestamp, nonce)
        val exchange = ApiCryptoExchange(
            keyId = trimmedKeyId,
            responseKey = derived.responseKey,
            responseAad = respAad,
        )

        return PreparedEncryptedRequest(
            headers = headers,
            body = outgoingBody,
            encryptedEnvelope = encryptedEnvelope,
            exchange = exchange,
        )
    }

    fun openEncryptedResponse(exchange: ApiCryptoExchange, rawEnvelopeJson: String): ByteArray {
        val envelope = try {
            json.decodeFromString<ApiCryptoEnvelope>(rawEnvelopeJson)
        } catch (cause: Exception) {
            throw ApiCryptoException.DecryptionFailed("Invalid encrypted response envelope JSON", cause)
        }
        return openEnvelope(exchange.responseKey, envelope, exchange.responseAad)
    }

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also { secureRandom.nextBytes(it) }

    private fun expandDirectionalKeys(
        sharedSecret: ByteArray,
        clientPublicKey: ByteArray,
        serverPublicKey: ByteArray,
        trimmedKeyId: String,
    ): Pair<ByteArray, ByteArray> {
        val keyIdBytes = trimmedKeyId.toByteArray(Charsets.UTF_8)
        val salt = ByteArray(clientPublicKey.size + serverPublicKey.size + keyIdBytes.size)
        clientPublicKey.copyInto(salt, destinationOffset = 0)
        serverPublicKey.copyInto(salt, destinationOffset = clientPublicKey.size)
        keyIdBytes.copyInto(salt, destinationOffset = clientPublicKey.size + serverPublicKey.size)

        val requestKey = HkdfSha256.deriveKey(sharedSecret, salt, REQUEST_KEY_LABEL, KEY_BYTE_LENGTH)
        val responseKey = HkdfSha256.deriveKey(sharedSecret, salt, RESPONSE_KEY_LABEL, KEY_BYTE_LENGTH)
        return requestKey to responseKey
    }
}
