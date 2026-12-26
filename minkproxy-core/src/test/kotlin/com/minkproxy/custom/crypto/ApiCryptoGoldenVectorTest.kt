package com.minkproxy.custom.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Verifies exact byte-for-byte cross-language wire parity against the golden test vectors
 * defined verbatim in:
 * - `apps/backend/utility/crypto/api_crypto_test.go` (Go)
 * - `packages/api-crypto/src/primitives.ts` (TypeScript)
 * - `apps/client-desktop/crates/crypto/src/api_crypto.rs` (Rust)
 * - `apps/client-apple/MinkProxyExtension` (Swift)
 */
class ApiCryptoGoldenVectorTest {
    companion object {
        private const val GOLDEN_CLIENT_PRIV_HEX =
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        private const val GOLDEN_SERVER_PRIV_HEX =
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        private const val GOLDEN_CLIENT_PUB_B64 =
            "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"
        private const val GOLDEN_SERVER_PUB_B64 =
            "ST6C_HRGSlkmiBdiPSBTxeuOLMSpiLT-4XnsawENUx0"
        private const val GOLDEN_KEY_ID = "key-2026-v1"
        private const val GOLDEN_TIMESTAMP = "1766660000000"
        private const val GOLDEN_NONCE = "goldenNonce123456"
        private const val GOLDEN_REQUEST_KEY_HEX =
            "a6ec69b93bec7e0dc1cfd37dd352ff3203b0a861c7ed04bb8e97cdd0d42dae98"
        private const val GOLDEN_RESPONSE_KEY_HEX =
            "62f87d365dbf9294e19f7410040dec9c21c8064fa7354db42a5e3943986be120"
        private const val GOLDEN_REQ_AAD =
            "minkadmin:v1|request|key-2026-v1|1766660000000|goldenNonce123456"
        private const val GOLDEN_RESP_AAD =
            "minkadmin:v1|response|key-2026-v1|1766660000000|goldenNonce123456"
        private const val GOLDEN_REQ_IV_HEX = "101112131415161718191a1b"
        private const val GOLDEN_RESP_IV_HEX = "202122232425262728292a2b"
        private const val GOLDEN_REQ_PLAIN =
            """{"bindCode":"BIND-TEST-01","hwid":"hwid-abc","platform":"macos"}"""
        private const val GOLDEN_REQ_ENV_IV = "EBESExQVFhcYGRob"
        private const val GOLDEN_REQ_ENV_CT =
            "UyZw0XAQHLRu8dVI55RdywnaUdIIk1lN3mKWcRv-B6AEk2CdugYvaU5MpJI3ltz-AXUJMHoXuXbWanK-JFWbUt1AbesmC9j0jzIZNu7BRJ4"
        private const val GOLDEN_RESP_PLAIN =
            """{"accessToken":"tok-1","deviceId":"dev-1"}"""
        private const val GOLDEN_RESP_ENV_IV = "ICEiIyQlJicoKSor"
        private const val GOLDEN_RESP_ENV_CT =
            "ZvPeMFBtWW8YGvX0nyTWfPV0_jI8jpRHuKtev1M6bcv9uxv6xFugrvrTBxwtL21IcdLjECd3AzQJ3g"

        private fun hexToBytes(hex: String): ByteArray {
            val clean = hex.trim()
            require(clean.length % 2 == 0)
            return ByteArray(clean.length / 2) { idx ->
                clean.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
            }
        }

        private fun bytesToHex(bytes: ByteArray): String =
            bytes.joinToString(separator = "") { "%02x".format(it.toInt() and 0xFF) }
    }

    @Test
    fun goldenVectorsPassWithJcaX25519Engine() {
        assertTrue(JcaX25519Engine.isAvailable(), "JVM 11+ JCA X25519 engine must be available")
        verifyGoldenVectorsWithEngine(JcaX25519Engine)
    }

    @Test
    fun goldenVectorsPassWithPureKotlinFallbackEngine() {
        verifyGoldenVectorsWithEngine(PureKotlinX25519Engine)
    }

    @Test
    fun rfc7748OfficialCurve25519TestVectorsMatchBothEngines() {
        // RFC 7748 §6.1 Alice/Bob vector
        val alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePubWant = hexToBytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        val bobPriv = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPubWant = hexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val sharedWant = hexToBytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

        for (engine in listOf(JcaX25519Engine, PureKotlinX25519Engine)) {
            assertArrayEquals(alicePubWant, engine.derivePublicKey(alicePriv))
            assertArrayEquals(bobPubWant, engine.derivePublicKey(bobPriv))
            assertArrayEquals(sharedWant, engine.diffieHellman(alicePriv, bobPubWant))
            assertArrayEquals(sharedWant, engine.diffieHellman(bobPriv, alicePubWant))
        }
    }

    @Test
    fun randomizedJcaAndPureKotlinEnginesProduceIdenticalKeys() {
        repeat(16) {
            val client = JcaX25519Engine.generateKeyPair()
            val server = PureKotlinX25519Engine.generateKeyPair()

            assertArrayEquals(client.publicKey, PureKotlinX25519Engine.derivePublicKey(client.privateKey))
            assertArrayEquals(server.publicKey, JcaX25519Engine.derivePublicKey(server.privateKey))

            val jcaKeys = ApiCrypto.deriveDirectionalKeys(client.privateKey, server.publicKey, "rot-key-1", JcaX25519Engine)
            val pureKeys = ApiCrypto.deriveDirectionalKeys(client.privateKey, server.publicKey, "rot-key-1", PureKotlinX25519Engine)
            val serverKeys = ApiCrypto.deriveServerDirectionalKeys(server.privateKey, client.publicKey, "rot-key-1", JcaX25519Engine)

            assertArrayEquals(jcaKeys.requestKey, pureKeys.requestKey)
            assertArrayEquals(jcaKeys.responseKey, pureKeys.responseKey)
            assertArrayEquals(jcaKeys.requestKey, serverKeys.requestKey)
            assertArrayEquals(jcaKeys.responseKey, serverKeys.responseKey)
        }
    }

    @Test
    fun rejectsTamperedCiphertextWrongAadUnsupportedVersionAndLowOrderPoint() {
        val clientPriv = hexToBytes(GOLDEN_CLIENT_PRIV_HEX)
        val serverPub = Base64Url.decode(GOLDEN_SERVER_PUB_B64)
        val keys = ApiCrypto.deriveDirectionalKeys(clientPriv, serverPub, GOLDEN_KEY_ID)
        val reqAad = ApiCrypto.buildAdditionalData(ApiCryptoDirection.Request, GOLDEN_KEY_ID, GOLDEN_TIMESTAMP, GOLDEN_NONCE)
        val validEnv = ApiCryptoEnvelope(v = 1, iv = GOLDEN_REQ_ENV_IV, ct = GOLDEN_REQ_ENV_CT)

        // Wrong AAD fails authentication.
        val wrongAad = ApiCrypto.buildAdditionalData(ApiCryptoDirection.Response, GOLDEN_KEY_ID, GOLDEN_TIMESTAMP, GOLDEN_NONCE)
        assertThrows(ApiCryptoException.DecryptionFailed::class.java) {
            ApiCrypto.openEnvelope(keys.requestKey, validEnv, wrongAad)
        }

        // Tampered ciphertext fails authentication.
        val tamperedBytes = Base64Url.decode(GOLDEN_REQ_ENV_CT).apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        val tamperedEnv = validEnv.copy(ct = Base64Url.encode(tamperedBytes))
        assertThrows(ApiCryptoException.DecryptionFailed::class.java) {
            ApiCrypto.openEnvelope(keys.requestKey, tamperedEnv, reqAad)
        }

        // Unsupported version rejected.
        assertThrows(ApiCryptoException.UnsupportedVersion::class.java) {
            ApiCrypto.openEnvelope(keys.requestKey, validEnv.copy(v = 2), reqAad)
        }

        // All-zero low-order peer public key rejected by both engines.
        val allZeroPub = ByteArray(KEY_BYTE_LENGTH)
        assertThrows(ApiCryptoException.LowOrderPoint::class.java) {
            JcaX25519Engine.diffieHellman(clientPriv, allZeroPub)
        }
        assertThrows(ApiCryptoException.LowOrderPoint::class.java) {
            PureKotlinX25519Engine.diffieHellman(clientPriv, allZeroPub)
        }

        // Invalid Base64URL padding rejected strictly.
        assertThrows(ApiCryptoException.InvalidBase64Url::class.java) {
            Base64Url.decode("YWJj=")
        }
    }

    private fun verifyGoldenVectorsWithEngine(engine: X25519Engine) {
        val clientPriv = hexToBytes(GOLDEN_CLIENT_PRIV_HEX)
        val serverPriv = hexToBytes(GOLDEN_SERVER_PRIV_HEX)

        val clientPub = engine.derivePublicKey(clientPriv)
        val serverPub = engine.derivePublicKey(serverPriv)

        assertEquals(GOLDEN_CLIENT_PUB_B64, Base64Url.encode(clientPub))
        assertEquals(GOLDEN_SERVER_PUB_B64, Base64Url.encode(serverPub))

        val clientKeys = ApiCrypto.deriveDirectionalKeys(clientPriv, serverPub, GOLDEN_KEY_ID, engine)
        val serverKeys = ApiCrypto.deriveServerDirectionalKeys(serverPriv, clientPub, GOLDEN_KEY_ID, engine)

        assertEquals(GOLDEN_REQUEST_KEY_HEX, bytesToHex(clientKeys.requestKey))
        assertEquals(GOLDEN_RESPONSE_KEY_HEX, bytesToHex(clientKeys.responseKey))
        assertEquals(GOLDEN_REQUEST_KEY_HEX, bytesToHex(serverKeys.requestKey))
        assertEquals(GOLDEN_RESPONSE_KEY_HEX, bytesToHex(serverKeys.responseKey))

        val reqAad = ApiCrypto.buildAdditionalData(
            ApiCryptoDirection.Request,
            GOLDEN_KEY_ID,
            GOLDEN_TIMESTAMP,
            GOLDEN_NONCE,
        )
        assertEquals(GOLDEN_REQ_AAD, reqAad.toString(Charsets.UTF_8))

        val respAad = ApiCrypto.buildAdditionalData(
            ApiCryptoDirection.Response,
            GOLDEN_KEY_ID,
            GOLDEN_TIMESTAMP,
            GOLDEN_NONCE,
        )
        assertEquals(GOLDEN_RESP_AAD, respAad.toString(Charsets.UTF_8))

        val reqEnv = ApiCrypto.sealEnvelope(
            key = clientKeys.requestKey,
            plainBytes = GOLDEN_REQ_PLAIN.toByteArray(Charsets.UTF_8),
            additionalData = reqAad,
            iv = hexToBytes(GOLDEN_REQ_IV_HEX),
        )
        assertEquals(API_CRYPTO_PROTOCOL_VERSION, reqEnv.v)
        assertEquals(GOLDEN_REQ_ENV_IV, reqEnv.iv)
        assertEquals(GOLDEN_REQ_ENV_CT, reqEnv.ct)

        val openedReq = ApiCrypto.openEnvelope(serverKeys.requestKey, reqEnv, reqAad)
        assertEquals(GOLDEN_REQ_PLAIN, openedReq.toString(Charsets.UTF_8))

        val respEnv = ApiCrypto.sealEnvelope(
            key = serverKeys.responseKey,
            plainBytes = GOLDEN_RESP_PLAIN.toByteArray(Charsets.UTF_8),
            additionalData = respAad,
            iv = hexToBytes(GOLDEN_RESP_IV_HEX),
        )
        assertEquals(API_CRYPTO_PROTOCOL_VERSION, respEnv.v)
        assertEquals(GOLDEN_RESP_ENV_IV, respEnv.iv)
        assertEquals(GOLDEN_RESP_ENV_CT, respEnv.ct)

        val openedResp = ApiCrypto.openEnvelope(clientKeys.responseKey, respEnv, respAad)
        assertEquals(GOLDEN_RESP_PLAIN, openedResp.toString(Charsets.UTF_8))
    }
}
