package com.minkproxy.custom.crypto

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 5869 HKDF-SHA256 implementation using standard JCA `Mac("HmacSHA256")`.
 */
object HkdfSha256 {
    private const val HMAC_ALGORITHM = "HmacSHA256"
    private const val HASH_LEN = 32
    private const val MAX_OUTPUT_LEN = 255 * HASH_LEN

    fun extract(salt: ByteArray, inputKeyMaterial: ByteArray): ByteArray {
        val effectiveSalt = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        return hmacSha256(effectiveSalt, inputKeyMaterial)
    }

    fun expand(prk: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        require(outputLength in 1..MAX_OUTPUT_LEN) {
            "HKDF output length must be in 1..$MAX_OUTPUT_LEN, got $outputLength"
        }
        val blocks = (outputLength + HASH_LEN - 1) / HASH_LEN
        val okm = ByteArray(outputLength)
        var previous = ByteArray(0)
        var offset = 0

        for (counter in 1..blocks) {
            val mac = Mac.getInstance(HMAC_ALGORITHM)
            mac.init(SecretKeySpec(prk, HMAC_ALGORITHM))
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val toCopy = minOf(HASH_LEN, outputLength - offset)
            previous.copyInto(okm, destinationOffset = offset, startIndex = 0, endIndex = toCopy)
            offset += toCopy
        }
        return okm
    }

    fun deriveKey(
        inputKeyMaterial: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        outputLength: Int = KEY_BYTE_LENGTH,
    ): ByteArray {
        val prk = extract(salt, inputKeyMaterial)
        return try {
            expand(prk, info, outputLength)
        } finally {
            prk.fill(0)
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGORITHM)
        mac.init(SecretKeySpec(key, HMAC_ALGORITHM))
        return mac.doFinal(data)
    }
}
