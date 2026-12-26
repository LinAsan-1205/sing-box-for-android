package com.minkproxy.custom.crypto

/**
 * Strict RFC 4648 §5 unpadded Base64URL codec matching `packages/api-crypto/src/primitives.ts`.
 *
 * Pure Kotlin implementation so it runs identically on pure JVM and Android API 21+ without
 * relying on API 26+ `java.util.Base64`.
 */
object Base64Url {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private val lookupTable = IntArray(128) { -1 }.apply {
        for (index in ALPHABET.indices) {
            this[ALPHABET[index].code] = index
        }
    }

    fun encode(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val out = StringBuilder(((bytes.size + 2) / 3) * 4)
        var index = 0
        while (index + 2 < bytes.size) {
            val combined =
                ((bytes[index].toInt() and 0xFF) shl 16) or
                    ((bytes[index + 1].toInt() and 0xFF) shl 8) or
                    (bytes[index + 2].toInt() and 0xFF)
            out.append(ALPHABET[(combined ushr 18) and 0x3F])
            out.append(ALPHABET[(combined ushr 12) and 0x3F])
            out.append(ALPHABET[(combined ushr 6) and 0x3F])
            out.append(ALPHABET[combined and 0x3F])
            index += 3
        }
        val remaining = bytes.size - index
        if (remaining == 1) {
            val combined = (bytes[index].toInt() and 0xFF) shl 16
            out.append(ALPHABET[(combined ushr 18) and 0x3F])
            out.append(ALPHABET[(combined ushr 12) and 0x3F])
        } else if (remaining == 2) {
            val combined =
                ((bytes[index].toInt() and 0xFF) shl 16) or
                    ((bytes[index + 1].toInt() and 0xFF) shl 8)
            out.append(ALPHABET[(combined ushr 18) and 0x3F])
            out.append(ALPHABET[(combined ushr 12) and 0x3F])
            out.append(ALPHABET[(combined ushr 6) and 0x3F])
        }
        return out.toString()
    }

    fun decode(encoded: String): ByteArray {
        val trimmed = encoded.trim()
        if (trimmed.isEmpty()) return ByteArray(0)
        val remainder = trimmed.length % 4
        if (remainder == 1) {
            throw ApiCryptoException.InvalidBase64Url("Invalid base64url length: ${trimmed.length}")
        }
        val byteLength =
            (trimmed.length / 4) * 3 +
                when (remainder) {
                    2 -> 1
                    3 -> 2
                    else -> 0
                }
        val output = ByteArray(byteLength)
        var writeOffset = 0
        var index = 0
        while (index < trimmed.length) {
            val first = readDigit(trimmed, index)
            val second = readDigit(trimmed, index + 1)
            val third = if (index + 2 < trimmed.length) readDigit(trimmed, index + 2) else -1
            val fourth = if (index + 3 < trimmed.length) readDigit(trimmed, index + 3) else -1

            output[writeOffset++] = ((first shl 2) or (second ushr 4)).toByte()
            if (third >= 0) {
                output[writeOffset++] = (((second and 0x0F) shl 4) or (third ushr 2)).toByte()
            }
            if (fourth >= 0 && third >= 0) {
                output[writeOffset++] = (((third and 0x03) shl 6) or fourth).toByte()
            }
            index += 4
        }
        return output
    }

    private fun readDigit(source: String, index: Int): Int {
        val code = source[index].code
        if (code >= lookupTable.size) {
            throw ApiCryptoException.InvalidBase64Url("Invalid base64url character at index $index")
        }
        val value = lookupTable[code]
        if (value < 0) {
            throw ApiCryptoException.InvalidBase64Url("Invalid base64url character at index $index")
        }
        return value
    }
}
