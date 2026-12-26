package com.minkproxy.custom.crypto

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.XECPrivateKey
import java.security.interfaces.XECPublicKey
import java.security.spec.NamedParameterSpec
import java.security.spec.XECPrivateKeySpec
import java.security.spec.XECPublicKeySpec
import javax.crypto.KeyAgreement

/**
 * Raw 32-byte X25519 key pair (RFC 7748 little-endian representation).
 */
class X25519KeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray,
) {
    init {
        if (privateKey.size != KEY_BYTE_LENGTH) {
            throw ApiCryptoException.InvalidKeyLength(KEY_BYTE_LENGTH, privateKey.size)
        }
        if (publicKey.size != KEY_BYTE_LENGTH) {
            throw ApiCryptoException.InvalidKeyLength(KEY_BYTE_LENGTH, publicKey.size)
        }
    }

    fun zeroize() {
        privateKey.fill(0)
    }
}

/**
 * Pluggable X25519 engine abstraction allowing standard JVM JCA `X25519` (Java 11+ / Android 13+)
 * with automatic fallback to a constant-time pure-Kotlin RFC 7748 engine on Android API 21–32.
 */
interface X25519Engine {
    fun generateKeyPair(random: SecureRandom = SecureRandom()): X25519KeyPair
    fun derivePublicKey(privateKey: ByteArray): ByteArray
    fun diffieHellman(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray
}

/**
 * JVM standard JCA `KeyPairGenerator("X25519")` / `KeyAgreement("X25519")` engine (Java 11+ / Android API 33+).
 */
object JcaX25519Engine : X25519Engine {
    private val BASE_POINT_U = BigInteger.valueOf(9L)

    fun isAvailable(): Boolean = try {
        KeyPairGenerator.getInstance("X25519")
        KeyAgreement.getInstance("X25519")
        KeyFactory.getInstance("X25519")
        true
    } catch (_: Throwable) {
        false
    }

    override fun generateKeyPair(random: SecureRandom): X25519KeyPair {
        val generator = KeyPairGenerator.getInstance("X25519")
        generator.initialize(NamedParameterSpec.X25519, random)
        val pair = generator.generateKeyPair()
        val privateKey = (pair.private as XECPrivateKey).scalar.orElseThrow {
            ApiCryptoException.EncryptionFailed("JCA X25519 private key scalar unavailable")
        }
        val publicU = (pair.public as XECPublicKey).u
        return X25519KeyPair(
            privateKey = privateKey.copyOf(KEY_BYTE_LENGTH),
            publicKey = bigIntegerToLittleEndian32(publicU),
        )
    }

    override fun derivePublicKey(privateKey: ByteArray): ByteArray {
        validateKeyLength(privateKey)
        val keyFactory = KeyFactory.getInstance("X25519")
        val jcaPrivate = keyFactory.generatePrivate(XECPrivateKeySpec(NamedParameterSpec.X25519, privateKey))
        val basePublic = keyFactory.generatePublic(XECPublicKeySpec(NamedParameterSpec.X25519, BASE_POINT_U))
        val agreement = KeyAgreement.getInstance("X25519")
        agreement.init(jcaPrivate)
        agreement.doPhase(basePublic, true)
        return agreement.generateSecret()
    }

    override fun diffieHellman(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        validateKeyLength(privateKey)
        validateKeyLength(peerPublicKey)
        val keyFactory = KeyFactory.getInstance("X25519")
        val jcaPrivate = keyFactory.generatePrivate(XECPrivateKeySpec(NamedParameterSpec.X25519, privateKey))
        val jcaPublic = keyFactory.generatePublic(
            XECPublicKeySpec(NamedParameterSpec.X25519, littleEndian32ToBigInteger(peerPublicKey)),
        )
        val agreement = KeyAgreement.getInstance("X25519")
        val shared = try {
            agreement.init(jcaPrivate)
            agreement.doPhase(jcaPublic, true)
            agreement.generateSecret()
        } catch (cause: java.security.InvalidKeyException) {
            throw ApiCryptoException.LowOrderPoint("X25519 peer public key rejected: ${cause.message}")
        }
        rejectAllZeroSharedSecret(shared)
        return shared
    }

    private fun littleEndian32ToBigInteger(le: ByteArray): BigInteger {
        val be = ByteArray(KEY_BYTE_LENGTH)
        for (i in 0 until KEY_BYTE_LENGTH) {
            be[i] = le[KEY_BYTE_LENGTH - 1 - i]
        }
        // RFC 7748 §5: mask bit 255 (MSB of little-endian byte 31 -> byte 0 in big-endian).
        be[0] = (be[0].toInt() and 0x7F).toByte()
        return BigInteger(1, be)
    }

    private fun bigIntegerToLittleEndian32(u: BigInteger): ByteArray {
        val raw = u.toByteArray()
        val out = ByteArray(KEY_BYTE_LENGTH)
        var dst = 0
        for (src in raw.size - 1 downTo 0) {
            if (dst < KEY_BYTE_LENGTH) {
                out[dst++] = raw[src]
            }
        }
        return out
    }
}

/**
 * Constant-time pure-Kotlin RFC 7748 X25519 Montgomery ladder (16-limb signed radix-2^16 field
 * representation over GF(2^255 - 19), following TweetNaCl).
 *
 * Ensures full Android API 21–32 compatibility without bundling BouncyCastle.
 */
object PureKotlinX25519Engine : X25519Engine {
    private val BASE_POINT = ByteArray(KEY_BYTE_LENGTH).apply { this[0] = 9 }
    private val A24 = LongArray(16).apply {
        this[0] = 0xDB41L
        this[1] = 1L
    }

    override fun generateKeyPair(random: SecureRandom): X25519KeyPair {
        val privateKey = ByteArray(KEY_BYTE_LENGTH)
        random.nextBytes(privateKey)
        val publicKey = derivePublicKey(privateKey)
        return X25519KeyPair(privateKey, publicKey)
    }

    override fun derivePublicKey(privateKey: ByteArray): ByteArray {
        validateKeyLength(privateKey)
        return scalarMult(privateKey, BASE_POINT)
    }

    override fun diffieHellman(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        validateKeyLength(privateKey)
        validateKeyLength(peerPublicKey)
        val shared = scalarMult(privateKey, peerPublicKey)
        rejectAllZeroSharedSecret(shared)
        return shared
    }

    private fun scalarMult(scalar: ByteArray, point: ByteArray): ByteArray {
        val z = scalar.copyOf()
        // RFC 7748 §5 clamping
        z[0] = (z[0].toInt() and 248).toByte()
        z[31] = ((z[31].toInt() and 127) or 64).toByte()

        val x = LongArray(16)
        unpack25519(x, point)

        val a = LongArray(16)
        val b = LongArray(16)
        val c = LongArray(16)
        val d = LongArray(16)
        val e = LongArray(16)
        val f = LongArray(16)

        x.copyInto(b)
        a[0] = 1L
        d[0] = 1L

        for (pos in 254 downTo 0) {
            val r = (((z[pos ushr 3].toInt() and 0xFF) ushr (pos and 7)) and 1).toLong()
            sel25519(a, b, r)
            sel25519(c, d, r)
            add(e, a, c)
            sub(a, a, c)
            add(c, b, d)
            sub(b, b, d)
            sq(d, e)
            sq(f, a)
            mul(a, c, a)
            mul(c, b, e)
            add(e, a, c)
            sub(a, a, c)
            sq(b, a)
            sub(c, d, f)
            mul(a, c, A24)
            add(a, a, d)
            mul(c, c, a)
            mul(a, d, f)
            mul(d, b, x)
            sq(b, e)
            sel25519(a, b, r)
            sel25519(c, d, r)
        }

        inv25519(c, c)
        mul(a, a, c)

        val out = ByteArray(KEY_BYTE_LENGTH)
        pack25519(out, a)
        z.fill(0)
        return out
    }

    private fun unpack25519(o: LongArray, n: ByteArray) {
        for (i in 0 until 16) {
            o[i] = (n[2 * i].toLong() and 0xFFL) + ((n[2 * i + 1].toLong() and 0xFFL) shl 8)
        }
        o[15] = o[15] and 0x7FFFL
    }

    private fun carry25519(o: LongArray) {
        for (i in 0 until 16) {
            o[i] += 1L shl 16
            val c = o[i] shr 16
            if (i < 15) {
                o[i + 1] += c - 1L
            } else {
                o[0] += (c - 1L) * 38L
            }
            o[i] -= c shl 16
        }
    }

    private fun sel25519(p: LongArray, q: LongArray, b: Long) {
        val c = -(b and 1L)
        for (i in 0 until 16) {
            val t = c and (p[i] xor q[i])
            p[i] = p[i] xor t
            q[i] = q[i] xor t
        }
    }

    private fun pack25519(o: ByteArray, n: LongArray) {
        val t = n.copyOf()
        carry25519(t)
        carry25519(t)
        carry25519(t)
        val m = LongArray(16)
        repeat(2) {
            m[0] = t[0] - 0xFFEDL
            for (i in 1 until 15) {
                m[i] = t[i] - 0xFFFFL - ((m[i - 1] shr 16) and 1L)
                m[i - 1] = m[i - 1] and 0xFFFFL
            }
            m[15] = t[15] - 0x7FFFL - ((m[14] shr 16) and 1L)
            val b = (m[15] shr 16) and 1L
            m[14] = m[14] and 0xFFFFL
            sel25519(t, m, 1L - b)
        }
        for (i in 0 until 16) {
            o[2 * i] = (t[i] and 0xFFL).toByte()
            o[2 * i + 1] = ((t[i] shr 8) and 0xFFL).toByte()
        }
    }

    private fun add(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) {
            o[i] = a[i] + b[i]
        }
    }

    private fun sub(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) {
            o[i] = a[i] - b[i]
        }
    }

    private fun mul(o: LongArray, a: LongArray, b: LongArray) {
        val t = LongArray(31)
        for (i in 0 until 16) {
            for (j in 0 until 16) {
                t[i + j] += a[i] * b[j]
            }
        }
        for (i in 0 until 15) {
            t[i] += 38L * t[i + 16]
        }
        for (i in 0 until 16) {
            o[i] = t[i]
        }
        carry25519(o)
        carry25519(o)
    }

    private fun sq(o: LongArray, a: LongArray) {
        mul(o, a, a)
    }

    private fun inv25519(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        for (a in 253 downTo 0) {
            sq(c, c)
            if (a != 2 && a != 4) {
                mul(c, c, i)
            }
        }
        c.copyInto(o)
    }
}

/**
 * Default X25519 façade preferring JVM JCA `X25519` when available and falling back cleanly
 * to [PureKotlinX25519Engine] on older Android API levels (API 21–32).
 */
object X25519 : X25519Engine {
    private fun isJcaAvailable(): Boolean = try {
        KeyPairGenerator.getInstance("X25519")
        KeyAgreement.getInstance("X25519")
        KeyFactory.getInstance("X25519")
        true
    } catch (_: Throwable) {
        false
    }

    val activeEngine: X25519Engine by lazy {
        if (isJcaAvailable()) JcaX25519Engine else PureKotlinX25519Engine
    }

    override fun generateKeyPair(random: SecureRandom): X25519KeyPair =
        activeEngine.generateKeyPair(random)

    override fun derivePublicKey(privateKey: ByteArray): ByteArray =
        activeEngine.derivePublicKey(privateKey)

    override fun diffieHellman(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray =
        activeEngine.diffieHellman(privateKey, peerPublicKey)
}

internal fun validateKeyLength(key: ByteArray) {
    if (key.size != KEY_BYTE_LENGTH) {
        throw ApiCryptoException.InvalidKeyLength(KEY_BYTE_LENGTH, key.size)
    }
}

internal fun rejectAllZeroSharedSecret(shared: ByteArray) {
    var acc = 0
    for (b in shared) {
        acc = acc or (b.toInt() and 0xFF)
    }
    if (acc == 0) {
        throw ApiCryptoException.LowOrderPoint("X25519 shared secret is all-zero (low-order peer public key)")
    }
}
