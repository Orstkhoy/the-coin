package com.thecoin.wallet.crypto

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequenceGenerator
import org.bouncycastle.crypto.digests.RIPEMD160Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-JVM cryptographic primitives matching The Coin Rust consensus bit-for-bit:
 * SHA-256, SHA-256d, HASH160 (RIPEMD-160(SHA-256)), secp256k1 compressed keys,
 * RFC6979 low-S DER ECDSA signatures, and 256-bit compact nBits PoW verification.
 */
object CryptoUtils {
    private val curveParams = CustomNamedCurves.getByName("secp256k1")
    val secp256k1 = ECDomainParameters(curveParams.curve, curveParams.g, curveParams.n, curveParams.h)
    val curveOrder: BigInteger = curveParams.n
    private val halfOrder: BigInteger = curveOrder.shiftRight(1)
    private val secureRandom = SecureRandom()

    fun randomBytes(count: Int): ByteArray = ByteArray(count).also { secureRandom.nextBytes(it) }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun sha256d(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(md.digest(data))
    }

    fun hash160(data: ByteArray): ByteArray {
        val sha = sha256(data)
        val ripemd = RIPEMD160Digest()
        ripemd.update(sha, 0, sha.size)
        val out = ByteArray(20)
        ripemd.doFinal(out, 0)
        return out
    }

    fun hmacSha512(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA512")
        mac.init(SecretKeySpec(key, "HmacSHA512"))
        return mac.doFinal(data)
    }

    fun generatePrivateKey(): ByteArray {
        while (true) {
            val candidate = randomBytes(32)
            val d = BigInteger(1, candidate)
            if (d >= BigInteger.ONE && d < curveOrder) return candidate
        }
    }

    fun isValidPrivateKey(privKey32: ByteArray): Boolean {
        if (privKey32.size != 32) return false
        val d = BigInteger(1, privKey32)
        return d >= BigInteger.ONE && d < curveOrder
    }

    /** Derive 33-byte SEC1 compressed public key from a 32-byte secp256k1 private key. */
    fun publicKeyCompressed(privKey32: ByteArray): ByteArray {
        require(isValidPrivateKey(privKey32)) { "Invalid secp256k1 private key" }
        val d = BigInteger(1, privKey32)
        return secp256k1.g.multiply(d).normalize().getEncoded(true)
    }

    /** Produce a canonical BIP62 low-S DER-encoded ECDSA signature over a 32-byte sighash. */
    fun signEcdsaDer(sighash32: ByteArray, privKey32: ByteArray): ByteArray {
        require(sighash32.size == 32) { "Sighash must be 32 bytes" }
        require(isValidPrivateKey(privKey32)) { "Invalid secp256k1 private key" }
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(BigInteger(1, privKey32), secp256k1))
        val sig = signer.generateSignature(sighash32)
        val r = sig[0]
        val s = if (sig[1] > halfOrder) curveOrder.subtract(sig[1]) else sig[1]
        val bos = ByteArrayOutputStream(72)
        val seq = DERSequenceGenerator(bos)
        seq.addObject(ASN1Integer(r))
        seq.addObject(ASN1Integer(s))
        seq.close()
        return bos.toByteArray()
    }

    /** Expand Bitcoin compact `nBits` into a 32-byte big-endian 256-bit PoW target. */
    fun bitsToTarget(bits: Long): ByteArray {
        val exponent = ((bits ushr 24) and 0xFFL).toInt()
        val mantissa = bits and 0x007f_ffffL
        if ((bits and 0x0080_0000L) != 0L) return ByteArray(32)
        if (mantissa != 0L && (exponent > 34 || (mantissa > 0xff && exponent > 33) || (mantissa > 0xffff && exponent > 32))) {
            return ByteArray(32)
        }
        val m = BigInteger.valueOf(mantissa)
        val target = if (exponent <= 3) m.shiftRight(8 * (3 - exponent)) else m.shiftLeft(8 * (exponent - 3))
        return target.toFixedUnsignedBytes(32)
    }

    /** Fast big-endian unsigned byte comparison: returns true iff `hash <= target` and target != 0. */
    fun hashMeetsTarget(hash32: ByteArray, target32: ByteArray): Boolean {
        var nonZero = false
        for (b in target32) {
            if (b.toInt() != 0) {
                nonZero = true
                break
            }
        }
        if (!nonZero) return false
        for (i in 0 until 32) {
            val h = hash32[i].toInt() and 0xFF
            val t = target32[i].toInt() and 0xFF
            if (h < t) return true
            if (h > t) return false
        }
        return true
    }
}
