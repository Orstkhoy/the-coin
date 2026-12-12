package com.thecoin.wallet.crypto

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Standard BIP-32 Hierarchical Deterministic (HD) key derivation compatible with
 * The Coin Rust wallet (`src/hd_wallet.rs`):
 * - BIP-84 Native SegWit: `m/84'/0'/0'/0/i`
 * - BIP-44 Legacy P2PKH:  `m/44'/0'/0'/0/i`
 */
data class ExtendedKey(val key32: ByteArray, val chainCode32: ByteArray) {
    fun deriveChild(index: Long): ExtendedKey {
        val hardened = (index and 0x8000_0000L) != 0L
        val data = ByteBuffer.allocate(37).order(ByteOrder.BIG_ENDIAN)
        if (hardened) {
            data.put(0.toByte())
            data.put(key32)
        } else {
            data.put(CryptoUtils.publicKeyCompressed(key32))
        }
        data.putInt((index and 0xFFFF_FFFFL).toInt())

        val i = CryptoUtils.hmacSha512(chainCode32, data.array())
        val il = BigInteger(1, i.copyOfRange(0, 32))
        val ir = i.copyOfRange(32, 64)
        require(il < CryptoUtils.curveOrder) { "Invalid BIP32 child key (il >= n)" }

        val kPar = BigInteger(1, key32)
        val childScalar = il.add(kPar).mod(CryptoUtils.curveOrder)
        require(childScalar != BigInteger.ZERO) { "Invalid BIP32 child key (scalar == 0)" }
        return ExtendedKey(childScalar.toFixedUnsignedBytes(32), ir)
    }

    fun derivePath(path: String): ExtendedKey {
        var cur = this
        val parts = path.trim().removePrefix("m/").removePrefix("M/").split('/').filter { it.isNotEmpty() }
        for (seg in parts) {
            val hardened = seg.endsWith("'") || seg.endsWith("h") || seg.endsWith("H")
            val num = seg.trimEnd('\'', 'h', 'H').toLong()
            require(num in 0L..0x7FFF_FFFFL) { "BIP32 path index out of range: $num" }
            val idx = if (hardened) num or 0x8000_0000L else num
            cur = cur.deriveChild(idx)
        }
        return cur
    }

    companion object {
        fun fromSeed(seed: ByteArray): ExtendedKey {
            val i = CryptoUtils.hmacSha512("Bitcoin seed".toByteArray(Charsets.UTF_8), seed)
            val ilBytes = i.copyOfRange(0, 32)
            val il = BigInteger(1, ilBytes)
            require(il > BigInteger.ZERO && il < CryptoUtils.curveOrder) {
                "Invalid BIP32 master key (IL == 0 or IL >= n)"
            }
            return ExtendedKey(ilBytes, i.copyOfRange(32, 64))
        }
    }
}
