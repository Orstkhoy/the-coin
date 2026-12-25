package com.thecoin.wallet

import com.thecoin.wallet.crypto.*
import com.thecoin.wallet.miner.CoinMinerEngine
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ParentTxVerifierTest {
    private val vectors = Json.parseToJsonElement(javaClass.getResource("/consensus-parity.json")!!.readText()).jsonObject

    @Test fun legacyAndWitnessFundingMatchRustNativeTransactionIds() {
        val fixtureKey = ByteArray(32).apply { this[31] = 1 }
        val otherKey = ByteArray(32).apply { this[31] = 2 }
        for (vector in vectors.getValue("payments").jsonArray) {
            val v = vector.jsonObject
            val type = CoinAddress.AddressType.valueOf(v.getValue("type").jsonPrimitive.content)
            val address = CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(fixtureKey), type)
            val other = CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(otherKey), type)
            val script = CoinAddress.scriptPubKeyForAddress(address)
            val txid = v.getValue("txid").jsonPrimitive.content
            val raw = v.getValue("raw").jsonPrimitive.content
            val valid = SpendableUtxo(txid, 0, 999600, true, false)
            ParentTxVerifier.verify(raw, txid, script, listOf(valid))
            assertTrue(runCatching { ParentTxVerifier.verify(raw, txid, script, listOf(valid.copy(valueUnits = 999599))) }.isFailure)
            assertTrue(runCatching { ParentTxVerifier.verify(raw, txid, CoinAddress.scriptPubKeyForAddress(other), listOf(valid)) }.isFailure)
            assertTrue(runCatching { ParentTxVerifier.verify(raw, txid, script, listOf(valid.copy(vout = 99))) }.isFailure)
            assertTrue(runCatching { ParentTxVerifier.verify(raw, txid, script, listOf(valid.copy(isCoinbase = true))) }.isFailure)
            val wrongId = "ab".repeat(32)
            assertTrue(runCatching { ParentTxVerifier.verify(raw, wrongId, script, listOf(valid.copy(txidHex = wrongId))) }.isFailure)
            assertTrue(runCatching { ParentTxVerifier.verify(raw.dropLast(2), txid, script, listOf(valid)) }.isFailure)
            assertTrue(runCatching { ParentTxVerifier.verify(raw + "00", txid, script, listOf(valid)) }.isFailure)
        }
    }

    @Test fun syntheticCoinbaseParentMatchesRustParityFixture() {
        val key = ByteArray(32).apply { this[31] = 1 }
        val address = CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(key), CoinAddress.AddressType.SEGWIT)
        val reward = CoinMinerEngine.buildCoinbase(address, 10000000L, 1)
        val txid = reward.txid32.toHex()
        assertEquals(vectors.getValue("miner_coinbase_txid").jsonPrimitive.content, txid)
        val script = CoinAddress.scriptPubKeyForAddress(address)
        val sig = byteArrayOf(reward.scriptSigPushBytes.size.toByte()) + reward.scriptSigPushBytes
        fun le32(n: Int): ByteArray = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(n).array()
        val raw = ByteArrayOutputStream().apply {
            write(le32(2)); write(1); write(ByteArray(32)); write(le32(-1));
            write(encodeCompactSize(sig.size.toLong())); write(sig); write(le32(-1))
            write(1); write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(10000000L).array())
            write(encodeCompactSize(script.size.toLong())); write(script); write(le32(0))
        }.toByteArray().toHex()
        ParentTxVerifier.verify(raw, txid, script, listOf(SpendableUtxo(txid, 0, 10000000L, true, true)))
        assertTrue(runCatching { ParentTxVerifier.verify(raw, txid, script, listOf(SpendableUtxo(txid, 0, 10000000L, true, false))) }.isFailure)
    }
}
