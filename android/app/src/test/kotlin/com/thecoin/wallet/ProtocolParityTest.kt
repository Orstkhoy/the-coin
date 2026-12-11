package com.thecoin.wallet

import com.thecoin.wallet.crypto.*
import com.thecoin.wallet.miner.CoinMinerEngine
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class ProtocolParityTest {
    private val vectors = Json.parseToJsonElement(
        javaClass.getResource("/consensus-parity.json")!!.readText()
    ).jsonObject

    @Test fun coinHeaderAndSignedPaymentsMatchRust() {
        val header = vectors.getValue("header").jsonPrimitive.content.hexToBytes()
        val builtHeader = CoinWire.header(0x20000000, ByteArray(32), header.copyOfRange(36, 68),
            1796857200L, 0x1f00ffff, 48320L)
        assertArrayEquals(header, builtHeader)
        assertEquals(vectors.getValue("genesis").jsonPrimitive.content, CryptoUtils.sha256d(builtHeader).toHex())
        val key = ByteArray(32).apply { this[31] = 1 }
        val payout=CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(key),CoinAddress.AddressType.SEGWIT)
        val reward=CoinMinerEngine.buildCoinbase(payout,10000000,1)
        assertEquals(vectors.getValue("miner_coinbase_txid").jsonPrimitive.content,reward.txid32.toHex())
        for (vector in vectors.getValue("payments").jsonArray) {
            val v = vector.jsonObject
            val type = CoinAddress.AddressType.valueOf(v.getValue("type").jsonPrimitive.content)
            val addr = CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(key), type)
            val funds = listOf(SpendableUtxo(ByteArray(32) { it.toByte() }.toHex(), 3, 1000000, true))
            val tx = TxBuilder.buildAndSign(key, addr, type, funds, addr, 999600, 1, false, true, "x".repeat(76))
            assertEquals(v.getValue("raw").jsonPrimitive.content, tx.rawHex)
            assertEquals(v.getValue("txid").jsonPrimitive.content, tx.txidHex)
            assertEquals(v.getValue("vsize").jsonPrimitive.int, tx.vsize)
            assertEquals(400L, tx.feeUnits)
            assertTrue(runCatching { TxBuilder.buildAndSign(key, addr, type, funds + funds, addr, 546, 1, false, false) }.isFailure)
            for (rate in listOf(1L, 2L, 17L, 100L)) {
                val sweep = TxBuilder.buildAndSign(key, addr, type, funds, addr, 0, rate, true, true)
                assertTrue(sweep.feeUnits >= rate * sweep.vsize)
                assertEquals(1000000L, sweep.sentUnits + sweep.feeUnits)
            }
        }
    }
}
