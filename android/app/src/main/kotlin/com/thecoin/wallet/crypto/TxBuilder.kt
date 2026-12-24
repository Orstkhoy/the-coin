package com.thecoin.wallet.crypto

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class SpendableUtxo(
    val txidHex: String,
    val vout: Int,
    val valueUnits: Long,
    val mature: Boolean,
    val isCoinbase: Boolean? = null,
)

data class BuiltTransaction(
    val rawHex: String,
    val txidHex: String,
    val sentUnits: Long,
    val feeUnits: Long,
    val changeUnits: Long,
    val totalSpendUnits: Long,
    val vsize: Int,
    val inputsCount: Int,
    val effectiveFeeRate: Double,
    val selectedInputs: List<SpendableUtxo>,
) {
    fun inputsStillAvailable(available: List<SpendableUtxo>): Boolean = selectedInputs.all { old ->
        available.any { it.mature && it.txidHex.equals(old.txidHex, ignoreCase = true) &&
            it.vout == old.vout && it.valueUnits == old.valueUnits &&
            (old.isCoinbase == null || old.isCoinbase == it.isCoinbase) }
    }
}

/**
 * Native on-device transaction builder & signer producing standard Bitcoin consensus wire hex
 * (`BIP-144` SegWit v0 `P2WPKH` and Legacy `P2PKH`) accepted directly by `POST /api/tx`
 * (`Transaction::from_bitcoin_hex` + `verify_bitcoin_input`).
 */
object TxBuilder {
    private const val SEQUENCE_RBF = 0xffff_fffdL
    private const val SEQUENCE_FINAL = 0xffff_ffffL
    private const val SIGHASH_ALL: Byte = 0x01

    /**
     * Build, sign, and serialize a payment (or full sweep when `sweep = true`) using
     * largest-first coin selection, 546-unit dust folding, and fee-rate convergence.
     */
    fun buildAndSign(
        senderPrivKey32: ByteArray,
        senderAddress: String,
        senderType: CoinAddress.AddressType,
        utxos: List<SpendableUtxo>,
        recipientAddress: String,
        amountUnits: Long,
        feeRateSatPerVb: Long,
        sweep: Boolean,
        rbf: Boolean,
        memoUtf8: String? = null,
    ): BuiltTransaction {
        require(CoinAddress.isValid(recipientAddress)) { "Invalid recipient COIN address" }
        val matureUtxos = utxos.filter { it.mature && it.valueUnits > 0 }.sortedByDescending { it.valueUnits }
        require(matureUtxos.isNotEmpty()) { "No mature spendable UTXOs available" }

        require(matureUtxos.all { it.vout >= 0 && it.txidHex.matches(Regex("[0-9a-fA-F]{64}")) })
        require(matureUtxos.distinctBy { it.txidHex.lowercase() to it.vout }.size == matureUtxos.size) { "Duplicate input" }
        require(matureUtxos.fold(0L) { total, u -> Math.addExact(total, u.valueUnits) } <= CoinParams.MAX_SUPPLY)
        val memoBytes = memoUtf8?.trim()?.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8)
        if (memoBytes != null) {
            require(memoBytes.size <= CoinParams.MAX_MEMO_BYTES) {
                "OP_RETURN memo exceeds ${CoinParams.MAX_MEMO_BYTES} bytes"
            }
        }

        val pubKey33 = CryptoUtils.publicKeyCompressed(senderPrivKey32)
        val senderHash20 = CryptoUtils.hash160(pubKey33)
        val recipientScript = CoinAddress.scriptPubKeyForAddress(recipientAddress)
        val changeScript = CoinAddress.scriptPubKeyForAddress(senderAddress)
        require(changeScript.contentEquals(CoinAddress.scriptPubKeyForAddress(CoinAddress.addressFromPubKey(pubKey33, senderType)))) { "Sender key and address differ" }
        val rate = feeRateSatPerVb
        require(rate in 1L..1_000_000L) { "Invalid fee rate" }
        val seq = if (rbf) SEQUENCE_RBF else SEQUENCE_FINAL

        var fee = 0L
        while (true) {
            val selected: List<SpendableUtxo>
            val sendValue: Long
            val changeValue: Long

            if (sweep) {
                selected = matureUtxos
                val totalIn = selected.sumOf { it.valueUnits }
                require(totalIn >= fee + CoinParams.DUST_LIMIT_UNITS) {
                    "Balance (${formatCoins(totalIn)}) too low to cover miner fee (${formatCoins(fee)})"
                }
                sendValue = totalIn - fee
                changeValue = 0L
            } else {
                require(amountUnits >= CoinParams.DUST_LIMIT_UNITS) {
                    "Amount must be at least ${formatCoins(CoinParams.DUST_LIMIT_UNITS)} (dust limit)"
                }
                val needed = Math.addExact(amountUnits, fee)
                val picked = ArrayList<SpendableUtxo>()
                var acc = 0L
                for (u in matureUtxos) {
                    picked.add(u)
                    acc += u.valueUnits
                    if (acc >= needed) break
                }
                require(acc >= needed) {
                    "Insufficient mature funds: need ${formatCoins(needed)}, have ${formatCoins(acc)}"
                }
                selected = picked
                sendValue = amountUnits
                val rawChange = acc - amountUnits - fee
                // Fold sub-dust change into miner fee rather than creating an unspendable dust output.
                changeValue = if (rawChange >= CoinParams.DUST_LIMIT_UNITS) rawChange else 0L
            }

            val outputs = ArrayList<TxOut>()
            outputs.add(TxOut(sendValue, recipientScript))
            if (changeValue > 0L) {
                outputs.add(TxOut(changeValue, changeScript))
            }
            if (memoBytes != null) {
                outputs.add(TxOut(0L, CoinAddress.opReturnScript(memoBytes)))
            }

            val inputs = selected.map { u ->
                TxIn(
                    prevTxid32 = u.txidHex.hexToBytes(),
                    prevVout = u.vout,
                    sequence = seq,
                    prevValue = u.valueUnits,
                )
            }

            val signed = signAndSerialize(
                version = 2,
                inputs = inputs,
                outputs = outputs,
                lockTime = 0,
                senderPrivKey32 = senderPrivKey32,
                senderPubKey33 = pubKey33,
                senderHash20 = senderHash20,
                senderType = senderType,
            )

            val totalIn = selected.sumOf { it.valueUnits }
            val actualFee = totalIn - sendValue - changeValue
            val requiredFee = signed.vsize.toLong() * rate

            val finalTx = BuiltTransaction(
                rawHex = signed.fullBytes.toHex(),
                txidHex = CryptoUtils.sha256d(signed.baseBytes).toHex(),
                sentUnits = sendValue,
                feeUnits = actualFee,
                changeUnits = changeValue,
                totalSpendUnits = sendValue + actualFee,
                vsize = signed.vsize,
                inputsCount = inputs.size,
                effectiveFeeRate = actualFee.toDouble() / signed.vsize.coerceAtLeast(1),
                selectedInputs = selected.toList(),
            )

            if (actualFee >= requiredFee) {
                return finalTx
            }
            fee = requiredFee
        }

    }

    private data class TxIn(
        val prevTxid32: ByteArray,
        val prevVout: Int,
        val sequence: Long,
        val prevValue: Long,
        var scriptSig: ByteArray = ByteArray(0),
        var witness: List<ByteArray> = emptyList(),
    )

    private data class TxOut(val value: Long, val scriptPubKey: ByteArray)

    private data class SerializedTx(
        val baseBytes: ByteArray,
        val fullBytes: ByteArray,
        val vsize: Int,
    )

    private fun signAndSerialize(
        version: Int,
        inputs: List<TxIn>,
        outputs: List<TxOut>,
        lockTime: Int,
        senderPrivKey32: ByteArray,
        senderPubKey33: ByteArray,
        senderHash20: ByteArray,
        senderType: CoinAddress.AddressType,
    ): SerializedTx {
        val p2pkhScriptCode = byteArrayOf(0x76, 0xA9.toByte(), 0x14) + senderHash20 + byteArrayOf(0x88.toByte(), 0xAC.toByte())

        if (senderType == CoinAddress.AddressType.SEGWIT) {
            // Canonical BIP-143 SegWit v0 sighash precomputation
            val hashPrevouts = CryptoUtils.sha256d(ByteArrayOutputStream().apply {
                for (inp in inputs) {
                    write(inp.prevTxid32)
                    write(le32(inp.prevVout.toLong()))
                }
            }.toByteArray())

            val hashSequence = CryptoUtils.sha256d(ByteArrayOutputStream().apply {
                for (inp in inputs) write(le32(inp.sequence))
            }.toByteArray())

            val hashOutputs = CryptoUtils.sha256d(ByteArrayOutputStream().apply {
                for (out in outputs) {
                    write(le64(out.value))
                    write(encodeCompactSize(out.scriptPubKey.size.toLong()))
                    write(out.scriptPubKey)
                }
            }.toByteArray())

            for (inp in inputs) {
                val preimage = ByteArrayOutputStream().apply {
                    write(le32(version.toLong()))
                    write(hashPrevouts)
                    write(hashSequence)
                    write(inp.prevTxid32)
                    write(le32(inp.prevVout.toLong()))
                    write(encodeCompactSize(p2pkhScriptCode.size.toLong()))
                    write(p2pkhScriptCode)
                    write(le64(inp.prevValue))
                    write(le32(inp.sequence))
                    write(hashOutputs)
                    write(le32(lockTime.toLong()))
                    write(le32(1L)) // SIGHASH_ALL
                }.toByteArray()
                val sighash = CryptoUtils.sha256d(preimage)
                val sigWithHashType = CryptoUtils.signEcdsaDer(sighash, senderPrivKey32) + byteArrayOf(SIGHASH_ALL)
                inp.scriptSig = ByteArray(0)
                inp.witness = listOf(sigWithHashType, senderPubKey33)
            }
        } else {
            // Canonical Legacy P2PKH sighash per input
            val sigs = inputs.indices.map { targetIdx ->
                val preimage = ByteArrayOutputStream().apply {
                    write(le32(version.toLong()))
                    write(encodeCompactSize(inputs.size.toLong()))
                    inputs.forEachIndexed { i, inp ->
                        write(inp.prevTxid32)
                        write(le32(inp.prevVout.toLong()))
                        val sc = if (i == targetIdx) p2pkhScriptCode else ByteArray(0)
                        write(encodeCompactSize(sc.size.toLong()))
                        write(sc)
                        write(le32(inp.sequence))
                    }
                    write(encodeCompactSize(outputs.size.toLong()))
                    for (out in outputs) {
                        write(le64(out.value))
                        write(encodeCompactSize(out.scriptPubKey.size.toLong()))
                        write(out.scriptPubKey)
                    }
                    write(le32(lockTime.toLong()))
                    write(le32(1L)) // SIGHASH_ALL
                }.toByteArray()
                val sighash = CryptoUtils.sha256d(preimage)
                CryptoUtils.signEcdsaDer(sighash, senderPrivKey32) + byteArrayOf(SIGHASH_ALL)
            }
            inputs.forEachIndexed { idx, inp ->
                val sig = sigs[idx]
                inp.scriptSig = byteArrayOf(sig.size.toByte()) + sig + byteArrayOf(senderPubKey33.size.toByte()) + senderPubKey33
                inp.witness = emptyList()
            }
        }

        val hasWitness = inputs.any { it.witness.isNotEmpty() }
        val baseBytes = serializeBase(version, inputs, outputs, lockTime, native = true)
        val fullBytes = if (hasWitness) serializeWitness(version, inputs, outputs, lockTime) else serializeBase(version, inputs, outputs, lockTime, native = false)
        val witnessBytes = if (hasWitness) 2 + inputs.sumOf { inp -> 4 + inp.witness.sumOf { 4 + it.size } } else 0
        val vsize = baseBytes.size + (witnessBytes + 3) / 4
        return SerializedTx(baseBytes, fullBytes, vsize)
    }

    private fun serializeBase(version: Int, inputs: List<TxIn>, outputs: List<TxOut>, lockTime: Int, native: Boolean): ByteArray =
        ByteArrayOutputStream().apply {
            fun length(n: Int) = if (native) le32(n.toLong()) else encodeCompactSize(n.toLong())
            fun script(bytes: ByteArray) {
                val encoded = if (native) CoinWire.script(bytes) else bytes
                write(length(encoded.size))
                write(encoded)
            }
            write(le32(version.toLong()))
            write(length(inputs.size))
            for (inp in inputs) {
                write(inp.prevTxid32)
                write(le32(inp.prevVout.toLong()))
                script(inp.scriptSig)
                write(le32(inp.sequence))
            }
            write(length(outputs.size))
            for (out in outputs) {
                write(le64(out.value))
                script(out.scriptPubKey)
            }
            write(if (native) le64(lockTime.toLong()) else le32(lockTime.toLong()))
        }.toByteArray()

    private fun serializeWitness(version: Int, inputs: List<TxIn>, outputs: List<TxOut>, lockTime: Int): ByteArray =
        ByteArrayOutputStream().apply {
            write(le32(version.toLong()))
            write(0x00) // SegWit marker
            write(0x01) // SegWit flag
            write(encodeCompactSize(inputs.size.toLong()))
            for (inp in inputs) {
                write(inp.prevTxid32)
                write(le32(inp.prevVout.toLong()))
                write(encodeCompactSize(inp.scriptSig.size.toLong()))
                write(inp.scriptSig)
                write(le32(inp.sequence))
            }
            write(encodeCompactSize(outputs.size.toLong()))
            for (out in outputs) {
                write(le64(out.value))
                write(encodeCompactSize(out.scriptPubKey.size.toLong()))
                write(out.scriptPubKey)
            }
            for (inp in inputs) {
                write(encodeCompactSize(inp.witness.size.toLong()))
                for (item in inp.witness) {
                    write(encodeCompactSize(item.size.toLong()))
                    write(item)
                }
            }
            write(le32(lockTime.toLong()))
        }.toByteArray()

    private fun le32(v: Long): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt((v and 0xFFFF_FFFFL).toInt()).array()

    private fun le64(v: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()
}
