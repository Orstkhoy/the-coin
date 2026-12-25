package com.thecoin.wallet.crypto

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * Verify only the selected funding outputs against their immutable COIN transaction ID.
 * The explorer transports Bitcoin-wire hex; COIN hashes a fixed-width, canonical-script
 * representation. This is not a chain-inclusion proof or a consensus validator.
 */
object ParentTxVerifier {
    private const val MAX_RAW_BYTES = 4_000_000
    private const val MAX_SCRIPT_BYTES = 10_000
    private const val MAX_RECORDS = 100_000

    fun verify(rawHex: String, expectedTxid: String, expectedScript: ByteArray, selected: List<SpendableUtxo>) {
        require(expectedTxid.matches(Regex("[0-9a-fA-F]{64}")) && selected.isNotEmpty() &&
            selected.all { it.txidHex.equals(expectedTxid, ignoreCase = true) && it.vout >= 0 && it.valueUnits > 0 }) {
            "Invalid selected funding inputs"
        }
        val targets = selected.associateBy { it.vout }
        require(targets.size == selected.size) { "Duplicate selected funding input" }
        val text = rawHex.trim()
        require(text.length in 2..MAX_RAW_BYTES * 2 && text.length % 2 == 0) { "Funding parent exceeds the supported transaction size" }
        fun nibble(c: Char): Int = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> c - 'a' + 10
            in 'A'..'F' -> c - 'A' + 10
            else -> error("Invalid funding parent hex")
        }
        val reader = Reader(ByteArray(text.length / 2) { i -> ((nibble(text[i * 2]) shl 4) or nibble(text[i * 2 + 1])).toByte() })
        val hash = MessageDigest.getInstance("SHA-256")
        var nativeLength = 0
        fun feed(bytes: ByteArray) {
            nativeLength = Math.addExact(nativeLength, bytes.size)
            require(nativeLength <= MAX_RAW_BYTES) { "Funding parent native serialization is too large" }
            hash.update(bytes)
        }
        fun feedScript(wire: ByteArray) {
            val native = canonicalNativeScript(wire)
            feed(le32(native.size)); feed(native)
        }

        feed(reader.take(4)) // version
        val witness = reader.peek() == 0
        if (witness) {
            reader.byte()
            require(reader.byte() == 1) { "Unsupported funding parent witness marker" }
        }
        val inputCount = reader.compact(MAX_RECORDS)
        require(inputCount > 0 && inputCount <= reader.remaining / 41) { "Invalid funding parent input count" }
        feed(le32(inputCount))
        var isCoinbase = false
        repeat(inputCount) { i ->
            val prev = reader.take(32)
            val vout = reader.take(4)
            if (i == 0 && inputCount == 1) isCoinbase = prev.all { it == 0.toByte() } && vout.all { it == 0xff.toByte() }
            feed(prev); feed(vout)
            feedScript(reader.take(reader.compact(MAX_SCRIPT_BYTES)))
            feed(reader.take(4)) // sequence
        }
        val outputCount = reader.compact(MAX_RECORDS)
        require(outputCount > 0 && outputCount <= reader.remaining / 9 && targets.keys.all { it < outputCount }) {
            "Invalid or missing funding parent output"
        }
        feed(le32(outputCount))
        repeat(outputCount) { index ->
            val valueBytes = reader.take(8)
            val value = valueBytes.foldIndexed(0L) { i, total, b -> total or ((b.toLong() and 255L) shl (8 * i)) }
            require(value in 0..CoinParams.MAX_SUPPLY) { "Invalid funding parent amount" }
            val script = reader.take(reader.compact(MAX_SCRIPT_BYTES))
            feed(valueBytes); feedScript(script)
            targets[index]?.let { claimed ->
                require(value == claimed.valueUnits && script.contentEquals(expectedScript) &&
                    (claimed.isCoinbase == null || claimed.isCoinbase == isCoinbase)) {
                    "Funding parent output amount, ownership or coinbase flag does not match the explorer balance"
                }
            }
        }
        if (witness) {
            var hasWitness = false
            repeat(inputCount) {
                val count = reader.compact(MAX_RECORDS)
                require(count <= reader.remaining) { "Invalid funding parent witness count" }
                if (count > 0) hasWitness = true
                repeat(count) { reader.skip(reader.compact(MAX_RAW_BYTES)) }
            }
            require(hasWitness) { "Invalid empty funding parent witness" }
        }
        feed(reader.take(4)); feed(ByteArray(4)) // Bitcoin u32 locktime -> COIN u64
        require(reader.remaining == 0) { "Unexpected trailing funding parent data" }
        val txid = CryptoUtils.sha256(hash.digest()).toHex()
        require(txid.equals(expectedTxid, ignoreCase = true)) { "Funding parent does not match the native COIN transaction ID" }
    }

    /** Canonical Bitcoin script pushes -> the exact supported COIN opcode serialization. */
    private fun canonicalNativeScript(wire: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        val reader = Reader(wire)
        while (reader.remaining > 0) {
            when (val op = reader.byte()) {
                in 1..75, 0x4c, 0x4d -> {
                    val size = when (op) {
                        0x4c -> reader.byte().also { require(it >= 76) { "Noncanonical funding parent push" } }
                        0x4d -> (reader.byte() or (reader.byte() shl 8)).also { require(it >= 256) { "Noncanonical funding parent push" } }
                        else -> op
                    }
                    require(size <= MAX_SCRIPT_BYTES) { "Funding parent script push is too large" }
                    write(CoinWire.push(reader.take(size)))
                }
                0x00, in 0x51..0x60,
                0x63, 0x64, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c,
                0x75, 0x76, 0x78, 0x7c, 0x82, 0x87, 0x88, 0x8b, 0x8c,
                0x92, 0x93, 0x94, 0x9c, 0x9f, 0xa0, 0xa8, 0xa9, 0xaa,
                0xac, 0xad, 0xae, 0xaf, 0xb1, 0xb2, 0xba -> write(op)
                else -> error("Unsupported or noncanonical funding parent script opcode")
            }
        }
    }.toByteArray()

    private fun le32(value: Int): ByteArray = ByteArray(4) { i -> (value ushr (8 * i)).toByte() }

    private class Reader(private val data: ByteArray) {
        private var position = 0
        val remaining: Int get() = data.size - position
        fun peek(): Int { require(remaining > 0) { "Truncated funding parent" }; return data[position].toInt() and 255 }
        fun byte(): Int = peek().also { position++ }
        fun skip(n: Int) { require(n >= 0 && n <= remaining) { "Truncated funding parent" }; position += n }
        fun take(n: Int): ByteArray {
            val start = position
            skip(n)
            return data.copyOfRange(start, position)
        }
        fun compact(max: Int): Int {
            val first = byte()
            val n = when (first) {
                in 0..252 -> first.toLong()
                253 -> (byte() or (byte() shl 8)).toLong().also { require(it >= 253) { "Noncanonical funding parent length" } }
                254 -> (0 until 4).fold(0L) { value, i -> value or (byte().toLong() shl (8 * i)) }
                    .also { require(it >= 65_536) { "Noncanonical funding parent length" } }
                else -> error("Funding parent length exceeds the supported bounds")
            }
            require(n <= max && n <= remaining) { "Funding parent length exceeds the supported bounds" }
            return n.toInt()
        }
    }
}
