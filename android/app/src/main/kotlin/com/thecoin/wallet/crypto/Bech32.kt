package com.thecoin.wallet.crypto

import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * BIP-173 Bech32 (SegWit v0: coin1q...) and BIP-350 Bech32m (Taproot v1: coin1p...)
 * plus Base58Check (Legacy P2PKH: C..., P2SH: P...) address codecs.
 */
object CoinAddress {
    private const val BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private const val BECH32_CONST = 1
    private const val BECH32M_CONST = 0x2bc830a3
    private const val BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    enum class AddressType(val label: String, val pathPrefix: String) {
        SEGWIT("SegWit", "m/84'/0'/0'/0"),
        LEGACY("Legacy", "m/44'/0'/0'/0"),
    }

    sealed class DecodedAddress {
        data class P2wpkh(val hash20: ByteArray) : DecodedAddress()
        data class P2wsh(val hash32: ByteArray) : DecodedAddress()
        data class P2tr(val xOnly32: ByteArray) : DecodedAddress()
        data class P2pkh(val hash20: ByteArray) : DecodedAddress()
        data class P2sh(val hash20: ByteArray) : DecodedAddress()
    }

    fun encodeP2wpkh(hash20: ByteArray, hrp: String = CoinParams.MAINNET_BECH32_HRP): String {
        require(hash20.size == 20) { "P2WPKH hash must be 20 bytes" }
        val data = byteArrayOf(0) + convertBits(hash20, 8, 5, pad = true)
        return bech32Encode(hrp, data, BECH32_CONST)
    }

    fun encodeP2tr(xOnly32: ByteArray, hrp: String = CoinParams.MAINNET_BECH32_HRP): String {
        require(xOnly32.size == 32) { "P2TR key must be 32 bytes" }
        val data = byteArrayOf(1) + convertBits(xOnly32, 8, 5, pad = true)
        return bech32Encode(hrp, data, BECH32M_CONST)
    }

    fun encodeP2pkh(hash20: ByteArray, version: Byte = CoinParams.MAINNET_P2PKH_VERSION): String {
        require(hash20.size == 20) { "P2PKH hash must be 20 bytes" }
        return base58CheckEncode(byteArrayOf(version) + hash20)
    }

    fun addressFromPubKey(compressedPubKey: ByteArray, type: AddressType): String {
        val h160 = CryptoUtils.hash160(compressedPubKey)
        return when (type) {
            AddressType.SEGWIT -> encodeP2wpkh(h160)
            AddressType.LEGACY -> encodeP2pkh(h160)
        }
    }

    fun decode(address: String, hrp: String = CoinParams.MAINNET_BECH32_HRP): DecodedAddress {
        val trimmed = address.trim()
        require(trimmed.isNotEmpty()) { "Address is empty" }
        val lower = trimmed.lowercase()
        if (lower.startsWith("${hrp}1")) {
            val (decodedHrp, data, specConst) = bech32Decode(trimmed)
            require(decodedHrp == hrp) { "Unexpected Bech32 HRP '$decodedHrp' (expected '$hrp')" }
            require(data.isNotEmpty()) { "Empty Bech32 witness program" }
            val witVer = data[0].toInt() and 0xFF
            val program = convertBits(data.copyOfRange(1, data.size), 5, 8, pad = false)
            return when {
                witVer == 0 && program.size == 20 && specConst == BECH32_CONST ->
                    DecodedAddress.P2wpkh(program)
                witVer == 0 && program.size == 32 && specConst == BECH32_CONST ->
                    DecodedAddress.P2wsh(program)
                witVer == 1 && program.size == 32 && specConst == BECH32M_CONST ->
                    DecodedAddress.P2tr(program)
                else -> error("Unsupported SegWit/Taproot version=$witVer len=${program.size}")
            }
        }
        val payload = base58CheckDecode(trimmed)
        require(payload.size == 21) { "Invalid Base58Check address length" }
        val ver = payload[0]
        val hash20 = payload.copyOfRange(1, 21)
        return when (ver) {
            CoinParams.MAINNET_P2PKH_VERSION -> DecodedAddress.P2pkh(hash20)
            CoinParams.MAINNET_P2SH_VERSION -> DecodedAddress.P2sh(hash20)
            else -> error("Unknown Base58Check version byte 0x${"%02x".format(ver)}")
        }
    }

    fun isValid(address: String): Boolean = runCatching { decode(address) }.isSuccess

    /** Build raw Bitcoin scriptPubKey bytes for any supported COIN address. */
    fun scriptPubKeyForAddress(address: String): ByteArray = when (val d = decode(address)) {
        is DecodedAddress.P2wpkh -> byteArrayOf(0x00, 0x14) + d.hash20
        is DecodedAddress.P2wsh -> byteArrayOf(0x00, 0x20) + d.hash32
        is DecodedAddress.P2tr -> byteArrayOf(0x51, 0x20) + d.xOnly32
        is DecodedAddress.P2pkh -> byteArrayOf(0x76, 0xA9.toByte(), 0x14) + d.hash20 + byteArrayOf(0x88.toByte(), 0xAC.toByte())
        is DecodedAddress.P2sh -> byteArrayOf(0xA9.toByte(), 0x14) + d.hash20 + byteArrayOf(0x87.toByte())
    }

    /** Build raw OP_RETURN output script bytes (max 80 bytes). */
    fun opReturnScript(data: ByteArray): ByteArray {
        require(data.size <= CoinParams.MAX_MEMO_BYTES) {
            "OP_RETURN memo exceeds ${CoinParams.MAX_MEMO_BYTES} bytes"
        }
        return if (data.size < 0x4c) {
            byteArrayOf(0x6a, data.size.toByte()) + data
        } else {
            byteArrayOf(0x6a, 0x4c, data.size.toByte()) + data
        }
    }

    // --- Bech32 / Bech32m internals ---

    private fun polymod(values: IntArray): Int {
        val gen = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        var chk = 1
        for (v in values) {
            val top = chk ushr 25
            chk = ((chk and 0x1ffffff) shl 5) xor v
            for (i in 0 until 5) {
                if (((top ushr i) and 1) != 0) chk = chk xor gen[i]
            }
        }
        return chk
    }

    private fun hrpExpand(hrp: String): IntArray {
        val out = IntArray(hrp.length * 2 + 1)
        for (i in hrp.indices) {
            out[i] = hrp[i].code ushr 5
            out[i + hrp.length + 1] = hrp[i].code and 31
        }
        out[hrp.length] = 0
        return out
    }

    private fun bech32Encode(hrp: String, data: ByteArray, specConst: Int): String {
        val hrpExp = hrpExpand(hrp)
        val combined = IntArray(hrpExp.size + data.size + 6)
        System.arraycopy(hrpExp, 0, combined, 0, hrpExp.size)
        for (i in data.indices) combined[hrpExp.size + i] = data[i].toInt() and 0xFF
        val mod = polymod(combined) xor specConst
        val sb = StringBuilder(hrp.length + 1 + data.size + 6)
        sb.append(hrp).append('1')
        for (b in data) sb.append(BECH32_CHARSET[b.toInt() and 0xFF])
        for (i in 0 until 6) sb.append(BECH32_CHARSET[(mod ushr (5 * (5 - i))) and 31])
        return sb.toString()
    }

    private fun bech32Decode(str: String): Triple<String, ByteArray, Int> {
        require(str.length in 8..90) { "Invalid Bech32 length" }
        var hasLower = false
        var hasUpper = false
        for (c in str) {
            require(c.code in 33..126) { "Invalid Bech32 character" }
            if (c in 'a'..'z') hasLower = true
            if (c in 'A'..'Z') hasUpper = true
        }
        require(!(hasLower && hasUpper)) { "Mixed case in Bech32 address" }
        val lower = str.lowercase()
        val pos = lower.lastIndexOf('1')
        require(pos >= 1 && pos + 7 <= lower.length) { "Invalid Bech32 separator" }
        val hrp = lower.substring(0, pos)
        val dataPart = lower.substring(pos + 1)
        val values = IntArray(dataPart.length) { i ->
            val idx = BECH32_CHARSET.indexOf(dataPart[i])
            require(idx >= 0) { "Invalid Bech32 character '${dataPart[i]}'" }
            idx
        }
        val hrpExp = hrpExpand(hrp)
        val check = polymod(hrpExp + values)
        require(check == BECH32_CONST || check == BECH32M_CONST) { "Invalid Bech32 checksum" }
        val payload = ByteArray(values.size - 6) { values[it].toByte() }
        return Triple(hrp, payload, check)
    }

    private fun convertBits(data: ByteArray, fromBits: Int, toBits: Int, pad: Boolean): ByteArray {
        var acc = 0
        var bits = 0
        val out = ByteArrayOutputStream()
        val maxv = (1 shl toBits) - 1
        for (b in data) {
            val v = b.toInt() and 0xFF
            require((v ushr fromBits) == 0) { "Invalid bit group value" }
            acc = (acc shl fromBits) or v
            bits += fromBits
            while (bits >= toBits) {
                bits -= toBits
                out.write((acc ushr bits) and maxv)
            }
        }
        if (pad) {
            if (bits > 0) out.write((acc shl (toBits - bits)) and maxv)
        } else {
            require(bits < fromBits) { "Excess padding bits" }
            require(((acc shl (toBits - bits)) and maxv) == 0) { "Non-zero padding bits" }
        }
        return out.toByteArray()
    }

    // --- Base58Check internals ---

    fun base58CheckEncode(payload: ByteArray): String {
        val checksum = CryptoUtils.sha256d(payload).copyOfRange(0, 4)
        val full = payload + checksum
        var zeros = 0
        while (zeros < full.size && full[zeros].toInt() == 0) zeros++
        var num = BigInteger(1, full)
        val base = BigInteger.valueOf(58)
        val sb = StringBuilder()
        while (num > BigInteger.ZERO) {
            val (q, r) = num.divideAndRemainder(base)
            sb.append(BASE58_ALPHABET[r.toInt()])
            num = q
        }
        repeat(zeros) { sb.append('1') }
        return sb.reverse().toString()
    }

    fun base58CheckDecode(input: String): ByteArray {
        require(input.isNotEmpty()) { "Empty Base58 string" }
        var zeros = 0
        while (zeros < input.length && input[zeros] == '1') zeros++
        var num = BigInteger.ZERO
        val base = BigInteger.valueOf(58)
        for (c in input) {
            val idx = BASE58_ALPHABET.indexOf(c)
            require(idx >= 0) { "Invalid Base58 character '$c'" }
            num = num.multiply(base).add(BigInteger.valueOf(idx.toLong()))
        }
        val raw = if (num == BigInteger.ZERO) ByteArray(0) else {
            val b = num.toByteArray()
            if (b.isNotEmpty() && b[0].toInt() == 0) b.copyOfRange(1, b.size) else b
        }
        val decoded = ByteArray(zeros) + raw
        require(decoded.size >= 4) { "Base58Check payload too short" }
        val payload = decoded.copyOfRange(0, decoded.size - 4)
        val checksum = decoded.copyOfRange(decoded.size - 4, decoded.size)
        val expected = CryptoUtils.sha256d(payload).copyOfRange(0, 4)
        require(checksum.contentEquals(expected)) { "Invalid Base58Check checksum" }
        return payload
    }
}
