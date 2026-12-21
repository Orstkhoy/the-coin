package com.thecoin.wallet.crypto

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder

object CoinParams {
    const val COIN_NAME = "The Coin"
    const val COIN_TICKER = "COIN"
    const val UNITS_PER_COIN = 100_000_000L
    const val INITIAL_SUBSIDY = 10_000_000L // 0.10000000 COIN per block (10 blocks = 1 COIN)
    const val MAX_SUPPLY = 42_000L * UNITS_PER_COIN
    const val DUST_LIMIT_UNITS = 546L
    const val MAX_MEMO_BYTES = 80
    const val MAINNET_BECH32_HRP = "coin"
    const val MAINNET_P2PKH_VERSION: Byte = 0x1C // 'C...'
    const val MAINNET_P2SH_VERSION: Byte = 0x37  // 'P...'
    val MAINNET_MAGIC = byteArrayOf('C'.code.toByte(), 'O'.code.toByte(), 'N'.code.toByte(), '2'.code.toByte())
    const val DEFAULT_EXPLORER_URL = "https://the-coin-mainnet-production.up.railway.app"
    const val DEFAULT_SEED_HOST = "iriguchi.proxy.rlwy.net"
    const val DEFAULT_SEED_PORT = 57364
}

fun formatCoins(units: Long): String {
    val neg = units < 0
    val abs = BigInteger.valueOf(units).abs()
    val divisor = BigInteger.valueOf(CoinParams.UNITS_PER_COIN)
    val whole = abs.divide(divisor)
    val frac = abs.remainder(divisor)
    val prefix = if (neg) "-" else ""
    return "$prefix$whole.${frac.toString().padStart(8, '0')} ${CoinParams.COIN_TICKER}"
}

fun formatSignedCoins(netUnits: Long): String = when {
    netUnits > 0 -> "+${formatCoins(netUnits)}"
    netUnits < 0 -> formatCoins(netUnits)
    else -> formatCoins(0L)
}

fun parseCoins(input: String): Long {
    val trimmed = input.trim()
    require(trimmed.isNotEmpty() && !trimmed.startsWith("-") && !trimmed.startsWith("+")) {
        "Invalid COIN amount: '$input'"
    }
    val parts = trimmed.split('.')
    require(parts.size <= 2) { "Invalid decimal amount: '$input'" }
    require(parts[0].isNotEmpty() && parts[0].all { it.isDigit() }) {
        "Invalid whole number in '$input'"
    }
    val whole = parts[0].toLongOrNull() ?: error("Amount too large: '$input'")
    val frac = if (parts.size == 2) {
        val f = parts[1]
        require(f.length <= 8 && f.all { it.isDigit() }) {
            "Invalid fractional digits (max 8): '$input'"
        }
        f.padEnd(8, '0').toLong()
    } else {
        0L
    }
    val total = Math.addExact(Math.multiplyExact(whole, CoinParams.UNITS_PER_COIN), frac)
    require(total > 0) { "Amount must be greater than 0" }
    require(total <= CoinParams.MAX_SUPPLY) { "Amount exceeds maximum supply (${formatCoins(CoinParams.MAX_SUPPLY)})" }
    return total
}

fun shortAddress(addr: String): String {
    if (addr.length <= 22) return addr
    return "${addr.take(12)}...${addr.takeLast(8)}"
}

fun formatHashrate(hps: Long): String = when {
    hps >= 1_000_000_000L -> String.format("%.2f GH/s", hps / 1_000_000_000.0)
    hps >= 1_000_000L -> String.format("%.2f MH/s", hps / 1_000_000.0)
    hps >= 1_000L -> String.format("%.1f kH/s", hps / 1_000.0)
    else -> "$hps H/s"
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    val s = trim().removePrefix("0x").removePrefix("0X")
    require(s.length % 2 == 0) { "Odd hex string length" }
    return ByteArray(s.length / 2) { i ->
        s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}

fun putU32Le(buf: ByteBuffer, v: Long) {
    buf.order(ByteOrder.LITTLE_ENDIAN)
    buf.putInt((v and 0xFFFF_FFFFL).toInt())
}

fun putU64Le(buf: ByteBuffer, v: Long) {
    buf.order(ByteOrder.LITTLE_ENDIAN)
    buf.putLong(v)
}

fun encodeCompactSize(n: Long): ByteArray = when {
    n < 0xFDL -> byteArrayOf(n.toByte())
    n <= 0xFFFFL -> byteArrayOf(0xFD.toByte(), (n and 0xFF).toByte(), ((n ushr 8) and 0xFF).toByte())
    n <= 0xFFFF_FFFFL -> ByteBuffer.allocate(5).order(ByteOrder.LITTLE_ENDIAN)
        .put(0xFE.toByte()).putInt(n.toInt()).array()
    else -> ByteBuffer.allocate(9).order(ByteOrder.LITTLE_ENDIAN)
        .put(0xFF.toByte()).putLong(n).array()
}

fun BigInteger.toFixedUnsignedBytes(length: Int): ByteArray {
    val raw = toByteArray()
    val out = ByteArray(length)
    val srcPos = if (raw.size > length) raw.size - length else 0
    val copyLen = minOf(raw.size, length)
    System.arraycopy(raw, srcPos, out, length - copyLen, copyLen)
    return out
}
