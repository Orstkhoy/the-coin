package com.thecoin.wallet.crypto

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** COIN hash preimages use fixed-width lengths independently of Bitcoin transport serialization. */
internal object CoinWire {
    fun header(version: Int, prev: ByteArray, merkle: ByteArray, time: Long, bits: Long, nonce: Long): ByteArray {
        require(prev.size == 32 && merkle.size == 32)
        return ByteBuffer.allocate(88).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(version).put(prev).put(merkle).putLong(time).putInt(bits.toInt()).putLong(nonce).array()
    }

    fun push(data: ByteArray): ByteArray = ByteBuffer.allocate(5 + data.size)
        .order(ByteOrder.LITTLE_ENDIAN).put(0x4c).putInt(data.size).put(data).array()

    /** All locally constructed payment, change, memo and P2PKH unlock scripts. */
    fun script(wire: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        var i = 0
        while (i < wire.size) {
            val op = wire[i++].toInt() and 255
            if (op in 1..76) {
                val size = if (op == 76) {
                    require(i < wire.size) { "Truncated OP_PUSHDATA1 length" }
                    wire[i++].toInt() and 255
                } else {
                    op
                }
                require(size <= wire.size - i)
                write(push(wire.copyOfRange(i, i + size)))
                i += size
            } else {
                write(op)
            }
        }
    }.toByteArray()
}
