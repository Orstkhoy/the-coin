package com.thecoin.wallet.network

import com.thecoin.wallet.crypto.CoinParams
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class PeerTipInfo(
    val height: Long,
    val hashHex: String,
    val chainworkHex: String,
)

/**
 * Native TCP client speaking The Coin Mainnet v2 P2P wire protocol (`magic = CON2`,
 * 4-byte little-endian length prefix + serde JSON `P2pMessage`) against the public seed node.
 */
class P2pClient(
    private val host: String = CoinParams.DEFAULT_SEED_HOST,
    private val port: Int = CoinParams.DEFAULT_SEED_PORT,
) {
    companion object {
        const val MAX_CONTROL_BYTES = 64 * 1024
        const val MAX_BLOCK_BYTES = 4 * 1024 * 1024
    }

    private val json = Json { ignoreUnknownKeys = true }

    private fun exchange(
        requestJson: String,
        timeoutMs: Int = 10_000,
        maxBytes: Int = MAX_CONTROL_BYTES,
    ): JsonElement {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), 5_000)
            socket.soTimeout = timeoutMs
            val out = BufferedOutputStream(socket.getOutputStream())
            val payload = requestJson.toByteArray(Charsets.UTF_8)
            val lenBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(payload.size).array()
            out.write(CoinParams.MAINNET_MAGIC)
            out.write(lenBuf)
            out.write(payload)
            out.flush()

            val inp = DataInputStream(BufferedInputStream(socket.getInputStream()))
            val magic = ByteArray(4)
            inp.readFully(magic)
            require(magic.contentEquals(CoinParams.MAINNET_MAGIC)) {
                "Peer returned unexpected network magic (expected CON2)"
            }
            val respLenBytes = ByteArray(4)
            inp.readFully(respLenBytes)
            val respLen = ByteBuffer.wrap(respLenBytes).order(ByteOrder.LITTLE_ENDIAN).int
            require(respLen in 1..maxBytes) { "Invalid P2P frame size: $respLen (max $maxBytes)" }
            val respPayload = ByteArray(respLen)
            inp.readFully(respPayload)
            return json.parseToJsonElement(respPayload.toString(Charsets.UTF_8))
        }
    }

    suspend fun fetchTip(): PeerTipInfo = withContext(Dispatchers.IO) {
        val resp = exchange("\"GetTip\"", maxBytes = MAX_CONTROL_BYTES).jsonObject
        val tipObj = resp["Tip"]?.jsonObject ?: error("Unexpected P2P response: $resp")
        PeerTipInfo(
            height = tipObj["height"]!!.jsonPrimitive.long,
            hashHex = tipObj["hash_hex"]!!.jsonPrimitive.content,
            chainworkHex = tipObj["chainwork_hex"]!!.jsonPrimitive.content,
        )
    }

    suspend fun broadcastBlockJson(blockJson: String): String = withContext(Dispatchers.IO) {
        val resp = exchange("""{"NewBlock":$blockJson}""", timeoutMs = 15_000, maxBytes = MAX_CONTROL_BYTES)
        if (resp is JsonObject && resp.containsKey("Ack")) {
            resp["Ack"]!!.jsonPrimitive.content
        } else {
            resp.toString()
        }
    }
}
