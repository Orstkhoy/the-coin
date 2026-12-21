package com.thecoin.wallet.network

import com.thecoin.wallet.crypto.CoinParams
import com.thecoin.wallet.crypto.SpendableUtxo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import okio.Buffer
import java.util.concurrent.TimeUnit

@Serializable
data class EmissionDto(
    @SerialName("total_mined_units") val totalMinedUnits: Long = 0,
    @SerialName("total_mined_formatted") val totalMinedFormatted: String = "0.00000000 COIN",
    @SerialName("mined_24h_units") val mined24hUnits: Long = 0,
    @SerialName("mined_24h_formatted") val mined24hFormatted: String = "0.00000000 COIN",
    @SerialName("ceiling_24h_units") val ceiling24hUnits: Long = 1_500_000_000L,
    @SerialName("ceiling_24h_formatted") val ceiling24hFormatted: String = "15.00000000 COIN",
    @SerialName("ceiling_pct") val ceilingPct: Double = 0.0,
    val throttled: Boolean = false,
    @SerialName("throttle_factor") val throttleFactor: Long = 1,
    @SerialName("blocks_in_24h") val blocksIn24h: Int = 0,
    @SerialName("cooldown_secs") val cooldownSecs: Long = 0,
    @SerialName("base_bits") val baseBits: String = "0x1d01ffff",
    @SerialName("effective_bits") val effectiveBits: String = "0x1d01ffff",
)

@Serializable
data class BlockSummaryDto(
    val height: Long = 0,
    val hash: String = "",
    @SerialName("prev_hash") val prevHash: String = "",
    @SerialName("merkle_root") val merkleRoot: String = "",
    val timestamp: Long = 0,
    val txs: Int = 0,
    val weight: Int = 0,
    val bits: String = "0x1d01ffff",
    val nonce: Long = 0,
    @SerialName("reward_formatted") val rewardFormatted: String = "0.10000000 COIN",
)

@Serializable
data class MempoolSummaryDto(
    val txid: String = "",
    @SerialName("fee_formatted") val feeFormatted: String = "",
    @SerialName("fee_rate") val feeRate: Double = 0.0,
    val vsize: Int = 0,
    val rbf: Boolean = false,
)

@Serializable
data class NetworkStatusDto(
    val network: String = "Mainnet",
    val height: Long = 0,
    @SerialName("blocks_count") val blocksCount: Long = 1,
    @SerialName("best_hash") val bestHash: String = "",
    val utxos: Int = 0,
    @SerialName("mempool_count") val mempoolCount: Int = 0,
    val difficulty: Double = 1.0,
    val chainwork: String = "",
    @SerialName("circulating_units") val circulatingUnits: Long = 0,
    @SerialName("circulating_formatted") val circulatingFormatted: String = "0.00000000 COIN",
    @SerialName("max_supply_formatted") val maxSupplyFormatted: String = "42000.00000000 COIN",
    @SerialName("circulating_pct") val circulatingPct: Double = 0.0,
    @SerialName("subsidy_formatted") val subsidyFormatted: String = "0.10000000 COIN",
    @SerialName("coinbase_maturity") val coinbaseMaturity: Long = 6,
    @SerialName("retarget_interval") val retargetInterval: Long = 12,
    val emission: EmissionDto = EmissionDto(),
    @SerialName("recent_blocks") val recentBlocks: List<BlockSummaryDto> = emptyList(),
    @SerialName("mempool_txs") val mempoolTxs: List<MempoolSummaryDto> = emptyList(),
)

@Serializable
data class UtxoItemDto(
    val txid: String,
    val vout: Int,
    @SerialName("value_units") val valueUnits: Long,
    val height: Long,
    @SerialName("is_coinbase") val isCoinbase: Boolean = false,
    val mature: Boolean = true,
    @SerialName("maturing_in") val maturingIn: Long? = null,
) {
    fun toSpendable(): SpendableUtxo = SpendableUtxo(txid, vout, valueUnits, mature)
}

@Serializable
data class AddressBalanceDto(
    val address: String = "",
    val type: String = "",
    @SerialName("total_units") val confirmedUnits: Long = 0,
    @SerialName("spendable_units") val spendableUnits: Long = 0,
    @SerialName("available_units") val availableUnits: Long = 0,
    @SerialName("immature_units") val immatureUnits: Long = 0,
    @SerialName("pending_in_units") val pendingInUnits: Long = 0,
    @SerialName("pending_out_units") val pendingOutUnits: Long = 0,
    @SerialName("projected_units") val projectedUnits: Long = 0,
    @SerialName("next_maturity_blocks") val nextMaturityBlocks: Long? = null,
    @SerialName("next_maturity_amount_formatted") val nextMaturityAmountFormatted: String = "0.00000000 COIN",
    @SerialName("utxo_count") val utxoCount: Int = 0,
    val utxos: List<UtxoItemDto> = emptyList(),
)

@Serializable
data class ActivityDto(
    val txid: String = "",
    val kind: String = "received", // mined, received, sent, moved
    val confirmed: Boolean = false,
    @SerialName("block_height") val blockHeight: Long? = null,
    val timestamp: Long? = null,
    val confirmations: Long = 0,
    @SerialName("net_units") val netUnits: Long = 0,
    @SerialName("amount_units") val amountUnits: Long = 0,
    @SerialName("fee_units") val feeUnits: Long? = null,
    val counterparty: String? = null,
    val memo: String? = null,
    @SerialName("maturing_in") val maturingIn: Long? = null,
    val rbf: Boolean = false,
)

@Serializable
data class BroadcastResponseDto(
    val txid: String,
    val status: String = "queued",
)

@Serializable
private data class BroadcastRequestDto(
    val hex: String,
)

class ExplorerClient(
    baseUrl: String = CoinParams.DEFAULT_EXPLORER_URL,
) {
    companion object {
        const val MAX_RESPONSE_BYTES: Long = 12L * 1024L * 1024L

        fun normalizeBaseUrl(url: String): String {
            val trimmed = url.trim().trimEnd('/')
            require(trimmed.startsWith("https://", ignoreCase = true)) {
                "Explorer URL must use https://"
            }
            val authority = trimmed.substringAfter("://").substringBefore('/')
            require(!authority.contains('@')) {
                "Explorer URL must not contain embedded credentials"
            }
            val parsed = trimmed.toHttpUrl()
            require(parsed.isHttps) { "Explorer URL must use https://" }
            require(parsed.username.isEmpty() && parsed.password.isEmpty()) {
                "Explorer URL must not contain embedded credentials"
            }
            require(parsed.encodedQuery == null) {
                "Explorer URL must not contain query parameters"
            }
            require(parsed.encodedFragment == null) {
                "Explorer URL must not contain a fragment"
            }
            return parsed.toString().trimEnd('/')
        }
    }

    @Volatile
    private var currentBaseUrl: String = normalizeBaseUrl(baseUrl)

    private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }
    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    fun getBaseUrl(): String = currentBaseUrl

    fun setBaseUrl(url: String) {
        currentBaseUrl = normalizeBaseUrl(url)
    }

    private fun buildUrl(vararg segments: String): HttpUrl {
        val builder = currentBaseUrl.toHttpUrl().newBuilder()
        for (segment in segments) {
            builder.addPathSegment(segment)
        }
        return builder.build()
    }

    private fun readBoundedBody(body: ResponseBody?): String {
        if (body == null) return ""
        val contentLength = body.contentLength()
        if (contentLength > MAX_RESPONSE_BYTES) {
            error("Explorer response exceeds maximum size (${MAX_RESPONSE_BYTES / (1024 * 1024)} MB)")
        }
        val source = body.source()
        val buffer = Buffer()
        var total = 0L
        while (true) {
            val toRead = minOf(8192L, MAX_RESPONSE_BYTES - total + 1L)
            val read = source.read(buffer, toRead)
            if (read == -1L) break
            total += read
            if (total > MAX_RESPONSE_BYTES) {
                error("Explorer response exceeds maximum size (${MAX_RESPONSE_BYTES / (1024 * 1024)} MB)")
            }
        }
        return buffer.readString(Charsets.UTF_8)
    }

    private fun getString(vararg segments: String): String {
        val req = Request.Builder().url(buildUrl(*segments)).get().build()
        http.newCall(req).execute().use { res ->
            val body = readBoundedBody(res.body)
            if (!res.isSuccessful) {
                val errMsg = runCatching {
                    json.parseToJsonElement(body).jsonObject["error"]?.jsonPrimitive?.content
                }.getOrNull() ?: "HTTP ${res.code}"
                error(errMsg)
            }
            return body
        }
    }

    suspend fun fetchStatus(): NetworkStatusDto = withContext(Dispatchers.IO) {
        json.decodeFromString(getString("api", "status"))
    }

    suspend fun fetchAddressBalance(address: String): AddressBalanceDto = withContext(Dispatchers.IO) {
        json.decodeFromString(getString("api", "balance", address))
    }

    suspend fun fetchAddressTxs(address: String): List<ActivityDto> = withContext(Dispatchers.IO) {
        json.decodeFromString(getString("api", "address", address, "txs"))
    }

    suspend fun fetchBlock(idOrHeight: String): JsonObject = withContext(Dispatchers.IO) {
        json.parseToJsonElement(getString("api", "block", idOrHeight)).jsonObject
    }

    suspend fun search(query: String): JsonObject = withContext(Dispatchers.IO) {
        json.parseToJsonElement(getString("api", "search", query.trim())).jsonObject
    }

    suspend fun broadcastRawTx(rawHex: String): BroadcastResponseDto = withContext(Dispatchers.IO) {
        val media = "application/json; charset=utf-8".toMediaType()
        val payload = json.encodeToString(BroadcastRequestDto(hex = rawHex)).toRequestBody(media)
        val req = Request.Builder().url(buildUrl("api", "tx")).post(payload).build()
        http.newCall(req).execute().use { res ->
            val body = readBoundedBody(res.body)
            if (!res.isSuccessful) {
                val errMsg = runCatching {
                    json.parseToJsonElement(body).jsonObject["error"]?.jsonPrimitive?.content
                }.getOrNull() ?: "Broadcast failed (HTTP ${res.code})"
                error(errMsg)
            }
            json.decodeFromString(body)
        }
    }
}
