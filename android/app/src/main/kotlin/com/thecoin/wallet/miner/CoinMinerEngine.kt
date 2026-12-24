package com.thecoin.wallet.miner

import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.crypto.CoinParams
import com.thecoin.wallet.crypto.CoinWire
import com.thecoin.wallet.crypto.CryptoUtils
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.crypto.formatHashrate
import com.thecoin.wallet.crypto.hexToBytes
import com.thecoin.wallet.crypto.toHex
import com.thecoin.wallet.network.ExplorerClient
import com.thecoin.wallet.network.P2pClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

data class MinerLogEntry(
    val timestampMs: Long = System.currentTimeMillis(),
    val level: String = "info", // info, mined, sync, warn, err
    val message: String,
)

data class MinerTelemetry(
    val running: Boolean = false,
    val threads: Int = 2,
    val maxThreads: Int = Runtime.getRuntime().availableProcessors().coerceIn(1, 16),
    val hashrateHps: Long = 0,
    val peakHashrateHps: Long = 0,
    val totalHashes: Long = 0,
    val blocksFound: Int = 0,
    val earnedUnits: Long = 0,
    val targetHeight: Long = 1,
    val targetBitsHex: String = "0x1d01ffff",
    val payoutAddress: String = "",
    val hashrateHistory: List<Long> = emptyList(),
    val logs: List<MinerLogEntry> = emptyList(),
)

/**
 * Native multi-threaded Android SHA-256d Proof-of-Work CPU Miner.
 * Builds canonical The Coin v2 blocks (coinbase + Merkle root + 88-byte COIN header),
 * auto-switches when a peer finds a newer tip, and submits mined blocks directly via TCP `CON2` P2P.
 */
class CoinMinerEngine(
    private val explorer: ExplorerClient,
    private val p2p: P2pClient,
    private val scope: CoroutineScope,
    private val onBlockAccepted: () -> Unit,
) {
    private val maxCores = Runtime.getRuntime().availableProcessors().coerceIn(1, 16)
    private val defaultThreads = (maxCores / 2).coerceAtLeast(1)

    private val _state = MutableStateFlow(MinerTelemetry(threads = defaultThreads, maxThreads = maxCores))
    val state: StateFlow<MinerTelemetry> = _state.asStateFlow()

    private val running = AtomicBoolean(false)
    private val activeSessionId = AtomicLong(0L)
    private val currentSessionStop = AtomicReference<AtomicBoolean?>(null)
    private val currentRoundStale = AtomicReference<AtomicBoolean?>(null)
    private val hashesCounter = AtomicLong(0)
    private val nonceCursor = AtomicLong(0)
    private var supervisorJob: Job? = null
    private var samplerJob: Job? = null

    fun setThreads(count: Int) {
        val clamped = count.coerceIn(1, maxCores)
        _state.update { it.copy(threads = clamped) }
        if (running.get()) {
            log("info", "Worker thread count updated to $clamped (takes effect on next round)")
            currentRoundStale.get()?.set(true)
        }
    }

    fun start(payoutAddress: String) {
        val addr = payoutAddress.trim()
        if (!CoinAddress.isValid(addr)) {
            log("err", "Invalid payout address — create or select a wallet first")
            return
        }
        if (!running.compareAndSet(false, true)) return

        val sessionId = activeSessionId.incrementAndGet()
        val sessionStop = AtomicBoolean(false)
        currentSessionStop.getAndSet(sessionStop)?.set(true)
        currentRoundStale.getAndSet(null)?.set(true)

        _state.update { it.copy(running = true, payoutAddress = addr) }
        log("info", "Starting ${_state.value.threads}-thread SHA-256d CPU miner -> $addr")

        // 500ms live hashrate sampler
        samplerJob?.cancel()
        samplerJob = scope.launch(Dispatchers.Default) {
            var lastHashes = hashesCounter.get()
            var lastTime = System.nanoTime()
            while (isActive && !sessionStop.get() && activeSessionId.get() == sessionId) {
                delay(500)
                if (sessionStop.get() || activeSessionId.get() != sessionId) break
                val now = System.nanoTime()
                val cur = hashesCounter.get()
                val dt = ((now - lastTime) / 1e9).coerceAtLeast(0.05)
                val hps = ((cur - lastHashes) / dt).toLong().coerceAtLeast(0L)
                lastHashes = cur
                lastTime = now
                _state.update { prev ->
                    val hist = (prev.hashrateHistory + hps).takeLast(60)
                    prev.copy(
                        hashrateHps = hps,
                        peakHashrateHps = maxOf(prev.peakHashrateHps, hps),
                        totalHashes = cur,
                        hashrateHistory = hist,
                    )
                }
            }
            if (activeSessionId.get() == sessionId) {
                _state.update { it.copy(hashrateHps = 0) }
            }
        }

        supervisorJob?.cancel()
        supervisorJob = scope.launch(Dispatchers.IO) {
            while (isActive && !sessionStop.get() && activeSessionId.get() == sessionId) {
                try {
                    val status = explorer.fetchStatus()
                    if (sessionStop.get() || activeSessionId.get() != sessionId) break

                    val nextHeight = status.height + 1
                    val prevHashHex = status.bestHash
                    val bitsHex = status.emission.effectiveBits
                    val bits = bitsHex.removePrefix("0x").removePrefix("0X").toLong(16)
                    val target32 = CryptoUtils.bitsToTarget(bits)
                    val subsidy = computeSubsidy(nextHeight)

                    val expectedWindow = minOf(11, nextHeight.toInt())
                    val timestampsByHeight = status.recentBlocks
                        .associate { it.height to it.timestamp }
                        .toMutableMap()
                    val startHeight = maxOf(0L, status.height - expectedWindow + 1L)
                    for (h in startHeight..status.height) {
                        if (sessionStop.get() || activeSessionId.get() != sessionId) break
                        if (!timestampsByHeight.containsKey(h)) {
                            val blockObj = explorer.fetchBlock(h.toString())
                            val ts = blockObj["timestamp"]?.jsonPrimitive?.longOrNull
                                ?: blockObj["header"]?.jsonObject?.get("timestamp")?.jsonPrimitive?.longOrNull
                            if (ts != null) {
                                timestampsByHeight[h] = ts
                            }
                        }
                    }
                    val times = (startHeight..status.height)
                        .mapNotNull { timestampsByHeight[it] }
                        .sorted()
                    require(times.size == expectedWindow) { "Incomplete MTP window" }
                    val now = System.currentTimeMillis() / 1000L
                    val blockTs = maxOf(now, times[times.size / 2] + 1)
                    require(blockTs <= now + 7200) { "Waiting for a permissible block timestamp" }

                    if (activeSessionId.get() == sessionId) {
                        _state.update {
                            it.copy(
                                targetHeight = nextHeight,
                                targetBitsHex = bitsHex,
                            )
                        }
                    }

                    val coinbase = buildCoinbase(addr, subsidy, nextHeight, tagText = "the-coin-android-v0.8.4")
                    val merkleRoot = coinbase.txid32
                    val prevHash32 = prevHashHex.hexToBytes()

                    val roundStale = AtomicBoolean(false)
                    currentRoundStale.set(roundStale)
                    nonceCursor.set(0L)
                    val foundNonce = AtomicLong(-1L)

                    // Background tip watcher: aborts stale round if Mainnet advances
                    val watcher = launch(Dispatchers.IO) {
                        while (
                            isActive &&
                            !sessionStop.get() &&
                            activeSessionId.get() == sessionId &&
                            !roundStale.get() &&
                            foundNonce.get() < 0L
                        ) {
                            delay(4_000)
                            if (sessionStop.get() || activeSessionId.get() != sessionId) break
                            val tip = runCatching { p2p.fetchTip() }.getOrNull()
                            if (
                                tip != null &&
                                (tip.height > status.height || (tip.height == status.height && tip.hashHex != prevHashHex))
                            ) {
                                log("sync", "Network advanced to #${tip.height} — switching block template")
                                roundStale.set(true)
                            }
                        }
                    }

                    val nThreads = _state.value.threads.coerceIn(1, maxCores)
                    val workers = (0 until nThreads).map {
                        thread(start = true, isDaemon = true, name = "coin-miner-$sessionId-$it") {
                            mineWorker(
                                version = 0x2000_0000,
                                prevHash32 = prevHash32,
                                merkleRoot32 = merkleRoot,
                                timestamp = blockTs,
                                bits = bits,
                                target32 = target32,
                                sessionStop = sessionStop,
                                roundStale = roundStale,
                                foundNonce = foundNonce,
                            )
                        }
                    }
                    try {
                        workers.forEach { it.join() }
                    } finally {
                        watcher.cancel()
                    }

                    val winning = foundNonce.get()
                    if (winning >= 0L && !sessionStop.get() && activeSessionId.get() == sessionId) {
                        val headerBytes = CoinWire.header(0x2000_0000, prevHash32, merkleRoot, blockTs, bits, winning)
                        val blockHashHex = CryptoUtils.sha256d(headerBytes).toHex()
                        val blockJson = serializeBlockJson(
                            height = nextHeight,
                            version = 0x2000_0000,
                            prevHash32 = prevHash32,
                            merkleRoot32 = merkleRoot,
                            timestamp = blockTs,
                            bits = bits,
                            nonce = winning,
                            coinbase = coinbase,
                        )
                        val ack = runCatching { p2p.broadcastBlockJson(blockJson) }
                            .getOrElse { "broadcast error: ${it.message}" }
                        val accepted = ack == "block accepted"
                        if (accepted) {
                            _state.update { cur ->
                                cur.copy(
                                    blocksFound = cur.blocksFound + 1,
                                    earnedUnits = cur.earnedUnits + subsidy,
                                )
                            }
                            log(
                                "mined",
                                "Seed accepted block #$nextHeight (${blockHashHex.take(14)}...) | candidate subsidy ${formatCoins(subsidy)} | $ack",
                            )
                            onBlockAccepted()
                        } else {
                            log("warn", "Block #$nextHeight rejected by seed: $ack")
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    if (!sessionStop.get() && activeSessionId.get() == sessionId) {
                        log("warn", "Miner sync retry: ${e.message}")
                        delay(3_000)
                    }
                }
            }
        }
    }

    fun stop() {
        if (!running.getAndSet(false)) return
        activeSessionId.incrementAndGet()
        currentSessionStop.getAndSet(null)?.set(true)
        currentRoundStale.getAndSet(null)?.set(true)
        supervisorJob?.cancel()
        samplerJob?.cancel()
        _state.update { it.copy(running = false, hashrateHps = 0) }
        log("info", "Miner stopped (${formatHashrate(_state.value.peakHashrateHps)} peak)")
    }

    private fun mineWorker(
        version: Int,
        prevHash32: ByteArray,
        merkleRoot32: ByteArray,
        timestamp: Long,
        bits: Long,
        target32: ByteArray,
        sessionStop: AtomicBoolean,
        roundStale: AtomicBoolean,
        foundNonce: AtomicLong,
    ) {
        val md = MessageDigest.getInstance("SHA-256")
        val firstBuf = ByteArray(32)
        val secondBuf = ByteArray(32)
        val header = CoinWire.header(version, prevHash32, merkleRoot32, timestamp, bits, 0L)
        val batchSize = 65_536L

        while (!sessionStop.get() && !roundStale.get() && foundNonce.get() < 0L) {
            val start = nonceCursor.getAndAdd(batchSize)
            if (start < 0L || start > Long.MAX_VALUE - batchSize) {
                roundStale.set(true)
                break
            }
            val end = start + batchSize
            // Batch starts are aligned to 2^16, so the high word is constant for this batch.
            for (i in 4..7) header[80 + i] = (start ushr (8 * i)).toByte()
            var localCount = 0L
            var n = start
            while (n < end) {
                header[80] = (n and 0xFF).toByte()
                header[81] = ((n ushr 8) and 0xFF).toByte()
                header[82] = ((n ushr 16) and 0xFF).toByte()
                header[83] = ((n ushr 24) and 0xFF).toByte()

                md.reset()
                md.update(header)
                md.digest(firstBuf, 0, 32)
                md.reset()
                md.update(firstBuf)
                md.digest(secondBuf, 0, 32)
                localCount++

                if (CryptoUtils.hashMeetsTarget(secondBuf, target32)) {
                    foundNonce.compareAndSet(-1L, n)
                    break
                }
                if ((localCount and 0x3FFF) == 0L && (sessionStop.get() || roundStale.get() || foundNonce.get() >= 0L)) {
                    break
                }
                n++
            }
            if (!sessionStop.get()) {
                hashesCounter.addAndGet(localCount)
            }
        }
    }

    private fun serializeBlockJson(
        height: Long,
        version: Int,
        prevHash32: ByteArray,
        merkleRoot32: ByteArray,
        timestamp: Long,
        bits: Long,
        nonce: Long,
        coinbase: CoinbaseBuilt,
    ): String {
        fun u8Array(bytes: ByteArray) = bytes.joinToString(",", "[", "]") { (it.toInt() and 0xFF).toString() }
        return """{
          "height": $height,
          "header": {
            "version": $version,
            "prev_block_hash": ${u8Array(prevHash32)},
            "merkle_root": ${u8Array(merkleRoot32)},
            "timestamp": $timestamp,
            "bits": $bits,
            "nonce": $nonce
          },
          "transactions": [{
            "version": 2,
            "inputs": [{
              "prev_txid": ${u8Array(ByteArray(32))},
              "prev_vout": 4294967295,
              "script_sig": {"ops": [{"PushBytes": ${u8Array(coinbase.scriptSigPushBytes)}}]},
              "sequence": 4294967295,
              "witness": []
            }],
            "outputs": [{
              "value": ${coinbase.payoutValue},
              "script_pubkey": {"ops": ${coinbase.payoutOpsJson}}
            }],
            "lock_time": 0
          }]
        }""".trimIndent()
    }

    private fun computeSubsidy(height: Long): Long {
        val halvings = (height / 210_000L).toInt()
        return if (halvings >= 64) 0L else CoinParams.INITIAL_SUBSIDY ushr halvings
    }

    internal companion object {
        internal data class CoinbaseBuilt(
            val scriptSigPushBytes: ByteArray,
            val payoutValue: Long,
            val payoutOpsJson: String,
            val txid32: ByteArray,
        )

        /** Construct a canonical The Coin coinbase transaction whose `txid` matches `src/transaction.rs` bit-for-bit. */
        internal fun buildCoinbase(
            payoutAddress: String,
            subsidy: Long,
            height: Long,
            tagText: String = "the-coin-android-v0.7.1",
        ): CoinbaseBuilt {
            val tag = tagText.toByteArray(Charsets.UTF_8)
            val pushData = ByteBuffer.allocate(8 + tag.size)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putLong(height)
                .put(tag)
                .array()

            val decoded = CoinAddress.decode(payoutAddress)
            val (opsJson, wireScript) = if (subsidy == 0L) {
                // Fee-free blocks after the subsidy reaches zero need an unspendable
                // output; zero-valued payment outputs are not valid.
                """["OpReturn"]""" to byteArrayOf(0x6a)
            } else when (decoded) {
                is CoinAddress.DecodedAddress.P2wpkh -> {
                    val arr = decoded.hash20.joinToString(",") { (it.toInt() and 0xFF).toString() }
                    """["OpFalse",{"PushBytes":[$arr]}]""" to CoinAddress.scriptPubKeyForAddress(payoutAddress)
                }
                is CoinAddress.DecodedAddress.P2wsh -> {
                    val arr = decoded.hash32.joinToString(",") { (it.toInt() and 0xFF).toString() }
                    """["OpFalse",{"PushBytes":[$arr]}]""" to CoinAddress.scriptPubKeyForAddress(payoutAddress)
                }
                is CoinAddress.DecodedAddress.P2tr -> {
                    val arr = decoded.xOnly32.joinToString(",") { (it.toInt() and 0xFF).toString() }
                    """["Op1",{"PushBytes":[$arr]}]""" to CoinAddress.scriptPubKeyForAddress(payoutAddress)
                }
                is CoinAddress.DecodedAddress.P2pkh -> {
                    val arr = decoded.hash20.joinToString(",") { (it.toInt() and 0xFF).toString() }
                    """["OpDup","OpHash160",{"PushBytes":[$arr]},"OpEqualVerify","OpCheckSig"]""" to CoinAddress.scriptPubKeyForAddress(payoutAddress)
                }
                is CoinAddress.DecodedAddress.P2sh -> {
                    val arr = decoded.hash20.joinToString(",") { (it.toInt() and 0xFF).toString() }
                    """["OpHash160",{"PushBytes":[$arr]},"OpEqual"]""" to CoinAddress.scriptPubKeyForAddress(payoutAddress)
                }
            }

            // Exact `Transaction::serialize_base()` layout from `src/transaction.rs`:
            // version(u32 LE) | inputs_len(u32 LE) | [prev_txid(32) | prev_vout(u32 LE) | sig_len(u32 LE) | sig_bytes | seq(u32 LE)]
            // outputs_len(u32 LE) | [value(u64 LE) | spk_len(u32 LE) | spk_bytes] | lock_time(u64 LE)
            val sigScriptBytes = CoinWire.push(pushData)
            val scriptBytes = CoinWire.script(wireScript)
            val buf = ByteArrayOutputStream().apply {
                write(le32(2)) // version = 2
                write(le32(1)) // 1 input
                write(ByteArray(32)) // prev_txid = 0x00*32
                write(le32(0xFFFF_FFFFL)) // prev_vout = u32::MAX
                write(le32(sigScriptBytes.size.toLong()))
                write(sigScriptBytes)
                write(le32(0xFFFF_FFFFL)) // SEQUENCE_FINAL
                write(le32(1)) // 1 output
                write(le64(subsidy))
                write(le32(scriptBytes.size.toLong()))
                write(scriptBytes)
                write(le64(0L)) // lock_time = 0
            }.toByteArray()

            return CoinbaseBuilt(pushData, subsidy, opsJson, CryptoUtils.sha256d(buf))
        }

        private fun le32(v: Long): ByteArray =
            ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt((v and 0xFFFF_FFFFL).toInt()).array()

        private fun le64(v: Long): ByteArray =
            ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()
    }

    fun log(level: String, message: String) {
        _state.update { prev ->
            val next = (prev.logs + MinerLogEntry(level = level, message = message)).takeLast(120)
            prev.copy(logs = next)
        }
    }
}
