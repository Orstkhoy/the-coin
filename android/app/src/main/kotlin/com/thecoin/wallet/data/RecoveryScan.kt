package com.thecoin.wallet.data

import com.thecoin.wallet.crypto.CoinAddress

/** Scan both supported external chains at every index. A failed lookup is not an unused address. */
object RecoveryScan {
    const val DEFAULT_MIN_INDICES = 60
    const val MAX_INDICES = 10_000
    const val GAP = 20

    data class Result(val active: List<Pair<CoinAddress.AddressType, Int>>, val scannedIndices: Int)

    suspend fun discover(minIndices: Int, hasActivity: suspend (CoinAddress.AddressType, Int) -> Boolean): Result {
        require(minIndices in 1..MAX_INDICES) { "Enter a scan range from 1 to $MAX_INDICES indices" }
        val active = mutableListOf<Pair<CoinAddress.AddressType, Int>>()
        var unused = 0
        for (index in 0 until MAX_INDICES) {
            var used = false
            for (type in listOf(CoinAddress.AddressType.SEGWIT, CoinAddress.AddressType.LEGACY)) {
                if (hasActivity(type, index)) {
                    active.add(type to index)
                    used = true
                }
            }
            unused = if (used) 0 else unused + 1
            if (index + 1 >= minIndices && unused >= GAP) return Result(active, index + 1)
        }
        error("Recovery scan reached its limit before finding $GAP unused indices. No wallets were changed.")
    }
}
