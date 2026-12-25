package com.thecoin.wallet.ui

import com.thecoin.wallet.data.LocalWallet
import com.thecoin.wallet.network.ActivityDto
import com.thecoin.wallet.network.AddressBalanceDto
import kotlin.math.abs

internal data class WalletSnapshot(val wallets: List<WalletWithBalance>, val activity: List<ActivityDto>)

/** A partial network response cannot replace the last complete wallet snapshot. */
internal suspend fun loadVerifiedWalletSnapshot(
    wallets: List<LocalWallet>,
    fetchBalance: suspend (String) -> AddressBalanceDto,
    fetchHistory: suspend (String) -> List<ActivityDto>,
): WalletSnapshot {
    // Publish a complete snapshot or keep the last verified balances/history.
    // A failed request is never an empty wallet or an empty transaction list.
    val enriched = wallets.map { w ->
        WalletWithBalance(w, fetchBalance(w.address), balanceVerified = true)
    }

    // Merge & aggregate activity across all local wallets
    val txById = LinkedHashMap<String, ActivityDto>()
    for (w in wallets) {
        val txs = fetchHistory(w.address)
        for (t in txs) {
            val existing = txById[t.txid]
            if (existing == null) {
                txById[t.txid] = t
            } else {
                val combinedNet = existing.netUnits + t.netUnits
                val isSelfTransfer = (existing.kind == "sent" && t.kind == "received") ||
                    (existing.kind == "received" && t.kind == "sent") ||
                    existing.kind == "moved" ||
                    t.kind == "moved"
                val combinedKind = when {
                    isSelfTransfer -> "moved"
                    existing.kind == "mined" || t.kind == "mined" -> "mined"
                    combinedNet < 0L -> "sent"
                    combinedNet > 0L -> "received"
                    else -> "moved"
                }
                txById[t.txid] = existing.copy(
                    kind = combinedKind,
                    confirmed = existing.confirmed || t.confirmed,
                    blockHeight = existing.blockHeight ?: t.blockHeight,
                    timestamp = existing.timestamp ?: t.timestamp,
                    confirmations = maxOf(existing.confirmations, t.confirmations),
                    netUnits = combinedNet,
                    amountUnits = abs(combinedNet),
                    feeUnits = existing.feeUnits ?: t.feeUnits,
                    memo = existing.memo ?: t.memo,
                    maturingIn = existing.maturingIn ?: t.maturingIn,
                    rbf = existing.rbf || t.rbf,
                )
            }
        }
    }
    val mergedActivity = ArrayList(txById.values)
    mergedActivity.sortWith(
        compareBy<ActivityDto> { it.confirmed }
            .thenByDescending { it.blockHeight ?: Long.MAX_VALUE }
            .thenByDescending { it.timestamp ?: Long.MAX_VALUE },
    )

    return WalletSnapshot(enriched, mergedActivity.take(100))
}
