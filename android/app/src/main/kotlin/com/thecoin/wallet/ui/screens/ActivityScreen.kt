package com.thecoin.wallet.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.crypto.formatSignedCoins
import com.thecoin.wallet.crypto.shortAddress
import com.thecoin.wallet.network.ActivityDto
import com.thecoin.wallet.ui.AppUiState
import com.thecoin.wallet.ui.components.CoinCard
import com.thecoin.wallet.ui.components.StatusPill
import com.thecoin.wallet.ui.theme.LocalCoinPalette
import com.thecoin.wallet.ui.theme.MonoFont
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ActivityScreen(
    state: AppUiState,
    onCopyTxid: (String) -> Unit,
) {
    val p = LocalCoinPalette.current
    var filter by remember { mutableStateOf("all") }
    val fmt = remember { SimpleDateFormat("dd MMM, HH:mm:ss", Locale.US) }

    val filtered = remember(state.activity, filter) {
        when (filter) {
            "payments" -> state.activity.filter { it.kind != "mined" }
            "mined" -> state.activity.filter { it.kind == "mined" }
            "pending" -> state.activity.filter { !it.confirmed }
            else -> state.activity
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Transaction Activity", style = MaterialTheme.typography.headlineSmall, color = p.text)
                Text(
                    "Confirmed & pending mempool history across all local addresses (newest first).",
                    style = MaterialTheme.typography.bodySmall,
                    color = p.soft,
                )
                if (!state.networkOnline || !state.portfolioVerified) {
                    Text(if (state.portfolioVerified) "Showing last verified history. Refresh incomplete." else "Wallet activity has not been verified yet.",
                        style = MaterialTheme.typography.bodySmall, color = p.amber)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("all" to "All", "payments" to "Payments", "mined" to "Mined", "pending" to "Pending").forEach { (k, lbl) ->
                        val active = filter == k
                        OutlinedButton(
                            onClick = { filter = k },
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                            border = BorderStroke(1.dp, if (active) p.accent else p.borderStrong),
                        ) {
                            Text(lbl, fontSize = 12.sp, color = if (active) p.accent else p.soft)
                        }
                    }
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                CoinCard {
                    Text(
                        text = if (!state.vaultUnlocked) "Unlock your vault to view wallet activity."
                        else if (!state.portfolioVerified) "Transaction history is not available until a complete sync."
                        else "No transactions match this filter in the last verified history.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = p.soft,
                    )
                }
            }
        } else {
            items(filtered, key = { "${it.txid}-${it.kind}-${it.blockHeight}" }) { tx ->
                ActivityRowCard(tx = tx, fmt = fmt, onCopyTxid = { onCopyTxid(tx.txid) })
            }
        }
    }
}

@Composable
private fun ActivityRowCard(
    tx: ActivityDto,
    fmt: SimpleDateFormat,
    onCopyTxid: () -> Unit,
) {
    val p = LocalCoinPalette.current
    val (badgeLabel, badgeFg, badgeBg) = when (tx.kind.lowercase()) {
        "mined" -> Triple("MINED", p.amber, p.amberDim)
        "received" -> Triple("RECEIVED", p.green, p.greenDim)
        "sent" -> Triple("SENT", p.red, p.redDim)
        else -> Triple("SELF TRANSFER", p.sky, p.skyDim)
    }

    CoinCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                StatusPill(text = badgeLabel, fg = badgeFg, bg = badgeBg)
                if (!tx.confirmed) {
                    StatusPill(
                        text = if (tx.rbf) "PENDING · RBF" else "PENDING",
                        fg = p.sky,
                        bg = p.skyDim,
                    )
                } else {
                    Text(
                        "Block #${tx.blockHeight ?: 0} · ${tx.confirmations} conf",
                        fontFamily = MonoFont,
                        fontSize = 11.sp,
                        color = p.soft,
                    )
                }
            }
            Text(
                text = formatSignedCoins(tx.netUnits),
                fontFamily = MonoFont,
                fontWeight = FontWeight.ExtraBold,
                fontSize = 14.sp,
                color = if (tx.netUnits >= 0) p.green else p.red,
            )
        }

        if (!tx.memo.isNullOrBlank()) {
            Text("Memo: ${tx.memo}", style = MaterialTheme.typography.bodySmall, color = p.accent)
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text(
                    "tx ${tx.txid.take(16)}...",
                    fontFamily = MonoFont,
                    fontSize = 11.sp,
                    color = p.muted,
                )
                val details = buildList {
                    tx.feeUnits?.let { add("Fee: ${formatCoins(it)}") }
                    tx.counterparty?.let { add(shortAddress(it)) }
                    tx.timestamp?.let { add(fmt.format(Date(it * 1000L))) }
                }.joinToString(" · ")
                if (details.isNotBlank()) {
                    Text(details, fontFamily = MonoFont, fontSize = 11.sp, color = p.soft)
                }
            }
            OutlinedButton(
                onClick = onCopyTxid,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                border = BorderStroke(1.dp, p.borderStrong),
            ) {
                Text("Copy TXID", fontSize = 11.sp, color = p.text)
            }
        }
    }
}
