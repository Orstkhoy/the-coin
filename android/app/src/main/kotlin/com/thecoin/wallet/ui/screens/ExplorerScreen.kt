package com.thecoin.wallet.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.thecoin.wallet.network.BlockSummaryDto
import com.thecoin.wallet.ui.AppUiState
import com.thecoin.wallet.ui.components.CoinCard
import com.thecoin.wallet.ui.components.StatusPill
import com.thecoin.wallet.ui.theme.LocalCoinPalette
import com.thecoin.wallet.ui.theme.MonoFont
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ExplorerScreen(
    state: AppUiState,
    onSearch: (String) -> Unit,
    onClearSearch: () -> Unit,
) {
    val p = LocalCoinPalette.current
    val s = state.status
    var query by remember { mutableStateOf("") }
    val fmt = remember { SimpleDateFormat("dd MMM, HH:mm:ss", Locale.US) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Search Bar
        item {
            CoinCard {
                Text("Mainnet v2 Block Explorer", style = MaterialTheme.typography.titleMedium, color = p.text)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text("Block #, hash, TXID, or coin1... address") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { onSearch(query) },
                        enabled = !state.isSearching,
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                    ) {
                        Icon(Icons.Rounded.Search, contentDescription = "Search")
                    }
                }
                if (state.searchError != null) {
                    Text(state.searchError, color = p.red, style = MaterialTheme.typography.bodySmall)
                }
                state.searchResult?.let { res ->
                    val kind = res["kind"]?.jsonPrimitive?.content ?: "result"
                    val data = res["data"]?.jsonObject
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(p.elev)
                            .border(1.dp, p.borderStrong, RoundedCornerShape(10.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            StatusPill(text = kind.uppercase(), fg = p.accent, bg = p.accentDim)
                            TextButton(onClick = onClearSearch) { Text("Clear", color = p.soft) }
                        }
                        data?.entries?.take(12)?.forEach { (k, v) ->
                            val cleanVal = when {
                                v is kotlinx.serialization.json.JsonArray -> "${v.size} item(s)"
                                v is kotlinx.serialization.json.JsonObject -> "{${v.size} field(s)}"
                                else -> v.toString().trim('"').take(64)
                            }
                            Text("$k: $cleanVal", fontFamily = MonoFont, fontSize = 11.sp, color = p.text)
                        }
                    }
                }
            }
        }

        // Network Monetary Stats
        item {
            CoinCard {
                Text("Network Overview", style = MaterialTheme.typography.titleSmall, color = p.text)
                if (!state.networkOnline) Text("Network stats are unverified or stale.", style = MaterialTheme.typography.bodySmall, color = p.amber)
                StatLine("Height", "#${s.height} (${s.blocksCount} blocks)")
                StatLine("Scheduled Subsidy", "${s.circulatingFormatted} / ${s.maxSupplyFormatted}")
                StatLine("Block Subsidy", s.subsidyFormatted)
                StatLine("Difficulty / Retarget", "${String.format("%.2f", s.difficulty)} · every ${s.retargetInterval} blocks")
                StatLine("24h Subsidy Threshold", "${s.emission.mined24hFormatted} / ${s.emission.ceiling24hFormatted}")
                Text("Subsidy totals are scheduled, not measured circulation. The 24h threshold adjusts next-block difficulty, not a hard issuance limit.", style = MaterialTheme.typography.bodySmall, color = p.soft)
                StatLine("Pending Mempool", "${s.mempoolCount} tx(s)")
            }
        }

        item {
            Text("Recent Blocks", style = MaterialTheme.typography.titleMedium, color = p.text)
        }

        items(s.recentBlocks, key = { it.height }) { blk ->
            BlockCard(blk = blk, fmt = fmt)
        }
    }
}

@Composable
private fun StatLine(label: String, value: String) {
    val p = LocalCoinPalette.current
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = p.soft)
        Text(value, fontFamily = MonoFont, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = p.text)
    }
}

@Composable
private fun BlockCard(blk: BlockSummaryDto, fmt: SimpleDateFormat) {
    val p = LocalCoinPalette.current
    CoinCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                StatusPill(text = "#${blk.height}", fg = p.accent, bg = p.accentDim)
                Text("${blk.txs} tx(s)", style = MaterialTheme.typography.bodySmall, color = p.soft)
            }
            Text(blk.rewardFormatted, fontFamily = MonoFont, fontWeight = FontWeight.ExtraBold, fontSize = 13.sp, color = p.green)
        }
        Text("Hash: ${blk.hash.take(28)}...", fontFamily = MonoFont, fontSize = 11.sp, color = p.muted)
        Text(
            "Bits: ${blk.bits} · Nonce: ${blk.nonce} · ${fmt.format(Date(blk.timestamp * 1000L))}",
            fontFamily = MonoFont,
            fontSize = 11.sp,
            color = p.soft,
        )
    }
}
