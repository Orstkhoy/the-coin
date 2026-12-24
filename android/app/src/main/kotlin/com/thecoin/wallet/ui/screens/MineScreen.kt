package com.thecoin.wallet.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.crypto.formatHashrate
import com.thecoin.wallet.crypto.shortAddress
import com.thecoin.wallet.ui.AppUiState
import com.thecoin.wallet.ui.components.CoinCard
import com.thecoin.wallet.ui.components.HashrateSparkline
import com.thecoin.wallet.ui.components.StatusPill
import com.thecoin.wallet.ui.theme.LocalCoinPalette
import com.thecoin.wallet.ui.theme.MonoFont
import com.thecoin.wallet.ui.theme.TheCoinTheme
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

@Composable
fun MineScreen(
    state: AppUiState,
    onSelectPayout: (String) -> Unit,
    onSetThreads: (Int) -> Unit,
    onStartMining: () -> Unit,
    onStopMining: () -> Unit,
    onQuickSetup: () -> Unit,
    onOpenLogin: () -> Unit,
    onOpenUnlock: () -> Unit,
) {
    val p = LocalCoinPalette.current
    val m = state.miner
    val em = state.status.emission
    var dropdownExpanded by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Locked Vault Banner
        if (!state.vaultUnlocked) {
            item {
                CoinCard(accentBorder = p.amber.copy(alpha = 0.55f)) {
                    Text("Wallet Vault Locked", style = MaterialTheme.typography.titleMedium, color = p.text)
                    Text(
                        "Unlock your vault to access saved addresses and mine directly to your local wallet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.soft,
                    )
                    Button(
                        onClick = onOpenUnlock,
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                    ) { Text("Unlock Vault", fontWeight = FontWeight.Bold) }
                }
            }
        } else if (state.wallets.isEmpty()) {
            item {
                CoinCard(accentBorder = p.accent.copy(alpha = 0.55f)) {
                    Text("Welcome to The Coin", style = MaterialTheme.typography.titleMedium, color = p.text)
                    Text(
                        "Create a non-custodial 12-word BIP39 wallet in one tap, or log in with an existing recovery phrase.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.soft,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onQuickSetup,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                        ) { Text("Create Wallet", fontWeight = FontWeight.Bold, maxLines = 1) }
                        OutlinedButton(
                            onClick = onOpenLogin,
                            modifier = Modifier.weight(1f),
                            border = BorderStroke(1.dp, p.borderStrong),
                        ) { Text("Log In / Restore", color = p.text, maxLines = 1) }
                    }
                }
            }
        }

        // KPI 2x2 Grid
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    KpiTile(
                        label = "LIVE HASHRATE",
                        value = formatHashrate(m.hashrateHps),
                        sub = "Peak: ${formatHashrate(m.peakHashrateHps)}",
                        valueColor = if (m.running) p.green else p.text,
                        modifier = Modifier.weight(1f),
                    )
                    KpiTile(
                        label = "SEED-ACKED BLOCKS",
                        value = "${m.blocksFound}",
                        sub = "Candidate subsidy: ${formatCoins(m.earnedUnits)}",
                        valueColor = p.text,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    KpiTile(
                        label = "TOTAL HASHES",
                        value = String.format("%,d", m.totalHashes),
                        sub = "Target: #${if (m.running) m.targetHeight else state.status.height + 1}",
                        valueColor = p.text,
                        modifier = Modifier.weight(1f),
                    )
                    KpiTile(
                        label = "DIFFICULTY",
                        value = String.format("%.2f", state.status.difficulty),
                        sub = "Reward: ${state.status.subsidyFormatted}",
                        valueColor = p.text,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        // Rolling scheduled-subsidy threshold and difficulty multiplier
        item {
            val pct = em.ceilingPct.coerceIn(0.0, 100.0).toFloat() / 100f
            val barColor = when {
                em.throttled -> p.red
                em.ceilingPct >= 80.0 -> p.amber
                else -> p.green
            }
            CoinCard(accentBorder = if (em.throttled) p.red.copy(alpha = 0.6f) else null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Rounded.Bolt, contentDescription = null, tint = barColor)
                        Text("24h Subsidy Threshold", style = MaterialTheme.typography.titleSmall, color = p.text)
                    }
                    StatusPill(
                        text = if (em.throttled) "${em.throttleFactor}x THROTTLE" else "1x NORMAL",
                        fg = if (em.throttled) p.red else p.green,
                        bg = if (em.throttled) p.redDim else p.greenDim,
                    )
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .background(p.elev),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(pct.coerceAtLeast(if (em.mined24hUnits > 0) 0.02f else 0f))
                            .height(8.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(barColor),
                    )
                }
                if (!state.networkOnline) Text("Network stats are unverified or stale.", style = MaterialTheme.typography.bodySmall, color = p.amber)
                Text(
                    "Scheduled subsidy, 24h: ${em.mined24hFormatted} / ${em.ceiling24hFormatted} (${String.format("%.1f%%", em.ceilingPct)})",
                    fontFamily = MonoFont,
                    fontSize = 11.sp,
                    color = p.soft,
                )
                Text(
                    "All-time scheduled subsidy: ${em.totalMinedFormatted}. The rolling threshold changes next-block difficulty; it is not a hard issuance cap or wall-clock lockout.",
                    style = MaterialTheme.typography.bodySmall,
                    color = p.muted,
                )
            }
        }

        // Live Hashrate Sparkline
        item {
            CoinCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Live Hashrate Telemetry", style = MaterialTheme.typography.titleSmall, color = p.text)
                    StatusPill(
                        text = if (m.running) "MINING LIVE" else "IDLE",
                        fg = if (m.running) p.green else p.soft,
                        bg = if (m.running) p.greenDim else p.elev,
                        dotColor = if (m.running) p.green else p.muted,
                    )
                }
                HashrateSparkline(history = m.hashrateHistory)
            }
        }

        // Miner Controls Card
        item {
            CoinCard {
                Text("Multi-Threaded SHA-256d CPU Miner", style = MaterialTheme.typography.titleMedium, color = p.text)
                Text(
                    "Connects natively over TCP (CON2) to Mainnet seed with automatic stale-tip switching.",
                    style = MaterialTheme.typography.bodySmall,
                    color = p.soft,
                )

                // Payout Wallet Selector
                Box {
                    val activeWallet = state.wallets.find { it.wallet.address == state.selectedPayoutAddress }
                    OutlinedButton(
                        onClick = { if (state.wallets.isNotEmpty()) dropdownExpanded = true },
                        modifier = Modifier.fillMaxWidth(),
                        border = BorderStroke(1.dp, p.borderStrong),
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Text("PAYOUT WALLET", style = MaterialTheme.typography.labelMedium, color = p.muted)
                            Text(
                                text = activeWallet?.let { "${it.wallet.label} (${shortAddress(it.wallet.address)})" }
                                    ?: state.selectedPayoutAddress.takeIf { it.isNotBlank() }?.let(::shortAddress)
                                    ?: "No wallet selected — create or restore one",
                                fontFamily = MonoFont,
                                fontSize = 12.sp,
                                color = p.text,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    DropdownMenu(
                        expanded = dropdownExpanded,
                        onDismissRequest = { dropdownExpanded = false },
                    ) {
                        state.wallets.forEach { w ->
                            DropdownMenuItem(
                                text = {
                                    Text("${w.wallet.label} · ${shortAddress(w.wallet.address)}", fontFamily = MonoFont, fontSize = 12.sp)
                                },
                                onClick = {
                                    onSelectPayout(w.wallet.address)
                                    dropdownExpanded = false
                                },
                            )
                        }
                    }
                }

                // CPU Thread Slider + Battery Presets
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(p.elev)
                        .border(1.dp, p.border, RoundedCornerShape(12.dp))
                        .padding(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("CPU Worker Threads", style = MaterialTheme.typography.titleSmall, color = p.soft)
                        StatusPill(
                            text = "${m.threads} / ${m.maxThreads} threads",
                            fg = p.accent,
                            bg = p.accentDim,
                        )
                    }
                    Slider(
                        value = m.threads.toFloat(),
                        onValueChange = { onSetThreads(it.roundToInt()) },
                        valueRange = 1f..m.maxThreads.coerceAtLeast(2).toFloat(),
                        steps = (m.maxThreads - 2).coerceAtLeast(0),
                        colors = SliderDefaults.colors(
                            thumbColor = p.accent,
                            activeTrackColor = p.accent,
                        ),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("Eco 25%" to 0.25, "Balanced 50%" to 0.5, "Full 100%" to 1.0).forEach { (lbl, frac) ->
                            val targetT = (m.maxThreads * frac).roundToInt().coerceAtLeast(1)
                            OutlinedButton(
                                onClick = { onSetThreads(targetT) },
                                modifier = Modifier.weight(1f),
                                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                                border = BorderStroke(1.dp, if (m.threads == targetT) p.accent else p.borderStrong),
                            ) {
                                Text(lbl, fontSize = 11.sp, color = if (m.threads == targetT) p.accent else p.soft, maxLines = 1)
                            }
                        }
                    }
                }

                // Start / Stop Hero Button
                if (!m.running) {
                    Button(
                        onClick = onStartMining,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = p.green,
                            contentColor = p.accentInk,
                        ),
                    ) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = null)
                        Spacer(Modifier.padding(4.dp))
                        Text("Start Mining COIN", fontWeight = FontWeight.Black, fontSize = 15.sp)
                    }
                } else {
                    Button(
                        onClick = onStopMining,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = p.red,
                            contentColor = Color.White,
                        ),
                    ) {
                        Icon(Icons.Rounded.Stop, contentDescription = null)
                        Spacer(Modifier.padding(4.dp))
                        Text("Stop Mining", fontWeight = FontWeight.Black, fontSize = 15.sp)
                    }
                }
            }
        }

        // Live Miner Log
        item {
            val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
            CoinCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Miner Event Log", style = MaterialTheme.typography.titleSmall, color = p.text)
                    Text("${m.logs.size} events", style = MaterialTheme.typography.bodySmall, color = p.muted)
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 96.dp, max = 200.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(p.inputBg)
                        .border(1.dp, p.border, RoundedCornerShape(10.dp))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    if (m.logs.isEmpty()) {
                        Text(
                            "Ready. Tap Start Mining COIN to begin hashing on Mainnet v2.",
                            fontFamily = MonoFont,
                            fontSize = 11.sp,
                            color = p.muted,
                        )
                    } else {
                        m.logs.takeLast(10).forEach { entry ->
                            val c = when (entry.level) {
                                "mined" -> p.green
                                "sync" -> p.sky
                                "warn" -> p.amber
                                "err" -> p.red
                                else -> p.soft
                            }
                            Text(
                                text = "[${fmt.format(Date(entry.timestampMs))}] ${entry.message}",
                                fontFamily = MonoFont,
                                fontSize = 11.sp,
                                lineHeight = 15.sp,
                                color = c,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun KpiTile(
    label: String,
    value: String,
    sub: String,
    valueColor: Color,
    modifier: Modifier = Modifier,
) {
    val p = LocalCoinPalette.current
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(p.card)
            .border(1.dp, p.border, RoundedCornerShape(14.dp))
            .padding(14.dp),
    ) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = p.muted)
        Spacer(Modifier.height(4.dp))
        Text(value, fontFamily = MonoFont, fontWeight = FontWeight.Black, fontSize = 18.sp, color = valueColor, maxLines = 1)
        Spacer(Modifier.height(2.dp))
        Text(sub, fontFamily = MonoFont, fontSize = 11.sp, color = p.soft, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF000000)
@Composable
private fun MineScreenPreview() {
    TheCoinTheme(darkTheme = true) {
        MineScreen(
            state = AppUiState(),
            onSelectPayout = {},
            onSetThreads = {},
            onStartMining = {},
            onStopMining = {},
            onQuickSetup = {},
            onOpenLogin = {},
            onOpenUnlock = {},
        )
    }
}
