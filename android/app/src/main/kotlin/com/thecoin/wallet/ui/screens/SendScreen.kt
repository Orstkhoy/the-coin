package com.thecoin.wallet.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.crypto.CoinParams
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.ui.AppUiState
import com.thecoin.wallet.ui.components.CoinCard
import com.thecoin.wallet.ui.theme.LocalCoinPalette
import com.thecoin.wallet.ui.theme.MonoFont

@Composable
fun SendScreen(
    state: AppUiState,
    onPreview: (from: String, to: String, amount: String, feeRate: Long, sweep: Boolean, rbf: Boolean, memo: String) -> Unit,
    onBroadcast: (from: String, to: String, amount: String, feeRate: Long, sweep: Boolean, rbf: Boolean, memo: String) -> Unit,
    onClearFeedback: () -> Unit,
    onCopyTxid: (String) -> Unit,
) {
    val p = LocalCoinPalette.current
    var fromAddr by remember { mutableStateOf("") }
    var fromMenuOpen by remember { mutableStateOf(false) }
    var toAddr by remember { mutableStateOf("") }
    var amountText by remember { mutableStateOf("") }
    var sweep by remember { mutableStateOf(false) }
    var feeRate by remember { mutableLongStateOf(20L) }
    var rbf by remember { mutableStateOf(true) }
    var memo by remember { mutableStateOf("") }
    var showConfirmDialog by remember { mutableStateOf(false) }

    LaunchedEffect(state.wallets) {
        if (fromAddr.isBlank() || state.wallets.none { it.wallet.address == fromAddr }) {
            fromAddr = state.wallets.firstOrNull()?.wallet?.address.orEmpty()
        }
    }

    val selectedWallet = state.wallets.find { it.wallet.address == fromAddr }
    val trimmedTo = toAddr.trim()
    val addressValidation = remember(trimmedTo) {
        if (trimmedTo.isEmpty()) null else runCatching { CoinAddress.decode(trimmedTo) }
    }
    val isAddressValid = addressValidation?.isSuccess == true
    val isAddressError = addressValidation != null && addressValidation.isFailure
    val memoBytes = remember(memo) { memo.toByteArray(Charsets.UTF_8).size }
    val isMemoTooLong = memoBytes > CoinParams.MAX_MEMO_BYTES
    val canSubmit = !state.isSending &&
        fromAddr.isNotBlank() &&
        isAddressValid &&
        !isMemoTooLong &&
        (sweep || amountText.isNotBlank())

    val addressFeedback = when {
        addressValidation == null -> null
        addressValidation.isSuccess -> when (addressValidation.getOrNull()) {
            is CoinAddress.DecodedAddress.P2wpkh -> "Valid Native SegWit (P2WPKH) address"
            is CoinAddress.DecodedAddress.P2wsh -> "Valid SegWit Script (P2WSH) address"
            is CoinAddress.DecodedAddress.P2tr -> "Valid Taproot (P2TR) address"
            is CoinAddress.DecodedAddress.P2pkh -> "Valid Legacy (P2PKH) address"
            is CoinAddress.DecodedAddress.P2sh -> "Valid Script Hash (P2SH) address"
            null -> null
        }
        else -> "Invalid address: ${addressValidation.exceptionOrNull()?.message ?: "unrecognized format"}"
    }

    if (showConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showConfirmDialog = false },
            containerColor = p.card,
            title = { Text("Confirm Transaction", color = p.text, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Review the details below before signing and broadcasting to Mainnet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.soft,
                    )
                    PreviewRow("Recipient", trimmedTo)
                    PreviewRow("Amount", if (sweep) "MAX (Sweep)" else "${amountText.trim()} COIN")
                    PreviewRow("Fee Rate", "$feeRate sat/vB")
                    if (memo.isNotBlank()) {
                        PreviewRow("Memo", memo.trim())
                    }
                    PreviewRow("RBF", if (rbf) "Enabled" else "Disabled")
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showConfirmDialog = false
                        onBroadcast(fromAddr, toAddr, amountText, feeRate, sweep, rbf, memo)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                ) {
                    Text("Confirm & Send", fontWeight = FontWeight.Black)
                }
            },
            dismissButton = {
                TextButton(onClick = { showConfirmDialog = false }) {
                    Text("Cancel", color = p.soft)
                }
            },
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            CoinCard {
                Text("Send COIN Transaction", style = MaterialTheme.typography.titleMedium, color = p.text)
                Text(
                    "Signed locally on your phone (BIP-143 SegWit / Legacy ECDSA) and broadcast directly to Mainnet.",
                    style = MaterialTheme.typography.bodySmall,
                    color = p.soft,
                )

                // Sender Wallet Picker
                Box {
                    OutlinedButton(
                        onClick = { if (state.wallets.isNotEmpty()) fromMenuOpen = true },
                        modifier = Modifier.fillMaxWidth(),
                        border = BorderStroke(1.dp, p.borderStrong),
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Text("FROM WALLET", style = MaterialTheme.typography.labelMedium, color = p.muted)
                            Text(
                                text = selectedWallet?.let {
                                    "${it.wallet.label} — Avail: ${formatCoins(it.balance.availableUnits)}"
                                } ?: "No unlocked wallet available",
                                fontFamily = MonoFont,
                                fontSize = 12.sp,
                                color = p.text,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    DropdownMenu(expanded = fromMenuOpen, onDismissRequest = { fromMenuOpen = false }) {
                        state.wallets.forEach { w ->
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        "${w.wallet.label} — ${formatCoins(w.balance.availableUnits)}",
                                        fontFamily = MonoFont,
                                        fontSize = 12.sp,
                                    )
                                },
                                onClick = {
                                    fromAddr = w.wallet.address
                                    fromMenuOpen = false
                                    onClearFeedback()
                                },
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = toAddr,
                    onValueChange = { toAddr = it; onClearFeedback() },
                    label = { Text("Recipient Address") },
                    placeholder = { Text("coin1q..., coin1p..., or C...") },
                    isError = isAddressError,
                    supportingText = addressFeedback?.let { msg ->
                        {
                            Text(
                                text = msg,
                                color = if (isAddressValid) p.green else p.red,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                OutlinedTextField(
                    value = if (sweep) "" else amountText,
                    onValueChange = { amountText = it; onClearFeedback() },
                    enabled = !sweep,
                    label = { Text(if (sweep) "Sweeping 100% of mature UTXOs" else "Amount (COIN)") },
                    placeholder = { Text("0.10") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Send Max (Sweep)", style = MaterialTheme.typography.titleSmall, color = p.text)
                        Text("Sweeps 100% of mature UTXOs with zero leftover dust", style = MaterialTheme.typography.bodySmall, color = p.muted)
                    }
                    Switch(checked = sweep, onCheckedChange = { sweep = it; onClearFeedback() })
                }

                // Fee Speed Presets
                Text("FEE SPEED", style = MaterialTheme.typography.labelMedium, color = p.muted)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(5L to "Economy\n5 sat/vB", 20L to "Standard\n20 sat/vB", 50L to "Priority\n50 sat/vB").forEach { (r, lbl) ->
                        val active = feeRate == r
                        OutlinedButton(
                            onClick = {
                                if (feeRate != r) {
                                    feeRate = r
                                    onClearFeedback()
                                }
                            },
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(vertical = 8.dp),
                            border = BorderStroke(1.dp, if (active) p.accent else p.borderStrong),
                        ) {
                            Text(lbl, fontSize = 11.sp, color = if (active) p.accent else p.soft)
                        }
                    }
                }

                OutlinedTextField(
                    value = memo,
                    onValueChange = {
                        memo = it
                        onClearFeedback()
                    },
                    label = { Text("Optional OP_RETURN Memo (max ${CoinParams.MAX_MEMO_BYTES} bytes)") },
                    isError = isMemoTooLong,
                    supportingText = {
                        Text(
                            text = if (isMemoTooLong) {
                                "$memoBytes / ${CoinParams.MAX_MEMO_BYTES} bytes (too long)"
                            } else {
                                "$memoBytes / ${CoinParams.MAX_MEMO_BYTES} bytes"
                            },
                            color = if (isMemoTooLong) p.red else p.muted,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Enable BIP125 Replace-By-Fee (RBF)", style = MaterialTheme.typography.bodySmall, color = p.soft)
                    Switch(
                        checked = rbf,
                        onCheckedChange = {
                            rbf = it
                            onClearFeedback()
                        },
                    )
                }

                if (state.sendError != null) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(p.redDim)
                            .padding(10.dp),
                    ) {
                        Text(state.sendError, color = p.red, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { onPreview(fromAddr, toAddr, amountText, feeRate, sweep, rbf, memo) },
                        enabled = canSubmit,
                        modifier = Modifier.weight(1f).height(46.dp),
                        border = BorderStroke(1.dp, p.borderStrong),
                    ) { Text("Preview Fee", color = p.text, fontWeight = FontWeight.Bold) }

                    Button(
                        onClick = { showConfirmDialog = true },
                        enabled = canSubmit,
                        modifier = Modifier.weight(1f).height(46.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                    ) {
                        Text(if (state.isSending) "Signing..." else "Sign & Send", fontWeight = FontWeight.Black)
                    }
                }

                if (state.sendBroadcastTxid != null) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(p.greenDim)
                            .border(1.dp, p.green.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("Broadcasted to Mainnet!", color = p.green, fontWeight = FontWeight.ExtraBold)
                        Text("TXID: ${state.sendBroadcastTxid}", fontFamily = MonoFont, fontSize = 11.sp, color = p.text)
                        OutlinedButton(onClick = { onCopyTxid(state.sendBroadcastTxid) }) {
                            Text("Copy TXID", fontSize = 12.sp, color = p.text)
                        }
                    }
                }
            }
        }

        // Dry-run Fee & Size Preview Card
        state.sendPreview?.let { pv ->
            item {
                CoinCard(accentBorder = p.accent.copy(alpha = 0.45f)) {
                    Text("Transaction Preview", style = MaterialTheme.typography.titleMedium, color = p.text)
                    PreviewRow("Recipient Receives", formatCoins(pv.sentUnits))
                    PreviewRow("Miner Fee", formatCoins(pv.feeUnits))
                    PreviewRow("Effective Fee Rate", String.format("%.1f sat/vB", pv.effectiveFeeRate))
                    PreviewRow("Virtual Size / Inputs", "${pv.vsize} vB · ${pv.inputsCount} input(s)")
                    PreviewRow("Change Returned", if (pv.changeUnits > 0) formatCoins(pv.changeUnits) else "None (exact / sweep)")
                    PreviewRow("Total Spend", formatCoins(pv.totalSpendUnits))
                }
            }
        }
    }
}

@Composable
private fun PreviewRow(label: String, value: String) {
    val p = LocalCoinPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = p.soft)
        Text(
            value,
            fontFamily = MonoFont,
            fontWeight = FontWeight.Bold,
            fontSize = 12.sp,
            color = p.text,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
