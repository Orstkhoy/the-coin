package com.thecoin.wallet.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.data.LocalWallet
import com.thecoin.wallet.ui.AppUiState
import com.thecoin.wallet.ui.WalletWithBalance
import com.thecoin.wallet.ui.components.CoinCard
import com.thecoin.wallet.ui.components.QrCodeMatrix
import com.thecoin.wallet.ui.components.StackedAllocationBar
import com.thecoin.wallet.ui.components.StatusPill
import com.thecoin.wallet.ui.theme.LocalCoinPalette
import com.thecoin.wallet.ui.theme.MonoFont
import com.thecoin.wallet.ui.theme.TheCoinTheme

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WalletScreen(
    state: AppUiState,
    onQuickCreate: () -> Unit,
    onCreateAddress: (label: String, type: CoinAddress.AddressType) -> Unit,
    onBackupSeed: () -> Unit,
    onOpenImport: () -> Unit,
    onOpenEncrypt: () -> Unit,
    onOpenUnlock: () -> Unit,
    onLockVault: () -> Unit,
    onCopyText: (String, String) -> Unit,
    onMineToAddress: (String) -> Unit,
    onExportKey: (LocalWallet) -> Unit,
) {
    val p = LocalCoinPalette.current
    val port = state.portfolio
    var newLabel by remember { mutableStateOf("") }
    var newType by remember { mutableStateOf(CoinAddress.AddressType.SEGWIT) }
    var qrWallet by remember { mutableStateOf<LocalWallet?>(null) }

    qrWallet?.let { w ->
        AlertDialog(
            onDismissRequest = { qrWallet = null },
            containerColor = p.card,
            title = { Text("Receive COIN — ${w.label}", color = p.text, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    QrCodeMatrix(content = w.address, modifier = Modifier.size(220.dp))
                    Text(
                        text = w.address,
                        fontFamily = MonoFont,
                        fontSize = 12.sp,
                        color = p.text,
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = { onCopyText(w.address, "Address copied"); qrWallet = null },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                ) { Text("Copy Address", fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { qrWallet = null }) { Text("Close", color = p.soft) }
            },
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Hero Balance Breakdown Card
        item {
            CoinCard {
                Text("AVAILABLE TO SEND NOW", style = MaterialTheme.typography.labelMedium, color = p.muted)
                Text(
                    text = formatCoins(port.availableUnits),
                    fontFamily = MonoFont,
                    fontWeight = FontWeight.Black,
                    fontSize = 28.sp,
                    color = p.green,
                )
                Text(
                    "Confirmed: ${formatCoins(port.confirmedUnits)} · Projected: ${formatCoins(port.projectedUnits)}",
                    fontFamily = MonoFont,
                    fontSize = 11.sp,
                    color = p.soft,
                )

                // Vault security pills & actions
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    StatusPill(
                        text = when {
                            !state.vaultEncrypted -> "Vault: Unencrypted"
                            state.vaultUnlocked -> "Vault: Encrypted"
                            else -> "Vault: Locked"
                        },
                        fg = when {
                            !state.vaultEncrypted -> p.amber
                            state.vaultUnlocked -> p.green
                            else -> p.red
                        },
                        bg = when {
                            !state.vaultEncrypted -> p.amberDim
                            state.vaultUnlocked -> p.greenDim
                            else -> p.redDim
                        },
                    )
                    StatusPill(
                        text = if (state.hdEnabled) "BIP39 HD: Active" else "BIP39 HD: Not Set",
                        fg = if (state.hdEnabled) p.accent else p.soft,
                        bg = if (state.hdEnabled) p.accentDim else p.elev,
                    )
                }

                StackedAllocationBar(
                    available = port.availableUnits,
                    immature = port.immatureUnits,
                    pendingIn = port.pendingInUnits,
                    pendingOut = port.pendingOutUnits,
                )

                // 2x2 Balance Breakdown Tiles
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BreakdownTile(
                        title = "AVAILABLE",
                        value = formatCoins(port.availableUnits),
                        sub = "${port.matureUtxoCount} mature UTXO(s)",
                        color = p.green,
                        modifier = Modifier.weight(1f),
                    )
                    BreakdownTile(
                        title = "MATURING",
                        value = formatCoins(port.immatureUnits),
                        sub = if (port.nextMaturityBlocks != null && port.immatureUnits > 0)
                            "Next in ${port.nextMaturityBlocks} blk"
                        else "Maturity: ${state.status.coinbaseMaturity} conf",
                        color = p.amber,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BreakdownTile(
                        title = "PENDING IN",
                        value = "+${formatCoins(port.pendingInUnits)}",
                        sub = "Unconfirmed mempool",
                        color = p.sky,
                        modifier = Modifier.weight(1f),
                    )
                    BreakdownTile(
                        title = "PENDING OUT",
                        value = "-${formatCoins(port.pendingOutUnits)}",
                        sub = "Reserved inputs",
                        color = p.red,
                        modifier = Modifier.weight(1f),
                    )
                }

                // Vault action bar
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (!state.vaultUnlocked) {
                        Button(
                            onClick = onOpenUnlock,
                            colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                        ) { Text("Unlock Vault", fontWeight = FontWeight.Bold) }
                    } else {
                        OutlinedButton(onClick = onBackupSeed, border = BorderStroke(1.dp, p.borderStrong)) {
                            Text("Backup Seed", fontSize = 12.sp, color = p.text)
                        }
                        OutlinedButton(onClick = onOpenImport, border = BorderStroke(1.dp, p.borderStrong)) {
                            Text("Log In / Import", fontSize = 12.sp, color = p.text)
                        }
                        OutlinedButton(onClick = onOpenEncrypt, border = BorderStroke(1.dp, p.borderStrong)) {
                            Text(if (state.vaultEncrypted) "Change Passphrase" else "Encrypt Vault", fontSize = 12.sp, color = p.text)
                        }
                        if (state.vaultEncrypted) {
                            OutlinedButton(onClick = onLockVault, border = BorderStroke(1.dp, p.red.copy(alpha = 0.5f))) {
                                Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(15.dp), tint = p.red)
                                Spacer(Modifier.padding(2.dp))
                                Text("Lock", fontSize = 12.sp, color = p.red)
                            }
                        }
                    }
                }
            }
        }

        // Locked or Empty Prompt
        if (!state.vaultUnlocked) {
            item {
                CoinCard(accentBorder = p.amber.copy(alpha = 0.5f)) {
                    Text("Vault Locked", style = MaterialTheme.typography.titleMedium, color = p.text)
                    Text("Enter your passphrase to view your addresses and balances.", style = MaterialTheme.typography.bodySmall, color = p.soft)
                }
            }
        } else if (state.wallets.isEmpty()) {
            item {
                CoinCard(accentBorder = p.accent.copy(alpha = 0.5f)) {
                    Text("No Local Wallets Yet", style = MaterialTheme.typography.titleMedium, color = p.text)
                    Text("Generate a fresh 12-word BIP39 HD wallet or log in with your existing seed phrase.", style = MaterialTheme.typography.bodySmall, color = p.soft)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onQuickCreate,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                        ) { Text("Create 12-Word HD Wallet", fontWeight = FontWeight.Bold) }
                        OutlinedButton(onClick = onOpenImport, modifier = Modifier.weight(1f)) {
                            Text("Log In / Restore", color = p.text)
                        }
                    }
                }
            }
        } else {
            // Per-Wallet Cards
            items(state.wallets, key = { it.wallet.address }) { item ->
                WalletItemCard(
                    item = item,
                    onCopy = { onCopyText(item.wallet.address, "Address copied") },
                    onShowQr = { qrWallet = item.wallet },
                    onMineTo = { onMineToAddress(item.wallet.address) },
                    onExportKey = { onExportKey(item.wallet) },
                )
            }

            // Create New Address Card
            item {
                CoinCard {
                    Text("Create New Address", style = MaterialTheme.typography.titleMedium, color = p.text)
                    Text(
                        "Derives deterministically from your BIP39 HD seed if enabled.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.soft,
                    )
                    OutlinedTextField(
                        value = newLabel,
                        onValueChange = { newLabel = it },
                        label = { Text("Wallet Label (optional)") },
                        placeholder = { Text("e.g., Cold Savings, Spending") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(
                            CoinAddress.AddressType.SEGWIT to "Native SegWit (coin1q)",
                            CoinAddress.AddressType.LEGACY to "Legacy P2PKH (C...)",
                        ).forEach { (t, lbl) ->
                            val active = newType == t
                            OutlinedButton(
                                onClick = { newType = t },
                                modifier = Modifier.weight(1f),
                                border = BorderStroke(1.dp, if (active) p.accent else p.borderStrong),
                            ) {
                                Text(lbl, fontSize = 11.sp, color = if (active) p.accent else p.soft, maxLines = 1)
                            }
                        }
                    }
                    Button(
                        onClick = {
                            onCreateAddress(newLabel, newType)
                            newLabel = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                    ) { Text("Generate New Address", fontWeight = FontWeight.Bold) }
                }
            }
        }
    }
}

@Composable
private fun BreakdownTile(
    title: String,
    value: String,
    sub: String,
    color: Color,
    modifier: Modifier = Modifier,
) {
    val p = LocalCoinPalette.current
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(p.elev)
            .border(1.dp, p.border, RoundedCornerShape(10.dp))
            .padding(10.dp),
    ) {
        Text(title, style = MaterialTheme.typography.labelMedium, color = p.muted)
        Spacer(Modifier.height(3.dp))
        Text(value, fontFamily = MonoFont, fontWeight = FontWeight.ExtraBold, fontSize = 13.sp, color = color, maxLines = 1)
        Text(sub, fontSize = 11.sp, color = p.soft, maxLines = 1)
    }
}

@Composable
private fun WalletItemCard(
    item: WalletWithBalance,
    onCopy: () -> Unit,
    onShowQr: () -> Unit,
    onMineTo: () -> Unit,
    onExportKey: () -> Unit,
) {
    val p = LocalCoinPalette.current
    val w = item.wallet
    val b = item.balance
    CoinCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Top,
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(w.label, style = MaterialTheme.typography.titleMedium, color = p.text)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusPill(
                        text = w.addressType,
                        fg = if (w.addressType == "SEGWIT") p.sky else p.amber,
                        bg = if (w.addressType == "SEGWIT") p.skyDim else p.amberDim,
                    )
                    w.derivationPath?.let { path ->
                        StatusPill(text = path, fg = p.soft, bg = p.elev)
                    }
                }
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(
                    "${formatCoins(b.availableUnits)} avail",
                    fontFamily = MonoFont,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 13.sp,
                    color = p.green,
                )
                Text(
                    "Confirmed: ${formatCoins(b.confirmedUnits)}",
                    fontFamily = MonoFont,
                    fontSize = 11.sp,
                    color = p.soft,
                )
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .background(p.inputBg)
                .border(1.dp, p.border, RoundedCornerShape(8.dp))
                .padding(10.dp),
        ) {
            Text(w.address, fontFamily = MonoFont, fontSize = 11.sp, color = p.text)
        }

        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(
                onClick = onShowQr,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                border = BorderStroke(1.dp, p.borderStrong),
            ) {
                Icon(Icons.Rounded.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp), tint = p.text)
                Spacer(Modifier.padding(2.dp))
                Text("QR", fontSize = 12.sp, color = p.text)
            }
            OutlinedButton(
                onClick = onCopy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                border = BorderStroke(1.dp, p.borderStrong),
            ) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp), tint = p.text)
                Spacer(Modifier.padding(2.dp))
                Text("Copy", fontSize = 12.sp, color = p.text)
            }
            Button(
                onClick = onMineTo,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
            ) { Text("Mine", fontSize = 12.sp, fontWeight = FontWeight.Bold) }
            OutlinedButton(
                onClick = onExportKey,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                border = BorderStroke(1.dp, p.borderStrong),
            ) {
                Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(15.dp), tint = p.soft)
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF000000)
@Composable
private fun WalletScreenPreview() {
    TheCoinTheme(darkTheme = true) {
        WalletScreen(
            state = AppUiState(),
            onQuickCreate = {},
            onCreateAddress = { _, _ -> },
            onBackupSeed = {},
            onOpenImport = {},
            onOpenEncrypt = {},
            onOpenUnlock = {},
            onLockVault = {},
            onCopyText = { _, _ -> },
            onMineToAddress = {},
            onExportKey = {},
        )
    }
}
