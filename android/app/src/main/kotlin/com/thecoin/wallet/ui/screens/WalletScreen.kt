package com.thecoin.wallet.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Settings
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.crypto.CoinParams
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.data.LocalWallet
import com.thecoin.wallet.data.RecoveryScan
import com.thecoin.wallet.network.ExplorerClient
import com.thecoin.wallet.ui.AppUiState
import com.thecoin.wallet.ui.AppViewModel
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
    onRenameWallet: ((address: String, newLabel: String) -> Unit)? = null,
    onDeleteWallet: ((address: String) -> Unit)? = null,
    onUpdateEndpoints: ((explorerUrl: String, p2pHost: String, p2pPort: Int) -> Unit)? = null,
    onResetEndpoints: (() -> Unit)? = null,
    onQuickCreateWithPassphrase: ((bip39Passphrase: String) -> Unit)? = null,
    onBackupBip39Passphrase: (() -> Unit)? = null,
    onRestoreSeedWithPassphrase: ((mnemonic: String, bip39Passphrase: String, replaceExisting: Boolean, minScanIndices: Int, onError: (String) -> Unit, onSuccess: () -> Unit) -> Unit)? = null,
) {
    val p = LocalCoinPalette.current
    val port = state.portfolio
    val fallbackVm: AppViewModel? = if (LocalInspectionMode.current) null else viewModel()

    val renameWalletAction: (String, String) -> Unit = onRenameWallet ?: { addr, lbl ->
        fallbackVm?.renameWallet(addr, lbl)
    }
    val deleteWalletAction: (String) -> Unit = onDeleteWallet ?: { addr ->
        fallbackVm?.deleteWallet(addr)
    }
    val updateEndpointsAction: (String, String, Int) -> Unit = onUpdateEndpoints ?: { url, host, portNum ->
        fallbackVm?.updateEndpoints(url, host, portNum)
    }
    val resetEndpointsAction: () -> Unit = onResetEndpoints ?: {
        fallbackVm?.resetEndpointsToDefaults()
    }
    val quickCreateWithPassphraseAction: (String) -> Unit = onQuickCreateWithPassphrase ?: { pass ->
        if (pass.isEmpty()) onQuickCreate() else fallbackVm?.quickCreateWallet(bip39Passphrase = pass)
    }
    val restoreWithPassphraseAction: (String, String, Boolean, Int, (String) -> Unit, () -> Unit) -> Unit =
        onRestoreSeedWithPassphrase ?: { mnemonic, pass, replaceExisting, minScanIndices, onErr, onOk ->
            fallbackVm?.restoreFromSeed(
                mnemonic = mnemonic,
                onError = onErr,
                onSuccess = onOk,
                bip39Passphrase = pass,
                replaceExisting = replaceExisting,
                minScanIndices = minScanIndices,
            )
        }

    var newLabel by remember { mutableStateOf("") }
    var newType by remember { mutableStateOf(CoinAddress.AddressType.SEGWIT) }
    var qrWallet by remember { mutableStateOf<LocalWallet?>(null) }
    var renameTarget by remember { mutableStateOf<LocalWallet?>(null) }
    var renameInput by remember { mutableStateOf("") }
    var deleteTarget by remember { mutableStateOf<LocalWallet?>(null) }

    var showEndpointsDialog by remember { mutableStateOf(false) }
    var endpointUrlInput by remember { mutableStateOf(state.explorerUrl) }
    var endpointHostInput by remember { mutableStateOf(state.p2pHost) }
    var endpointPortInput by remember { mutableStateOf(state.p2pPort.toString()) }
    var endpointError by remember { mutableStateOf<String?>(null) }

    var showCreateHdDialog by remember { mutableStateOf(false) }
    var createBip39Passphrase by remember { mutableStateOf("") }
    var showCreatePass by remember { mutableStateOf(false) }

    var showRestoreHdDialog by remember { mutableStateOf(false) }
    var restoreMnemonic by remember { mutableStateOf("") }
    var restoreBip39Passphrase by remember { mutableStateOf("") }
    var showRestorePass by remember { mutableStateOf(false) }
    var restoreError by remember { mutableStateOf<String?>(null) }
    var confirmReplaceSeed by remember { mutableStateOf(false) }
    var scanIndices by remember { mutableStateOf(RecoveryScan.DEFAULT_MIN_INDICES.toString()) }
    val minScanIndices = scanIndices.toIntOrNull()?.takeIf { it in 1..RecoveryScan.MAX_INDICES }
    fun portfolioAmount(units: Long): String = if (state.portfolioVerified) formatCoins(units) else "—"
    var isRestoring by remember { mutableStateOf(false) }

    LaunchedEffect(state.isForeground, state.vaultUnlocked) {
        if (!state.isForeground || !state.vaultUnlocked) {
            qrWallet = null
            renameTarget = null
            deleteTarget = null
            renameInput = ""
            showCreateHdDialog = false
            createBip39Passphrase = ""
            showCreatePass = false
            showRestoreHdDialog = false
            restoreMnemonic = ""
            restoreBip39Passphrase = ""
            showRestorePass = false
            restoreError = null
            confirmReplaceSeed = false
        }
    }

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

    renameTarget?.let { w ->
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            containerColor = p.card,
            title = { Text("Rename Wallet", color = p.text, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        w.address,
                        fontFamily = MonoFont,
                        fontSize = 11.sp,
                        color = p.muted,
                    )
                    OutlinedTextField(
                        value = renameInput,
                        onValueChange = { renameInput = it },
                        label = { Text("Wallet Label") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        renameWalletAction(w.address, renameInput.trim())
                        renameTarget = null
                    },
                    enabled = renameInput.trim().isNotEmpty(),
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                ) { Text("Save", fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) { Text("Cancel", color = p.soft) }
            },
        )
    }

    deleteTarget?.let { w ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            containerColor = p.card,
            title = { Text("Delete Wallet?", color = p.red, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Remove '${w.label}' from this device's local vault?",
                        style = MaterialTheme.typography.bodyMedium,
                        color = p.text,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        w.address,
                        fontFamily = MonoFont,
                        fontSize = 11.sp,
                        color = p.soft,
                    )
                    Text(
                        if (w.hdIndex == null) {
                            "This is an independent private key. The vault's BIP39 phrase does NOT recover it. Export and securely back up this exact private key before deleting. This cannot be undone."
                        } else {
                            "Back up this private key, or the matching BIP39 phrase, its optional passphrase and derivation path before deleting. This cannot be undone."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = p.muted,
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        deleteWalletAction(w.address)
                        deleteTarget = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = p.red, contentColor = Color.White),
                ) { Text("Delete", fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) { Text("Cancel", color = p.soft) }
            },
        )
    }

    if (showEndpointsDialog) {
        AlertDialog(
            onDismissRequest = { showEndpointsDialog = false },
            containerColor = p.card,
            title = { Text("Network / Endpoints", color = p.text, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Configure the Explorer HTTPS API and TCP P2P seed. Wallet addresses are shared with the selected explorer during balance/history queries; recovery phrases and private keys are never sent. Defaults to Mainnet v2.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.soft,
                    )
                    if (endpointError != null) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(p.redDim)
                                .padding(10.dp),
                        ) {
                            Text(endpointError!!, color = p.red, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                        }
                    }
                    OutlinedTextField(
                        value = endpointUrlInput,
                        onValueChange = { endpointUrlInput = it; endpointError = null },
                        label = { Text("Explorer API URL") },
                        placeholder = { Text(CoinParams.DEFAULT_EXPLORER_URL) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = endpointHostInput,
                        onValueChange = { endpointHostInput = it; endpointError = null },
                        label = { Text("P2P Seed Host") },
                        placeholder = { Text(CoinParams.DEFAULT_SEED_HOST) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = endpointPortInput,
                        onValueChange = { endpointPortInput = it.filter { ch -> ch.isDigit() }; endpointError = null },
                        label = { Text("P2P Seed Port") },
                        placeholder = { Text(CoinParams.DEFAULT_SEED_PORT.toString()) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = {
                            endpointUrlInput = CoinParams.DEFAULT_EXPLORER_URL
                            endpointHostInput = CoinParams.DEFAULT_SEED_HOST
                            endpointPortInput = CoinParams.DEFAULT_SEED_PORT.toString()
                            endpointError = null
                            resetEndpointsAction()
                            showEndpointsDialog = false
                        },
                        modifier = Modifier.fillMaxWidth(),
                        border = BorderStroke(1.dp, p.borderStrong),
                    ) {
                        Text("Reset Defaults", fontSize = 12.sp, color = p.text)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val url = endpointUrlInput.trim()
                        val host = endpointHostInput.trim()
                        val parsedPort = endpointPortInput.trim().toIntOrNull()
                        val urlErr = runCatching { ExplorerClient.normalizeBaseUrl(url) }.exceptionOrNull()?.message
                        when {
                            urlErr != null ->
                                endpointError = urlErr
                            host.isEmpty() ->
                                endpointError = "P2P seed host cannot be empty"
                            parsedPort == null || parsedPort !in 1..65535 ->
                                endpointError = "P2P port must be between 1 and 65535"
                            else -> {
                                updateEndpointsAction(url, host, parsedPort)
                                showEndpointsDialog = false
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                ) { Text("Save", fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { showEndpointsDialog = false }) { Text("Cancel", color = p.soft) }
            },
        )
    }

    if (showCreateHdDialog && state.isForeground && state.vaultUnlocked) {
        AlertDialog(
            onDismissRequest = { showCreateHdDialog = false },
            containerColor = p.card,
            title = { Text("Create 12-Word HD Wallet", color = p.text, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Generates a new BIP-39 12-word recovery phrase and derives your first Native SegWit address.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.soft,
                    )
                    OutlinedTextField(
                        value = createBip39Passphrase,
                        onValueChange = { createBip39Passphrase = it },
                        label = { Text("BIP-39 Passphrase (optional)") },
                        placeholder = { Text("Leave blank for standard seed") },
                        singleLine = true,
                        visualTransformation = if (showCreatePass) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(
                        "If set, this passphrase is required alongside your 12-word phrase to recover your funds.",
                        style = MaterialTheme.typography.bodySmall,
                        color = p.muted,
                    )
                    TextButton(onClick = { showCreatePass = !showCreatePass }) {
                        Text(if (showCreatePass) "Hide Passphrase" else "Show Passphrase", color = p.sky)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val pass = createBip39Passphrase
                        createBip39Passphrase = ""
                        showCreatePass = false
                        showCreateHdDialog = false
                        quickCreateWithPassphraseAction(pass)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                ) { Text("Create Wallet", fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { showCreateHdDialog = false }) { Text("Cancel", color = p.soft) }
            },
        )
    }

    if (showRestoreHdDialog && state.isForeground && state.vaultUnlocked) {
        AlertDialog(
            onDismissRequest = { if (!isRestoring) showRestoreHdDialog = false },
            containerColor = p.card,
            title = { Text("Restore HD Seed", color = p.text, fontWeight = FontWeight.ExtraBold) },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (restoreError != null) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(p.redDim)
                                .padding(10.dp),
                        ) {
                            Text(restoreError!!, color = p.red, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                        }
                    }
                    OutlinedTextField(
                        value = restoreMnemonic,
                        enabled = !isRestoring,
                        onValueChange = { restoreMnemonic = it; restoreError = null; confirmReplaceSeed = false },
                        label = { Text("BIP39 Recovery Phrase") },
                        placeholder = { Text("word1 word2 word3 ...") },
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = restoreBip39Passphrase,
                        enabled = !isRestoring,
                        onValueChange = { restoreBip39Passphrase = it; restoreError = null; confirmReplaceSeed = false },
                        label = { Text("BIP-39 Passphrase (optional)") },
                        placeholder = { Text("Leave blank if none was used") },
                        singleLine = true,
                        visualTransformation = if (showRestorePass) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = scanIndices,
                        enabled = !isRestoring,
                        onValueChange = { scanIndices = it; restoreError = null; confirmReplaceSeed = false },
                        label = { Text("Minimum indices to scan per type") },
                        supportingText = { Text("1–${RecoveryScan.MAX_INDICES}. Increase for older or widely spaced addresses.") },
                        isError = minScanIndices == null,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(
                        "Scans both SegWit and Legacy indices via ${state.explorerUrl}. Only addresses are shared. Recovery cannot discover unused addresses or funds beyond the scan range; retain your derivation paths.",
                        style = MaterialTheme.typography.bodySmall, color = p.soft,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        TextButton(onClick = { showRestorePass = !showRestorePass }) {
                            Text(if (showRestorePass) "Hide Passphrase" else "Show Passphrase", color = p.sky, fontSize = 12.sp)
                        }
                        TextButton(
                            onClick = {
                                showRestoreHdDialog = false
                                onOpenImport()
                            },
                            enabled = !isRestoring,
                        ) {
                            Text("Import Private Key", color = p.soft, fontSize = 12.sp)
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        isRestoring = true
                        restoreError = null
                        val shouldReplace = confirmReplaceSeed
                        restoreWithPassphraseAction(
                            restoreMnemonic,
                            restoreBip39Passphrase,
                            shouldReplace,
                            minScanIndices ?: return@Button,
                            { err ->
                                isRestoring = false
                                restoreError = err
                                confirmReplaceSeed = err.contains("Confirm replace", ignoreCase = true)
                            },
                            {
                                isRestoring = false
                                restoreMnemonic = ""
                                restoreBip39Passphrase = ""
                                showRestorePass = false
                                confirmReplaceSeed = false
                                showRestoreHdDialog = false
                            },
                        )
                    },
                    enabled = !isRestoring && minScanIndices != null && restoreMnemonic.trim().isNotEmpty(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (confirmReplaceSeed) p.red else p.accent,
                        contentColor = if (confirmReplaceSeed) Color.White else p.accentInk,
                    ),
                ) {
                    Text(
                        when {
                            isRestoring -> "Scanning..."
                            confirmReplaceSeed -> "Replace Existing Seed"
                            else -> "Restore Seed"
                        },
                        fontWeight = FontWeight.Bold,
                    )
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showRestoreHdDialog = false },
                    enabled = !isRestoring,
                ) { Text("Cancel", color = p.soft) }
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
                Text(if (state.networkOnline) "AVAILABLE TO SEND NOW" else "LAST VERIFIED AVAILABLE", style = MaterialTheme.typography.labelMedium, color = p.muted)
                if (!state.networkOnline || !state.portfolioVerified) {
                    Text(if (state.portfolioVerified) "Balances and history may be stale. ${state.networkError.orEmpty()}"
                        else "Wallet balances have not been verified yet. ${state.networkError.orEmpty()}",
                        style = MaterialTheme.typography.bodySmall, color = p.amber)
                }
                Text(
                    text = portfolioAmount(port.availableUnits),
                    fontFamily = MonoFont,
                    fontWeight = FontWeight.Black,
                    fontSize = 28.sp,
                    color = p.green,
                )
                Text(
                    "Confirmed: ${portfolioAmount(port.confirmedUnits)} · Projected: ${portfolioAmount(port.projectedUnits)}",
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
                            !state.vaultEncrypted -> "Vault: Keystore Protected"
                            state.vaultUnlocked -> "Vault: Passphrase Unlocked"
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

                if (state.portfolioVerified) StackedAllocationBar(
                    available = port.availableUnits,
                    immature = port.immatureUnits,
                    pendingIn = port.pendingInUnits,
                    pendingOut = port.pendingOutUnits,
                )

                // 2x2 Balance Breakdown Tiles
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BreakdownTile(
                        title = "AVAILABLE",
                        value = portfolioAmount(port.availableUnits),
                        sub = if (state.portfolioVerified) "${port.matureUtxoCount} available UTXO(s)" else "Not verified",
                        color = p.green,
                        modifier = Modifier.weight(1f),
                    )
                    BreakdownTile(
                        title = "MATURING",
                        value = portfolioAmount(port.immatureUnits),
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
                        value = if (state.portfolioVerified) "+${formatCoins(port.pendingInUnits)}" else "—",
                        sub = "Unconfirmed mempool",
                        color = p.sky,
                        modifier = Modifier.weight(1f),
                    )
                    BreakdownTile(
                        title = "PENDING OUT",
                        value = if (state.portfolioVerified) "-${formatCoins(port.pendingOutUnits)}" else "—",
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
                        if (state.hasBip39Passphrase && onBackupBip39Passphrase != null) {
                            OutlinedButton(onClick = onBackupBip39Passphrase, border = BorderStroke(1.dp, p.borderStrong)) {
                                Text("Backup BIP39 Passphrase", fontSize = 12.sp, color = p.text)
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                restoreError = null
                                confirmReplaceSeed = false
                                showRestoreHdDialog = true
                            },
                            border = BorderStroke(1.dp, p.borderStrong),
                        ) {
                            Text("Restore HD Seed", fontSize = 12.sp, color = p.text)
                        }
                        OutlinedButton(onClick = onOpenImport, border = BorderStroke(1.dp, p.borderStrong)) {
                            Text("Import Key", fontSize = 12.sp, color = p.text)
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
                    OutlinedButton(
                        onClick = {
                            endpointUrlInput = state.explorerUrl
                            endpointHostInput = state.p2pHost
                            endpointPortInput = state.p2pPort.toString()
                            endpointError = null
                            showEndpointsDialog = true
                        },
                        border = BorderStroke(1.dp, p.borderStrong),
                    ) {
                        Icon(Icons.Rounded.Settings, contentDescription = null, modifier = Modifier.size(15.dp), tint = p.text)
                        Spacer(Modifier.padding(2.dp))
                        Text("Endpoints", fontSize = 12.sp, color = p.text)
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
                            onClick = {
                                createBip39Passphrase = ""
                                showCreatePass = false
                                showCreateHdDialog = true
                            },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentInk),
                        ) { Text("Create 12-Word HD Wallet", fontWeight = FontWeight.Bold) }
                        OutlinedButton(
                            onClick = {
                                restoreError = null
                                confirmReplaceSeed = false
                                showRestoreHdDialog = true
                            },
                            modifier = Modifier.weight(1f),
                        ) {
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
                    onRename = {
                        renameInput = item.wallet.label
                        renameTarget = item.wallet
                    },
                    onDelete = { deleteTarget = item.wallet },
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WalletItemCard(
    item: WalletWithBalance,
    onCopy: () -> Unit,
    onShowQr: () -> Unit,
    onMineTo: () -> Unit,
    onExportKey: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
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
                    if (w.hdIndex == null) {
                        StatusPill(text = "Independent key", fg = p.amber, bg = p.amberDim)
                    } else w.derivationPath?.let { path ->
                        StatusPill(text = path, fg = p.soft, bg = p.elev)
                    }
                }
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(
                    if (item.balanceVerified) "${formatCoins(b.availableUnits)} avail" else "Balance unknown",
                    fontFamily = MonoFont,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 13.sp,
                    color = p.green,
                )
                Text(
                    if (item.balanceVerified) "Confirmed: ${formatCoins(b.confirmedUnits)}" else "Awaiting verified sync",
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

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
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
                Icon(Icons.Rounded.Key, contentDescription = "Export Private Key", modifier = Modifier.size(15.dp), tint = p.soft)
            }
            OutlinedButton(
                onClick = onRename,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                border = BorderStroke(1.dp, p.borderStrong),
            ) {
                Icon(Icons.Rounded.Edit, contentDescription = "Rename Wallet", modifier = Modifier.size(15.dp), tint = p.text)
                Spacer(Modifier.padding(2.dp))
                Text("Rename", fontSize = 12.sp, color = p.text)
            }
            OutlinedButton(
                onClick = onDelete,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                border = BorderStroke(1.dp, p.red.copy(alpha = 0.5f)),
            ) {
                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete Wallet", modifier = Modifier.size(15.dp), tint = p.red)
                Spacer(Modifier.padding(2.dp))
                Text("Delete", fontSize = 12.sp, color = p.red)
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
