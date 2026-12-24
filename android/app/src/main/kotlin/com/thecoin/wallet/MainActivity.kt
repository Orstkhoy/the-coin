package com.thecoin.wallet

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ReceiptLong
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.AccountBalanceWallet
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Explore
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.thecoin.wallet.ui.AppViewModel
import com.thecoin.wallet.ui.components.ImportRestoreDialog
import com.thecoin.wallet.ui.components.SecretDialog
import com.thecoin.wallet.ui.components.StatusPill
import com.thecoin.wallet.ui.components.VaultPassphraseDialog
import com.thecoin.wallet.ui.components.VerifyPassphraseDialog
import com.thecoin.wallet.ui.screens.ActivityScreen
import com.thecoin.wallet.ui.screens.ExplorerScreen
import com.thecoin.wallet.ui.screens.MineScreen
import com.thecoin.wallet.ui.screens.SendScreen
import com.thecoin.wallet.ui.screens.WalletScreen
import com.thecoin.wallet.ui.theme.LocalCoinPalette
import com.thecoin.wallet.ui.theme.MonoFont
import com.thecoin.wallet.ui.theme.TheCoinTheme

class MainActivity : ComponentActivity() {
    private val viewModel: AppViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        enableEdgeToEdge()
        setContent {
            TheCoinApp(vm = viewModel)
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.setForeground(true)
    }

    override fun onStop() {
        super.onStop()
        viewModel.setForeground(false)
        viewModel.stopMining()
    }
}

private data class NavTab(val label: String, val icon: ImageVector)

private data class PendingSecretReveal(
    val title: String,
    val subtitle: String,
    val onAuthorized: () -> Unit,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TheCoinApp(vm: AppViewModel = viewModel()) {
    val state by vm.ui.collectAsState()
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var pendingClearRunnable by remember { mutableStateOf<Runnable?>(null) }

    var selectedTab by remember { mutableIntStateOf(0) }
    var showImportDialog by remember { mutableStateOf(false) }
    var vaultDialogMode by remember { mutableStateOf<String?>(null) } // "encrypt" or "unlock"
    var pendingSecretReveal by remember { mutableStateOf<PendingSecretReveal?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            pendingClearRunnable?.let { task -> mainHandler.removeCallbacks(task); task.run() }
            pendingClearRunnable = null
        }
    }

    val tabs = remember {
        listOf(
            NavTab("Mine", Icons.Rounded.Memory),
            NavTab("Wallet", Icons.Rounded.AccountBalanceWallet),
            NavTab("Activity", Icons.AutoMirrored.Rounded.ReceiptLong),
            NavTab("Send", Icons.AutoMirrored.Rounded.Send),
            NavTab("Explorer", Icons.Rounded.Explore),
        )
    }

    fun requestSecretReveal(title: String, subtitle: String, action: () -> Unit) {
        if (!state.isForeground || !state.vaultUnlocked) return
        if (state.vaultEncrypted) {
            pendingSecretReveal = PendingSecretReveal(
                title = title,
                subtitle = subtitle,
                onAuthorized = action,
            )
        } else {
            action()
        }
    }

    fun copyToClipboard(text: String, label: String, sensitive: Boolean = false) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, text)
        if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        if (sensitive) {
            pendingClearRunnable?.let { mainHandler.removeCallbacks(it) }
            val clearRunnable = Runnable {
                // Android may deny clipboard reads when this app is no longer focused.
                // Clear only our exact clip when permitted; never erase unrelated clipboard data.
                runCatching {
                    val currentText = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
                    if (currentText == text) {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) cm.clearPrimaryClip()
                        else cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
                pendingClearRunnable = null
            }
            pendingClearRunnable = clearRunnable
            mainHandler.postDelayed(clearRunnable, 45_000L)
        }
    }

    LaunchedEffect(state.isForeground, state.vaultUnlocked) {
        if (!state.isForeground || !state.vaultUnlocked) {
            pendingSecretReveal = null
            showImportDialog = false
            if (!state.isForeground) vaultDialogMode = null
            pendingClearRunnable?.let { task -> mainHandler.removeCallbacks(task); task.run() }
        }
    }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        vm.clearSnackbar()
    }

    TheCoinTheme(darkTheme = state.darkTheme) {
        val p = LocalCoinPalette.current

        state.secretModal?.takeIf { state.isForeground && state.vaultUnlocked }?.let { modal ->
            SecretDialog(
                state = modal,
                onCopy = { copyToClipboard(it, "Secret", sensitive = true) },
                onDismiss = vm::dismissSecretModal,
            )
        }

        pendingSecretReveal?.takeIf { state.isForeground && state.vaultUnlocked }?.let { req ->
            VerifyPassphraseDialog(
                title = req.title,
                subtitle = req.subtitle,
                onSubmit = { passphrase, onErr ->
                    vm.verifyVaultPassphrase(
                        passphrase = passphrase,
                        onError = onErr,
                        onSuccess = {
                            if (pendingSecretReveal === req && state.isForeground && state.vaultUnlocked) {
                                pendingSecretReveal = null
                                req.onAuthorized()
                            }
                        },
                    )
                },
                onDismiss = { pendingSecretReveal = null; vm.dismissSecretModal() },
            )
        }

        if (showImportDialog && state.isForeground && state.vaultUnlocked) {
            ImportRestoreDialog(
                explorerUrl = state.explorerUrl,
                onRestoreSeed = { mnemonic, passphrase, replaceExisting, minScanIndices, onErr ->
                    vm.restoreFromSeed(
                        mnemonic = mnemonic,
                        onError = onErr,
                        onSuccess = { showImportDialog = false },
                        bip39Passphrase = passphrase,
                        replaceExisting = replaceExisting,
                        minScanIndices = minScanIndices,
                    )
                },
                onImportKey = { hex, lbl, pref, onErr ->
                    vm.importPrivateKey(hex, lbl, pref, onError = onErr, onSuccess = { showImportDialog = false })
                },
                onDismiss = { showImportDialog = false },
            )
        }

        vaultDialogMode?.takeIf { state.isForeground }?.let { mode ->
            VaultPassphraseDialog(
                isEncryptMode = mode == "encrypt",
                onSubmit = { pass, confirm, onErr ->
                    if (mode == "encrypt") {
                        vm.encryptVault(pass, confirm, onError = onErr, onSuccess = { vaultDialogMode = null })
                    } else {
                        vm.unlockVault(pass, onError = onErr, onSuccess = { vaultDialogMode = null })
                    }
                },
                onDismiss = { vaultDialogMode = null },
            )
        }

        Scaffold(
            containerColor = p.bg,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = p.elev,
                        titleContentColor = p.text,
                    ),
                    title = {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(32.dp)
                                    .clip(RoundedCornerShape(9.dp))
                                    .background(p.accent),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text("C", color = p.accentInk, fontWeight = FontWeight.Black, fontSize = 18.sp)
                            }
                            Column {
                                Text("The Coin", fontWeight = FontWeight.ExtraBold, fontSize = 16.sp)
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    StatusPill(
                                        text = if (state.networkOnline) "v2 #${state.status.height}" else "Sync unverified",
                                        fg = if (state.networkOnline) p.green else p.amber,
                                        bg = if (state.networkOnline) p.greenDim else p.amberDim,
                                        dotColor = if (state.networkOnline) p.green else p.amber,
                                    )
                                    Text(
                                        state.status.subsidyFormatted,
                                        fontFamily = MonoFont,
                                        fontSize = 10.sp,
                                        color = p.muted,
                                    )
                                }
                            }
                        }
                    },
                    actions = {
                        IconButton(onClick = { vm.refreshAll() }) {
                            Icon(Icons.Rounded.Refresh, contentDescription = "Sync Mainnet", tint = p.text)
                        }
                        IconButton(onClick = vm::toggleTheme) {
                            Icon(
                                imageVector = if (state.darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                contentDescription = "Toggle theme",
                                tint = p.text,
                            )
                        }
                    },
                )
            },
            bottomBar = {
                NavigationBar(containerColor = p.elev) {
                    tabs.forEachIndexed { index, tab ->
                        NavigationBarItem(
                            selected = selectedTab == index,
                            onClick = { selectedTab = index },
                            icon = { Icon(tab.icon, contentDescription = tab.label) },
                            label = { Text(tab.label, fontSize = 11.sp, fontWeight = FontWeight.Bold) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = p.accentInk,
                                selectedTextColor = p.accent,
                                indicatorColor = p.accent,
                                unselectedIconColor = p.soft,
                                unselectedTextColor = p.soft,
                            ),
                        )
                    }
                }
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                when (selectedTab) {
                    0 -> MineScreen(
                        state = state,
                        onSelectPayout = vm::setPayoutAddress,
                        onSetThreads = vm::setMinerThreads,
                        onStartMining = vm::startMining,
                        onStopMining = vm::stopMining,
                        onQuickSetup = vm::quickCreateWallet,
                        onOpenLogin = { showImportDialog = true },
                        onOpenUnlock = { vaultDialogMode = "unlock" },
                    )
                    1 -> WalletScreen(
                        state = state,
                        onQuickCreate = vm::quickCreateWallet,
                        onCreateAddress = vm::createNewWallet,
                        onBackupSeed = {
                            requestSecretReveal(
                                title = "Confirm Vault Passphrase",
                                subtitle = "Enter your vault passphrase to reveal your BIP39 recovery phrase.",
                                action = vm::backupMnemonic,
                            )
                        },
                        onBackupBip39Passphrase = {
                            requestSecretReveal(
                                title = "Confirm Vault Passphrase",
                                subtitle = "Enter your vault passphrase to reveal the separate BIP39 recovery passphrase.",
                                action = vm::backupBip39Passphrase,
                            )
                        },
                        onOpenImport = { showImportDialog = true },
                        onOpenEncrypt = { vaultDialogMode = "encrypt" },
                        onOpenUnlock = { vaultDialogMode = "unlock" },
                        onLockVault = vm::lockVault,
                        onCopyText = { text, lbl -> copyToClipboard(text, lbl) },
                        onMineToAddress = { addr ->
                            vm.setPayoutAddress(addr)
                            selectedTab = 0
                        },
                        onExportKey = { wallet ->
                            val address = wallet.address
                            requestSecretReveal(
                                title = "Confirm Vault Passphrase",
                                subtitle = "Enter your vault passphrase to reveal the private key for '${wallet.label}'.",
                                action = { vm.showPrivateKey(address) },
                            )
                        },
                        onRenameWallet = vm::renameWallet,
                        onDeleteWallet = vm::deleteWallet,
                        onUpdateEndpoints = vm::updateEndpoints,
                        onResetEndpoints = vm::resetEndpointsToDefaults,
                        onQuickCreateWithPassphrase = { pass -> vm.quickCreateWallet(bip39Passphrase = pass) },
                        onRestoreSeedWithPassphrase = { mnemonic, pass, replaceExisting, minScanIndices, onErr, onOk ->
                            vm.restoreFromSeed(
                                mnemonic = mnemonic,
                                onError = onErr,
                                onSuccess = onOk,
                                bip39Passphrase = pass,
                                replaceExisting = replaceExisting,
                                minScanIndices = minScanIndices,
                            )
                        },
                    )
                    2 -> ActivityScreen(
                        state = state,
                        onCopyTxid = { copyToClipboard(it, "TXID") },
                    )
                    3 -> SendScreen(
                        state = state,
                        onPreview = vm::previewTransaction,
                        onBroadcast = vm::signAndBroadcast,
                        onClearFeedback = vm::clearSendFeedback,
                        onCopyTxid = { copyToClipboard(it, "TXID") },
                    )
                    4 -> ExplorerScreen(
                        state = state,
                        onSearch = vm::searchExplorer,
                        onClearSearch = vm::clearSearch,
                    )
                }
            }
        }
    }
}
