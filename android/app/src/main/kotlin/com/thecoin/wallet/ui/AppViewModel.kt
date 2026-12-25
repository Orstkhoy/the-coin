package com.thecoin.wallet.ui

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.thecoin.wallet.crypto.Bip39
import com.thecoin.wallet.crypto.BuiltTransaction
import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.crypto.CoinParams
import com.thecoin.wallet.crypto.CryptoUtils
import com.thecoin.wallet.crypto.ExtendedKey
import com.thecoin.wallet.crypto.ParentTxVerifier
import com.thecoin.wallet.crypto.SpendableUtxo
import com.thecoin.wallet.crypto.TxBuilder
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.crypto.hexToBytes
import com.thecoin.wallet.crypto.parseCoins
import com.thecoin.wallet.data.LocalWallet
import com.thecoin.wallet.data.RecoveryScan
import com.thecoin.wallet.data.WalletVault
import com.thecoin.wallet.miner.CoinMinerEngine
import com.thecoin.wallet.miner.MinerTelemetry
import com.thecoin.wallet.network.ActivityDto
import com.thecoin.wallet.network.AddressBalanceDto
import com.thecoin.wallet.network.ExplorerClient
import com.thecoin.wallet.network.NetworkStatusDto
import com.thecoin.wallet.network.P2pClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class WalletWithBalance(
    val wallet: LocalWallet,
    val balance: AddressBalanceDto = AddressBalanceDto(address = wallet.address),
    val balanceVerified: Boolean = false,
)

data class PortfolioSummary(
    val confirmedUnits: Long = 0,
    val availableUnits: Long = 0,
    val immatureUnits: Long = 0,
    val pendingInUnits: Long = 0,
    val pendingOutUnits: Long = 0,
    val projectedUnits: Long = 0,
    val matureUtxoCount: Int = 0,
    val nextMaturityBlocks: Long? = null,
    val nextMaturityAmount: String = "0.00000000 COIN",
)

data class SecretModalState(
    val title: String,
    val secretValue: String,
    val meta: String,
)

data class SendDraft(
    val fromAddress: String,
    val toAddress: String,
    val amountText: String,
    val feeRate: Long,
    val sweep: Boolean,
    val rbf: Boolean,
    val memo: String,
)

data class PreparedPayment(
    val draft: SendDraft,
    val transaction: BuiltTransaction,
    val explorerUrl: String,
    val vaultEpoch: Long,
)

data class AppUiState(
    val isForeground: Boolean = true,
    val darkTheme: Boolean = true,
    val isRefreshing: Boolean = false,
    val networkOnline: Boolean = false,
    val networkError: String? = null,
    val explorerUrl: String = CoinParams.DEFAULT_EXPLORER_URL,
    val p2pHost: String = CoinParams.DEFAULT_SEED_HOST,
    val p2pPort: Int = CoinParams.DEFAULT_SEED_PORT,
    val status: NetworkStatusDto = NetworkStatusDto(),
    val vaultEncrypted: Boolean = false,
    val vaultUnlocked: Boolean = true,
    val hdEnabled: Boolean = false,
    val hasBip39Passphrase: Boolean = false,
    val wallets: List<WalletWithBalance> = emptyList(),
    val portfolio: PortfolioSummary = PortfolioSummary(),
    val portfolioVerified: Boolean = false,
    val activity: List<ActivityDto> = emptyList(),
    val miner: MinerTelemetry = MinerTelemetry(),
    val selectedPayoutAddress: String = "",
    val sendPreview: BuiltTransaction? = null,
    val preparedPayment: PreparedPayment? = null,
    val isPreparingSend: Boolean = false,
    val sendBroadcastTxid: String? = null,
    val sendBroadcastStatus: String? = null,
    val sendError: String? = null,
    val isSending: Boolean = false,
    val searchResult: JsonObject? = null,
    val searchError: String? = null,
    val isSearching: Boolean = false,
    val secretModal: SecretModalState? = null,
    val snackbarMessage: String? = null,
)

class AppViewModel(app: Application) : AndroidViewModel(app) {
    companion object {
        private const val PREF_EXPLORER_URL = "explorer_url"
        private const val PREF_P2P_HOST = "p2p_host"
        private const val PREF_P2P_PORT = "p2p_port"
    }

    private val prefs = app.getSharedPreferences("the_coin_prefs", Context.MODE_PRIVATE)
    private val vault = WalletVault(File(app.filesDir, "wallet_vault.json"))

    private val savedExplorerUrl = prefs.getString(PREF_EXPLORER_URL, null)
        ?.trim()
        ?.takeIf { it.isNotEmpty() }
        ?: CoinParams.DEFAULT_EXPLORER_URL
    private val savedP2pHost = prefs.getString(PREF_P2P_HOST, null)
        ?.trim()
        ?.takeIf { it.isNotEmpty() }
        ?: CoinParams.DEFAULT_SEED_HOST
    private val savedP2pPort = prefs.getInt(PREF_P2P_PORT, CoinParams.DEFAULT_SEED_PORT)
        .takeIf { it in 1..65535 }
        ?: CoinParams.DEFAULT_SEED_PORT

    private val explorer = runCatching { ExplorerClient(savedExplorerUrl) }
        .getOrElse { ExplorerClient(CoinParams.DEFAULT_EXPLORER_URL) }
    private lateinit var p2p: P2pClient
    private lateinit var minerEngine: CoinMinerEngine
    private var minerTelemetryJob: Job? = null

    private val _ui = MutableStateFlow(
        AppUiState(
            darkTheme = prefs.getBoolean("dark_theme", true),
            selectedPayoutAddress = prefs.getString("payout_address", "").orEmpty(),
            explorerUrl = explorer.getBaseUrl(),
            p2pHost = savedP2pHost,
            p2pPort = savedP2pPort,
        ),
    )
    val ui: StateFlow<AppUiState> = _ui.asStateFlow()

    private var pollingJob: Job? = null
    private var refreshJob: Job? = null
    private val vaultEpoch = AtomicLong(0L)
    private val isSendingGuard = AtomicBoolean(false)
    private val lockInProgress = AtomicBoolean(false)
    private val passwordOperation = AtomicBoolean(false)
    private val secretGate = SecretRevealGate()
    private val restoringGuard = AtomicBoolean(false)
    private var previewJob: Job? = null
    private var previewRevision = 0L
    private var wasBackgrounded = false

    init {
        attachMinerEngine(savedP2pHost, savedP2pPort)
        viewModelScope.launch {
            syncVaultState()
            refreshAll()
        }
        setForeground(true)
    }

    private fun attachMinerEngine(host: String, port: Int) {
        val prevThreads = if (::minerEngine.isInitialized) minerEngine.state.value.threads else null
        if (::minerEngine.isInitialized) {
            minerEngine.stop()
        }
        minerTelemetryJob?.cancel()
        p2p = P2pClient(host = host, port = port)
        minerEngine = CoinMinerEngine(
            explorer = explorer,
            p2p = p2p,
            scope = viewModelScope,
            onBlockAccepted = { refreshAll() },
        )
        if (prevThreads != null) {
            minerEngine.setThreads(prevThreads)
        }
        minerTelemetryJob = viewModelScope.launch {
            minerEngine.state.collect { telemetry ->
                _ui.value = _ui.value.copy(miner = telemetry)
            }
        }
    }

    fun setForeground(active: Boolean) {
        secretGate.setForeground(active)
        _ui.value = _ui.value.copy(isForeground = active, secretModal = if (active) _ui.value.secretModal else null)
        if (active) {
            if (wasBackgrounded) {
                wasBackgrounded = false
                refreshAll(silent = true)
            }
            if (pollingJob?.isActive == true) return
            // Periodic foreground network & balance refresh every 10s
            pollingJob = viewModelScope.launch {
                while (isActive) {
                    delay(10_000)
                    refreshAll(silent = true)
                }
            }
        } else {
            wasBackgrounded = true
            pollingJob?.cancel()
            pollingJob = null
            if (_ui.value.vaultEncrypted && _ui.value.vaultUnlocked) lockVault()
            else if (passwordOperation.get()) concealWalletView()
        }
    }

    fun toggleTheme() {
        val next = !_ui.value.darkTheme
        prefs.edit().putBoolean("dark_theme", next).apply()
        _ui.value = _ui.value.copy(darkTheme = next)
    }

    fun updateEndpoints(explorerUrl: String, p2pHost: String, p2pPort: Int) {
        val cleanHost = p2pHost.trim()
        if (cleanHost.isEmpty()) {
            toast("P2P seed host cannot be empty")
            return
        }
        if (p2pPort !in 1..65535) {
            toast("P2P port must be between 1 and 65535")
            return
        }
        val normalizedUrl = runCatching {
            explorer.setBaseUrl(explorerUrl)
            explorer.getBaseUrl()
        }.getOrElse { err ->
            toast(err.message ?: "Invalid Explorer URL")
            return
        }

        prefs.edit()
            .putString(PREF_EXPLORER_URL, normalizedUrl)
            .putString(PREF_P2P_HOST, cleanHost)
            .putInt(PREF_P2P_PORT, p2pPort)
            .apply()

        val p2pChanged = cleanHost != _ui.value.p2pHost || p2pPort != _ui.value.p2pPort
        if (p2pChanged) {
            attachMinerEngine(cleanHost, p2pPort)
        }
        if (normalizedUrl != _ui.value.explorerUrl) invalidateExplorerSnapshot()
        _ui.value = _ui.value.copy(
            explorerUrl = normalizedUrl,
            p2pHost = cleanHost,
            p2pPort = p2pPort,
        )
        toast("Network endpoints saved — syncing...")
        refreshAll()
    }

    fun resetEndpointsToDefaults() {
        explorer.setBaseUrl(CoinParams.DEFAULT_EXPLORER_URL)
        prefs.edit()
            .remove(PREF_EXPLORER_URL)
            .remove(PREF_P2P_HOST)
            .remove(PREF_P2P_PORT)
            .apply()
        val p2pChanged =
            _ui.value.p2pHost != CoinParams.DEFAULT_SEED_HOST ||
                _ui.value.p2pPort != CoinParams.DEFAULT_SEED_PORT
        if (p2pChanged) {
            attachMinerEngine(CoinParams.DEFAULT_SEED_HOST, CoinParams.DEFAULT_SEED_PORT)
        }
        if (CoinParams.DEFAULT_EXPLORER_URL != _ui.value.explorerUrl) invalidateExplorerSnapshot()
        _ui.value = _ui.value.copy(
            explorerUrl = CoinParams.DEFAULT_EXPLORER_URL,
            p2pHost = CoinParams.DEFAULT_SEED_HOST,
            p2pPort = CoinParams.DEFAULT_SEED_PORT,
        )
        toast("Reset endpoints to Mainnet v2 defaults")
        refreshAll()
    }

    private fun invalidateExplorerSnapshot() {
        vaultEpoch.incrementAndGet()
        refreshJob?.cancel()
        refreshJob = null
        clearSendFeedback()
        _ui.value = _ui.value.copy(
            wallets = _ui.value.wallets.map { WalletWithBalance(it.wallet) },
            portfolio = PortfolioSummary(), portfolioVerified = false, activity = emptyList(),
            networkOnline = false, networkError = "Waiting for verification from the selected explorer",
        )
    }

    fun clearSnackbar() {
        _ui.value = _ui.value.copy(snackbarMessage = null)
    }

    fun dismissSecretModal() {
        secretGate.invalidate()
        _ui.value = _ui.value.copy(secretModal = null)
    }

    private fun beginSecretReveal(): Long? = secretGate.issue(_ui.value.vaultUnlocked && !lockInProgress.get() && !passwordOperation.get())

    private fun canReveal(ticket: Long, vaultRevision: Long): Boolean =
        secretGate.permits(ticket, _ui.value.vaultUnlocked && !lockInProgress.get() && !passwordOperation.get()) && vaultEpoch.get() == vaultRevision

    fun setPayoutAddress(address: String) {
        prefs.edit().putString("payout_address", address).apply()
        _ui.value = _ui.value.copy(selectedPayoutAddress = address)
    }

    fun setMinerThreads(count: Int) = minerEngine.setThreads(count)

    fun startMining() {
        val addr = _ui.value.selectedPayoutAddress.ifBlank {
            _ui.value.wallets.firstOrNull()?.wallet?.address.orEmpty()
        }
        if (addr.isBlank()) {
            toast("Create or log in to a wallet first")
            return
        }
        setPayoutAddress(addr)
        minerEngine.start(addr)
    }

    fun stopMining() = minerEngine.stop()

    fun refreshAll(silent: Boolean = false) {
        if (silent && refreshJob?.isActive == true) return
        refreshJob?.cancel()
        val epochAtStart = vaultEpoch.get()
        refreshJob = viewModelScope.launch {
            if (!silent) _ui.value = _ui.value.copy(isRefreshing = true)
            try {
                val status = explorer.fetchStatus()
                val curWallets = withContext(Dispatchers.IO) {
                    if (_ui.value.vaultUnlocked && !lockInProgress.get() && vault.isUnlocked()) vault.load().wallets else emptyList()
                }
                if (vaultEpoch.get() != epochAtStart) return@launch

                val snapshot = loadVerifiedWalletSnapshot(curWallets, explorer::fetchAddressBalance, explorer::fetchAddressTxs)
                val enriched = snapshot.wallets

                if (vaultEpoch.get() != epochAtStart) return@launch
                val portfolio = aggregatePortfolio(enriched)
                val defaultPayout = _ui.value.selectedPayoutAddress.ifBlank {
                    enriched.firstOrNull()?.wallet?.address.orEmpty()
                }
                _ui.value = _ui.value.copy(
                    isRefreshing = false,
                    networkOnline = true,
                    networkError = null,
                    status = status,
                    wallets = enriched,
                    portfolio = portfolio,
                    portfolioVerified = _ui.value.vaultUnlocked,
                    activity = snapshot.activity,
                    selectedPayoutAddress = defaultPayout,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (vaultEpoch.get() != epochAtStart) return@launch
                _ui.value = _ui.value.copy(
                    isRefreshing = false,
                    networkOnline = false,
                    networkError = "Wallet sync incomplete: ${e.message ?: "Unable to reach Mainnet node"}",
                )
            }
        }
    }

    // --- Wallet & Vault Actions ---

    fun quickCreateWallet(bip39Passphrase: String = "") {
        val ticket = beginSecretReveal() ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.createQuickHdWallet("Main Miner", bip39Passphrase) }
            }.onSuccess { (phrase, wallet) ->
                setPayoutAddress(wallet.address)
                syncVaultState()
                val revision = vaultEpoch.get()
                if (!canReveal(ticket, revision)) {
                    toast("Wallet created. Back up its recovery phrase after unlocking.")
                    refreshAll()
                    return@onSuccess
                }
                val hasPassphrase = try {
                    withContext(Dispatchers.IO) { vault.load().hdPassphrase.isNotEmpty() }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    toast("Wallet created. Back up its recovery phrase from Wallet after unlocking.")
                    return@onSuccess
                }
                if (!canReveal(ticket, revision)) {
                    toast("Wallet created. Back up its recovery phrase after unlocking.")
                    return@onSuccess
                }
                val passNote = if (hasPassphrase) "\nBIP-39 Passphrase: Set (required for recovery)" else ""
                _ui.value = _ui.value.copy(
                    secretModal = SecretModalState(
                        title = "Your ${phrase.split(' ').size}-Word BIP39 Recovery Phrase",
                        secretValue = phrase,
                        meta = "Primary Mining Address:\n${wallet.address}\nPath: ${wallet.derivationPath ?: "m/84'/0'/0'/0/0"}$passNote",
                    ),
                    snackbarMessage = "Wallet created and set as mining payout!",
                )
                refreshAll()
            }.onFailure { toast(it.message ?: "Failed to create wallet") }
        }
    }

    fun createNewWallet(label: String, type: CoinAddress.AddressType) {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.deriveNewWallet(label, type) }
            }.onSuccess { w ->
                syncVaultState()
                toast("Created ${type.label} wallet: ${w.address.take(16)}...")
                refreshAll()
            }.onFailure { toast(it.message ?: "Failed to create wallet") }
        }
    }

    fun renameWallet(address: String, newLabel: String) {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.renameWallet(address, newLabel) }
            }.onSuccess { updated ->
                syncVaultState()
                toast("Renamed wallet to '${updated.label}'")
            }.onFailure { toast(it.message ?: "Failed to rename wallet") }
        }
    }

    fun deleteWallet(address: String) {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.deleteWallet(address) }
            }.onSuccess { updatedVault ->
                if (minerEngine.state.value.running && minerEngine.state.value.payoutAddress == address) {
                    minerEngine.stop()
                }
                if (_ui.value.selectedPayoutAddress == address) {
                    setPayoutAddress(updatedVault.wallets.firstOrNull()?.address.orEmpty())
                }
                syncVaultState()
                toast("Wallet deleted from local vault")
                refreshAll(silent = true)
            }.onFailure { toast(it.message ?: "Failed to delete wallet") }
        }
    }

    fun verifyVaultPassphrase(
        passphrase: String,
        onError: (String) -> Unit,
        onSuccess: () -> Unit,
    ) {
        val ticket = beginSecretReveal() ?: run { onError("Unlock the vault first"); return }
        val revision = vaultEpoch.get()
        viewModelScope.launch {
            val valid = withContext(Dispatchers.IO) {
                vault.verifyPassphrase(passphrase)
            }
            if (!canReveal(ticket, revision)) {
                onError("Secret verification interrupted. Reopen the backup action after unlocking.")
            } else if (valid) {
                onSuccess()
            } else {
                onError("Wrong passphrase — please check and try again")
            }
        }
    }

    fun backupMnemonic() {
        val ticket = beginSecretReveal() ?: return
        val revision = vaultEpoch.get()
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.load() }
            }.onSuccess { data ->
                if (!canReveal(ticket, revision)) return@onSuccess
                val phrase = data.hdMnemonic
                if (phrase.isNullOrBlank()) {
                    toast("No HD seed initialized yet — create a wallet first")
                } else if (Bip39.validate(phrase).isFailure) {
                    toast("The stored recovery phrase is invalid. Export each wallet's private key separately.")
                } else {
                    val passWarning = if (data.hdPassphrase.isNotEmpty()) {
                        "\n\nWARNING: A BIP-39 passphrase is set for this wallet. You must also remember that passphrase to recover your COIN."
                    } else {
                        ""
                    }
                    val independentCount = data.wallets.count { it.hdIndex == null }
                    val independentWarning = if (independentCount > 0) {
                        "\n$independentCount independent wallet key(s) are NOT recoverable from this phrase. Export each separately."
                    } else ""
                    _ui.value = _ui.value.copy(
                        secretModal = SecretModalState(
                            title = "BIP39 HD Recovery Phrase",
                            secretValue = phrase,
                            meta = "Write these words down offline in exact order. Record the optional BIP39 passphrase and recovery scan range too (at least ${data.nextHdIndex} indices). Anyone with the matching recovery credentials controls these HD keys.$passWarning$independentWarning",
                        ),
                    )
                }
            }.onFailure { toast(it.message ?: "Unlock vault first") }
        }
    }

    fun backupBip39Passphrase() {
        val ticket = beginSecretReveal() ?: return
        val revision = vaultEpoch.get()
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { vault.load().hdPassphrase } }.onSuccess { passphrase ->
                if (!canReveal(ticket, revision)) return@onSuccess
                if (passphrase.isEmpty()) toast("No BIP39 passphrase is set")
                else _ui.value = _ui.value.copy(secretModal = SecretModalState(
                    title = "BIP39 Recovery Passphrase",
                    secretValue = passphrase,
                    meta = "Back this up separately from the mnemonic. Exact case and spacing matter. This is not the vault unlock passphrase.",
                ))
            }.onFailure { toast("Unlock vault first") }
        }
    }

    fun showPrivateKey(address: String) {
        val ticket = beginSecretReveal() ?: return
        val revision = vaultEpoch.get()
        viewModelScope.launch {
            try {
                // Resolve from the currently unlocked vault, not a wallet object retained by an old dialog.
                val wallet = withContext(Dispatchers.IO) { vault.load().wallets.firstOrNull { it.address == address } }
                    ?: run { toast("Wallet is no longer available"); return@launch }
                if (!canReveal(ticket, revision)) return@launch
                _ui.value = _ui.value.copy(
                    secretModal = SecretModalState(
                        title = "Private Key — ${wallet.label}",
                        secretValue = wallet.privateKeyHex,
                        meta = "Address: ${wallet.address}\nType: ${wallet.addressType}${wallet.derivationPath?.let { " · $it" } ?: ""}",
                    ),
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                toast("Unlock the vault first")
            }
        }
    }

    fun restoreFromSeed(
        mnemonic: String,
        onError: (String) -> Unit,
        onSuccess: () -> Unit,
        bip39Passphrase: String = "",
        replaceExisting: Boolean = false,
        minScanIndices: Int = RecoveryScan.DEFAULT_MIN_INDICES,
    ) {
        if (!restoringGuard.compareAndSet(false, true)) {
            onError("A recovery scan is already running")
            return
        }
        viewModelScope.launch {
            try {
                val normalized = Bip39.validate(mnemonic).getOrThrow()
                val existing = withContext(Dispatchers.IO) { vault.load() }
                val sameRoot = existing.matchesHdRoot(normalized, bip39Passphrase)
                if (existing.hdMnemonic != null && !sameRoot && !replaceExisting) {
                    onError(WalletVault.REPLACE_ROOT_WARNING)
                    return@launch
                }
                val epochAtStart = vaultEpoch.get()
                val endpoint = explorer.getBaseUrl()
                val recoveryExplorer = ExplorerClient(endpoint)
                val minIndices = maxOf(minScanIndices, if (sameRoot) existing.nextHdIndex else 1)
                val discovered = withContext(Dispatchers.Default) {
                    val master = ExtendedKey.fromSeed(Bip39.mnemonicToSeed(normalized, bip39Passphrase))
                    RecoveryScan.discover(minIndices) { type, idx ->
                        val child = master.derivePath("${type.pathPrefix}/$idx")
                        val pub = CryptoUtils.publicKeyCompressed(child.key32)
                        val addr = CoinAddress.addressFromPubKey(pub, type)
                        val bal = recoveryExplorer.fetchAddressBalance(addr)
                        bal.confirmedUnits > 0 || bal.pendingInUnits > 0 || bal.pendingOutUnits > 0 ||
                            recoveryExplorer.fetchAddressTxs(addr).isNotEmpty()
                    }
                }
                val restored = withContext(Dispatchers.IO) {
                    require(epochAtStart == vaultEpoch.get() && endpoint == explorer.getBaseUrl()) {
                        "Wallet or explorer changed during recovery. No wallets were changed; try again."
                    }
                    vault.restoreFromMnemonic(
                        mnemonic = normalized,
                        discovered = discovered.active,
                        bip39Passphrase = bip39Passphrase,
                        replaceExisting = replaceExisting,
                        expectedCurrent = existing,
                    )
                }
                syncVaultState()
                onSuccess()
                toast("Scanned ${discovered.scannedIndices} indices per type; found ${discovered.active.size} active address(es), ${restored.wallets.size} stored. Addresses beyond the scan may remain undiscovered.")
                refreshAll()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onError("Recovery incomplete: ${e.message ?: "Unable to verify addresses"}")
            } finally {
                restoringGuard.set(false)
            }
        }
    }

    fun importPrivateKey(
        hexKey: String,
        label: String,
        typePreference: String, // "AUTO", "SEGWIT", "LEGACY"
        onError: (String) -> Unit,
        onSuccess: () -> Unit,
    ) {
        viewModelScope.launch {
            try {
                val privBytes = hexKey.hexToBytes()
                require(CryptoUtils.isValidPrivateKey(privBytes)) { "Invalid 64-char secp256k1 private key" }
                val pub = CryptoUtils.publicKeyCompressed(privBytes)

                val chosenType = when (typePreference.uppercase()) {
                    "LEGACY" -> CoinAddress.AddressType.LEGACY
                    "SEGWIT" -> CoinAddress.AddressType.SEGWIT
                    else -> {
                        val legacyAddr = CoinAddress.addressFromPubKey(pub, CoinAddress.AddressType.LEGACY)
                        val segwitAddr = CoinAddress.addressFromPubKey(pub, CoinAddress.AddressType.SEGWIT)
                        suspend fun used(addr: String): Boolean {
                            val bal = explorer.fetchAddressBalance(addr)
                            return bal.confirmedUnits > 0 || bal.pendingInUnits > 0 || bal.pendingOutUnits > 0 ||
                                explorer.fetchAddressTxs(addr).isNotEmpty()
                        }
                        val legacyUsed = used(legacyAddr)
                        val segwitUsed = used(segwitAddr)
                        require(!(legacyUsed && segwitUsed)) {
                            "This key has activity in both address types. Select and import each type separately."
                        }
                        if (legacyUsed) CoinAddress.AddressType.LEGACY else CoinAddress.AddressType.SEGWIT
                    }
                }
                val imported = withContext(Dispatchers.IO) {
                    vault.importPrivateKey(hexKey, label, chosenType)
                }
                syncVaultState()
                onSuccess()
                toast("Imported ${chosenType.label} wallet: ${imported.address.take(16)}...")
                refreshAll()
            } catch (e: Exception) {
                onError(e.message ?: "Invalid private key")
            }
        }
    }

    fun encryptVault(passphrase: String, confirm: String, onError: (String) -> Unit, onSuccess: () -> Unit) {
        if (passphrase.length < 8) {
            onError("Passphrase must be at least 8 characters.")
            return
        }
        if (passphrase != confirm) {
            onError("Passphrases do not match — please re-enter both fields.")
            return
        }
        if (!passwordOperation.compareAndSet(false, true)) { onError("A vault operation is already running"); return }
        val ticket = secretGate.issue(_ui.value.vaultUnlocked && !lockInProgress.get())
            ?: run { passwordOperation.set(false); onError("Unlock the vault first"); return }
        _ui.value = _ui.value.copy(secretModal = null)
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { vault.encryptWithPassphrase(passphrase) }
                if (secretGate.permits(ticket, !lockInProgress.get())) syncVaultState(ticket)
                // syncVaultState contains an asynchronous read. Recheck after it as well:
                // backgrounding/resuming during this interval must not leave the cache unlocked.
                if (!secretGate.permits(ticket, !lockInProgress.get())) lockInterruptedPasswordOperation()
                onSuccess()
                toast(if (_ui.value.vaultUnlocked) "Vault encrypted with AES-256-GCM + PBKDF2!" else "Vault encrypted and locked")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!secretGate.permits(ticket, !lockInProgress.get())) lockInterruptedPasswordOperation()
                onError(e.message ?: "Encryption failed")
            } finally { passwordOperation.set(false) }
        }
    }

    fun unlockVault(passphrase: String, onError: (String) -> Unit, onSuccess: () -> Unit) {
        if (lockInProgress.get()) { onError("The vault is still locking; try again shortly"); return }
        if (!passwordOperation.compareAndSet(false, true)) { onError("A vault operation is already running"); return }
        val ticket = secretGate.issue(true) ?: run { passwordOperation.set(false); onError("Return to the app to unlock"); return }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { vault.unlock(passphrase) }
                if (secretGate.permits(ticket, !lockInProgress.get())) syncVaultState(ticket)
                if (_ui.value.vaultUnlocked && secretGate.permits(ticket, !lockInProgress.get())) {
                    onSuccess()
                    toast("Vault unlocked!")
                    refreshAll()
                } else {
                    lockInterruptedPasswordOperation()
                    onError("Unlock interrupted; open the app and unlock again")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!secretGate.permits(ticket, !lockInProgress.get())) lockInterruptedPasswordOperation()
                onError(e.message ?: "Unlock failed")
            } finally { passwordOperation.set(false) }
        }
    }

    private fun concealWalletView() {
        secretGate.invalidate()
        vaultEpoch.incrementAndGet()
        refreshJob?.cancel()
        refreshJob = null
        clearSendFeedback()
        _ui.value = _ui.value.concealLockedWallet()
    }

    private suspend fun lockInterruptedPasswordOperation() {
        concealWalletView()
        withContext(Dispatchers.IO) { if (vault.isEncrypted() && vault.isUnlocked()) vault.lock() }
        syncVaultState()
    }

    fun lockVault() {
        if (!lockInProgress.compareAndSet(false, true)) return
        concealWalletView()
        viewModelScope.launch {
            val result = try {
                withContext(Dispatchers.IO) { vault.lock() }
                null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                e
            } finally { lockInProgress.set(false) }
            syncVaultState()
            if (result == null) toast("Vault locked — passphrase cleared from memory")
            else toast(result.message ?: "Unable to lock vault")
        }
    }

    // --- Send COIN Actions ---

    fun clearSendFeedback() {
        previewRevision++
        previewJob?.cancel()
        previewJob = null
        _ui.value = _ui.value.copy(sendError = null, sendBroadcastTxid = null, sendBroadcastStatus = null,
            sendPreview = null, preparedPayment = null, isPreparingSend = false)
    }

    private suspend fun verifyFundingParents(client: ExplorerClient, address: String, selected: List<SpendableUtxo>) {
        val script = CoinAddress.scriptPubKeyForAddress(address)
        for ((txid, inputs) in selected.groupBy { it.txidHex.lowercase() }) {
            try {
                val raw = client.fetchRawTransaction(txid)
                withContext(Dispatchers.Default) { ParentTxVerifier.verify(raw, txid, script, inputs) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error("Cannot verify funding transaction ${txid.take(12)}…: ${e.message ?: "parent unavailable"}. No payment was submitted.")
            }
        }
    }

    fun previewTransaction(
        fromAddress: String,
        toAddress: String,
        amountText: String,
        feeRate: Long,
        sweep: Boolean,
        rbf: Boolean,
        memo: String,
    ) {
        if (isSendingGuard.get()) return
        clearSendFeedback()
        val revision = previewRevision
        val epoch = vaultEpoch.get()
        val endpoint = explorer.getBaseUrl()
        val draft = SendDraft(fromAddress, toAddress.trim(), amountText.trim(), feeRate, sweep, rbf, memo.trim())
        previewJob = viewModelScope.launch {
            _ui.value = _ui.value.copy(isPreparingSend = true)
            try {
                val entry = _ui.value.wallets.find { it.wallet.address == fromAddress }
                    ?: error("Select a sender wallet")
                val client = ExplorerClient(endpoint)
                val freshBal = client.fetchAddressBalance(fromAddress)
                val amtUnits = if (sweep) 0L else parseCoins(draft.amountText)
                val built = withContext(Dispatchers.Default) {
                    TxBuilder.buildAndSign(
                        senderPrivKey32 = entry.wallet.privateKeyHex.hexToBytes(),
                        senderAddress = entry.wallet.address,
                        senderType = entry.wallet.typeEnum(),
                        utxos = freshBal.fundingUtxos(),
                        recipientAddress = draft.toAddress,
                        amountUnits = amtUnits,
                        feeRateSatPerVb = feeRate,
                        sweep = sweep,
                        rbf = rbf,
                        memoUtf8 = draft.memo.ifBlank { null },
                    )
                }
                // No signed payment is approved or exposed until selected parent amounts and scripts
                // are bound to their native transaction IDs, including legacy P2PKH funding.
                verifyFundingParents(client, entry.wallet.address, built.selectedInputs)
                if (revision != previewRevision || epoch != vaultEpoch.get() || endpoint != explorer.getBaseUrl()) return@launch
                _ui.value = _ui.value.copy(sendPreview = built, sendError = null, isPreparingSend = false,
                    preparedPayment = PreparedPayment(draft, built, endpoint, epoch))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (revision == previewRevision) {
                    _ui.value = _ui.value.copy(sendPreview = null, preparedPayment = null,
                        isPreparingSend = false, sendError = e.message ?: "Preview failed")
                }
            }
        }
    }

    fun signAndBroadcast(approved: PreparedPayment) {
        if (!isSendingGuard.compareAndSet(false, true)) return
        viewModelScope.launch {
            _ui.value = _ui.value.copy(isSending = true, sendError = null, sendBroadcastTxid = null,
                sendBroadcastStatus = null)
            var submissionStarted = false
            try {
                fun stillApproved(): Boolean = _ui.value.preparedPayment == approved &&
                    _ui.value.vaultUnlocked && approved.vaultEpoch == vaultEpoch.get() &&
                    approved.explorerUrl == explorer.getBaseUrl() &&
                    _ui.value.wallets.any { it.wallet.address == approved.draft.fromAddress }
                require(stillApproved()) { "Payment preview changed; preview and review again" }
                val client = ExplorerClient(approved.explorerUrl)
                val built = approved.transaction
                val fresh = client.fetchAddressBalance(approved.draft.fromAddress).fundingUtxos()
                require(built.inputsStillAvailable(fresh)) {
                    "Payment inputs are no longer available. Preview and review again."
                }
                // Recheck the parent data as well as availability immediately before submission.
                verifyFundingParents(client, approved.draft.fromAddress, built.selectedInputs)
                require(stillApproved()) { "Wallet or payment changed; preview and review again" }
                // Send only the exact signed bytes shown in the confirmation. Do not select
                // more inputs, recompute a sweep amount, or silently change its fee.
                submissionStarted = true
                val resp = client.broadcastRawTx(built.rawHex)
                require(resp.txid.equals(built.txidHex, ignoreCase = true) && resp.status == "queued") {
                    "Explorer did not confirm the expected transaction"
                }
                val status = when (resp.relayQueued) {
                    true -> "Accepted by explorer; relay queued. Awaiting confirmation."
                    false -> "Accepted by explorer locally; peer relay not queued. Awaiting confirmation."
                    null -> "Accepted by explorer; peer relay not verified. Awaiting confirmation."
                }
                _ui.value = _ui.value.copy(
                    isSending = false,
                    sendPreview = built,
                    preparedPayment = null,
                    sendBroadcastTxid = resp.txid,
                    sendBroadcastStatus = status,
                    sendError = null,
                    snackbarMessage = status,
                )
                refreshAll()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val error = if (submissionStarted) {
                    "Submission not verified. Check transaction ${approved.transaction.txidHex} before retrying. ${e.message.orEmpty()}"
                } else e.message ?: "Broadcast failed"
                _ui.value = _ui.value.copy(isSending = false, preparedPayment = null, sendPreview = null, sendError = error)
                if (submissionStarted) refreshAll()
            } finally {
                isSendingGuard.set(false)
            }
        }
    }

    // --- Explorer Search ---

    fun searchExplorer(query: String) {
        val q = query.trim()
        if (q.isEmpty()) {
            _ui.value = _ui.value.copy(searchResult = null, searchError = null)
            return
        }
        viewModelScope.launch {
            _ui.value = _ui.value.copy(isSearching = true, searchError = null)
            runCatching { explorer.search(q) }
                .onSuccess { obj -> _ui.value = _ui.value.copy(isSearching = false, searchResult = obj) }
                .onFailure { err ->
                    _ui.value = _ui.value.copy(
                        isSearching = false,
                        searchResult = null,
                        searchError = err.message ?: "No match found",
                    )
                }
        }
    }

    fun clearSearch() {
        _ui.value = _ui.value.copy(searchResult = null, searchError = null)
    }

    private suspend fun syncVaultState(authorizationTicket: Long? = null) {
        val epoch = vaultEpoch.incrementAndGet()
        refreshJob?.cancel()
        refreshJob = null
        clearSendFeedback()
        val background = !secretGate.foreground
        val (encrypted, unlockedOnDisk, loaded) = withContext(Dispatchers.IO) {
            val enc = vault.isEncrypted()
            if (enc && background && vault.isUnlocked()) vault.lock()
            val unl = !lockInProgress.get() && vault.isUnlocked()
            val d = if (unl) runCatching { vault.load() }.getOrNull() else null
            Triple(enc, unl, d)
        }
        if (epoch != vaultEpoch.get()) return
        val authorized = authorizationTicket == null || secretGate.permits(authorizationTicket, true)
        val unlocked = unlockedOnDisk && loaded != null && !lockInProgress.get() && authorized && (!encrypted || secretGate.foreground)
        val data = loaded.takeIf { unlocked }
        if (!unlocked) secretGate.invalidate()
        val curWallets = _ui.value.wallets.associateBy { it.wallet.address }
        val walletList = data?.wallets?.map { w ->
            curWallets[w.address]?.copy(wallet = w) ?: WalletWithBalance(w)
        }.orEmpty()
        val sameAddresses = curWallets.keys == walletList.map { it.wallet.address }.toSet()
        var nextPayout = _ui.value.selectedPayoutAddress
        if (unlocked && nextPayout.isNotBlank() && walletList.none { it.wallet.address == nextPayout }) {
            nextPayout = walletList.firstOrNull()?.wallet?.address.orEmpty()
            prefs.edit().putString("payout_address", nextPayout).apply()
        }
        _ui.value = _ui.value.copy(
            vaultEncrypted = encrypted,
            vaultUnlocked = unlocked,
            isRefreshing = false,
            hdEnabled = data?.hdMnemonic != null,
            hasBip39Passphrase = !data?.hdPassphrase.isNullOrEmpty(),
            wallets = walletList,
            portfolio = if (unlocked) aggregatePortfolio(walletList) else PortfolioSummary(),
            portfolioVerified = unlocked && data != null && sameAddresses && _ui.value.portfolioVerified,
            activity = if (unlocked && sameAddresses) _ui.value.activity else emptyList(),
            selectedPayoutAddress = nextPayout,
            secretModal = _ui.value.secretModal.takeIf { unlocked && secretGate.foreground },
        )
    }

    private fun aggregatePortfolio(items: List<WalletWithBalance>): PortfolioSummary {
        var conf = 0L
        var avail = 0L
        var imm = 0L
        var pin = 0L
        var pout = 0L
        var proj = 0L
        var matureUtxos = 0
        var nextBlocks: Long? = null
        var nextAmt = "0.00000000 COIN"
        for (item in items) {
            val b = item.balance
            conf += b.confirmedUnits
            avail += b.availableUnits
            imm += b.immatureUnits
            pin += b.pendingInUnits
            pout += b.pendingOutUnits
            proj += b.projectedUnits
            matureUtxos += b.utxos.count { it.mature && (it.spendable ?: (b.pendingOutUnits == 0L)) }
            val nb = b.nextMaturityBlocks
            if (nb != null && (nextBlocks == null || nb < nextBlocks)) {
                nextBlocks = nb
                nextAmt = b.nextMaturityAmountFormatted
            }
        }
        return PortfolioSummary(conf, avail, imm, pin, pout, proj, matureUtxos, nextBlocks, nextAmt)
    }

    private fun toast(msg: String) {
        _ui.value = _ui.value.copy(snackbarMessage = msg)
    }

    override fun onCleared() {
        super.onCleared()
        pollingJob?.cancel()
        refreshJob?.cancel()
        previewJob?.cancel()
        minerTelemetryJob?.cancel()
        if (::minerEngine.isInitialized) {
            minerEngine.stop()
        }
    }
}
