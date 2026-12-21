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
import com.thecoin.wallet.crypto.TxBuilder
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.crypto.hexToBytes
import com.thecoin.wallet.crypto.parseCoins
import com.thecoin.wallet.data.LocalWallet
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
import kotlin.math.abs

data class WalletWithBalance(
    val wallet: LocalWallet,
    val balance: AddressBalanceDto = AddressBalanceDto(address = wallet.address),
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

data class AppUiState(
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
    val wallets: List<WalletWithBalance> = emptyList(),
    val portfolio: PortfolioSummary = PortfolioSummary(),
    val activity: List<ActivityDto> = emptyList(),
    val miner: MinerTelemetry = MinerTelemetry(),
    val selectedPayoutAddress: String = "",
    val sendPreview: BuiltTransaction? = null,
    val sendBroadcastTxid: String? = null,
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
        _ui.value = _ui.value.copy(
            explorerUrl = CoinParams.DEFAULT_EXPLORER_URL,
            p2pHost = CoinParams.DEFAULT_SEED_HOST,
            p2pPort = CoinParams.DEFAULT_SEED_PORT,
        )
        toast("Reset endpoints to Mainnet v2 defaults")
        refreshAll()
    }

    fun clearSnackbar() {
        _ui.value = _ui.value.copy(snackbarMessage = null)
    }

    fun dismissSecretModal() {
        _ui.value = _ui.value.copy(secretModal = null)
    }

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
        refreshJob?.cancel()
        val epochAtStart = vaultEpoch.get()
        refreshJob = viewModelScope.launch {
            if (!silent) _ui.value = _ui.value.copy(isRefreshing = true)
            try {
                val status = explorer.fetchStatus()
                val curWallets = withContext(Dispatchers.IO) {
                    if (vault.isUnlocked()) vault.load().wallets else emptyList()
                }
                if (vaultEpoch.get() != epochAtStart) return@launch

                val enriched = curWallets.map { w ->
                    val bal = runCatching { explorer.fetchAddressBalance(w.address) }
                        .getOrDefault(AddressBalanceDto(address = w.address))
                    WalletWithBalance(w, bal)
                }

                // Merge & aggregate activity across all local wallets
                val txById = LinkedHashMap<String, ActivityDto>()
                for (w in curWallets) {
                    val txs = runCatching { explorer.fetchAddressTxs(w.address) }.getOrDefault(emptyList())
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
                    activity = mergedActivity.take(100),
                    selectedPayoutAddress = defaultPayout,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (vaultEpoch.get() != epochAtStart) return@launch
                _ui.value = _ui.value.copy(
                    isRefreshing = false,
                    networkOnline = false,
                    networkError = e.message ?: "Unable to reach Mainnet node",
                )
            }
        }
    }

    // --- Wallet & Vault Actions ---

    fun quickCreateWallet(bip39Passphrase: String = "") {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.createQuickHdWallet("Main Miner", bip39Passphrase) }
            }.onSuccess { (phrase, wallet) ->
                setPayoutAddress(wallet.address)
                syncVaultState()
                val passNote = if (bip39Passphrase.isNotEmpty()) "\nBIP-39 Passphrase: Set (required for recovery)" else ""
                _ui.value = _ui.value.copy(
                    secretModal = SecretModalState(
                        title = "Your 12-Word BIP39 Recovery Phrase",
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
        viewModelScope.launch {
            val valid = withContext(Dispatchers.IO) {
                vault.verifyPassphrase(passphrase)
            }
            if (valid) {
                onSuccess()
            } else {
                onError("Wrong passphrase — please check and try again")
            }
        }
    }

    fun backupMnemonic() {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.load() }
            }.onSuccess { data ->
                val phrase = data.hdMnemonic
                if (phrase.isNullOrBlank()) {
                    toast("No HD seed initialized yet — create a wallet first")
                } else {
                    val passWarning = if (data.hdPassphrase.isNotEmpty()) {
                        "\n\nWARNING: A BIP-39 passphrase is set for this wallet. You must also remember that passphrase to recover your COIN."
                    } else {
                        ""
                    }
                    _ui.value = _ui.value.copy(
                        secretModal = SecretModalState(
                            title = "BIP39 HD Recovery Phrase",
                            secretValue = phrase,
                            meta = "Write these words down offline in exact order. Anyone with them controls your COIN.$passWarning",
                        ),
                    )
                }
            }.onFailure { toast(it.message ?: "Unlock vault first") }
        }
    }

    fun showPrivateKey(wallet: LocalWallet) {
        _ui.value = _ui.value.copy(
            secretModal = SecretModalState(
                title = "Private Key — ${wallet.label}",
                secretValue = wallet.privateKeyHex,
                meta = "Address: ${wallet.address}\nType: ${wallet.addressType}${wallet.derivationPath?.let { " · $it" } ?: ""}",
            ),
        )
    }

    fun restoreFromSeed(
        mnemonic: String,
        onError: (String) -> Unit,
        onSuccess: () -> Unit,
        bip39Passphrase: String = "",
        replaceExisting: Boolean = false,
    ) {
        viewModelScope.launch {
            try {
                val normalized = Bip39.validate(mnemonic).getOrThrow()
                val existingSeed = withContext(Dispatchers.IO) {
                    if (vault.isUnlocked()) vault.load().hdMnemonic else null
                }
                if (existingSeed != null && existingSeed != normalized && !replaceExisting) {
                    onError("An HD seed already exists in this vault. Confirm replace to overwrite it.")
                    return@launch
                }

                val master = withContext(Dispatchers.IO) {
                    ExtendedKey.fromSeed(Bip39.mnemonicToSeed(normalized, bip39Passphrase))
                }
                // Scan BIP84 (SegWit) and BIP44 (Legacy) with gap limit 20 against Mainnet Explorer.
                val discovered = ArrayList<Pair<CoinAddress.AddressType, Int>>()
                for (type in listOf(CoinAddress.AddressType.SEGWIT, CoinAddress.AddressType.LEGACY)) {
                    var gap = 0
                    var idx = 0
                    while (gap < 20 && idx < 60) {
                        val child = master.derivePath("${type.pathPrefix}/$idx")
                        val pub = CryptoUtils.publicKeyCompressed(child.key32)
                        val addr = CoinAddress.addressFromPubKey(pub, type)
                        val hasActivity = runCatching {
                            val bal = explorer.fetchAddressBalance(addr)
                            bal.confirmedUnits > 0 || bal.pendingInUnits > 0 || explorer.fetchAddressTxs(addr).isNotEmpty()
                        }.getOrDefault(false)
                        if (hasActivity) {
                            discovered.add(type to idx)
                            gap = 0
                        } else {
                            gap++
                        }
                        idx++
                    }
                }
                val restored = withContext(Dispatchers.IO) {
                    vault.restoreFromMnemonic(
                        mnemonic = normalized,
                        discovered = discovered,
                        bip39Passphrase = bip39Passphrase,
                        replaceExisting = replaceExisting,
                    )
                }
                syncVaultState()
                onSuccess()
                toast("Logged in! Recovered ${discovered.size} active address(es) (${restored.wallets.size} total).")
                refreshAll()
            } catch (e: Exception) {
                onError(e.message ?: "Failed to restore recovery phrase")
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
                        val legacyUsed = runCatching {
                            val bal = explorer.fetchAddressBalance(legacyAddr)
                            bal.confirmedUnits > 0 ||
                                bal.pendingInUnits > 0 ||
                                runCatching { explorer.fetchAddressTxs(legacyAddr).isNotEmpty() }.getOrDefault(false)
                        }.getOrDefault(false)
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
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.encryptWithPassphrase(passphrase) }
            }.onSuccess {
                syncVaultState()
                onSuccess()
                toast("Vault encrypted with AES-256-GCM + PBKDF2!")
            }.onFailure { onError(it.message ?: "Encryption failed") }
        }
    }

    fun unlockVault(passphrase: String, onError: (String) -> Unit, onSuccess: () -> Unit) {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.unlock(passphrase) }
            }.onSuccess {
                syncVaultState()
                onSuccess()
                toast("Vault unlocked!")
                refreshAll()
            }.onFailure { onError(it.message ?: "Wrong passphrase") }
        }
    }

    fun lockVault() {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.lock() }
            }.onSuccess {
                vaultEpoch.incrementAndGet()
                refreshJob?.cancel()
                refreshJob = null
                syncVaultState()
                toast("Vault locked — passphrase cleared from memory")
            }.onFailure { toast(it.message ?: "Encrypt vault first") }
        }
    }

    // --- Send COIN Actions ---

    fun clearSendFeedback() {
        _ui.value = _ui.value.copy(sendError = null, sendBroadcastTxid = null, sendPreview = null)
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
        viewModelScope.launch {
            _ui.value = _ui.value.copy(sendError = null, sendBroadcastTxid = null)
            try {
                val entry = _ui.value.wallets.find { it.wallet.address == fromAddress }
                    ?: error("Select a sender wallet")
                val freshBal = runCatching { explorer.fetchAddressBalance(fromAddress) }.getOrDefault(entry.balance)
                val amtUnits = if (sweep) 0L else parseCoins(amountText)
                val built = withContext(Dispatchers.Default) {
                    TxBuilder.buildAndSign(
                        senderPrivKey32 = entry.wallet.privateKeyHex.hexToBytes(),
                        senderAddress = entry.wallet.address,
                        senderType = entry.wallet.typeEnum(),
                        utxos = freshBal.utxos.map { it.toSpendable() },
                        recipientAddress = toAddress.trim(),
                        amountUnits = amtUnits,
                        feeRateSatPerVb = feeRate,
                        sweep = sweep,
                        rbf = rbf,
                        memoUtf8 = memo.ifBlank { null },
                    )
                }
                _ui.value = _ui.value.copy(sendPreview = built, sendError = null)
            } catch (e: Exception) {
                _ui.value = _ui.value.copy(sendPreview = null, sendError = e.message ?: "Preview failed")
            }
        }
    }

    fun signAndBroadcast(
        fromAddress: String,
        toAddress: String,
        amountText: String,
        feeRate: Long,
        sweep: Boolean,
        rbf: Boolean,
        memo: String,
    ) {
        if (!isSendingGuard.compareAndSet(false, true)) return
        viewModelScope.launch {
            _ui.value = _ui.value.copy(isSending = true, sendError = null, sendBroadcastTxid = null)
            try {
                val entry = _ui.value.wallets.find { it.wallet.address == fromAddress }
                    ?: error("Select a sender wallet")
                val freshBal = explorer.fetchAddressBalance(fromAddress)
                val amtUnits = if (sweep) 0L else parseCoins(amountText)
                val built = withContext(Dispatchers.Default) {
                    TxBuilder.buildAndSign(
                        senderPrivKey32 = entry.wallet.privateKeyHex.hexToBytes(),
                        senderAddress = entry.wallet.address,
                        senderType = entry.wallet.typeEnum(),
                        utxos = freshBal.utxos.map { it.toSpendable() },
                        recipientAddress = toAddress.trim(),
                        amountUnits = amtUnits,
                        feeRateSatPerVb = feeRate,
                        sweep = sweep,
                        rbf = rbf,
                        memoUtf8 = memo.ifBlank { null },
                    )
                }
                val resp = explorer.broadcastRawTx(built.rawHex)
                if (!resp.txid.equals(built.txidHex, ignoreCase = true)) {
                    val mismatchMsg =
                        "Broadcast TXID mismatch! Expected ${built.txidHex.take(16)}..., node returned ${resp.txid.take(16)}..."
                    _ui.value = _ui.value.copy(
                        isSending = false,
                        sendPreview = built,
                        sendBroadcastTxid = null,
                        sendError = mismatchMsg,
                        snackbarMessage = mismatchMsg,
                    )
                    refreshAll()
                    return@launch
                }
                _ui.value = _ui.value.copy(
                    isSending = false,
                    sendPreview = built,
                    sendBroadcastTxid = resp.txid,
                    sendError = null,
                    snackbarMessage = "Sent ${formatCoins(built.sentUnits)}! Verified TXID queued in Mainnet mempool.",
                )
                refreshAll()
            } catch (e: Exception) {
                _ui.value = _ui.value.copy(isSending = false, sendError = e.message ?: "Broadcast failed")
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

    private suspend fun syncVaultState() {
        val (encrypted, unlocked, data) = withContext(Dispatchers.IO) {
            val enc = vault.isEncrypted()
            val unl = vault.isUnlocked()
            val d = if (unl) runCatching { vault.load() }.getOrNull() else null
            Triple(enc, unl, d)
        }
        val curBalances = _ui.value.wallets.associate { it.wallet.address to it.balance }
        val walletList = data?.wallets?.map { w ->
            WalletWithBalance(w, curBalances[w.address] ?: AddressBalanceDto(address = w.address))
        }.orEmpty()
        var nextPayout = _ui.value.selectedPayoutAddress
        if (unlocked && nextPayout.isNotBlank() && walletList.none { it.wallet.address == nextPayout }) {
            nextPayout = walletList.firstOrNull()?.wallet?.address.orEmpty()
            prefs.edit().putString("payout_address", nextPayout).apply()
        }
        _ui.value = _ui.value.copy(
            vaultEncrypted = encrypted,
            vaultUnlocked = unlocked,
            hdEnabled = data?.hdMnemonic != null,
            wallets = walletList,
            portfolio = if (unlocked) aggregatePortfolio(walletList) else PortfolioSummary(),
            activity = if (unlocked) _ui.value.activity else emptyList(),
            selectedPayoutAddress = nextPayout,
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
            matureUtxos += b.utxos.count { it.mature }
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
        minerTelemetryJob?.cancel()
        if (::minerEngine.isInitialized) {
            minerEngine.stop()
        }
    }
}
