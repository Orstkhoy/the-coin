package com.thecoin.wallet.ui

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.thecoin.wallet.crypto.Bip39
import com.thecoin.wallet.crypto.BuiltTransaction
import com.thecoin.wallet.crypto.CoinAddress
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
    private val prefs = app.getSharedPreferences("the_coin_prefs", Context.MODE_PRIVATE)
    private val vault = WalletVault(File(app.filesDir, "wallet_vault.json"))
    private val explorer = ExplorerClient()
    private val p2p = P2pClient()

    private val minerEngine = CoinMinerEngine(
        explorer = explorer,
        p2p = p2p,
        scope = viewModelScope,
        onBlockAccepted = { refreshAll() },
    )

    private val _ui = MutableStateFlow(
        AppUiState(
            darkTheme = prefs.getBoolean("dark_theme", true),
            selectedPayoutAddress = prefs.getString("payout_address", "").orEmpty(),
        ),
    )
    val ui: StateFlow<AppUiState> = _ui.asStateFlow()

    private var pollingJob: Job? = null
    private var wasBackgrounded = false

    init {
        viewModelScope.launch {
            minerEngine.state.collect { telemetry ->
                _ui.value = _ui.value.copy(miner = telemetry)
            }
        }
        syncVaultState()
        refreshAll()
        setForeground(true)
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
        viewModelScope.launch {
            if (!silent) _ui.value = _ui.value.copy(isRefreshing = true)
            try {
                val status = explorer.fetchStatus()
                val curWallets = if (vault.isUnlocked()) vault.load().wallets else emptyList()
                val enriched = curWallets.map { w ->
                    val bal = runCatching { explorer.fetchAddressBalance(w.address) }
                        .getOrDefault(AddressBalanceDto(address = w.address))
                    WalletWithBalance(w, bal)
                }

                // Merge & deduplicate activity across all local wallets
                val seenTx = HashSet<String>()
                val mergedActivity = ArrayList<ActivityDto>()
                for (w in curWallets) {
                    val txs = runCatching { explorer.fetchAddressTxs(w.address) }.getOrDefault(emptyList())
                    for (t in txs) {
                        if (seenTx.add(t.txid)) mergedActivity.add(t)
                    }
                }
                mergedActivity.sortWith(
                    compareBy<ActivityDto> { it.confirmed }
                        .thenByDescending { it.blockHeight ?: Long.MAX_VALUE }
                        .thenByDescending { it.timestamp ?: Long.MAX_VALUE },
                )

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
            } catch (e: Exception) {
                _ui.value = _ui.value.copy(
                    isRefreshing = false,
                    networkOnline = false,
                    networkError = e.message ?: "Unable to reach Mainnet node",
                )
            }
        }
    }

    // --- Wallet & Vault Actions ---

    fun quickCreateWallet() {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.createQuickHdWallet("Main Miner") }
            }.onSuccess { (phrase, wallet) ->
                setPayoutAddress(wallet.address)
                syncVaultState()
                _ui.value = _ui.value.copy(
                    secretModal = SecretModalState(
                        title = "Your 12-Word BIP39 Recovery Phrase",
                        secretValue = phrase,
                        meta = "Primary Mining Address:\n${wallet.address}\nPath: ${wallet.derivationPath ?: "m/84'/0'/0'/0/0"}",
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

    fun backupMnemonic() {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { vault.load().hdMnemonic }
            }.onSuccess { phrase ->
                if (phrase.isNullOrBlank()) {
                    toast("No HD seed initialized yet — create a wallet first")
                } else {
                    _ui.value = _ui.value.copy(
                        secretModal = SecretModalState(
                            title = "BIP39 HD Recovery Phrase",
                            secretValue = phrase,
                            meta = "Write these words down offline in exact order. Anyone with them controls your COIN.",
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

    fun restoreFromSeed(mnemonic: String, onError: (String) -> Unit, onSuccess: () -> Unit) {
        viewModelScope.launch {
            try {
                val normalized = Bip39.validate(mnemonic).getOrThrow()
                val master = withContext(Dispatchers.IO) {
                    ExtendedKey.fromSeed(Bip39.mnemonicToSeed(normalized))
                }
                // Scan BIP84 (SegWit) and BIP44 (Legacy) with gap limit 5 against Mainnet Explorer
                val discovered = ArrayList<Pair<CoinAddress.AddressType, Int>>()
                for (type in listOf(CoinAddress.AddressType.SEGWIT, CoinAddress.AddressType.LEGACY)) {
                    var gap = 0
                    var idx = 0
                    while (gap < 5 && idx < 40) {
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
                    vault.restoreFromMnemonic(normalized, discovered)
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
                        val legacyFunded = runCatching {
                            explorer.fetchAddressBalance(legacyAddr).confirmedUnits > 0
                        }.getOrDefault(false)
                        if (legacyFunded) CoinAddress.AddressType.LEGACY else CoinAddress.AddressType.SEGWIT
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
        runCatching { vault.lock() }
            .onSuccess {
                syncVaultState()
                toast("Vault locked — passphrase cleared from memory")
            }.onFailure { toast(it.message ?: "Encrypt vault first") }
    }

    // --- Send COIN Actions ---

    fun clearSendFeedback() {
        _ui.value = _ui.value.copy(sendError = null, sendBroadcastTxid = null)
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
                _ui.value = _ui.value.copy(
                    isSending = false,
                    sendPreview = built,
                    sendBroadcastTxid = resp.txid,
                    snackbarMessage = "Sent ${formatCoins(built.sentUnits)}! Queued in Mainnet mempool.",
                )
                refreshAll()
            } catch (e: Exception) {
                _ui.value = _ui.value.copy(isSending = false, sendError = e.message ?: "Broadcast failed")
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

    private fun syncVaultState() {
        val encrypted = vault.isEncrypted()
        val unlocked = vault.isUnlocked()
        val data = if (unlocked) runCatching { vault.load() }.getOrNull() else null
        val curBalances = _ui.value.wallets.associate { it.wallet.address to it.balance }
        val walletList = data?.wallets?.map { w ->
            WalletWithBalance(w, curBalances[w.address] ?: AddressBalanceDto(address = w.address))
        }.orEmpty()
        _ui.value = _ui.value.copy(
            vaultEncrypted = encrypted,
            vaultUnlocked = unlocked,
            hdEnabled = data?.hdMnemonic != null,
            wallets = walletList,
            portfolio = if (unlocked) aggregatePortfolio(walletList) else PortfolioSummary(),
            activity = if (unlocked) _ui.value.activity else emptyList(),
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
        minerEngine.stop()
    }
}
