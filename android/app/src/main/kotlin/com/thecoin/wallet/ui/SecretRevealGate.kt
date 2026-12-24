package com.thecoin.wallet.ui

/** Main-thread authorization for a secret reveal. Old asynchronous tickets never revive. */
internal class SecretRevealGate {
    var foreground: Boolean = true
        private set
    private var revision = 0L

    fun setForeground(active: Boolean) {
        if (foreground != active) invalidate()
        foreground = active
    }

    fun invalidate() { revision++ }

    fun issue(allowed: Boolean): Long? {
        if (!foreground || !allowed) return null
        return ++revision
    }

    fun permits(ticket: Long, allowed: Boolean): Boolean = foreground && allowed && revision == ticket
}

/** Conceal the entire unlocked-wallet view synchronously, before storage locking finishes. */
internal fun AppUiState.concealLockedWallet(): AppUiState = copy(
    vaultUnlocked = false,
    isRefreshing = false,
    wallets = emptyList(),
    portfolio = PortfolioSummary(),
    portfolioVerified = false,
    activity = emptyList(),
    hdEnabled = false,
    hasBip39Passphrase = false,
    secretModal = null,
    sendPreview = null,
    preparedPayment = null,
    isPreparingSend = false,
    sendBroadcastTxid = null,
    sendBroadcastStatus = null,
    sendError = null,
)
