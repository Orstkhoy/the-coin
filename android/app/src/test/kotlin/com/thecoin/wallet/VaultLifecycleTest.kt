package com.thecoin.wallet

import com.thecoin.wallet.crypto.Bip39
import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.data.LocalWallet
import com.thecoin.wallet.data.VaultData
import com.thecoin.wallet.data.WalletVault
import com.thecoin.wallet.network.ActivityDto
import com.thecoin.wallet.network.AddressBalanceDto
import com.thecoin.wallet.ui.AppUiState
import com.thecoin.wallet.ui.PortfolioSummary
import com.thecoin.wallet.ui.SecretModalState
import com.thecoin.wallet.ui.SecretRevealGate
import com.thecoin.wallet.ui.WalletWithBalance
import com.thecoin.wallet.ui.concealLockedWallet
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

class VaultLifecycleTest {
    @Test fun delayedRevealAuthorizationExpiresOnLockBackgroundDismissOrNewRequest() {
        val gate = SecretRevealGate()
        val first = requireNotNull(gate.issue(true))
        assertTrue(gate.permits(first, true))
        assertFalse(gate.permits(first, false))
        gate.invalidate() // Explicit lock or dismissal.
        assertFalse(gate.permits(first, true))
        val second = requireNotNull(gate.issue(true))
        gate.setForeground(false)
        assertNull(gate.issue(true))
        assertFalse(gate.permits(second, true))
        gate.setForeground(true)
        // Returning to the foreground cannot revive the old authorization.
        assertFalse(gate.permits(second, true))
        val third = requireNotNull(gate.issue(true))
        val fourth = requireNotNull(gate.issue(true))
        assertFalse(gate.permits(third, true))
        assertTrue(gate.permits(fourth, true))
        assertNull(gate.issue(false))
    }

    @Test fun lockConcealsSecretsAndWalletStateBeforeStorageLockCompletes() {
        val wallet = LocalWallet("fixture", "address", "SEGWIT", "TEST_ONLY_KEY", "TEST_ONLY_PUBLIC")
        val shown = AppUiState(
            vaultEncrypted = true, vaultUnlocked = true, hdEnabled = true, hasBip39Passphrase = true,
            isRefreshing = true,
            wallets = listOf(WalletWithBalance(wallet, AddressBalanceDto(address = wallet.address, confirmedUnits = 42), true)),
            portfolio = PortfolioSummary(confirmedUnits = 42), portfolioVerified = true,
            activity = listOf(ActivityDto(txid = "11".repeat(32), netUnits = 42)),
            secretModal = SecretModalState("Fixture", "TEST_ONLY_PHRASE", "Fixture"),
            sendBroadcastTxid = "22".repeat(32), sendBroadcastStatus = "fixture",
        )
        val locked = shown.concealLockedWallet()
        assertTrue(locked.vaultEncrypted)
        assertFalse(locked.vaultUnlocked)
        assertFalse(locked.isRefreshing)
        assertNull(locked.secretModal)
        assertFalse(locked.hdEnabled)
        assertFalse(locked.hasBip39Passphrase)
        assertTrue(locked.wallets.isEmpty())
        assertTrue(locked.activity.isEmpty())
        assertEquals(PortfolioSummary(), locked.portfolio)
        assertFalse(locked.portfolioVerified)
        assertNull(locked.sendBroadcastTxid)
    }

    @Test fun malformedExistingWalletCannotBeSilentlyReplaced() {
        val dir = createTempDirectory("coin-invalid-vault-fixture-").toFile()
        try {
            for (bad in listOf(
                """{"encrypted":false}""",
                """{"encrypted":false,"keystoreEncrypted":true,"ivHex":"00"}""",
                // Well-formed Keystore envelope, but the synthetic JVM has no Android Keystore.
                """{"encrypted":false,"keystoreEncrypted":true,"ivHex":"00","ciphertextHex":"00"}""",
                """{"encrypted":true,"keystoreEncrypted":true,"ivHex":"00","ciphertextHex":"00","saltHex":"00"}""",
                """{"encrypted":false,"ciphertextHex":"00","plain":{"wallets":[]}}""",
            )) {
                val file = File(dir, "malformed.json")
                file.writeText(bad)
                val vault = WalletVault(file, allowPlaintextForTest = true)
                assertTrue(runCatching { vault.load() }.isFailure)
                assertTrue(runCatching { vault.createQuickHdWallet() }.isFailure)
                assertTrue(runCatching { vault.save(VaultData()) }.isFailure)
                assertEquals(bad, file.readText())
            }
        } finally { dir.deleteRecursively() }
    }

    @Test fun validLegacyPlaintextAndEncryptedVaultRemainReadCompatible() {
        val dir = createTempDirectory("coin-valid-vault-fixture-").toFile()
        try {
            val file = File(dir, "vault.json")
            val phrase = Bip39.mnemonicFromEntropy(ByteArray(16))
            val vault = WalletVault(file, allowPlaintextForTest = true)
            val original = vault.restoreFromMnemonic(phrase, listOf(CoinAddress.AddressType.SEGWIT to 0))
            val reopened = WalletVault(file, allowPlaintextForTest = true)
            assertEquals(original, reopened.load())
            reopened.encryptWithPassphrase("test-vault-passphrase")
            reopened.lock()
            val encryptedBytes = file.readBytes()
            assertTrue(runCatching { reopened.save(VaultData()) }.isFailure)
            assertArrayEquals(encryptedBytes, file.readBytes())
            assertEquals(original, reopened.unlock("test-vault-passphrase"))
        } finally { dir.deleteRecursively() }
    }
}
