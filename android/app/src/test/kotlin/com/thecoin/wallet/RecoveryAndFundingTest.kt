package com.thecoin.wallet

import com.thecoin.wallet.crypto.*
import com.thecoin.wallet.data.RecoveryScan
import com.thecoin.wallet.data.LocalWallet
import com.thecoin.wallet.data.WalletVault
import com.thecoin.wallet.network.AddressBalanceDto
import com.thecoin.wallet.network.ActivityDto
import com.thecoin.wallet.ui.loadVerifiedWalletSnapshot
import com.thecoin.wallet.network.UtxoItemDto
import com.thecoin.wallet.miner.CoinMinerEngine
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

class RecoveryAndFundingTest {
    private val phrase = Bip39.mnemonicFromEntropy(ByteArray(16))
    private val segwit = CoinAddress.AddressType.SEGWIT
    private val legacy = CoinAddress.AddressType.LEGACY

    @Test fun sameWordsDifferentPassphraseRequiresReplacementAndPreservesKeys() {
        val dir = createTempDirectory("coin-root-qa-").toFile()
        try {
            val file = File(dir, "fixture.json")
            val vault = WalletVault(file, allowPlaintextForTest = true)
            val original = vault.restoreFromMnemonic(phrase, bip39Passphrase = "é")
            // NFKD equivalent passphrase must not be interpreted as a different seed.
            assertEquals(original.wallets, vault.restoreFromMnemonic(phrase, bip39Passphrase = "e\u0301").wallets)
            val before = file.readBytes()
            val first = vault.load().wallets.single()
            assertTrue(runCatching { vault.restoreFromMnemonic(phrase, bip39Passphrase = "different") }.isFailure)
            assertArrayEquals(before, file.readBytes())
            val replaced = vault.restoreFromMnemonic(phrase, bip39Passphrase = "different", replaceExisting = true)
            val independent = replaced.wallets.single { it.address == first.address }
            assertNull(independent.hdIndex)
            assertNull(independent.derivationPath)
            assertEquals(first.privateKeyHex, independent.privateKeyHex)
            val fresh = WalletVault(File(dir, "fresh.json"), true).restoreFromMnemonic(phrase, bip39Passphrase = "different")
            assertEquals(fresh.wallets.single().address, replaced.wallets.single { it.hdIndex != null }.address)
            // A legacy mixed-root vault is classified conservatively on load, without losing the key.
            vault.save(replaced.copy(wallets = replaced.wallets.map { if (it.address == first.address)
                it.copy(hdIndex = 0, derivationPath = "${segwit.pathPrefix}/0") else it }))
            val reopened = WalletVault(file, allowPlaintextForTest = true).load()
            assertEquals(first.privateKeyHex, reopened.wallets.single { it.address == first.address }.privateKeyHex)
            assertNull(reopened.wallets.single { it.address == first.address }.hdIndex)
        } finally { dir.deleteRecursively() }
    }

    @Test fun returnToFormerRootDoesNotDuplicateIndependentKeys() {
        val dir = createTempDirectory("coin-root-return-qa-").toFile()
        try {
            val vault = WalletVault(File(dir, "fixture.json"), true)
            val first = vault.restoreFromMnemonic(phrase).wallets.single()
            val second = vault.deriveNewWallet("Old second", segwit)
            vault.restoreFromMnemonic(phrase, bip39Passphrase = "other", replaceExisting = true)
            vault.restoreFromMnemonic(phrase, replaceExisting = true)
            val third = vault.deriveNewWallet("Fresh address", segwit)
            val stored = vault.load().wallets
            assertEquals(stored.map { it.address }.distinct().size, stored.size)
            assertEquals(2, third.hdIndex)
            assertEquals(first.privateKeyHex, stored.single { it.address == first.address }.privateKeyHex)
            assertEquals(second.privateKeyHex, stored.single { it.address == second.address }.privateKeyHex)
            assertEquals(1, stored.single { it.address == second.address }.hdIndex)
        } finally { dir.deleteRecursively() }
    }

    @Test fun discoveryChecksBothTypesPastSparseIndicesAndDoesNotSaveAfterFailure() = runTest {
        val dir = createTempDirectory("coin-discovery-qa-").toFile()
        try {
            val file = File(dir, "fixture.json")
            val vault = WalletVault(file, allowPlaintextForTest = true)
            val original = vault.restoreFromMnemonic(phrase)
            val before = file.readBytes()
            val incomplete = runCatching {
                val scan = RecoveryScan.discover(60) { type, index ->
                    if (index == 17 && type == legacy) error("Explorer lookup unavailable")
                    index == 2 && type == segwit
                }
                vault.restoreFromMnemonic(phrase, discovered = scan.active, expectedCurrent = original)
            }
            assertTrue(incomplete.isFailure)
            assertArrayEquals(before, file.readBytes())
            val scan = RecoveryScan.discover(80) { type, index ->
                (type == legacy && index == 75) || (type == segwit && index == 3)
            }
            assertEquals(listOf(segwit to 3, legacy to 75), scan.active)
            assertEquals(96, scan.scannedIndices)
            val changed = vault.deriveNewWallet("Added meanwhile", legacy)
            val afterward = file.readBytes()
            assertTrue(runCatching { vault.restoreFromMnemonic(phrase, discovered = scan.active, expectedCurrent = original) }.isFailure)
            assertArrayEquals(afterward, file.readBytes())
            assertTrue(vault.load().wallets.any { it.address == changed.address })
        } finally { dir.deleteRecursively() }
    }

    @Test fun availableFundingExcludesReservedAndUnknownOldExplorerInputs() {
        val free = UtxoItemDto("11".repeat(32), 0, 100000L, 10, mature = true, spendable = true)
        val reserved = UtxoItemDto("22".repeat(32), 1, 200000L, 11, mature = true, spendable = false)
        val immature = UtxoItemDto("33".repeat(32), 0, 300000L, 12, mature = false, spendable = false)
        val balance = AddressBalanceDto(address = "fixture", confirmedUnits = 600000L,
            spendableUnits = 300000L, immatureUnits = 300000L, projectedUnits = 400000L,
            availableUnits = 100000L, pendingOutUnits = 200000L, utxoCount = 3,
            utxos = listOf(free, reserved, immature))
        balance.validateSnapshot("fixture")
        assertTrue(runCatching { balance.copy(confirmedUnits = 0L).validateSnapshot("fixture") }.isFailure)
        assertTrue(runCatching { balance.copy(utxos = listOf(free, reserved)).validateSnapshot("fixture") }.isFailure)
        assertEquals(listOf(free.txid), balance.fundingUtxos().map { it.txidHex })
        assertTrue(runCatching { balance.copy(utxos = balance.utxos.map { it.copy(spendable = null) }).fundingUtxos() }.isFailure)
        assertTrue(runCatching { balance.copy(availableUnits = 200000L).fundingUtxos() }.isFailure)
        assertEquals(300000L, balance.copy(availableUnits = 300000L, pendingOutUnits = 0,
            utxos = balance.utxos.map { it.copy(spendable = null) }).fundingUtxos().sumOf { it.valueUnits })
        assertTrue(runCatching { Json.decodeFromString<AddressBalanceDto>("{\"address\":\"fixture\"}") }.isFailure)
    }

    @Test fun signedSweepDoesNotChangeWhenAdditionalFundsAppear() {
        val syntheticKey = ByteArray(32).apply { this[31] = 1 }
        val address = CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(syntheticKey), segwit)
        val old = SpendableUtxo("44".repeat(32), 0, 1000000, true)
        val additional = SpendableUtxo("55".repeat(32), 0, 2000000, true)
        val approved = TxBuilder.buildAndSign(syntheticKey, address, segwit, listOf(old), address, 0, 2, true, false)
        assertEquals(1000000L, approved.sentUnits + approved.feeUnits)
        assertTrue(approved.inputsStillAvailable(listOf(old, additional)))
        assertFalse(approved.inputsStillAvailable(listOf(additional)))
        assertFalse(approved.inputsStillAvailable(listOf(old.copy(valueUnits = 800000))))
        assertFalse(approved.inputsStillAvailable(listOf(old.copy(mature = false))))
        val later = TxBuilder.buildAndSign(syntheticKey, address, segwit, listOf(old, additional), address, 0, 2, true, false)
        assertNotEquals(approved.rawHex, later.rawHex)
        assertNotEquals(approved.sentUnits, later.sentUnits)
    }

    @Test fun completeSnapshotLoaderNeverPublishesPartialBalancesOrHistory() = runTest {
        val wallets = listOf("A", "B").map { address -> LocalWallet(address, address, "SEGWIT", "fixture", "fixture") }
        val activity = ActivityDto(txid = "11".repeat(32), netUnits = 2000, amountUnits = 2000)
        val previous = loadVerifiedWalletSnapshot(wallets,
            { address -> AddressBalanceDto(address = address, confirmedUnits = 5000) },
            { listOf(activity) })
        var displayed = previous
        for (failHistory in listOf(false, true)) {
            val result = runCatching {
                displayed = loadVerifiedWalletSnapshot(wallets,
                    { address -> if (!failHistory && address == "B") error("balance unavailable")
                        else AddressBalanceDto(address = address, confirmedUnits = 0) },
                    { address -> if (failHistory && address == "B") error("history unavailable") else emptyList() })
            }
            assertTrue(result.isFailure)
            assertEquals(previous, displayed)
            assertEquals(10000L, displayed.wallets.sumOf { it.balance.confirmedUnits })
            assertTrue(displayed.activity.isNotEmpty())
        }
    }

    @Test fun noRewardCoinbaseUsesUnspendableOutput() {
        val key = ByteArray(32).apply { this[31] = 1 }
        val addr = CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(key), segwit)
        val zero = CoinMinerEngine.buildCoinbase(addr, 0L, 5_040_000L)
        assertEquals(0L, zero.payoutValue)
        assertEquals("[\"OpReturn\"]", zero.payoutOpsJson)
        assertNotEquals(zero.txid32.toHex(), CoinMinerEngine.buildCoinbase(addr, 10000000L, 5_040_000L).txid32.toHex())
    }
}
