package com.thecoin.wallet

import com.thecoin.wallet.crypto.Bip39
import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.crypto.CoinParams
import com.thecoin.wallet.crypto.CryptoUtils
import com.thecoin.wallet.crypto.ExtendedKey
import com.thecoin.wallet.crypto.SpendableUtxo
import com.thecoin.wallet.crypto.TxBuilder
import com.thecoin.wallet.crypto.formatCoins
import com.thecoin.wallet.crypto.hexToBytes
import com.thecoin.wallet.crypto.parseCoins
import com.thecoin.wallet.crypto.toHex
import com.thecoin.wallet.data.WalletVault
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

class CoinCryptoAndVaultTest {
    @Test
    fun bip39AndBip32DerivationAndAddresses() {
        val phrase = Bip39.generateMnemonic(12)
        assertEquals(12, phrase.split(' ').size)
        assertTrue(Bip39.validate(phrase).isSuccess)
        assertTrue(Bip39.validate("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon wrong").isFailure)

        // Official BIP-39 vector: 128-bit zero entropy -> "abandon ... about"
        val zeroPhrase = Bip39.mnemonicFromEntropy(ByteArray(16))
        assertEquals("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", zeroPhrase)

        val seed = Bip39.mnemonicToSeed(zeroPhrase, "")
        val master = ExtendedKey.fromSeed(seed)
        val segwitKey = master.derivePath("m/84'/0'/0'/0/0")
        val legacyKey = master.derivePath("m/44'/0'/0'/0/0")
        assertNotEquals(segwitKey.key32.toHex(), legacyKey.key32.toHex())

        val segwitAddr = CoinAddress.addressFromPubKey(
            CryptoUtils.publicKeyCompressed(segwitKey.key32),
            CoinAddress.AddressType.SEGWIT,
        )
        val legacyAddr = CoinAddress.addressFromPubKey(
            CryptoUtils.publicKeyCompressed(legacyKey.key32),
            CoinAddress.AddressType.LEGACY,
        )
        assertTrue("Expected coin1q..., got $segwitAddr", segwitAddr.startsWith("coin1q"))
        assertTrue("Expected C..., got $legacyAddr", legacyAddr.startsWith("C"))
        assertTrue(CoinAddress.isValid(segwitAddr))
        assertTrue(CoinAddress.isValid(legacyAddr))
        assertFalse(CoinAddress.isValid(segwitAddr.dropLast(1) + if (segwitAddr.last() == 'a') 'b' else 'a'))
    }

    @Test
    fun coinFormattingAndCompactPowTargets() {
        assertEquals("0.10000000 COIN", formatCoins(CoinParams.INITIAL_SUBSIDY))
        assertEquals(10_000_000L, parseCoins("0.1"))
        assertEquals(123_456_789L, parseCoins("1.23456789"))

        val target = CryptoUtils.bitsToTarget(0x1f00ffff)
        val lowHash = ByteArray(32)
        val highHash = ByteArray(32) { 0xFF.toByte() }
        assertTrue(CryptoUtils.hashMeetsTarget(lowHash, target))
        assertFalse(CryptoUtils.hashMeetsTarget(highHash, target))

        // Overflow compact nBits must produce zero target -> never met
        val overflowTarget = CryptoUtils.bitsToTarget(0x2301_0000)
        assertFalse(CryptoUtils.hashMeetsTarget(lowHash, overflowTarget))
    }

    @Test
    fun segwitAndLegacyTxBuilderAndSweep() {
        val privA = CryptoUtils.generatePrivateKey()
        val pubA = CryptoUtils.publicKeyCompressed(privA)
        val addrSegwit = CoinAddress.addressFromPubKey(pubA, CoinAddress.AddressType.SEGWIT)
        val addrLegacy = CoinAddress.addressFromPubKey(pubA, CoinAddress.AddressType.LEGACY)

        val privB = CryptoUtils.generatePrivateKey()
        val addrB = CoinAddress.addressFromPubKey(
            CryptoUtils.publicKeyCompressed(privB),
            CoinAddress.AddressType.SEGWIT,
        )

        val utxos = listOf(
            SpendableUtxo("11".repeat(32), 0, CoinParams.INITIAL_SUBSIDY, mature = true),
            SpendableUtxo("22".repeat(32), 0, CoinParams.INITIAL_SUBSIDY, mature = true),
        )

        // 1. SegWit payment with change + OP_RETURN memo
        val tx = TxBuilder.buildAndSign(
            senderPrivKey32 = privA,
            senderAddress = addrSegwit,
            senderType = CoinAddress.AddressType.SEGWIT,
            utxos = utxos,
            recipientAddress = addrB,
            amountUnits = parseCoins("0.05"),
            feeRateSatPerVb = 20,
            sweep = false,
            rbf = true,
            memoUtf8 = "android-v0.7.1",
        )
        assertEquals(parseCoins("0.05"), tx.sentUnits)
        assertTrue(tx.feeUnits >= tx.vsize * 20L)
        assertTrue(tx.changeUnits > 0L)
        assertEquals(64, tx.txidHex.length)
        // SegWit marker 0x00 0x01 after 4-byte version
        assertEquals("020000000001", tx.rawHex.take(12))

        // 2. Send Max (Sweep) -> 0 change, exact sweep
        val sweep = TxBuilder.buildAndSign(
            senderPrivKey32 = privA,
            senderAddress = addrSegwit,
            senderType = CoinAddress.AddressType.SEGWIT,
            utxos = utxos,
            recipientAddress = addrB,
            amountUnits = 0L,
            feeRateSatPerVb = 10,
            sweep = true,
            rbf = true,
        )
        assertEquals(0L, sweep.changeUnits)
        assertEquals(2 * CoinParams.INITIAL_SUBSIDY, sweep.sentUnits + sweep.feeUnits)
        assertEquals(2, sweep.inputsCount)

        // 3. Legacy P2PKH transaction signing
        val legacyTx = TxBuilder.buildAndSign(
            senderPrivKey32 = privA,
            senderAddress = addrLegacy,
            senderType = CoinAddress.AddressType.LEGACY,
            utxos = listOf(utxos.first()),
            recipientAddress = addrB,
            amountUnits = parseCoins("0.04"),
            feeRateSatPerVb = 10,
            sweep = false,
            rbf = false,
        )
        assertEquals(parseCoins("0.04"), legacyTx.sentUnits)
        assertTrue(legacyTx.rawHex.hexToBytes().isNotEmpty())
    }

    @Test
    fun encryptedVaultLockUnlockAndSeedRecovery() {
        val dir = createTempDirectory("the-coin-android-vault-").toFile()
        try {
            val vaultFile = File(dir, "wallet_vault.json")
            val vault = WalletVault(vaultFile)
            val (phrase, mainWallet) = vault.createQuickHdWallet("Main Miner")
            assertTrue(mainWallet.address.startsWith("coin1q"))

            vault.encryptWithPassphrase("strongpass123")
            assertTrue(vault.isEncrypted())
            assertTrue(vault.isUnlocked())

            vault.lock()
            assertFalse(vault.isUnlocked())
            assertTrue(runCatching { vault.unlock("wrongpass") }.isFailure)

            val unlocked = vault.unlock("strongpass123")
            assertTrue(vault.isUnlocked())
            assertEquals(1, unlocked.wallets.size)
            assertEquals(mainWallet.address, unlocked.wallets.first().address)

            // Restore same mnemonic in a brand-new vault -> identical address #0
            val vault2 = WalletVault(File(dir, "vault2.json"))
            val restored = vault2.restoreFromMnemonic(phrase)
            assertEquals(mainWallet.address, restored.wallets.first().address)
        } finally {
            dir.deleteRecursively()
        }
    }
}
