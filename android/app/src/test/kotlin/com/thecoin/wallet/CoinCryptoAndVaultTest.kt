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
import com.thecoin.wallet.network.ExplorerClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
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
        assertEquals("-92233720368.54775808 COIN", formatCoins(Long.MIN_VALUE))
        assertEquals(10_000_000L, parseCoins("0.1"))
        assertEquals(123_456_789L, parseCoins("1.23456789"))
        assertEquals(CoinParams.MAX_SUPPLY, parseCoins("42000"))
        assertTrue(runCatching { parseCoins("42000.00000001") }.isFailure)
        assertTrue(runCatching { parseCoins("50000") }.isFailure)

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
            memoUtf8 = "android-v0.8.4",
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
            // Default constructor must refuse silent plaintext fallback when Android Keystore is absent
            val strictVault = WalletVault(File(dir, "strict_vault.json"))
            val strictErr = runCatching { strictVault.createQuickHdWallet("Strict") }.exceptionOrNull()
            assertTrue("Expected IllegalStateException, got $strictErr", strictErr is IllegalStateException)

            val vaultFile = File(dir, "wallet_vault.json")
            val vault = WalletVault(vaultFile, allowPlaintextForTest = true)
            val (phrase, mainWallet) = vault.createQuickHdWallet("Main Miner")
            assertTrue(mainWallet.address.startsWith("coin1q"))

            vault.encryptWithPassphrase("strongpass123")
            assertTrue(vault.isEncrypted())
            assertTrue(vault.isUnlocked())
            assertTrue(vault.verifyPassphrase("strongpass123"))
            assertFalse(vault.verifyPassphrase("wrongpass"))

            vault.lock()
            assertFalse(vault.isUnlocked())
            assertTrue(runCatching { vault.unlock("wrongpass") }.isFailure)

            val unlocked = vault.unlock("strongpass123")
            assertTrue(vault.isUnlocked())
            assertEquals(1, unlocked.wallets.size)
            assertEquals(mainWallet.address, unlocked.wallets.first().address)

            // Restore same mnemonic in a brand-new vault -> identical address #0
            val vault2 = WalletVault(File(dir, "vault2.json"), allowPlaintextForTest = true)
            val restored = vault2.restoreFromMnemonic(phrase)
            assertEquals(mainWallet.address, restored.wallets.first().address)

            // Prevent silent seed mixing when restoring a different mnemonic without replaceExisting = true
            val otherPhrase = Bip39.mnemonicFromEntropy(ByteArray(16))
            if (otherPhrase != phrase) {
                val mixErr = runCatching { vault2.restoreFromMnemonic(otherPhrase) }.exceptionOrNull()
                assertTrue("Expected IllegalStateException for seed overwrite, got $mixErr", mixErr is IllegalStateException)

                val replaced = vault2.restoreFromMnemonic(otherPhrase, replaceExisting = true)
                assertEquals(otherPhrase, replaced.hdMnemonic)
                assertEquals(2, replaced.wallets.size)
                assertNotEquals(mainWallet.address, replaced.wallets.first { it.hdIndex != null }.address)
                val retained = replaced.wallets.first { it.address == mainWallet.address }
                assertEquals(null, retained.hdIndex)
                assertEquals(null, retained.derivationPath)
                assertEquals(mainWallet.privateKeyHex, retained.privateKeyHex)
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun vaultRenameDeleteAndBip39Passphrase() {
        val dir = createTempDirectory("the-coin-android-vault-ops-").toFile()
        try {
            val vault = WalletVault(File(dir, "ops_vault.json"), allowPlaintextForTest = true)
            val (phrase, w1) = vault.createQuickHdWallet("Primary", bip39Passphrase = "secret-25th-word")
            val w2 = vault.deriveNewWallet("Secondary", CoinAddress.AddressType.LEGACY)

            // Rename wallet
            val renamed = vault.renameWallet(w1.address, "Cold Vault")
            assertEquals("Cold Vault", renamed.label)
            assertEquals("Cold Vault", vault.load().wallets.first { it.address == w1.address }.label)
            assertTrue(runCatching { vault.renameWallet(w1.address, "   ") }.isFailure)

            // Delete wallet
            val afterDelete = vault.deleteWallet(w2.address)
            assertEquals(1, afterDelete.wallets.size)
            assertEquals(w1.address, afterDelete.wallets.first().address)
            assertTrue(runCatching { vault.deleteWallet(w2.address) }.isFailure)

            // BIP-39 passphrase changes derived address and restores identically with matching passphrase
            val noPassVault = WalletVault(File(dir, "nopass_vault.json"), allowPlaintextForTest = true)
            val noPassRestored = noPassVault.restoreFromMnemonic(phrase, bip39Passphrase = "")
            assertNotEquals(w1.address, noPassRestored.wallets.first().address)

            val withPassVault = WalletVault(File(dir, "withpass_vault.json"), allowPlaintextForTest = true)
            val withPassRestored = withPassVault.restoreFromMnemonic(phrase, bip39Passphrase = "secret-25th-word")
            assertEquals(w1.address, withPassRestored.wallets.first().address)
            assertEquals("secret-25th-word", withPassRestored.hdPassphrase)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun vaultKdfBoundsAndLegacyUpgrade() {
        val dir = createTempDirectory("the-coin-android-vault-kdf-").toFile()
        try {
            val salt = CryptoUtils.randomBytes(16)
            val iv = CryptoUtils.randomBytes(12)
            val passphrase = "legacy-passphrase-123"
            val plainJson = """{"hdMnemonic":null,"hdPassphrase":"","nextHdIndex":0,"wallets":[]}"""

            fun makeEnvelope(iterations: Int): String {
                val spec = PBEKeySpec(passphrase.toCharArray(), salt, iterations, 256)
                val key = SecretKeySpec(
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded,
                    "AES",
                )
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                val ct = cipher.doFinal(plainJson.toByteArray(Charsets.UTF_8))
                return """
                    {
                      "encrypted": true,
                      "kdfIterations": $iterations,
                      "saltHex": "${salt.toHex()}",
                      "ivHex": "${iv.toHex()}",
                      "ciphertextHex": "${ct.toHex()}"
                    }
                """.trimIndent()
            }

            // 1. Legacy 100k-round vault (no AAD) unlocks and auto-upgrades on disk to 600,000 rounds with AAD
            val legacyFile = File(dir, "legacy_100k.json")
            legacyFile.writeText(makeEnvelope(100_000))
            val legacyVault = WalletVault(legacyFile, allowPlaintextForTest = true)
            legacyVault.unlock(passphrase)
            val upgradedText = legacyFile.readText()
            assertTrue("Expected upgraded kdfIterations 600000, got $upgradedText", upgradedText.contains("600000"))
            assertTrue("Expected version field in upgraded envelope, got $upgradedText", upgradedText.contains("\"version\": 1"))

            // 2. Below minimum (50,000) is rejected
            val tooLowFile = File(dir, "low_kdf.json")
            tooLowFile.writeText(makeEnvelope(50_000))
            val lowErr = runCatching { WalletVault(tooLowFile, allowPlaintextForTest = true).unlock(passphrase) }.exceptionOrNull()
            assertTrue("Expected IllegalArgumentException for low KDF, got $lowErr", lowErr is IllegalArgumentException)

            // 3. Above maximum (6,000,000) is rejected before deriving
            val tooHighFile = File(dir, "high_kdf.json")
            tooHighFile.writeText(
                """{"encrypted":true,"kdfIterations":6000000,"saltHex":"${salt.toHex()}","ivHex":"${iv.toHex()}","ciphertextHex":"00"}""",
            )
            val highErr = runCatching { WalletVault(tooHighFile, allowPlaintextForTest = true).unlock(passphrase) }.exceptionOrNull()
            assertTrue("Expected IllegalArgumentException for high KDF, got $highErr", highErr is IllegalArgumentException)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun explorerClientNormalizeBaseUrlValidation() {
        assertEquals(
            "https://explorer.example.com",
            ExplorerClient.normalizeBaseUrl("  https://explorer.example.com/  "),
        )
        assertEquals(
            "https://explorer.example.com/v2",
            ExplorerClient.normalizeBaseUrl("https://explorer.example.com/v2/"),
        )
        assertTrue(runCatching { ExplorerClient.normalizeBaseUrl("http://explorer.example.com") }.isFailure)
        assertTrue(runCatching { ExplorerClient.normalizeBaseUrl("https://user:pass@explorer.example.com") }.isFailure)
        assertTrue(runCatching { ExplorerClient.normalizeBaseUrl("https://explorer.example.com?foo=bar") }.isFailure)
        assertTrue(runCatching { ExplorerClient.normalizeBaseUrl("https://explorer.example.com#frag") }.isFailure)
    }
}
