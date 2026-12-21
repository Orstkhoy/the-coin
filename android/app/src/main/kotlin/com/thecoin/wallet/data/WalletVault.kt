package com.thecoin.wallet.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.thecoin.wallet.crypto.Bip39
import com.thecoin.wallet.crypto.CoinAddress
import com.thecoin.wallet.crypto.CryptoUtils
import com.thecoin.wallet.crypto.ExtendedKey
import com.thecoin.wallet.crypto.hexToBytes
import com.thecoin.wallet.crypto.toHex
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

@Serializable
data class LocalWallet(
    val label: String,
    val address: String,
    val addressType: String, // "SEGWIT" or "LEGACY"
    val privateKeyHex: String,
    val publicKeyHex: String,
    val derivationPath: String? = null,
    val hdIndex: Int? = null,
) {
    fun typeEnum(): CoinAddress.AddressType =
        if (addressType.equals("LEGACY", ignoreCase = true)) CoinAddress.AddressType.LEGACY
        else CoinAddress.AddressType.SEGWIT
}

@Serializable
data class VaultData(
    val hdMnemonic: String? = null,
    val hdPassphrase: String = "",
    val nextHdIndex: Int = 0,
    val wallets: List<LocalWallet> = emptyList(),
)

@Serializable
private data class EncryptedEnvelope(
    val version: Int? = null,
    val encrypted: Boolean,
    val keystoreEncrypted: Boolean = false,
    val kdfIterations: Int? = null,
    val saltHex: String? = null,
    val ivHex: String? = null,
    val ciphertextHex: String? = null,
    val plain: VaultData? = null,
)

private data class DecryptResult(
    val data: VaultData,
    val usedAad: Boolean,
)

/**
 * Local non-custodial wallet vault encrypted at rest with Android Keystore AES-256-GCM
 * by default on Android, and supporting optional AES-256-GCM + PBKDF2-HMAC-SHA256
 * (600,000 rounds; 100,000 for legacy envelopes, auto-upgraded on unlock) passphrase encryption.
 * Private keys never leave the device.
 */
class WalletVault(
    private val vaultFile: File,
    private val allowPlaintextForTest: Boolean = false,
) {
    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "the_coin_wallet_vault_aes256_gcm"
        private const val CURRENT_ENVELOPE_VERSION = 1
        private const val MIN_PBKDF2_ITERATIONS = 100_000
        private const val MAX_PBKDF2_ITERATIONS = 5_000_000
        private const val CURRENT_PBKDF2_ITERATIONS = 600_000
        private const val LEGACY_PBKDF2_ITERATIONS = 100_000
    }

    private val json = Json { ignoreUnknownKeys = true; prettyPrint = true }
    private var cachedPassphrase: String? = null
    private var cachedData: VaultData? = null

    @Synchronized
    fun exists(): Boolean = vaultFile.exists()

    @Synchronized
    fun isEncrypted(): Boolean {
        if (!vaultFile.exists()) return false
        return runCatching {
            json.decodeFromString<EncryptedEnvelope>(vaultFile.readText()).encrypted
        }.getOrDefault(true)
    }

    @Synchronized
    fun isUnlocked(): Boolean = !isEncrypted() || cachedPassphrase != null

    @Synchronized
    fun load(): VaultData {
        cachedData?.let { return it }
        if (!vaultFile.exists()) {
            val empty = VaultData()
            cachedData = empty
            return empty
        }
        val env = json.decodeFromString<EncryptedEnvelope>(vaultFile.readText())
        val data = when {
            env.encrypted -> {
                val pass = cachedPassphrase ?: error("Vault is locked — enter your passphrase to unlock")
                decrypt(env, pass).data
            }
            env.keystoreEncrypted -> decryptWithKeystore(env)
            else -> env.plain ?: VaultData()
        }
        cachedData = data
        return data
    }

    @Synchronized
    fun save(data: VaultData) {
        val pass = cachedPassphrase
        if (pass != null) {
            saveWithPassphrase(data, pass)
            return
        }
        val ksKey = getOrCreateKeystoreKey()
        val env = if (ksKey != null) {
            encryptWithKeystore(data, ksKey)
        } else if (allowPlaintextForTest) {
            EncryptedEnvelope(encrypted = false, plain = data)
        } else {
            throw IllegalStateException(
                "Android Keystore is unavailable; refusing to save wallet vault in plaintext.",
            )
        }
        writeEnvelope(env)
        cachedData = data
    }

    private fun saveWithPassphrase(data: VaultData, passphrase: String) {
        val env = encrypt(data, passphrase)
        writeEnvelope(env)
        cachedData = data
    }

    private fun writeEnvelope(env: EncryptedEnvelope) {
        val parent = vaultFile.parentFile ?: File(".")
        parent.mkdirs()
        val tmp = File.createTempFile("wallet_vault_", ".tmp", parent)
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(json.encodeToString(env).toByteArray(Charsets.UTF_8))
                fos.flush()
                fos.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    vaultFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tmp.toPath(),
                    vaultFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } catch (e: Throwable) {
            tmp.delete()
            throw e
        }
    }

    @Synchronized
    fun encryptWithPassphrase(passphrase: String) {
        require(passphrase.length >= 8) { "Passphrase must be at least 8 characters" }
        val current = load()
        saveWithPassphrase(current, passphrase)
        cachedPassphrase = passphrase
    }

    @Synchronized
    fun verifyPassphrase(passphrase: String): Boolean {
        if (!isEncrypted()) return true
        if (passphrase.isEmpty()) return false
        return runCatching {
            val env = json.decodeFromString<EncryptedEnvelope>(vaultFile.readText())
            decrypt(env, passphrase)
            true
        }.getOrDefault(false)
    }

    @Synchronized
    fun unlock(passphrase: String): VaultData {
        require(passphrase.isNotEmpty()) { "Enter your vault passphrase" }
        if (!isEncrypted()) return load()
        val env = json.decodeFromString<EncryptedEnvelope>(vaultFile.readText())
        val iterations = env.kdfIterations ?: LEGACY_PBKDF2_ITERATIONS
        require(iterations in MIN_PBKDF2_ITERATIONS..MAX_PBKDF2_ITERATIONS) {
            "Unsupported vault KDF iteration count: $iterations"
        }
        val result = try {
            decrypt(env, passphrase)
        } catch (_: Exception) {
            error("Wrong passphrase — please check and try again")
        }
        cachedPassphrase = passphrase
        cachedData = result.data
        // Upgrade legacy iteration counts or envelopes created without AAD authentication.
        if (iterations < CURRENT_PBKDF2_ITERATIONS || !result.usedAad) {
            saveWithPassphrase(result.data, passphrase)
        }
        return result.data
    }

    @Synchronized
    fun lock() {
        require(isEncrypted()) { "Encrypt your vault with a passphrase before locking" }
        cachedPassphrase = null
        cachedData = null
    }

    @Synchronized
    fun createQuickHdWallet(
        label: String = "Main Miner",
        bip39Passphrase: String = "",
    ): Pair<String, LocalWallet> {
        val current = load()
        val phrase = current.hdMnemonic ?: Bip39.generateMnemonic(12)
        val effectivePassphrase = if (current.hdMnemonic == null) bip39Passphrase else current.hdPassphrase
        val updated = current.copy(hdMnemonic = phrase, hdPassphrase = effectivePassphrase)
        val (nextData, wallet) = deriveNext(updated, label, CoinAddress.AddressType.SEGWIT)
        save(nextData)
        return phrase to wallet
    }

    @Synchronized
    fun initHdWallet(
        label: String = "Main Miner",
        bip39Passphrase: String = "",
    ): Pair<String, LocalWallet> = createQuickHdWallet(label, bip39Passphrase)

    @Synchronized
    fun deriveNewWallet(label: String?, type: CoinAddress.AddressType): LocalWallet {
        val current = load()
        val (nextData, wallet) = if (current.hdMnemonic != null) {
            deriveNext(current, label, type)
        } else {
            val priv = CryptoUtils.generatePrivateKey()
            val pub = CryptoUtils.publicKeyCompressed(priv)
            val addr = CoinAddress.addressFromPubKey(pub, type)
            val w = LocalWallet(
                label = label?.trim()?.takeIf { it.isNotEmpty() } ?: "Wallet #${current.wallets.size + 1}",
                address = addr,
                addressType = type.name,
                privateKeyHex = priv.toHex(),
                publicKeyHex = pub.toHex(),
            )
            current.copy(wallets = current.wallets + w) to w
        }
        save(nextData)
        return wallet
    }

    @Synchronized
    fun restoreFromMnemonic(
        mnemonic: String,
        discovered: List<Pair<CoinAddress.AddressType, Int>> = emptyList(),
        bip39Passphrase: String = "",
        replaceExisting: Boolean = false,
    ): VaultData {
        val normalized = Bip39.validate(mnemonic).getOrThrow()
        val seed = Bip39.mnemonicToSeed(normalized, bip39Passphrase)
        val master = ExtendedKey.fromSeed(seed)

        val current = load()
        val replacingSeed = current.hdMnemonic != null && current.hdMnemonic != normalized
        if (replacingSeed && !replaceExisting) {
            throw IllegalStateException(
                "An HD seed already exists in this vault. Confirm replace to overwrite it.",
            )
        }

        // Preserve non-HD imported wallets when replacing an existing HD seed so two seeds never mix.
        val baseWallets = if (replacingSeed && replaceExisting) {
            current.wallets.filter { it.hdIndex == null }
        } else {
            current.wallets
        }
        val existingByAddr = baseWallets.associateBy { it.address }.toMutableMap()
        val ordered = baseWallets.toMutableList()

        val targets = if (discovered.isEmpty()) {
            listOf(CoinAddress.AddressType.SEGWIT to 0)
        } else {
            discovered
        }

        var maxIdx = if (replacingSeed && replaceExisting) 0 else current.nextHdIndex
        for ((type, idx) in targets) {
            val path = "${type.pathPrefix}/$idx"
            val child = master.derivePath(path)
            val pub = CryptoUtils.publicKeyCompressed(child.key32)
            val addr = CoinAddress.addressFromPubKey(pub, type)
            if (!existingByAddr.containsKey(addr)) {
                val w = LocalWallet(
                    label = if (idx == 0 && ordered.isEmpty()) "Main Wallet" else "Recovered ${type.label} #$idx",
                    address = addr,
                    addressType = type.name,
                    privateKeyHex = child.key32.toHex(),
                    publicKeyHex = pub.toHex(),
                    derivationPath = path,
                    hdIndex = idx,
                )
                existingByAddr[addr] = w
                ordered.add(w)
            }
            if (idx + 1 > maxIdx) maxIdx = idx + 1
        }

        val next = VaultData(
            hdMnemonic = normalized,
            hdPassphrase = bip39Passphrase,
            nextHdIndex = maxIdx,
            wallets = ordered.sortedWith(compareBy({ it.hdIndex ?: Int.MAX_VALUE }, { it.address })),
        )
        save(next)
        return next
    }

    @Synchronized
    fun importMnemonic(
        mnemonic: String,
        discovered: List<Pair<CoinAddress.AddressType, Int>> = emptyList(),
        bip39Passphrase: String = "",
        replaceExisting: Boolean = false,
    ): VaultData = restoreFromMnemonic(mnemonic, discovered, bip39Passphrase, replaceExisting)

    @Synchronized
    fun renameWallet(address: String, newLabel: String): LocalWallet {
        val trimmed = newLabel.trim()
        require(trimmed.isNotEmpty()) { "Wallet label cannot be empty" }
        val current = load()
        val idx = current.wallets.indexOfFirst { it.address == address }
        require(idx >= 0) { "Wallet not found in vault" }
        val updatedWallet = current.wallets[idx].copy(label = trimmed)
        val updatedList = current.wallets.toMutableList().apply { set(idx, updatedWallet) }
        save(current.copy(wallets = updatedList))
        return updatedWallet
    }

    @Synchronized
    fun deleteWallet(address: String): VaultData {
        val current = load()
        require(current.wallets.any { it.address == address }) { "Wallet not found in vault" }
        val remaining = current.wallets.filterNot { it.address == address }
        val next = current.copy(wallets = remaining)
        save(next)
        return next
    }

    @Synchronized
    fun importPrivateKey(hexKey: String, label: String?, type: CoinAddress.AddressType): LocalWallet {
        val bytes = runCatching { hexKey.hexToBytes() }.getOrElse { error("Private key must be 64 valid hex characters") }
        require(CryptoUtils.isValidPrivateKey(bytes)) { "Invalid 32-byte secp256k1 private key" }
        val pub = CryptoUtils.publicKeyCompressed(bytes)
        val addr = CoinAddress.addressFromPubKey(pub, type)
        val current = load()
        current.wallets.find { it.address == addr }?.let { return it }
        val w = LocalWallet(
            label = label?.trim()?.takeIf { it.isNotEmpty() } ?: "Imported ${type.label}",
            address = addr,
            addressType = type.name,
            privateKeyHex = bytes.toHex(),
            publicKeyHex = pub.toHex(),
        )
        save(current.copy(wallets = current.wallets + w))
        return w
    }

    private fun deriveNext(
        data: VaultData,
        label: String?,
        type: CoinAddress.AddressType,
    ): Pair<VaultData, LocalWallet> {
        val phrase = requireNotNull(data.hdMnemonic)
        val master = ExtendedKey.fromSeed(Bip39.mnemonicToSeed(phrase, data.hdPassphrase))
        val idx = data.nextHdIndex
        val path = "${type.pathPrefix}/$idx"
        val child = master.derivePath(path)
        val pub = CryptoUtils.publicKeyCompressed(child.key32)
        val addr = CoinAddress.addressFromPubKey(pub, type)
        val w = LocalWallet(
            label = label?.trim()?.takeIf { it.isNotEmpty() } ?: "Wallet #${idx + 1}",
            address = addr,
            addressType = type.name,
            privateKeyHex = child.key32.toHex(),
            publicKeyHex = pub.toHex(),
            derivationPath = path,
            hdIndex = idx,
        )
        val next = data.copy(
            nextHdIndex = idx + 1,
            wallets = (data.wallets + w).sortedWith(compareBy({ it.hdIndex ?: Int.MAX_VALUE }, { it.address })),
        )
        return next to w
    }

    private fun getOrCreateKeystoreKey(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER)
        ks.load(null)
        val existing = ks.getKey(KEYSTORE_ALIAS, null) as? SecretKey
        if (existing != null) return@runCatching existing

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        keyGenerator.generateKey()
    }.getOrNull()

    private fun buildKeystoreAad(version: Int, ivHex: String): ByteArray =
        "ks|$version|$ivHex".toByteArray(Charsets.UTF_8)

    private fun encryptWithKeystore(data: VaultData, key: SecretKey): EncryptedEnvelope {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val ivHex = cipher.iv.toHex()
        cipher.updateAAD(buildKeystoreAad(CURRENT_ENVELOPE_VERSION, ivHex))
        val ct = cipher.doFinal(json.encodeToString(data).toByteArray(Charsets.UTF_8))
        return EncryptedEnvelope(
            version = CURRENT_ENVELOPE_VERSION,
            encrypted = false,
            keystoreEncrypted = true,
            ivHex = ivHex,
            ciphertextHex = ct.toHex(),
        )
    }

    private fun decryptWithKeystore(env: EncryptedEnvelope): VaultData {
        val key = getOrCreateKeystoreKey()
            ?: error("Android Keystore key unavailable to decrypt vault")
        val ivHex = requireNotNull(env.ivHex)
        val iv = ivHex.hexToBytes()
        val ct = requireNotNull(env.ciphertextHex).hexToBytes()
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.updateAAD(buildKeystoreAad(env.version ?: CURRENT_ENVELOPE_VERSION, ivHex))
            val plain = cipher.doFinal(ct).toString(Charsets.UTF_8)
            json.decodeFromString(plain)
        } catch (_: AEADBadTagException) {
            // Allow one-time legacy Keystore decrypt for envelopes created before Keystore AAD binding.
            val fallback = Cipher.getInstance("AES/GCM/NoPadding")
            fallback.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            val plain = fallback.doFinal(ct).toString(Charsets.UTF_8)
            json.decodeFromString(plain)
        }
    }

    private fun deriveAesKey(passphrase: String, salt: ByteArray, iterations: Int): SecretKeySpec {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, iterations, 256)
        return try {
            val sk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            SecretKeySpec(sk, "AES")
        } finally {
            spec.clearPassword()
        }
    }

    private fun buildAad(version: Int, kdfIterations: Int, saltHex: String, ivHex: String): ByteArray =
        "$version|$kdfIterations|$saltHex|$ivHex".toByteArray(Charsets.UTF_8)

    private fun encrypt(data: VaultData, passphrase: String): EncryptedEnvelope {
        val salt = CryptoUtils.randomBytes(16)
        val iv = CryptoUtils.randomBytes(12)
        val saltHex = salt.toHex()
        val ivHex = iv.toHex()
        val aad = buildAad(CURRENT_ENVELOPE_VERSION, CURRENT_PBKDF2_ITERATIONS, saltHex, ivHex)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            deriveAesKey(passphrase, salt, CURRENT_PBKDF2_ITERATIONS),
            GCMParameterSpec(128, iv),
        )
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(json.encodeToString(data).toByteArray(Charsets.UTF_8))
        return EncryptedEnvelope(
            version = CURRENT_ENVELOPE_VERSION,
            encrypted = true,
            kdfIterations = CURRENT_PBKDF2_ITERATIONS,
            saltHex = saltHex,
            ivHex = ivHex,
            ciphertextHex = ct.toHex(),
        )
    }

    private fun decrypt(env: EncryptedEnvelope, passphrase: String): DecryptResult {
        val saltHex = requireNotNull(env.saltHex)
        val ivHex = requireNotNull(env.ivHex)
        val salt = saltHex.hexToBytes()
        val iv = ivHex.hexToBytes()
        val ct = requireNotNull(env.ciphertextHex).hexToBytes()
        val iterations = env.kdfIterations ?: LEGACY_PBKDF2_ITERATIONS
        require(iterations in MIN_PBKDF2_ITERATIONS..MAX_PBKDF2_ITERATIONS) {
            "Unsupported vault KDF iteration count: $iterations"
        }
        val key = deriveAesKey(passphrase, salt, iterations)
        val aad = buildAad(env.version ?: CURRENT_ENVELOPE_VERSION, iterations, saltHex, ivHex)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            val plain = cipher.doFinal(ct).toString(Charsets.UTF_8)
            DecryptResult(json.decodeFromString(plain), usedAad = true)
        } catch (e: AEADBadTagException) {
            if (env.version != null) throw e
            // Legacy envelopes saved before AAD binding (version == null) unlock once and auto-upgrade on save.
            val fallbackCipher = Cipher.getInstance("AES/GCM/NoPadding")
            fallbackCipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            val plain = fallbackCipher.doFinal(ct).toString(Charsets.UTF_8)
            DecryptResult(json.decodeFromString(plain), usedAad = false)
        }
    }
}
