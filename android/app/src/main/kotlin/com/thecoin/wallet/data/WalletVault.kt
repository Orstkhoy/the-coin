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
) {
    fun matchesHdRoot(mnemonic: String, passphrase: String): Boolean =
        hdMnemonic != null && Bip39.normalize(hdMnemonic) == Bip39.normalize(mnemonic) &&
            Bip39.normalizePassphrase(hdPassphrase) == Bip39.normalizePassphrase(passphrase)
}

// Earlier releases could retain keys derived from a different BIP39 passphrase while
// replacing the master passphrase. Keep every key, but never label an unrelated key
// as recoverable from the current seed. This also handles old malformed HD metadata.
private fun VaultData.reconcileHdOwnership(): VaultData {
    val master = hdMnemonic?.let { mnemonic ->
        runCatching { ExtendedKey.fromSeed(Bip39.mnemonicToSeed(Bip39.validate(mnemonic).getOrThrow(), hdPassphrase)) }.getOrNull()
    }
    val reconciled = wallets.map { w ->
        if (w.hdIndex == null && w.derivationPath == null) return@map w
        val path = w.hdIndex?.takeIf { it in 0 until Int.MAX_VALUE }?.let { "${w.typeEnum().pathPrefix}/$it" }
        val matches = master != null && path != null && w.derivationPath == path &&
            w.addressType in listOf("LEGACY", "SEGWIT") && runCatching {
                val child = master.derivePath(path)
                child.key32.toHex().equals(w.privateKeyHex, ignoreCase = true) &&
                    CoinAddress.addressFromPubKey(CryptoUtils.publicKeyCompressed(child.key32), w.typeEnum()) == w.address
            }.getOrDefault(false)
        if (matches) w else w.copy(derivationPath = null, hdIndex = null)
    }
    val minimumNextIndex = reconciled.mapNotNull { it.hdIndex }.maxOrNull()?.let { it + 1 } ?: 0
    return copy(wallets = reconciled, nextHdIndex = maxOf(0, nextHdIndex, minimumNextIndex))
}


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
        const val REPLACE_ROOT_WARNING = "A different HD recovery phrase or BIP-39 passphrase is already set. Confirm replace to use the new root. Existing wallet keys will be retained as independent keys; the new phrase will NOT recover them. Export their private keys separately."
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

    /** Distinguish an intentionally empty wallet from an unreadable persisted vault. */
    private fun readEnvelope(): EncryptedEnvelope {
        val env = json.decodeFromString<EncryptedEnvelope>(vaultFile.readText())
        require(!(env.encrypted && env.keystoreEncrypted)) { "Invalid wallet vault envelope: conflicting encryption modes" }
        if (env.encrypted || env.keystoreEncrypted) {
            require(env.plain == null && !env.ivHex.isNullOrBlank() && !env.ciphertextHex.isNullOrBlank() &&
                (!env.encrypted || !env.saltHex.isNullOrBlank())) { "Invalid wallet vault envelope: incomplete encrypted payload" }
        } else {
            require(env.plain != null && env.saltHex == null && env.ivHex == null && env.ciphertextHex == null &&
                env.kdfIterations == null) { "Invalid wallet vault envelope: missing or conflicting plaintext payload" }
        }
        return env
    }

    @Synchronized
    fun isEncrypted(): Boolean {
        if (!vaultFile.exists()) return false
        return runCatching {
            readEnvelope().encrypted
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
        val env = readEnvelope()
        val data = when {
            env.encrypted -> {
                val pass = cachedPassphrase ?: error("Vault is locked — enter your passphrase to unlock")
                decrypt(env, pass).data
            }
            env.keystoreEncrypted -> decryptWithKeystore(env)
            else -> requireNotNull(env.plain) { "Wallet vault payload is missing" }
        }
        val reconciled = data.reconcileHdOwnership()
        cachedData = reconciled
        return reconciled
    }

    @Synchronized
    fun save(data: VaultData) {
        val pass = cachedPassphrase
        if (vaultFile.exists()) {
            val env = readEnvelope()
            require(!env.encrypted || pass != null) { "Vault is locked — refusing to overwrite it" }
            // A structurally valid but unreadable Keystore vault is still existing wallet data.
            if (cachedData == null) load()
        }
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
            val env = readEnvelope()
            decrypt(env, passphrase)
            true
        }.getOrDefault(false)
    }

    @Synchronized
    fun unlock(passphrase: String): VaultData {
        require(passphrase.isNotEmpty()) { "Enter your vault passphrase" }
        if (!isEncrypted()) return load()
        val env = readEnvelope()
        val iterations = env.kdfIterations ?: LEGACY_PBKDF2_ITERATIONS
        require(iterations in MIN_PBKDF2_ITERATIONS..MAX_PBKDF2_ITERATIONS) {
            "Unsupported vault KDF iteration count: $iterations"
        }
        val result = try {
            decrypt(env, passphrase)
        } catch (_: Exception) {
            error("Wrong passphrase — please check and try again")
        }
        val reconciled = result.data.reconcileHdOwnership()
        // Complete any required durable migration before exposing the unlocked cache.
        if (iterations < CURRENT_PBKDF2_ITERATIONS || !result.usedAad || reconciled != result.data) {
            saveWithPassphrase(reconciled, passphrase)
        }
        cachedPassphrase = passphrase
        cachedData = reconciled
        return reconciled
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
        require(current.hdMnemonic == null || bip39Passphrase.isEmpty() ||
            current.matchesHdRoot(current.hdMnemonic, bip39Passphrase)) {
            "An HD seed already exists. Restore its recovery phrase to change its BIP-39 passphrase."
        }
        val phrase = current.hdMnemonic ?: Bip39.generateMnemonic(12)
        val effectivePassphrase = if (current.hdMnemonic == null) bip39Passphrase else current.hdPassphrase
        val updated = current.copy(hdMnemonic = phrase, hdPassphrase = effectivePassphrase,
            nextHdIndex = if (current.hdMnemonic == null) 0 else current.nextHdIndex)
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
        expectedCurrent: VaultData? = null,
    ): VaultData {
        val normalized = Bip39.validate(mnemonic).getOrThrow()
        val seed = Bip39.mnemonicToSeed(normalized, bip39Passphrase)
        val master = ExtendedKey.fromSeed(seed)

        val current = load()
        require(expectedCurrent == null || current == expectedCurrent) {
            "The vault changed during recovery. No wallets were changed; try again."
        }
        val replacingSeed = current.hdMnemonic != null && !current.matchesHdRoot(normalized, bip39Passphrase)
        if (replacingSeed && !replaceExisting) {
            throw IllegalStateException(REPLACE_ROOT_WARNING)
        }

        // Never discard local keys on seed replacement. Previous HD keys become
        // independent wallets, which must be backed up individually.
        val baseWallets = if (replacingSeed) {
            current.wallets.map { it.copy(derivationPath = null, hdIndex = null) }
        } else {
            current.wallets
        }
        val ordered = baseWallets.associateBy { it.address }.toMutableMap()

        val targets = if (discovered.isEmpty()) {
            listOf(CoinAddress.AddressType.SEGWIT to 0)
        } else {
            discovered
        }

        var maxIdx = if (replacingSeed && replaceExisting) 0 else current.nextHdIndex
        for ((type, idx) in targets) {
            require(idx >= 0 && idx < Int.MAX_VALUE) { "Invalid recovery index" }
            val path = "${type.pathPrefix}/$idx"
            val child = master.derivePath(path)
            val pub = CryptoUtils.publicKeyCompressed(child.key32)
            val addr = CoinAddress.addressFromPubKey(pub, type)
            val existing = ordered[addr]
            require(existing == null || existing.privateKeyHex.equals(child.key32.toHex(), ignoreCase = true)) {
                "Existing wallet key differs from the recovered address. No wallets were changed."
            }
            ordered[addr] = LocalWallet(
                label = existing?.label ?: if (idx == 0 && ordered.isEmpty()) "Main Wallet" else "Recovered ${type.label} #$idx",
                address = addr,
                addressType = type.name,
                privateKeyHex = child.key32.toHex(),
                publicKeyHex = pub.toHex(),
                derivationPath = path,
                hdIndex = idx,
            )
            if (idx + 1 > maxIdx) maxIdx = idx + 1
        }

        val next = VaultData(
            hdMnemonic = normalized,
            hdPassphrase = bip39Passphrase,
            nextHdIndex = maxIdx,
            wallets = ordered.values.sortedWith(compareBy({ it.hdIndex ?: Int.MAX_VALUE }, { it.address })),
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
        val phrase = Bip39.validate(requireNotNull(data.hdMnemonic)).getOrThrow()
        require(data.nextHdIndex in 0 until Int.MAX_VALUE) { "No further HD indices are available" }
        val master = ExtendedKey.fromSeed(Bip39.mnemonicToSeed(phrase, data.hdPassphrase))
        var idx = data.nextHdIndex
        val wallets = data.wallets.toMutableList()
        while (idx < Int.MAX_VALUE) {
            val path = "${type.pathPrefix}/$idx"
            val child = master.derivePath(path)
            val pub = CryptoUtils.publicKeyCompressed(child.key32)
            val addr = CoinAddress.addressFromPubKey(pub, type)
            val existingIndex = wallets.indexOfFirst { it.address == addr }
            if (existingIndex >= 0) {
                // A former root's preserved independent key can belong to this root again.
                // Reattach correct derivation metadata, but never add a duplicate address.
                val existing = wallets[existingIndex]
                require(existing.privateKeyHex.equals(child.key32.toHex(), ignoreCase = true)) {
                    "Existing wallet key differs from the derived address"
                }
                wallets[existingIndex] = existing.copy(derivationPath = path, hdIndex = idx)
                idx++
                continue
            }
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
                wallets = (wallets + w).sortedWith(compareBy({ it.hdIndex ?: Int.MAX_VALUE }, { it.address })),
            )
            return next to w
        }
        error("No further HD indices are available")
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
