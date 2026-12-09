package com.thecoin.wallet.data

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
import javax.crypto.Cipher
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
    val nextHdIndex: Int = 0,
    val wallets: List<LocalWallet> = emptyList(),
)

@Serializable
private data class EncryptedEnvelope(
    val encrypted: Boolean,
    val saltHex: String? = null,
    val ivHex: String? = null,
    val ciphertextHex: String? = null,
    val plain: VaultData? = null,
)

/**
 * Local non-custodial wallet vault supporting optional AES-256-GCM + PBKDF2-HMAC-SHA256
 * (100,000 rounds) passphrase encryption. Private keys never leave the device.
 */
class WalletVault(private val vaultFile: File) {
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = true }
    private var cachedPassphrase: String? = null
    private var cachedData: VaultData? = null

    fun exists(): Boolean = vaultFile.exists()

    fun isEncrypted(): Boolean {
        if (!vaultFile.exists()) return false
        return runCatching {
            json.decodeFromString<EncryptedEnvelope>(vaultFile.readText()).encrypted
        }.getOrDefault(false)
    }

    fun isUnlocked(): Boolean = !isEncrypted() || cachedPassphrase != null

    fun load(): VaultData {
        cachedData?.let { return it }
        if (!vaultFile.exists()) {
            val empty = VaultData()
            cachedData = empty
            return empty
        }
        val env = json.decodeFromString<EncryptedEnvelope>(vaultFile.readText())
        val data = if (!env.encrypted) {
            env.plain ?: VaultData()
        } else {
            val pass = cachedPassphrase ?: error("Vault is locked — enter your passphrase to unlock")
            decrypt(env, pass)
        }
        cachedData = data
        return data
    }

    fun save(data: VaultData) {
        vaultFile.parentFile?.mkdirs()
        val env = if (cachedPassphrase != null) {
            encrypt(data, cachedPassphrase!!)
        } else {
            EncryptedEnvelope(encrypted = false, plain = data)
        }
        val tmp = File(vaultFile.parentFile, "${vaultFile.name}.tmp")
        tmp.writeText(json.encodeToString(env))
        if (!tmp.renameTo(vaultFile)) {
            vaultFile.writeText(tmp.readText())
            tmp.delete()
        }
        cachedData = data
    }

    fun encryptWithPassphrase(passphrase: String) {
        require(passphrase.length >= 8) { "Passphrase must be at least 8 characters" }
        val current = load()
        cachedPassphrase = passphrase
        save(current)
    }

    fun unlock(passphrase: String): VaultData {
        require(passphrase.isNotEmpty()) { "Enter your vault passphrase" }
        if (!isEncrypted()) return load()
        val env = json.decodeFromString<EncryptedEnvelope>(vaultFile.readText())
        val data = try {
            decrypt(env, passphrase)
        } catch (_: Exception) {
            error("Wrong passphrase — please check and try again")
        }
        cachedPassphrase = passphrase
        cachedData = data
        return data
    }

    fun lock() {
        require(isEncrypted()) { "Encrypt your vault with a passphrase before locking" }
        cachedPassphrase = null
        cachedData = null
    }

    fun createQuickHdWallet(label: String = "Main Miner"): Pair<String, LocalWallet> {
        val current = load()
        val phrase = current.hdMnemonic ?: Bip39.generateMnemonic(12)
        val updated = current.copy(hdMnemonic = phrase)
        val (nextData, wallet) = deriveNext(updated, label, CoinAddress.AddressType.SEGWIT)
        save(nextData)
        return phrase to wallet
    }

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

    fun restoreFromMnemonic(
        mnemonic: String,
        discovered: List<Pair<CoinAddress.AddressType, Int>> = emptyList(),
    ): VaultData {
        val normalized = Bip39.validate(mnemonic).getOrThrow()
        val seed = Bip39.mnemonicToSeed(normalized)
        val master = ExtendedKey.fromSeed(seed)

        val current = load()
        val existingByAddr = current.wallets.associateBy { it.address }.toMutableMap()
        val ordered = current.wallets.toMutableList()

        val targets = if (discovered.isEmpty()) {
            listOf(CoinAddress.AddressType.SEGWIT to 0)
        } else {
            discovered
        }

        var maxIdx = current.nextHdIndex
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
            nextHdIndex = maxIdx,
            wallets = ordered.sortedWith(compareBy({ it.hdIndex ?: Int.MAX_VALUE }, { it.address })),
        )
        save(next)
        return next
    }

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
        val master = ExtendedKey.fromSeed(Bip39.mnemonicToSeed(phrase))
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

    private fun deriveAesKey(passphrase: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, 100_000, 256)
        val sk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        return SecretKeySpec(sk, "AES")
    }

    private fun encrypt(data: VaultData, passphrase: String): EncryptedEnvelope {
        val salt = CryptoUtils.randomBytes(16)
        val iv = CryptoUtils.randomBytes(12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, deriveAesKey(passphrase, salt), GCMParameterSpec(128, iv))
        val ct = cipher.doFinal(json.encodeToString(data).toByteArray(Charsets.UTF_8))
        return EncryptedEnvelope(
            encrypted = true,
            saltHex = salt.toHex(),
            ivHex = iv.toHex(),
            ciphertextHex = ct.toHex(),
        )
    }

    private fun decrypt(env: EncryptedEnvelope, passphrase: String): VaultData {
        val salt = requireNotNull(env.saltHex).hexToBytes()
        val iv = requireNotNull(env.ivHex).hexToBytes()
        val ct = requireNotNull(env.ciphertextHex).hexToBytes()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, deriveAesKey(passphrase, salt), GCMParameterSpec(128, iv))
        val plain = cipher.doFinal(ct).toString(Charsets.UTF_8)
        return json.decodeFromString(plain)
    }
}
