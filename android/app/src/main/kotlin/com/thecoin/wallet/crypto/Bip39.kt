package com.thecoin.wallet.crypto

import java.text.Normalizer
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Standard BIP-39 English mnemonic generator, validator, and PBKDF2-HMAC-SHA512 seed derivation.
 * Loads the official 2048-word list from classpath `/bip39_english.txt`.
 */
object Bip39 {
    private val wordList: List<String> by lazy {
        val stream = Bip39::class.java.getResourceAsStream("/bip39_english.txt")
            ?: error("Missing /bip39_english.txt resource")
        stream.bufferedReader(Charsets.UTF_8).useLines { lines ->
            lines.map { it.trim() }.filter { it.isNotEmpty() }.toList()
        }.also {
            require(it.size == 2048) { "Expected 2048 BIP39 words, found ${it.size}" }
        }
    }

    private val wordIndex: Map<String, Int> by lazy {
        wordList.withIndex().associate { it.value to it.index }
    }

    /** Generate a fresh 12-word (128-bit) or 24-word (256-bit) BIP-39 recovery phrase. */
    fun generateMnemonic(wordCount: Int = 12): String {
        val entropyBytes = when (wordCount) {
            12 -> 16
            24 -> 32
            else -> error("Unsupported BIP39 word count: $wordCount (use 12 or 24)")
        }
        return mnemonicFromEntropy(CryptoUtils.randomBytes(entropyBytes))
    }

    fun mnemonicFromEntropy(entropy: ByteArray): String {
        require(entropy.size in listOf(16, 20, 24, 28, 32)) { "Invalid BIP39 entropy size" }
        val csBits = entropy.size / 4
        val hash = CryptoUtils.sha256(entropy)
        val totalBits = entropy.size * 8 + csBits
        val words = ArrayList<String>(totalBits / 11)

        var bitPos = 0
        while (bitPos < totalBits) {
            var idx = 0
            for (b in 0 until 11) {
                val p = bitPos + b
                val bit = if (p < entropy.size * 8) {
                    (entropy[p / 8].toInt() ushr (7 - (p % 8))) and 1
                } else {
                    val cp = p - entropy.size * 8
                    (hash[cp / 8].toInt() ushr (7 - (cp % 8))) and 1
                }
                idx = (idx shl 1) or bit
            }
            words.add(wordList[idx])
            bitPos += 11
        }
        return words.joinToString(" ")
    }

    fun normalize(mnemonic: String): String =
        Normalizer.normalize(mnemonic, Normalizer.Form.NFKD)
            .trim()
            .lowercase()
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }
            .joinToString(" ")

    /** Validate word count, dictionary membership, and SHA-256 checksum bits. */
    fun validate(mnemonic: String): Result<String> = runCatching {
        val normalized = normalize(mnemonic)
        val words = normalized.split(' ')
        require(words.size in listOf(12, 15, 18, 21, 24)) {
            "Recovery phrase must be 12 or 24 words (got ${words.size})"
        }
        val indices = words.map { w ->
            wordIndex[w] ?: error("Unknown BIP39 word: '$w'")
        }
        val totalBits = words.size * 11
        val csBits = totalBits / 33
        val entBits = totalBits - csBits
        val entropy = ByteArray(entBits / 8)
        var csExtracted = 0

        for (i in indices.indices) {
            val v = indices[i]
            for (b in 0 until 11) {
                val bit = (v ushr (10 - b)) and 1
                val pos = i * 11 + b
                if (pos < entBits) {
                    if (bit == 1) {
                        entropy[pos / 8] = (entropy[pos / 8].toInt() or (1 shl (7 - (pos % 8)))).toByte()
                    }
                } else {
                    csExtracted = (csExtracted shl 1) or bit
                }
            }
        }
        val hash = CryptoUtils.sha256(entropy)
        val expectedCs = (hash[0].toInt() and 0xFF) ushr (8 - csBits)
        require(csExtracted == expectedCs) { "Invalid BIP39 recovery phrase checksum — check word order" }
        normalized
    }

    fun normalizePassphrase(passphrase: String): String = Normalizer.normalize(passphrase, Normalizer.Form.NFKD)

    /** Derive the standard 64-byte BIP-39 master seed using PBKDF2-HMAC-SHA512 (2048 iterations). */
    fun mnemonicToSeed(mnemonic: String, passphrase: String = ""): ByteArray {
        val normalizedMnemonic = Normalizer.normalize(normalize(mnemonic), Normalizer.Form.NFKD)
        val normalizedPassphrase = normalizePassphrase(passphrase)
        val salt = ("mnemonic$normalizedPassphrase").toByteArray(Charsets.UTF_8)
        val spec = PBEKeySpec(normalizedMnemonic.toCharArray(), salt, 2048, 512)
        return try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}
