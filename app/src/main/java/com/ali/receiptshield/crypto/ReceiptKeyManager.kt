package com.ali.receiptshield.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Manages ReceiptShield RSA signing identities in Android Keystore.
 *
 * The no-argument methods intentionally continue using the original
 * ReceiptShield_Signing_Key_V1 alias for compatibility with documents
 * created by older ReceiptShield versions.
 *
 * Issuer-specific overloads use a separate deterministic Keystore alias
 * for each issuer ID. The issuer ID is never stored directly in the alias.
 */
class ReceiptKeyManager {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val LEGACY_KEY_ALIAS = "ReceiptShield_Signing_Key_V1"
        private const val ISSUER_KEY_ALIAS_PREFIX =
            "ReceiptShield_Signing_Key_V1_ISSUER_"
        private const val SIGNATURE_ALGORITHM = "SHA256withRSA"
        private const val RSA_KEY_SIZE = 2048
    }

    private fun getKeyStore(): KeyStore {
        return KeyStore.getInstance(ANDROID_KEYSTORE).apply {
            load(null)
        }
    }

    /**
     * Returns the original application signing key.
     * Kept unchanged for backward compatibility with existing callers
     * and previously issued RS_V4 documents.
     */
    @Synchronized
    fun getOrCreateKeyPair(): KeyPair {
        return getOrCreateKeyPairForAlias(LEGACY_KEY_ALIAS)
    }

    /**
     * Returns a signing key dedicated to the supplied issuer ID.
     * Different issuer IDs resolve to different Android Keystore aliases.
     */
    @Synchronized
    fun getOrCreateKeyPair(issuerId: String): KeyPair {
        val alias = issuerAlias(issuerId)
        return getOrCreateKeyPairForAlias(alias)
    }

    @Synchronized
    private fun getOrCreateKeyPairForAlias(alias: String): KeyPair {
        val keyStore = getKeyStore()

        val existingPrivateKey = keyStore.getKey(alias, null) as? PrivateKey
        val existingCertificate = keyStore.getCertificate(alias)

        if (existingPrivateKey != null && existingCertificate != null) {
            return KeyPair(existingCertificate.publicKey, existingPrivateKey)
        }

        // Do not silently replace a partially present entry. That could
        // orphan a public key already distributed to trusted verifiers.
        if (existingPrivateKey != null || existingCertificate != null) {
            throw IllegalStateException(
                "Android Keystore contains an incomplete signing-key entry: $alias"
            )
        }

        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_RSA,
            ANDROID_KEYSTORE
        )

        val specification = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setKeySize(RSA_KEY_SIZE)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setUserAuthenticationRequired(false)
            .build()

        generator.initialize(specification)
        return generator.generateKeyPair()
    }

    /** Signs with the legacy application key. */
    fun sign(data: ByteArray): String {
        return signWithKeyPair(data, getOrCreateKeyPair())
    }

    /** Signs with the key belonging to the supplied issuer ID. */
    fun sign(data: ByteArray, issuerId: String): String {
        return signWithKeyPair(data, getOrCreateKeyPair(issuerId))
    }

    /** Signs UTF-8 text with the legacy application key. */
    fun sign(data: String): String {
        require(data.isNotEmpty()) { "Cannot sign empty data." }
        return sign(data.toByteArray(StandardCharsets.UTF_8))
    }

    /** Signs UTF-8 text with the key belonging to the supplied issuer ID. */
    fun sign(data: String, issuerId: String): String {
        require(data.isNotEmpty()) { "Cannot sign empty data." }
        return sign(data.toByteArray(StandardCharsets.UTF_8), issuerId)
    }

    private fun signWithKeyPair(data: ByteArray, keyPair: KeyPair): String {
        require(data.isNotEmpty()) { "Cannot sign empty data." }

        val signer = Signature.getInstance(SIGNATURE_ALGORITHM)
        signer.initSign(keyPair.private)
        signer.update(data)

        return Base64.encodeToString(signer.sign(), Base64.NO_WRAP)
    }

    /** Verifies using the supplied public key; no local private key is needed. */
    fun verify(
        data: ByteArray,
        signatureBase64: String,
        publicKeyBase64: String
    ): Boolean {
        return try {
            if (data.isEmpty() || signatureBase64.isBlank() || publicKeyBase64.isBlank()) {
                return false
            }

            val publicKeyBytes = Base64.decode(
                publicKeyBase64,
                Base64.DEFAULT
            )
            val signatureBytes = Base64.decode(
                signatureBase64,
                Base64.DEFAULT
            )

            val publicKey = KeyFactory.getInstance("RSA").generatePublic(
                X509EncodedKeySpec(publicKeyBytes)
            )

            val verifier = Signature.getInstance(SIGNATURE_ALGORITHM)
            verifier.initVerify(publicKey)
            verifier.update(data)
            verifier.verify(signatureBytes)
        } catch (_: Exception) {
            false
        }
    }

    fun verify(
        data: String,
        signatureBase64: String,
        publicKeyBase64: String
    ): Boolean {
        if (data.isEmpty()) return false
        return verify(
            data.toByteArray(StandardCharsets.UTF_8),
            signatureBase64,
            publicKeyBase64
        )
    }

    /** Returns the legacy application's public key. */
    fun getPublicKeyBase64(): String {
        return Base64.encodeToString(
            getOrCreateKeyPair().public.encoded,
            Base64.NO_WRAP
        )
    }

    /** Returns the public key belonging to the supplied issuer ID. */
    fun getPublicKeyBase64(issuerId: String): String {
        return Base64.encodeToString(
            getOrCreateKeyPair(issuerId).public.encoded,
            Base64.NO_WRAP
        )
    }

    /** Returns the SHA-256 fingerprint of the issuer-specific public key. */
    fun getPublicKeyFingerprint(issuerId: String): String {
        val publicKeyBytes = getOrCreateKeyPair(issuerId).public.encoded
        val digest = MessageDigest.getInstance("SHA-256").digest(publicKeyBytes)
        return digest.joinToString("") { "%02X".format(it) }
    }

    private fun issuerAlias(issuerId: String): String {
        val normalizedIssuerId = issuerId.trim()
        require(normalizedIssuerId.isNotEmpty()) {
            "Issuer ID cannot be empty when requesting an issuer-specific key."
        }

        val digest = MessageDigest.getInstance("SHA-256").digest(
            normalizedIssuerId.toByteArray(StandardCharsets.UTF_8)
        )
        val issuerToken = digest.joinToString("") { "%02x".format(it) }
        return ISSUER_KEY_ALIAS_PREFIX + issuerToken
    }
}
