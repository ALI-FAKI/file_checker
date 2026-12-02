package com.ali.receiptshield.crypto

import android.util.Base64
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Exports public issuer identity packages for RS_V4 verification.
 *
 * Private signing keys remain inside Android Keystore and are never exported.
 * Registration packages use the issuer-specific key so the exported public
 * key matches the key used by ReceiptSecurityManager when that issuer signs.
 */
class IssuerKeyExporter(
    private val keyManager: ReceiptKeyManager = ReceiptKeyManager()
) {

    /**
     * Creates a shareable issuer registration package.
     * The issuer-specific public key is exported; no private key is included.
     */
    fun exportRegistrationPackage(issuerId: String): String {
        val cleanIssuerId = issuerId.trim()
        require(cleanIssuerId.isNotEmpty()) {
            "Issuer ID cannot be empty."
        }

        val publicKeyBase64 = keyManager.getPublicKeyBase64(cleanIssuerId)
        val publicKeyBytes = Base64.decode(publicKeyBase64, Base64.DEFAULT)
        val fingerprint = calculateFingerprint(publicKeyBytes)

        return JSONObject().apply {
            put("format", "RECEIPTSHIELD_ISSUER_V1")
            put("protocol", RECEIPT_VERSION_V4)
            put("issuerId", cleanIssuerId)
            put("publicKey", publicKeyBase64)
            put("fingerprint", fingerprint)
        }.toString(4)
    }

    /** Returns the fingerprint for the supplied issuer's signing key. */
    fun getPublicKeyFingerprint(issuerId: String): String {
        val cleanIssuerId = issuerId.trim()
        require(cleanIssuerId.isNotEmpty()) {
            "Issuer ID cannot be empty."
        }

        val publicKeyBase64 = keyManager.getPublicKeyBase64(cleanIssuerId)
        val publicKeyBytes = Base64.decode(publicKeyBase64, Base64.DEFAULT)
        return calculateFingerprint(publicKeyBytes)
    }

    /**
     * Legacy compatibility method. Existing callers that have not yet been
     * updated continue to receive the fingerprint of the original legacy key.
     */
    fun getPublicKeyFingerprint(): String {
        val publicKeyBase64 = keyManager.getPublicKeyBase64()
        val publicKeyBytes = Base64.decode(publicKeyBase64, Base64.DEFAULT)
        return calculateFingerprint(publicKeyBytes)
    }

    private fun calculateFingerprint(publicKeyBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(publicKeyBytes)
        return digest.joinToString("") { "%02X".format(it) }
    }
}
