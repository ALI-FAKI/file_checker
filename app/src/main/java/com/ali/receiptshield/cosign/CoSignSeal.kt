package com.ali.receiptshield.cosign

import android.graphics.Color
import android.util.Base64
import com.ali.receiptshield.crypto.ReceiptKeyManager
import com.ali.receiptshield.crypto.TrustedIssuerRegistry
import org.json.JSONObject

/**
 * A co-signer's seal: a small QR code a signer can place on a document, like a
 * stamp. It carries who signed, when, and for which document, signed with that
 * person's own key. Anyone can scan it to check it.
 *
 * It is separate from the document's own QR code, which is never changed.
 */
object CoSignSeal {

    private const val TYPE = "RS_V4_COSIGN"

    class Seal(
        val receiptId: String,
        val issuerId: String,
        val timestampMillis: Long,
        val originalDocSha256: String,
        val publicKeyBase64: String,
        val signatureBase64: String
    )

    class SealCheck(
        val title: String,
        val message: String,
        val color: Int,
        val untrustedIssuerId: String? = null,
        val untrustedPublicKeyBase64: String? = null
    )

    /** Builds the text that goes inside the seal's QR code, signed by [issuerId]. */
    fun create(
        keyManager: ReceiptKeyManager,
        receiptId: String,
        originalDocSha256: String,
        issuerId: String,
        timestampMillis: Long
    ): String {
        val publicKey = keyManager.getPublicKeyBase64(issuerId)
        val signature = keyManager.sign(
            signingBytes(receiptId, issuerId, timestampMillis, originalDocSha256),
            issuerId
        )

        return JSONObject().apply {
            put("t", TYPE)
            put("v", 1)
            put("rid", receiptId)
            put("iss", issuerId)
            put("ts", timestampMillis)
            put("dh", originalDocSha256)
            put("pk", publicKey)
            put("sig", signature)
        }.toString()
    }

    /** Returns the seal if [raw] is one, otherwise null. */
    fun parse(raw: String): Seal? {
        return try {
            val json = JSONObject(raw)
            if (json.optString("t") != TYPE) return null

            Seal(
                receiptId = json.getString("rid"),
                issuerId = json.getString("iss"),
                timestampMillis = json.getLong("ts"),
                originalDocSha256 = json.getString("dh"),
                publicKeyBase64 = json.getString("pk"),
                signatureBase64 = json.getString("sig")
            )
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Checks a scanned seal. Returns null if [raw] is not a seal at all, so the
     * caller can carry on treating it as an ordinary document QR code.
     */
    fun check(
        raw: String,
        registry: TrustedIssuerRegistry,
        formatDate: (Long) -> String
    ): SealCheck? {
        val seal = parse(raw) ?: return null

        val red = Color.rgb(198, 40, 40)
        val orange = Color.rgb(245, 124, 0)
        val green = Color.rgb(46, 125, 50)

        val summary = "Signer: ${seal.issuerId}\n" +
            "Signed on: ${formatDate(seal.timestampMillis)}\n" +
            "Receipt ID: ${seal.receiptId}"

        val valid = try {
            ReceiptKeyManager().verify(
                data = signingBytes(seal.receiptId, seal.issuerId, seal.timestampMillis, seal.originalDocSha256),
                signatureBase64 = seal.signatureBase64,
                publicKeyBase64 = seal.publicKeyBase64
            )
        } catch (_: Exception) {
            false
        }

        if (!valid) {
            return SealCheck(
                title = "INVALID SEAL",
                message = "The signature inside this seal could not be verified. Do not rely on it.\n\n" +
                    "$summary\n\nRESULT: SEAL INVALID.",
                color = red
            )
        }

        // An ID that is already trusted with a different key may be an impostor.
        val normalizedKey = normalizeKey(seal.publicKeyBase64)
        val conflicts = normalizedKey != null && registry.getAllTrustedIssuers().any {
            it.issuerId == seal.issuerId && it.publicKey != normalizedKey
        }
        if (conflicts) {
            return SealCheck(
                title = "SEAL DOES NOT MATCH THIS SIGNER",
                message = "This phone already trusts a different key for '${seal.issuerId}', " +
                    "so this seal may not really be from them.\n\n$summary\n\nRESULT: NOT TRUSTED.",
                color = red
            )
        }

        val trusted = try {
            registry.isTrustedIssuer(seal.issuerId, seal.publicKeyBase64)
        } catch (_: Exception) {
            false
        }

        if (!trusted) {
            return SealCheck(
                title = "SEAL VALID — SIGNER NOT TRUSTED",
                message = "The seal's signature is valid, but this phone has not trusted this signer yet.\n\n" +
                    "$summary\n\nTap \"Trust Issuer\" below only if you expect a document from them.\n\n" +
                    "RESULT: SEAL VALID — SIGNER NOT TRUSTED.",
                color = orange,
                untrustedIssuerId = seal.issuerId,
                untrustedPublicKeyBase64 = seal.publicKeyBase64
            )
        }

        return SealCheck(
            title = "SEAL VALID — TRUSTED SIGNER",
            message = "$summary\n\n" +
                "Live scan checks this seal only. To check the whole document, use Pick File to Verify.\n\n" +
                "RESULT: SEAL VERIFIED.",
            color = green
        )
    }

    private fun signingBytes(
        receiptId: String,
        issuerId: String,
        timestampMillis: Long,
        originalDocSha256: String
    ): ByteArray {
        return "RS_V4_COSIGN_SEAL\n$receiptId\n$issuerId\n$timestampMillis\n$originalDocSha256"
            .toByteArray(Charsets.UTF_8)
    }

    private fun normalizeKey(publicKeyBase64: String): String? {
        return try {
            Base64.encodeToString(Base64.decode(publicKeyBase64, Base64.DEFAULT), Base64.NO_WRAP)
        } catch (_: Exception) {
            null
        }
    }
}
