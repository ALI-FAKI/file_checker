package com.ali.receiptshield.crypto

import android.graphics.Bitmap
import android.graphics.Color
import android.util.Log
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.InvertedLuminanceSource
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import java.io.InputStream
import java.security.MessageDigest
import java.util.EnumMap
import java.util.UUID

class ReceiptSecurityManager(
    private val keyManager: ReceiptKeyManager = ReceiptKeyManager()
) {

    companion object {
        private const val TAG = "ReceiptSecurityManager"
        private val SHA256_REGEX = Regex("^[0-9a-f]{64}$")

        private val QR_DECODE_HINTS: Map<DecodeHintType, Any> by lazy {
            EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
                put(DecodeHintType.POSSIBLE_FORMATS, listOf(BarcodeFormat.QR_CODE))
                put(DecodeHintType.TRY_HARDER, true)
            }
        }
    }

    fun sha256Bytes(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(bytes).joinToString("") { "%02x".format(it) }
    }

    fun hashInputStream(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)

        var bytesRead = input.read(buffer)

        while (bytesRead != -1) {
            digest.update(buffer, 0, bytesRead)
            bytesRead = input.read(buffer)
        }

        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * Computes the stable manifest digest used by the QR payload.
     *
     * Artifact records, the multi-signature list, and the legacy
     * single-signature field are all excluded, because they are only
     * available after the document is stamped and co-signed.
     *
     * Excluding both signature fields guarantees that the stable digest
     * is byte-identical for old (single-sig) and new (multi-sig) documents.
     */
    fun computeManifestSha256(manifest: IntegrityManifestV4): String {
        val stableManifest = manifest.copy(
            injectedArtifacts = emptyList(),
            signatures = emptyList(),
            finalManifestSignatureBase64 = ""
        )

        return sha256Bytes(stableManifest.toCanonicalBytes())
    }

    /**
     * Preserves the legacy signing path for the original manifest issuer.
     * Existing RS_V4 documents and the initial stamping workflow continue
     * to use the original ReceiptShield_Signing_Key_V1 key.
     */
    fun signFinalManifestV4(
        manifest: IntegrityManifestV4
    ): IntegrityManifestV4 {
        return signFinalManifestV4Internal(
            manifest = manifest,
            signerIssuerId = manifest.issuerId,
            useIssuerSpecificKey = false
        )
    }

    /**
     * Adds a co-signature using the dedicated Android Keystore key for
     * signerIssuerId. The original manifest issuerId is never modified.
     */
    fun signFinalManifestV4(
        manifest: IntegrityManifestV4,
        signerIssuerId: String
    ): IntegrityManifestV4 {
        return signFinalManifestV4Internal(
            manifest = manifest,
            signerIssuerId = signerIssuerId,
            useIssuerSpecificKey = true
        )
    }

    /**
     * Adds a co-signature that also records the document exactly as the signer
     * left it after drawing a visible signature on it. The digest is covered by
     * the signature, so it cannot be changed afterwards.
     */
    fun signFinalManifestV4(
        manifest: IntegrityManifestV4,
        signerIssuerId: String,
        documentDigestSha256: String
    ): IntegrityManifestV4 {
        return signFinalManifestV4Internal(
            manifest = manifest,
            signerIssuerId = signerIssuerId,
            useIssuerSpecificKey = true,
            documentDigestSha256 = documentDigestSha256
        )
    }

    private fun signFinalManifestV4Internal(
        manifest: IntegrityManifestV4,
        signerIssuerId: String,
        useIssuerSpecificKey: Boolean,
        documentDigestSha256: String = ""
    ): IntegrityManifestV4 {

        require(manifest.version == RECEIPT_VERSION_V4) {
            "Cannot sign an unsupported manifest version."
        }

        require(manifest.receiptId.isNotBlank()) {
            "Manifest receipt ID is missing."
        }

        require(manifest.issuerId.isNotBlank()) {
            "Manifest issuer ID is missing."
        }

        val cleanSignerIssuerId = signerIssuerId.trim()
        require(cleanSignerIssuerId.isNotBlank()) {
            "Signer issuer ID is missing."
        }

        require(
            SHA256_REGEX.matches(manifest.originalDocSha256.lowercase())
        ) {
            "Manifest original document hash is invalid."
        }

        require(manifest.injectedArtifacts.isNotEmpty()) {
            "Cannot sign a completed manifest without artifact records."
        }

        manifest.injectedArtifacts.forEach { artifact ->
            require(artifact.identifier.isNotBlank()) {
                "Manifest contains an artifact with an empty identifier."
            }

            require(
                SHA256_REGEX.matches(artifact.digestSha256.lowercase())
            ) {
                "Manifest contains an invalid artifact digest: ${artifact.identifier}"
            }
        }

        val cleanDigest = documentDigestSha256.trim().lowercase()
        require(cleanDigest.isEmpty() || SHA256_REGEX.matches(cleanDigest)) {
            "Document digest is invalid."
        }

        return try {
            // The canonical signing bytes exclude the signatures array and
            // the legacy single-signature field. Thus, adding this signature
            // does not invalidate prior signers.
            val signingBytes = withDocumentDigest(
                manifest.toFinalManifestSigningBytes(),
                cleanDigest
            )

            val signature = if (useIssuerSpecificKey) {
                keyManager.sign(signingBytes, cleanSignerIssuerId)
            } else {
                keyManager.sign(signingBytes)
            }

            require(signature.isNotBlank()) {
                "Final manifest signing returned an empty signature."
            }

            val publicKey = if (useIssuerSpecificKey) {
                keyManager.getPublicKeyBase64(cleanSignerIssuerId)
            } else {
                keyManager.getPublicKeyBase64()
            }

            require(publicKey.isNotBlank()) {
                "Signer public key is empty."
            }

            val newSignature = ManifestSignatureV4(
                issuerId = cleanSignerIssuerId,
                publicKeyBase64 = publicKey,
                signatureBase64 = signature,
                signedAtMillis = System.currentTimeMillis(),
                documentDigestSha256 = cleanDigest
            )

            manifest.copy(
                signatures = manifest.signatures + newSignature
            )
        } catch (e: Exception) {
            Log.e(TAG, "Final manifest signing failed", e)

            throw IllegalStateException(
                "Could not sign the completed integrity manifest. " +
                    "The document must not be finalized. " +
                    "Cause: ${e.message}",
                e
            )
        }
    }

    /**
     * A signer who drew a visible signature also signs the digest of the document
     * as they left it. Signers without one sign exactly the same bytes as before,
     * so existing documents keep verifying unchanged.
     */
    private fun withDocumentDigest(base: ByteArray, documentDigestSha256: String): ByteArray {
        val digest = documentDigestSha256.trim().lowercase()
        if (digest.isEmpty()) return base
        return base + "\nRS_DOC_DIGEST:$digest".toByteArray(Charsets.UTF_8)
    }

    /**
     * Verifies every signature in the manifest.
     *
     * Verifies the new multi-signature list first. If the manifest has
     * no entries in the list, falls back to verifying the legacy single
     * signature field (finalManifestSignatureBase64), which was used
     * before multi-signature support was added.
     *
     * This ensures already-stamped documents continue to verify after
     * the multi-signature upgrade.
     *
     * The `publicKeyBase64` parameter is intentionally kept for the
     * legacy path so callers that pass the QR payload's public key can
     * verify single-sig documents without modification.
     */
    fun verifyFinalManifestSignatureV4(
        manifest: IntegrityManifestV4,
        publicKeyBase64: String
    ): Boolean {

        if (manifest.version != RECEIPT_VERSION_V4) return false
        if (manifest.receiptId.isBlank()) return false
        if (manifest.issuerId.isBlank()) return false

        if (
            !SHA256_REGEX.matches(
                manifest.originalDocSha256.lowercase()
            )
        ) {
            return false
        }

        if (manifest.injectedArtifacts.isEmpty()) {
            return false
        }

        for (artifact in manifest.injectedArtifacts) {
            if (artifact.identifier.isBlank()) return false

            if (
                !SHA256_REGEX.matches(
                    artifact.digestSha256.lowercase()
                )
            ) {
                return false
            }
        }

        val signingBytes = manifest.toFinalManifestSigningBytes()

        // ----------------------------------------------------------------
        // PATH 1: Multi-signature list (current format)
        // ----------------------------------------------------------------
        if (manifest.signatures.isNotEmpty()) {
            for (sig in manifest.signatures) {
                if (sig.publicKeyBase64.isBlank()) {
                    Log.w(
                        TAG,
                        "Signature for issuer ${sig.issuerId} has empty public key"
                    )
                    return false
                }

                if (sig.signatureBase64.isBlank()) {
                    Log.w(
                        TAG,
                        "Signature for issuer ${sig.issuerId} is empty"
                    )
                    return false
                }

                val isValid = try {
                    keyManager.verify(
                        data = withDocumentDigest(signingBytes, sig.documentDigestSha256),
                        signatureBase64 = sig.signatureBase64,
                        publicKeyBase64 = sig.publicKeyBase64
                    )
                } catch (e: Exception) {
                    Log.w(TAG, "Signature verification threw for ${sig.issuerId}", e)
                    false
                }

                if (!isValid) {
                    Log.w(
                        TAG,
                        "Signature verification failed for issuer: ${sig.issuerId}"
                    )
                    return false
                }
            }

            return true
        }

        // ----------------------------------------------------------------
        // PATH 2: Legacy single-signature field (pre-multi-sig documents)
        // ----------------------------------------------------------------
        if (manifest.finalManifestSignatureBase64.isNotBlank()) {
            if (publicKeyBase64.isBlank()) {
                Log.w(TAG, "Legacy signature present but no public key provided")
                return false
            }

            return try {
                keyManager.verify(
                    data = signingBytes,
                    signatureBase64 = manifest.finalManifestSignatureBase64,
                    publicKeyBase64 = publicKeyBase64
                )
            } catch (e: Exception) {
                Log.w(TAG, "Legacy signature verification threw", e)
                false
            }
        }

        Log.w(TAG, "Manifest has no signatures to verify")
        return false
    }

    fun computePerceptualHash(bitmap: Bitmap): String {
        return try {
            if (bitmap.isRecycled || bitmap.width <= 0 || bitmap.height <= 0) {
                return ""
            }

            val resized = Bitmap.createScaledBitmap(bitmap, 9, 8, true)
            val pixels = IntArray(9 * 8)

            try {
                resized.getPixels(pixels, 0, 9, 0, 0, 9, 8)

                val hashBits = StringBuilder()

                for (y in 0 until 8) {
                    for (x in 0 until 8) {
                        val left = pixels[y * 9 + x]
                        val right = pixels[y * 9 + x + 1]

                        val leftGray = (
                            Color.red(left) +
                                Color.green(left) +
                                Color.blue(left)
                            ) / 3

                        val rightGray = (
                            Color.red(right) +
                                Color.green(right) +
                                Color.blue(right)
                            ) / 3

                        hashBits.append(
                            if (leftGray > rightGray) "1" else "0"
                        )
                    }
                }

                hashBits.toString().chunked(4).joinToString("") {
                    Integer.parseInt(it, 2).toString(16)
                }
            } finally {
                if (resized !== bitmap) {
                    resized.recycle()
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Perceptual hash failed: ${e.message}")
            ""
        }
    }

    fun isVisuallySimilar(
        hash1: String,
        hash2: String,
        tolerance: Int = 5
    ): Boolean {

        if (hash1.isEmpty() || hash2.isEmpty()) return false
        if (hash1.length != hash2.length) return false

        var distance = 0

        for (i in hash1.indices) {
            try {
                val val1 = Integer.parseInt(hash1[i].toString(), 16)
                val val2 = Integer.parseInt(hash2[i].toString(), 16)

                distance += Integer.bitCount(val1 xor val2)
            } catch (_: Exception) {
                return false
            }
        }

        return distance <= tolerance
    }

    fun createStampV4(
        receiptId: String = UUID.randomUUID().toString(),
        documentFormat: DocumentFormatV4,
        stampMode: StampModeV4,
        integrityManifest: IntegrityManifestV4,
        originalDocSha256: String,
        issuerId: String,
        qrPlacement: PlacementMetaV4? = null,
        signatureMeta: SignatureMetaV4? = null,
        timestampMillis: Long = System.currentTimeMillis(),
        nonce: String = UUID.randomUUID().toString().replace("-", "").take(16)
    ): ReceiptPayloadV4 {

        val normalizedHash = originalDocSha256.trim().lowercase()

        require(SHA256_REGEX.matches(normalizedHash)) {
            "originalDocSha256 must be a 64-character lowercase hex string. " +
                "Got: '${originalDocSha256.take(16)}...' " +
                "(length=${originalDocSha256.length})"
        }

        require(integrityManifest.version == RECEIPT_VERSION_V4) {
            "Manifest version mismatch. Expected $RECEIPT_VERSION_V4, " +
                "got ${integrityManifest.version}."
        }

        require(timestampMillis > 0L) {
            "timestampMillis must be positive. Got: $timestampMillis"
        }

        val safeIssuerId = issuerId.trim()
        require(safeIssuerId.isNotBlank()) {
            "Issuer ID is required to create an RS_V4 stamp."
        }

        // New RS_V4 stamps use the same issuer-specific key that is exported
        // in the issuer registration package and used for co-signatures.
        val publicKey = try {
            keyManager.getPublicKeyBase64(safeIssuerId)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to get public key from AndroidKeyStore", e)

            throw IllegalStateException(
                "Could not access the device signing key. " +
                    "Your document was NOT stamped. " +
                    "Cause: ${e.javaClass.simpleName}: ${e.message}",
                e
            )
        }

        if (publicKey.isBlank()) {
            throw IllegalStateException(
                "Device signing key is empty. Your document was NOT stamped."
            )
        }

        // This digest excludes post-stamping artifact records and signatures.
        val manifestSha256 = computeManifestSha256(integrityManifest)

        val unsignedPayload = ReceiptPayloadV4(
            version = RECEIPT_VERSION_V4,
            receiptId = receiptId.trim().ifEmpty {
                UUID.randomUUID().toString()
            },
            documentFormat = documentFormat,
            stampMode = stampMode,
            integrityManifest = integrityManifest,
            originalDocSha256 = normalizedHash,
            manifestSha256 = manifestSha256,
            issuerId = safeIssuerId,
            timestampMillis = timestampMillis,
            nonce = nonce.trim(),
            qrPlacement = qrPlacement,
            signatureMeta = signatureMeta,
            publicKeyBase64 = publicKey,
            digitalSignatureBase64 = ""
        )

        val canonicalBytes = unsignedPayload.toCanonicalSigningBytes()

        val signature = try {
            keyManager.sign(canonicalBytes, safeIssuerId)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to sign canonical bytes", e)

            throw IllegalStateException(
                "Could not sign the stamp. Your document was NOT stamped. " +
                    "Cause: ${e.javaClass.simpleName}: ${e.message}",
                e
            )
        }

        if (signature.isBlank()) {
            throw IllegalStateException(
                "Signing returned an empty signature. Your document was NOT stamped."
            )
        }

        return unsignedPayload.copy(
            digitalSignatureBase64 = signature
        )
    }

    fun verifyPayloadSignatureV4(
        payload: ReceiptPayloadV4
    ): Boolean {

        if (payload.version != RECEIPT_VERSION_V4) return false

        if (
            payload.digitalSignatureBase64.isBlank() ||
            payload.publicKeyBase64.isBlank() ||
            payload.receiptId.isBlank() ||
            payload.issuerId.isBlank() ||
            payload.originalDocSha256.isBlank() ||
            payload.manifestSha256.isBlank()
        ) {
            return false
        }

        val canonicalBytes = payload.toCanonicalSigningBytes()

        return verifyCanonicalBytes(
            canonicalBytes = canonicalBytes,
            signatureBase64 = payload.digitalSignatureBase64,
            publicKeyBase64 = payload.publicKeyBase64
        )
    }

    fun parseAndVerifyQrPayloadV4(
        rawQrText: String
    ): ReceiptPayloadV4? {

        return try {
            val payload = ReceiptPayloadV4.fromQrJsonString(rawQrText)
                ?: return null

            if (verifyPayloadSignatureV4(payload)) {
                payload
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun signCanonicalBytes(
        canonicalBytes: ByteArray
    ): String {
        return keyManager.sign(canonicalBytes)
    }

    private fun verifyCanonicalBytes(
        canonicalBytes: ByteArray,
        signatureBase64: String,
        publicKeyBase64: String
    ): Boolean {

        return keyManager.verify(
            data = canonicalBytes,
            signatureBase64 = signatureBase64,
            publicKeyBase64 = publicKeyBase64
        )
    }

    fun generateQRCodeBitmap(
        content: String,
        width: Int = 768,
        height: Int = 768
    ): Bitmap? {

        if (content.isBlank() || width <= 0 || height <= 0) {
            return null
        }

        return try {
            val writer = QRCodeWriter()
            val hints = mapOf(EncodeHintType.MARGIN to 3)

            val bitMatrix = writer.encode(
                content,
                BarcodeFormat.QR_CODE,
                width,
                height,
                hints
            )

            val pixels = IntArray(width * height)

            for (y in 0 until height) {
                val rowOffset = y * width

                for (x in 0 until width) {
                    pixels[rowOffset + x] =
                        if (bitMatrix[x, y]) Color.BLACK else Color.WHITE
                }
            }

            Bitmap.createBitmap(
                width,
                height,
                Bitmap.Config.RGB_565
            ).apply {
                setPixels(pixels, 0, width, 0, 0, width, height)
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun decodeQRCode(bitmap: Bitmap): String? {
        if (bitmap.isRecycled || bitmap.width <= 0 || bitmap.height <= 0) {
            return null
        }

        val maxDim = maxOf(bitmap.width, bitmap.height)
        val minDim = minOf(bitmap.width, bitmap.height)
        val scale = when {
            maxDim > 2400 -> 2400f / maxDim
            minDim in 1..699 -> (900f / minDim).coerceAtMost(3.0f)
            else -> 1.0f
        }

        val safeBitmap = if (scale != 1.0f) {
            Bitmap.createScaledBitmap(
                bitmap,
                (bitmap.width * scale).toInt().coerceAtLeast(1),
                (bitmap.height * scale).toInt().coerceAtLeast(1),
                scale <= 1.0f
            )
        } else {
            bitmap
        }

        return try {
            decodeSingleBitmapPass(safeBitmap)
        } catch (_: Exception) {
            null
        } finally {
            if (safeBitmap !== bitmap && !safeBitmap.isRecycled) {
                safeBitmap.recycle()
            }
        }
    }

    private fun decodeSingleBitmapPass(target: Bitmap): String? {
        val pixels = IntArray(target.width * target.height)
        target.getPixels(pixels, 0, target.width, 0, 0, target.width, target.height)

        val baseSource = RGBLuminanceSource(target.width, target.height, pixels)
        val sources = listOf(baseSource, InvertedLuminanceSource(baseSource))

        for (source in sources) {
            for (useGlobalBinarizer in listOf(false, true)) {
                val binarizer = if (useGlobalBinarizer) {
                    GlobalHistogramBinarizer(source)
                } else {
                    HybridBinarizer(source)
                }
                val binaryBitmap = BinaryBitmap(binarizer)
                val text = try {
                    MultiFormatReader().decode(binaryBitmap, QR_DECODE_HINTS).text
                } catch (_: Exception) {
                    null
                }
                if (!text.isNullOrBlank()) {
                    return text
                }
            }
        }
        return null
    }

    fun decodeQRCodeRobust(bitmap: Bitmap): String? {
        val fullResult = decodeQRCode(bitmap)
        if (!fullResult.isNullOrBlank()) {
            return fullResult
        }

        if (bitmap.isRecycled || bitmap.width <= 0 || bitmap.height <= 0) {
            return null
        }

        val side = minOf(bitmap.width, bitmap.height)
        val candidates = mutableListOf<Pair<Int, Int>>()

        val centerLeft = ((bitmap.width - side) / 2).coerceAtLeast(0)
        val centerTop = ((bitmap.height - side) / 2).coerceAtLeast(0)
        candidates.add(centerLeft to centerTop)

        if (bitmap.width > side || bitmap.height > side) {
            val maxLeft = (bitmap.width - side).coerceAtLeast(0)
            val maxTop = (bitmap.height - side).coerceAtLeast(0)
            candidates.add(0 to 0)
            candidates.add(maxLeft to 0)
            candidates.add(0 to maxTop)
            candidates.add(maxLeft to maxTop)
        }

        for ((left, top) in candidates.distinct()) {
            val cropWidth = side.coerceAtMost(bitmap.width - left)
            val cropHeight = side.coerceAtMost(bitmap.height - top)
            if (cropWidth <= 0 || cropHeight <= 0) continue

            val cropped = try {
                Bitmap.createBitmap(bitmap, left, top, cropWidth, cropHeight)
            } catch (e: Exception) {
                Log.w(TAG, "Crop failed during robust QR decode: ${e.message}")
                null
            } ?: continue

            try {
                val decoded = decodeQRCode(cropped)
                if (!decoded.isNullOrBlank()) {
                    return decoded
                }
            } finally {
                if (!cropped.isRecycled) {
                    cropped.recycle()
                }
            }
        }

        return null
    }
}
