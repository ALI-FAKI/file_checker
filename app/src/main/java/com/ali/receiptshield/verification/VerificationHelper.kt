package com.ali.receiptshield.verification

import android.content.Context
import android.graphics.BitmapFactory
import android.graphics.Color
import android.net.Uri
import com.ali.receiptshield.crypto.DocumentFormatV4
import com.ali.receiptshield.crypto.IntegrityManifestV4
import com.ali.receiptshield.crypto.RECEIPT_VERSION_V4
import com.ali.receiptshield.crypto.ReceiptPayloadV4
import com.ali.receiptshield.crypto.ReceiptSecurityManager
import com.ali.receiptshield.crypto.RsV4IntegrityManager
import com.ali.receiptshield.crypto.StampModeV4
import com.ali.receiptshield.crypto.TrustedIssuerRegistry
import com.ali.receiptshield.crypto.VerificationStatus
import com.ali.receiptshield.files.DocumentStampHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.text.SimpleDateFormat
import java.util.Date

data class VerificationOutcome(
    val title: String,
    val message: String,
    val color: Int,
    val isVerified: Boolean,
    val status: VerificationStatus = VerificationStatus.UNSUPPORTED_OR_CORRUPTED_FILE,
    val untrustedIssuerId: String? = null,
    val untrustedPublicKeyBase64: String? = null
)

class VerificationHelper(
    private val context: Context,
    private val securityManager: ReceiptSecurityManager,
    private val dateFormatter: SimpleDateFormat,
    private val documentStampHelper: DocumentStampHelper,
    private val integrityManager: RsV4IntegrityManager = RsV4IntegrityManager(securityManager)
) {

    private val trustedIssuerRegistry =
        TrustedIssuerRegistry(context.applicationContext)

    suspend fun verifyStampedFile(
        fileUri: Uri,
        fileName: String
    ): VerificationOutcome = withContext(Dispatchers.IO) {
        try {
            val fileBytes = readFile(fileUri)
            if (fileBytes.isEmpty()) {
                return@withContext outcome(
                    status = VerificationStatus.UNSUPPORTED_OR_CORRUPTED_FILE,
                    title = "UNSUPPORTED OR CORRUPTED FILE",
                    message = "The selected file is empty.",
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            val mimeType = context.contentResolver.getType(fileUri)
            val format = DocumentFormatV4.fromFileNameOrMime(fileName, mimeType)

            if (fileName.lowercase().endsWith(".doc")) {
                return@withContext outcome(
                    status = VerificationStatus.UNSUPPORTED_OR_CORRUPTED_FILE,
                    title = "UNSUPPORTED OR CORRUPTED FILE",
                    message = "Legacy DOC files are not supported. Please use DOCX.",
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            if (format == DocumentFormatV4.UNKNOWN) {
                return@withContext outcome(
                    status = VerificationStatus.UNSUPPORTED_OR_CORRUPTED_FILE,
                    title = "UNSUPPORTED OR CORRUPTED FILE",
                    message = "Unsupported file format for file: $fileName",
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            // 1. Extract embedded RS_V4 Integrity Manifest
            var cleanImageBytesForCheck: ByteArray? = null
            val manifest: IntegrityManifestV4? = when (format) {
                DocumentFormatV4.PDF -> integrityManager.extractManifestFromPdfBytes(fileBytes)
                DocumentFormatV4.DOCX -> integrityManager.extractManifestFromDocxBytes(fileBytes)
                DocumentFormatV4.PNG,
                DocumentFormatV4.JPG,
                DocumentFormatV4.JPEG,
                DocumentFormatV4.WEBP,
                DocumentFormatV4.BMP -> {
                    val extracted = integrityManager.extractManifestAndCleanImageBytes(fileBytes)
                    cleanImageBytesForCheck = extracted?.first
                    extracted?.second
                }
                else -> null
            }

            if (manifest == null || manifest.version != RECEIPT_VERSION_V4) {
                val helpText = if (format in listOf(
                        DocumentFormatV4.PNG,
                        DocumentFormatV4.JPG,
                        DocumentFormatV4.JPEG,
                        DocumentFormatV4.WEBP,
                        DocumentFormatV4.BMP
                    )
                ) {
                    "\n\nTIP: If this is a screenshot of a QR code, please use the 'Scan QR with Camera' button on the Verify screen instead."
                } else ""

                return@withContext outcome(
                    status = VerificationStatus.INTEGRITY_MANIFEST_MISSING_OR_INVALID,
                    title = "INTEGRITY MANIFEST MISSING",
                    message = """
                        No valid $RECEIPT_VERSION_V4 integrity manifest was found in this file.

                        File: $fileName

                        This usually means the file was saved as a screenshot, or edited in a way that stripped the hidden metadata.$helpText

                        RESULT: NOT VERIFIED.
                    """.trimIndent(),
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            if (manifest.stampMode == StampModeV4.SIGNATURE_ONLY) {
                // Documents stamped by this version carry real manifest signatures,
                // so they can be fully verified even without a QR code.
                if (manifest.signatures.isNotEmpty()) {
                    return@withContext verifySignatureOnly(
                        fileName = fileName,
                        format = format,
                        fileBytes = fileBytes,
                        cleanImageBytes = cleanImageBytesForCheck,
                        manifest = manifest
                    )
                }

                val issueDate = formatDate(manifest.createdAtMillis)
                return@withContext outcome(
                    status = VerificationStatus.SIGNATURE_ONLY_NO_CRYPTO_PROOF,
                    title = "SIGNATURE-ONLY — NO CRYPTOGRAPHIC PROOF",
                    message = """
                        This document was stamped in SIGNATURE-ONLY mode.

                        File: $fileName
                        Manifest Receipt ID: ${manifest.receiptId}
                        Recorded date: $issueDate

                        A visible signature image alone does not provide a cryptographic
                        digital signature or verified issuer identity.

                        RESULT: NOT CRYPTOGRAPHICALLY VERIFIED.
                    """.trimIndent(),
                    color = Color.rgb(245, 124, 0),
                    isVerified = false
                )
            }

            // 2. Extract and parse QR payload (OPTIMIZED USING PLACEMENT DATA)
            val qrContent: String? = when (format) {
                DocumentFormatV4.PDF -> {
                    documentStampHelper.extractQrFromPdf(fileBytes, manifest.qrPlacement)
                }
                DocumentFormatV4.DOCX -> {
                    documentStampHelper.extractQrFromDocx(fileBytes, RsV4IntegrityManager.DOCX_QR_ENTRY)
                }
                DocumentFormatV4.PNG,
                DocumentFormatV4.JPG,
                DocumentFormatV4.JPEG,
                DocumentFormatV4.WEBP,
                DocumentFormatV4.BMP -> {
                    val bytesToDecode = cleanImageBytesForCheck ?: fileBytes
                    val bitmap = BitmapFactory.decodeByteArray(bytesToDecode, 0, bytesToDecode.size)
                        ?: return@withContext outcome(
                            status = VerificationStatus.UNSUPPORTED_OR_CORRUPTED_FILE,
                            title = "UNSUPPORTED OR CORRUPTED FILE",
                            message = "Unable to decode image bytes for file: $fileName",
                            color = Color.rgb(198, 40, 40),
                            isVerified = false
                        )

                    var result: String? = null

                    // Attempt 1: exact crop (fast, precise)
                    if (manifest.qrPlacement != null) {
                        val cropped = documentStampHelper.cropBitmapToPlacement(bitmap, manifest.qrPlacement)
                        if (cropped != null) {
                            try {
                                result = securityManager.decodeQRCode(cropped)
                            } finally {
                                cropped.recycle()
                            }
                        }
                    }

                    // Attempt 2: full image (in case QR moved slightly)
                    if (result.isNullOrBlank()) {
                        result = securityManager.decodeQRCode(bitmap)
                    }

                    // Attempt 3: robust center crop (handles camera-like blur)
                    if (result.isNullOrBlank()) {
                        result = securityManager.decodeQRCodeRobust(bitmap)
                    }

                    bitmap.recycle()
                    result
                }
                else -> null
            }

            if (qrContent.isNullOrBlank()) {
                return@withContext outcome(
                    status = VerificationStatus.INTEGRITY_MANIFEST_MISSING_OR_INVALID,
                    title = "INTEGRITY MANIFEST MISSING OR INVALID",
                    message = "No $RECEIPT_VERSION_V4 QR code payload could be decoded from $fileName.",
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            val payload: ReceiptPayloadV4 = ReceiptPayloadV4.fromQrJsonString(qrContent)
                ?: return@withContext outcome(
                    status = VerificationStatus.INVALID_DIGITAL_SIGNATURE,
                    title = "INVALID DIGITAL SIGNATURE",
                    message = "QR payload is not a valid $RECEIPT_VERSION_V4 payload.",
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )

            val issueDate = formatDate(payload.timestampMillis)

            // 3. Verify QR digital signature
            if (!securityManager.verifyPayloadSignatureV4(payload)) {
                return@withContext outcome(
                    status = VerificationStatus.INVALID_DIGITAL_SIGNATURE,
                    title = "INVALID DIGITAL SIGNATURE",
                    message = """
                        The $RECEIPT_VERSION_V4 digital signature is invalid.

                        File: $fileName
                        Issuer ID: ${payload.issuerId}
                        Recorded issue date: $issueDate

                        The QR payload or authenticated metadata may have been altered,
                        corrupted, or signed by a different key.

                        RESULT: VERIFICATION FAILED.
                    """.trimIndent(),
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            // 4. Verify QR-to-document binding
            if (!integrityManager.verifyPayloadAndManifestBinding(payload, manifest, format)) {
                return@withContext outcome(
                    status = VerificationStatus.QR_DOES_NOT_BELONG_TO_DOCUMENT,
                    title = "QR DOES NOT BELONG TO THIS DOCUMENT",
                    message = """
                        The QR code does not match this document's authenticated $RECEIPT_VERSION_V4 manifest.

                        File: $fileName
                        QR Receipt ID: ${payload.receiptId}
                        Manifest Receipt ID: ${manifest.receiptId}

                        This QR code may have been copied from another document or paired
                        with a mismatched/altered manifest.

                        RESULT: BINDING CHECK FAILED.
                    """.trimIndent(),
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            // 5. Verify format-specific document content integrity
            val documentIntact = when (format) {
                DocumentFormatV4.PDF -> integrityManager.verifyPdfIntegrity(fileBytes, manifest)
                DocumentFormatV4.DOCX -> integrityManager.verifyDocxIntegrity(fileBytes, manifest)
                DocumentFormatV4.PNG,
                DocumentFormatV4.JPG,
                DocumentFormatV4.JPEG,
                DocumentFormatV4.WEBP,
                DocumentFormatV4.BMP -> {
                    val cleanBytes = cleanImageBytesForCheck
                    cleanBytes != null && integrityManager.verifyImageIntegrity(cleanBytes, manifest)
                }
                else -> false
            }

            if (!documentIntact) {
                val docxFailureNote = if (format == DocumentFormatV4.DOCX) {
                    "\n\nNote: DOCX integrity is best-effort. Microsoft Word and " +
                    "Google Docs re-serialize the XML on every save, which can " +
                    "invalidate this check even without intentional content changes."
                } else ""

                return@withContext outcome(
                    status = VerificationStatus.DOCUMENT_TAMPERED,
                    title = "DOCUMENT TAMPERED",
                    message = """
                        Document content or package integrity verification failed.

                        File: $fileName
                        Receipt ID: ${payload.receiptId}
                        Issuer ID: ${payload.issuerId}

                        The document content or authenticated stamp artifacts appear to have
                        been modified after stamping.

                        RESULT: TAMPERING DETECTED.$docxFailureNote
                    """.trimIndent(),
                    color = Color.rgb(198, 40, 40),
                    isVerified = false
                )
            }

            // 6. Verify any manifest-level signatures added by co-signers.
            // Older RS_V4 documents may have no manifest signature records;
            // those continue through the original QR-signature verification path.
            if (manifest.signatures.isNotEmpty()) {
                val manifestSignaturesValid = withContext(Dispatchers.Default) {
                    securityManager.verifyFinalManifestSignatureV4(manifest, "")
                }

                if (!manifestSignaturesValid) {
                    return@withContext outcome(
                        status = VerificationStatus.INVALID_DIGITAL_SIGNATURE,
                        title = "INVALID CO-SIGNATURE",
                        message = """
                            The document's co-signature records failed cryptographic verification.

                            File: $fileName
                            Receipt ID: ${manifest.receiptId}

                            At least one co-signature is invalid or the signed manifest
                            content has been changed.

                            RESULT: CO-SIGNATURE VERIFICATION FAILED.
                        """.trimIndent(),
                        color = Color.rgb(198, 40, 40),
                        isVerified = false
                    )
                }

                // A mathematically valid signature does not, by itself, prove
                // the signer's claimed identity. Each signer must also match
                // a locally trusted issuer registration.
                val untrustedCoSigner = manifest.signatures.firstOrNull { signature ->
                    !trustedIssuerRegistry.isTrustedIssuer(
                        issuerId = signature.issuerId,
                        publicKeyBase64 = signature.publicKeyBase64
                    )
                }

                if (untrustedCoSigner != null) {
                    return@withContext outcome(
                        status = VerificationStatus.SIGNATURE_VALID_ISSUER_UNTRUSTED,
                        title = "CO-SIGNATURE VALID — SIGNER NOT TRUSTED",
                        message = """
                            The co-signature is cryptographically valid, but this device
                            does not have a trusted registration matching this signer's ID
                            and public key.

                            File: $fileName
                            Receipt ID: ${manifest.receiptId}
                            Co-signer ID: ${untrustedCoSigner.issuerId}

                            Confirm the signer's public-key fingerprint independently before
                            choosing to trust this issuer.

                            RESULT: SIGNATURE VALID — SIGNER IDENTITY NOT TRUSTED.
                        """.trimIndent(),
                        color = Color.rgb(245, 124, 0),
                        isVerified = false,
                        untrustedIssuerId = untrustedCoSigner.issuerId,
                        untrustedPublicKeyBase64 = untrustedCoSigner.publicKeyBase64
                    )
                }
            }

            // 7. Verify trusted original QR issuer registration
            val issuerTrusted = isIssuerTrusted(payload, trustedIssuerRegistry)
            if (!issuerTrusted) {
                return@withContext outcome(
                    status = VerificationStatus.SIGNATURE_VALID_ISSUER_UNTRUSTED,
                    title = "SIGNATURE VALID — ISSUER NOT TRUSTED",
                    message = """
                        The $RECEIPT_VERSION_V4 signature and document integrity check passed,
                        but the issuer is not registered as trusted on this device.

                        File: $fileName
                        Receipt ID: ${payload.receiptId}
                        Issuer ID: ${payload.issuerId}
                        Recorded issue date: $issueDate

                        Tap "Trust this issuer" below to add this public key to your
                        trusted list and re-verify.

                        RESULT: SIGNATURE VALID — ISSUER NOT TRUSTED.
                    """.trimIndent(),
                    color = Color.rgb(245, 124, 0),
                    isVerified = false,
                    untrustedIssuerId = payload.issuerId,
                    untrustedPublicKeyBase64 = payload.publicKeyBase64
                )
            }

            // 8. Required co-signers. The document is authentic at this point,
            // but it is only COMPLETE once every required signer has signed.
            // Every signature present was already verified and trust-checked above.
            val missingCoSigners = manifest.missingRequiredCoSigners()
            if (missingCoSigners.isNotEmpty()) {
                val requiredCount = manifest.requiredCoSigners.size
                val signedCount = requiredCount - missingCoSigners.size
                val waitingFor = missingCoSigners.joinToString(", ")

                return@withContext outcome(
                    status = VerificationStatus.PENDING_COSIGNATURES,
                    title = "AUTHENTIC — CO-SIGNATURES PENDING",
                    message = """
                        This document is authentic and has not been tampered with, but it is not complete yet.

                        File: $fileName
                        Receipt ID: ${payload.receiptId}
                        Started by: ${payload.issuerId}
                        Recorded issue date: $issueDate

                        Required co-signers signed: $signedCount of $requiredCount
                        Still waiting for: $waitingFor

                        RESULT: INCOMPLETE — AWAITING CO-SIGNATURES.
                    """.trimIndent(),
                    color = Color.rgb(245, 124, 0),
                    isVerified = false
                )
            }

            val coSignSummary = when {
                manifest.requiredCoSigners.isNotEmpty() ->
                    "${manifest.signatures.size} VALID AND TRUSTED (all ${manifest.requiredCoSigners.size} required co-signers have signed)"
                manifest.signatures.isEmpty() ->
                    "NONE RECORDED (legacy RS_V4)"
                else ->
                    "${manifest.signatures.size} VALID AND TRUSTED"
            }

            // Build the VERIFIED message, with a DOCX-specific honesty note.
            val verifiedBase = """
                $RECEIPT_VERSION_V4 verification succeeded.

                File: $fileName
                Receipt ID: ${payload.receiptId}
                Issuer ID: ${payload.issuerId}
                Recorded issue date: $issueDate

                Checks passed:
                - $RECEIPT_VERSION_V4 QR signature: VALID
                - Trusted issuer registration: CONFIRMED
                - QR-to-document manifest binding: VERIFIED
                - Format integrity (${format.name}): INTACT
                - Manifest co-signatures: $coSignSummary

                RESULT: VERIFIED.
            """.trimIndent()

            val verifiedFinal = if (format == DocumentFormatV4.DOCX) {
                "$verifiedBase\n\nNote: DOCX integrity is best-effort. Re-saving this file " +
                "in Microsoft Word or Google Docs may invalidate the integrity check " +
                "due to XML re-serialization, even without content changes."
            } else {
                verifiedBase
            }

            return@withContext outcome(
                status = VerificationStatus.VERIFIED,
                title = "VERIFIED — TRUSTED ISSUER & INTEGRITY CONFIRMED",
                message = verifiedFinal,
                color = Color.rgb(46, 125, 50),
                isVerified = true
            )
        } catch (e: Exception) {
            outcome(
                status = VerificationStatus.UNSUPPORTED_OR_CORRUPTED_FILE,
                title = "UNSUPPORTED OR CORRUPTED FILE",
                message = "Verification error: ${e.message ?: "Unable to process file."}",
                color = Color.rgb(198, 40, 40),
                isVerified = false
            )
        }
    }

    /**
     * Verifies a document stamped in Signature Only mode. There is no QR code, so
     * trust rests on the signed manifest itself: the issuer's signature must be
     * present and valid, the document must match the digest recorded in the
     * manifest, and every signer must be trusted on this device.
     */
    private fun verifySignatureOnly(
        fileName: String,
        format: DocumentFormatV4,
        fileBytes: ByteArray,
        cleanImageBytes: ByteArray?,
        manifest: IntegrityManifestV4
    ): VerificationOutcome {
        val red = Color.rgb(198, 40, 40)
        val orange = Color.rgb(245, 124, 0)
        val issueDate = formatDate(manifest.createdAtMillis)

        // 1. The issuer must have signed their own manifest.
        val issuerSigned = manifest.signatures.any {
            it.issuerId.trim() == manifest.issuerId.trim()
        }
        if (!issuerSigned) {
            return outcome(
                status = VerificationStatus.INVALID_DIGITAL_SIGNATURE,
                title = "INVALID DIGITAL SIGNATURE",
                message = "The issuer's signature is missing from this document.\n\nFile: $fileName\n\nRESULT: VERIFICATION FAILED.",
                color = red,
                isVerified = false
            )
        }

        // 2. Every signature must be cryptographically valid.
        if (!securityManager.verifyFinalManifestSignatureV4(manifest, "")) {
            return outcome(
                status = VerificationStatus.INVALID_DIGITAL_SIGNATURE,
                title = "INVALID DIGITAL SIGNATURE",
                message = "A signature on this document failed cryptographic verification, or the signed record was changed.\n\nFile: $fileName\nReceipt ID: ${manifest.receiptId}\n\nRESULT: VERIFICATION FAILED.",
                color = red,
                isVerified = false
            )
        }

        // 3. The document itself must match what was signed.
        val documentIntact = when (format) {
            DocumentFormatV4.PDF -> integrityManager.verifyPdfIntegrity(fileBytes, manifest)
            DocumentFormatV4.DOCX -> integrityManager.verifyDocxIntegrity(fileBytes, manifest)
            DocumentFormatV4.PNG,
            DocumentFormatV4.JPG,
            DocumentFormatV4.JPEG,
            DocumentFormatV4.WEBP,
            DocumentFormatV4.BMP ->
                cleanImageBytes != null && integrityManager.verifyImageIntegrity(cleanImageBytes, manifest)
            else -> false
        }

        if (!documentIntact) {
            return outcome(
                status = VerificationStatus.DOCUMENT_TAMPERED,
                title = "DOCUMENT TAMPERED",
                message = "The document content appears to have been modified after it was signed.\n\nFile: $fileName\nReceipt ID: ${manifest.receiptId}\nIssuer ID: ${manifest.issuerId}\n\nRESULT: TAMPERING DETECTED.",
                color = red,
                isVerified = false
            )
        }

        // 4. Every signer must be trusted on this device.
        val untrusted = manifest.signatures.firstOrNull { signature ->
            !trustedIssuerRegistry.isTrustedIssuer(
                issuerId = signature.issuerId,
                publicKeyBase64 = signature.publicKeyBase64
            )
        }
        if (untrusted != null) {
            return outcome(
                status = VerificationStatus.SIGNATURE_VALID_ISSUER_UNTRUSTED,
                title = "SIGNATURE VALID — SIGNER NOT TRUSTED",
                message = "The signature is valid, but this device does not have a trusted registration for this signer.\n\nFile: $fileName\nReceipt ID: ${manifest.receiptId}\nSigner ID: ${untrusted.issuerId}\n\nRESULT: SIGNATURE VALID — SIGNER IDENTITY NOT TRUSTED.",
                color = orange,
                isVerified = false,
                untrustedIssuerId = untrusted.issuerId,
                untrustedPublicKeyBase64 = untrusted.publicKeyBase64
            )
        }

        // 5. Required co-signers.
        val missing = manifest.missingRequiredCoSigners()
        if (missing.isNotEmpty()) {
            val requiredCount = manifest.requiredCoSigners.size
            val signedCount = requiredCount - missing.size
            return outcome(
                status = VerificationStatus.PENDING_COSIGNATURES,
                title = "AUTHENTIC — CO-SIGNATURES PENDING",
                message = "This document is authentic and has not been tampered with, but it is not complete yet.\n\nFile: $fileName\nReceipt ID: ${manifest.receiptId}\nStarted by: ${manifest.issuerId}\nRecorded issue date: $issueDate\n\nRequired co-signers signed: $signedCount of $requiredCount\nStill waiting for: ${missing.joinToString(", ")}\n\nRESULT: INCOMPLETE — AWAITING CO-SIGNATURES.",
                color = orange,
                isVerified = false
            )
        }

        val coSignSummary = if (manifest.requiredCoSigners.isNotEmpty()) {
            "${manifest.signatures.size} VALID AND TRUSTED (all ${manifest.requiredCoSigners.size} required co-signers have signed)"
        } else {
            "${manifest.signatures.size} VALID AND TRUSTED"
        }

        return outcome(
            status = VerificationStatus.VERIFIED,
            title = "VERIFIED — TRUSTED SIGNER & INTEGRITY CONFIRMED",
            message = "Signature Only verification succeeded (no QR code on this document).\n\nFile: $fileName\nReceipt ID: ${manifest.receiptId}\nIssuer ID: ${manifest.issuerId}\nRecorded issue date: $issueDate\n\nChecks passed:\n- Issuer signature: VALID\n- Signers trusted on this device: CONFIRMED\n- Format integrity (${format.name}): INTACT\n- Manifest signatures: $coSignSummary\n\nRESULT: VERIFIED.",
            color = Color.rgb(46, 125, 50),
            isVerified = true
        )
    }

    private fun isIssuerTrusted(
        payload: ReceiptPayloadV4,
        registry: TrustedIssuerRegistry
    ): Boolean {
        return try {
            registry.isTrustedIssuer(
                issuerId = payload.issuerId,
                publicKeyBase64 = payload.publicKeyBase64
            )
        } catch (_: Exception) {
            false
        }
    }

    private fun formatDate(timestampMillis: Long): String {
        return synchronized(dateFormatter) {
            dateFormatter.format(Date(timestampMillis))
        }
    }

    private fun readFile(uri: Uri): ByteArray {
        val input: InputStream =
            context.contentResolver.openInputStream(uri)
                ?: throw IllegalArgumentException("Unable to open the selected file.")
        return input.use { it.readBytes() }
    }

    private fun outcome(
        status: VerificationStatus,
        title: String,
        message: String,
        color: Int,
        isVerified: Boolean,
        untrustedIssuerId: String? = null,
        untrustedPublicKeyBase64: String? = null
    ): VerificationOutcome {
        return VerificationOutcome(
            title = title,
            message = message,
            color = color,
            isVerified = isVerified,
            status = status,
            untrustedIssuerId = untrustedIssuerId,
            untrustedPublicKeyBase64 = untrustedPublicKeyBase64
        )
    }
}
