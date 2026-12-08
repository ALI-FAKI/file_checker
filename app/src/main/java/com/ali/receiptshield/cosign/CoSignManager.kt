package com.ali.receiptshield.cosign

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.util.Base64
import com.ali.receiptshield.crypto.DocumentFormatV4
import com.ali.receiptshield.crypto.IntegrityManifestV4
import com.ali.receiptshield.crypto.ReceiptKeyManager
import com.ali.receiptshield.crypto.ReceiptSecurityManager
import com.ali.receiptshield.crypto.RsV4IntegrityManager
import com.ali.receiptshield.crypto.TrustedIssuerRegistry
import com.ali.receiptshield.crypto.VerificationStatus
import com.ali.receiptshield.data.StampRepository
import com.ali.receiptshield.qr.QrPlacement
import com.ali.receiptshield.signature.DocumentSignature
import com.ali.receiptshield.files.StampFileHelper
import com.ali.receiptshield.verification.VerificationHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest

/** Why a person appears in the signer list. */
enum class CoSignRole {
    ORIGINATOR,
    REQUIRED,
    EXTRA
}

/** One line of the signer list. signedAtMillis == null means "still waiting". */
data class CoSignRosterEntry(
    val issuerId: String,
    val role: CoSignRole,
    val signedAtMillis: Long?
) {
    val hasSigned: Boolean get() = signedAtMillis != null
}

/** Result of checking a document's co-sign status. */
data class CoSignStatus(
    val fileName: String,
    val status: VerificationStatus,
    val verificationTitle: String,
    val verificationMessage: String,
    val verificationColor: Int,
    val manifest: IntegrityManifestV4?,
    val roster: List<CoSignRosterEntry>,
    val untrustedIssuerId: String? = null,
    val untrustedPublicKeyBase64: String? = null
) {
    /** The signer list is only meaningful when the document itself is authentic. */
    val rosterIsTrustworthy: Boolean
        get() = manifest != null && status in ROSTER_STATUSES

    private companion object {
        val ROSTER_STATUSES = setOf(
            VerificationStatus.VERIFIED,
            VerificationStatus.PENDING_COSIGNATURES,
            VerificationStatus.SIGNATURE_VALID_ISSUER_UNTRUSTED
        )
    }
}

/** Result of adding the active issuer's signature to a document. */
data class CoSignResult(
    val outputFile: File,
    val mimeType: String,
    val manifest: IntegrityManifestV4,
    val signedAs: String,
    val stillMissing: List<String>
)

/**
 * What a co-signer puts on the page. Either part can be missing, but not both:
 * a drawn signature, a QR seal, or both, each at the place the signer chose.
 */
data class VisualMark(
    val signature: DocumentSignature?,
    val qrPlacement: QrPlacement?
)

/** Someone whose signature is valid but whose key this phone has not trusted yet. */
data class UntrustedSigner(
    val issuerId: String,
    val publicKeyBase64: String,
    /** Short, readable start of the key fingerprint, e.g. 9F3A-12BC-77D0-45E1. */
    val fingerprint: String,
    /** True when this ID is already trusted with a DIFFERENT key (possible impersonation). */
    val conflictsWithTrustedKey: Boolean
)

/**
 * All co-signing logic lives here, separate from the single-file stamp flow.
 * Failures are thrown as IllegalStateException with a message that is safe
 * to show to the user.
 */
class CoSignManager(
    private val context: Context,
    private val securityManager: ReceiptSecurityManager,
    private val integrityManager: RsV4IntegrityManager,
    private val verificationHelper: VerificationHelper,
    private val trustedIssuerRegistry: TrustedIssuerRegistry,
    private val repository: StampRepository,
    private val fileHelper: StampFileHelper
) {

    private val keyManager = ReceiptKeyManager()

    private class LoadedDocument(
        val bytes: ByteArray,
        val format: DocumentFormatV4,
        val manifest: IntegrityManifestV4?
    )

    // ---------------------------------------------------------
    // CHECK STATUS
    // ---------------------------------------------------------

    suspend fun inspect(uri: Uri): CoSignStatus {
        val fileName = fileHelper.getFileName(uri)
        val outcome = verificationHelper.verifyStampedFile(uri, fileName)

        val manifest = try {
            load(uri, fileName).manifest
        } catch (_: Exception) {
            null
        }

        return CoSignStatus(
            fileName = fileName,
            status = outcome.status,
            verificationTitle = outcome.title,
            verificationMessage = outcome.message,
            verificationColor = outcome.color,
            manifest = manifest,
            roster = if (manifest != null) buildRoster(manifest) else emptyList(),
            untrustedIssuerId = outcome.untrustedIssuerId,
            untrustedPublicKeyBase64 = outcome.untrustedPublicKeyBase64
        )
    }

    /** Originator first, then required signers in the order they were set, then anyone else. */
    fun buildRoster(manifest: IntegrityManifestV4): List<CoSignRosterEntry> {
        val originator = manifest.issuerId.trim()
        val required = manifest.requiredCoSigners.map { it.trim() }

        val entries = mutableListOf<CoSignRosterEntry>()

        // Older documents have no signature record for the originator,
        // so fall back to the time the document was created.
        val originatorSignature = manifest.signatures.firstOrNull { it.issuerId.trim() == originator }
        entries.add(
            CoSignRosterEntry(
                issuerId = originator,
                role = CoSignRole.ORIGINATOR,
                signedAtMillis = originatorSignature?.signedAtMillis ?: manifest.createdAtMillis
            )
        )

        required.forEach { id ->
            val signature = manifest.signatures.firstOrNull { it.issuerId.trim() == id }
            entries.add(
                CoSignRosterEntry(
                    issuerId = id,
                    role = CoSignRole.REQUIRED,
                    signedAtMillis = signature?.signedAtMillis
                )
            )
        }

        manifest.signatures
            .filter { sig ->
                val id = sig.issuerId.trim()
                id != originator && id !in required
            }
            .forEach { sig ->
                entries.add(
                    CoSignRosterEntry(
                        issuerId = sig.issuerId.trim(),
                        role = CoSignRole.EXTRA,
                        signedAtMillis = sig.signedAtMillis
                    )
                )
            }

        return entries
    }

    // ---------------------------------------------------------
    // ADD MY SIGNATURE
    // ---------------------------------------------------------

    /**
     * @param mark when set, the person's drawn signature and/or QR seal is placed on
     * the document (PDF and images). When null, only the digital signature is added.
     * @param confirmTrust called when someone on the document is not trusted on this
     * phone yet. Return true to trust them and carry on, false to stop.
     */
    suspend fun addMySignature(
        uri: Uri,
        mark: VisualMark?,
        confirmTrust: suspend (UntrustedSigner) -> Boolean
    ): CoSignResult {
        val fileName = fileHelper.getFileName(uri)

        // Verify the whole document before touching it. This checks the original
        // QR signature, QR/manifest binding, document integrity, and the trust
        // status of the originator and any signers already present.
        // A document that is authentic but still waiting for signatures
        // (PENDING_COSIGNATURES) is exactly what a co-signer needs to open.
        var preflight = verificationHelper.verifyStampedFile(uri, fileName)

        // Someone on the document may not be trusted on this phone yet. Instead of
        // sending the user to another screen, ask right here, once per person.
        var rounds = 0
        while (preflight.status == VerificationStatus.SIGNATURE_VALID_ISSUER_UNTRUSTED && rounds < 10) {
            val issuerId = preflight.untrustedIssuerId
            val publicKey = preflight.untrustedPublicKeyBase64
            if (issuerId == null || publicKey == null) break

            val signer = describeUntrusted(issuerId, publicKey)

            if (signer.conflictsWithTrustedKey) {
                throw IllegalStateException(
                    "This document says it was signed by '${signer.issuerId}', but this phone already " +
                        "trusts a different key for that ID.\n\n" +
                        "The file may not really be from them, so signing was stopped. If they genuinely " +
                        "changed phones, remove their old entry in Issuer tab > Manage Trusted Issuers first."
                )
            }

            if (!confirmTrust(signer)) {
                throw IllegalStateException("Signing cancelled. You chose not to trust '${signer.issuerId}'.")
            }

            if (!trustedIssuerRegistry.registerIssuer(signer.issuerId, signer.publicKeyBase64)) {
                throw IllegalStateException("Could not trust '${signer.issuerId}': their key is not valid.")
            }

            preflight = verificationHelper.verifyStampedFile(uri, fileName)
            rounds++
        }

        val canProceed = preflight.isVerified ||
            preflight.status == VerificationStatus.PENDING_COSIGNATURES
        if (!canProceed) {
            val trustHint = if (preflight.status == VerificationStatus.SIGNATURE_VALID_ISSUER_UNTRUSTED) {
                "\n\nTo continue, open the Verify tab, check the file there, and trust the issuer. Then try again."
            } else ""
            throw IllegalStateException(
                "This document did not pass ReceiptShield verification, so signing was stopped " +
                    "to protect its authenticity.\n\n" + preflight.message + trustHint
            )
        }

        val document = load(uri, fileName)
        val manifest = document.manifest
            ?: throw IllegalStateException("No ReceiptShield manifest found in this file.")

        val signaturesValid = withContext(Dispatchers.Default) {
            manifest.signatures.isEmpty() ||
                securityManager.verifyFinalManifestSignatureV4(manifest, "")
        }
        if (!signaturesValid) {
            throw IllegalStateException("One or more existing signatures are invalid. Cannot co-sign.")
        }

        val activeIssuer = repository.getIssuerId().trim()
        if (activeIssuer.isBlank()) {
            throw IllegalStateException(
                "No active issuer is configured. Register or select an issuer before signing."
            )
        }

        // If the originator named who must sign, only those people may add a signature.
        val required = manifest.requiredCoSigners.map { it.trim() }
        if (required.isNotEmpty() && activeIssuer !in required) {
            throw IllegalStateException(
                "This document asks for signatures from: ${required.joinToString(", ")}.\n\n" +
                    "Your active issuer is '$activeIssuer', which is not on that list. " +
                    "Switch to the correct issuer in the Issuer tab and try again."
            )
        }

        if (manifest.signatures.any { it.issuerId.trim() == activeIssuer }) {
            throw IllegalStateException("Issuer '$activeIssuer' has already signed this document.")
        }

        // Optional: put the person's signature and/or QR seal on the document. The
        // result is measured here so their digital signature covers exactly what
        // they left behind.
        var drawnBytes: ByteArray? = null
        var documentDigest = ""

        if (mark != null) {
            val drawnSignature = mark.signature
            if (drawnSignature == null && mark.qrPlacement == null) {
                throw IllegalStateException("Nothing was chosen to place on the document.")
            }
            if (drawnSignature != null && !drawnSignature.isReadyForProcessing()) {
                throw IllegalStateException("Your drawn signature is missing. Please try again.")
            }

            // The seal is a small QR code signed by this person's own key.
            var sealBitmap: Bitmap? = null
            try {
                if (mark.qrPlacement != null) {
                    val sealText = withContext(Dispatchers.Default) {
                        CoSignSeal.create(
                            keyManager = keyManager,
                            receiptId = manifest.receiptId,
                            originalDocSha256 = manifest.originalDocSha256,
                            issuerId = activeIssuer,
                            timestampMillis = System.currentTimeMillis()
                        )
                    }
                    sealBitmap = withContext(Dispatchers.Default) {
                        securityManager.generateQRCodeBitmap(sealText)
                    } ?: throw IllegalStateException("Could not create your seal QR code.")
                }

                when (document.format) {
                    DocumentFormatV4.PDF -> {
                        val drawn = withContext(Dispatchers.Default) {
                            SignatureOverlay.drawOnPdf(
                                SignatureOverlay.stripPdfManifest(document.bytes),
                                drawnSignature,
                                sealBitmap,
                                mark.qrPlacement
                            )
                        }
                        documentDigest = withContext(Dispatchers.Default) {
                            integrityManager.computePdfRenderedPagesDigest(drawn)
                        }
                        drawnBytes = drawn
                    }

                    DocumentFormatV4.PNG,
                    DocumentFormatV4.JPG,
                    DocumentFormatV4.JPEG,
                    DocumentFormatV4.WEBP,
                    DocumentFormatV4.BMP -> {
                        val extracted = integrityManager.extractManifestAndCleanImageBytes(document.bytes)
                            ?: throw IllegalStateException("The document image could not be read.")
                        val drawn = withContext(Dispatchers.Default) {
                            SignatureOverlay.drawOnImage(
                                extracted.first,
                                drawnSignature,
                                sealBitmap,
                                mark.qrPlacement
                            )
                        }
                        documentDigest = integrityManager.sha256(drawn)
                        drawnBytes = drawn
                    }

                    else -> throw IllegalStateException(
                        "Signatures and seals cannot be placed on Word files yet. Use a digital signature only."
                    )
                }
            } finally {
                sealBitmap?.recycle()
            }
        }

        // The original manifest issuerId is never changed. The active issuer
        // is recorded only on the new signature.
        val newManifest = withContext(Dispatchers.Default) {
            securityManager.signFinalManifestV4(
                manifest = manifest,
                signerIssuerId = activeIssuer,
                documentDigestSha256 = documentDigest
            )
        }

        val updatedBytes = withContext(Dispatchers.IO) {
            val drawn = drawnBytes
            when (document.format) {
                DocumentFormatV4.PDF ->
                    if (drawn != null) {
                        integrityManager.embedManifestInPdfBytes(drawn, newManifest)
                    } else {
                        integrityManager.updateManifestInPdfBytes(document.bytes, newManifest)
                    }
                DocumentFormatV4.DOCX ->
                    integrityManager.updateManifestInDocxBytes(document.bytes, newManifest)
                DocumentFormatV4.PNG,
                DocumentFormatV4.JPG,
                DocumentFormatV4.JPEG,
                DocumentFormatV4.WEBP,
                DocumentFormatV4.BMP ->
                    if (drawn != null) {
                        integrityManager.embedManifestInImageBytes(drawn, newManifest)
                    } else {
                        integrityManager.updateManifestInImageBytes(document.bytes, newManifest)
                    }
                else -> throw IllegalStateException("Unsupported format for co-signing.")
            }
        }

        // Drop any earlier "_CoSigned_<time>" tail so repeated signing doesn't
        // build up an ever-longer file name.
        val cleanBase = fileName
            .substringBeforeLast('.')
            .replace(Regex("[^A-Za-z0-9_-]"), "_")
            .replace(Regex("(_CoSigned_\\d+)+$"), "")

        val ext = fileName.substringAfterLast('.', "").ifBlank {
            when (document.format) {
                DocumentFormatV4.PDF -> "pdf"
                DocumentFormatV4.DOCX -> "docx"
                else -> "png"
            }
        }

        val outputFile = File(
            fileHelper.createStampsDirectory(),
            "${cleanBase}_CoSigned_${System.currentTimeMillis()}.$ext"
        )

        withContext(Dispatchers.IO) {
            outputFile.writeBytes(updatedBytes)
        }

        // A signature drawn on the page changes the document, so check the new copy
        // really verifies before handing it over. This catches, for example, a
        // signature placed over the QR code.
        if (mark != null) {
            val check = verificationHelper.verifyStampedFile(Uri.fromFile(outputFile), outputFile.name)
            val passed = check.isVerified || check.status == VerificationStatus.PENDING_COSIGNATURES
            if (!passed) {
                outputFile.delete()
                throw IllegalStateException(
                    "The signed copy did not pass verification, so it was discarded. " +
                        "Your signature or seal may be covering the document's QR code or a stamp. " +
                        "Place it somewhere else on the page and try again.\n\n" + check.message
                )
            }
        }

        return CoSignResult(
            outputFile = outputFile,
            mimeType = mimeTypeFor(document.format, ext),
            manifest = newManifest,
            signedAs = activeIssuer,
            stillMissing = newManifest.missingRequiredCoSigners()
        )
    }

    // ---------------------------------------------------------
    // TRUSTING SOMEONE FROM A DOCUMENT
    // ---------------------------------------------------------

    /** Describes a signer found on a document so the user can decide whether to trust them. */
    fun describeUntrusted(issuerId: String, publicKeyBase64: String): UntrustedSigner {
        val cleanId = issuerId.trim()
        val normalizedKey = normalizeKey(publicKeyBase64)

        val conflicts = normalizedKey != null && trustedIssuerRegistry.getAllTrustedIssuers().any {
            it.issuerId == cleanId && it.publicKey != normalizedKey
        }

        return UntrustedSigner(
            issuerId = cleanId,
            publicKeyBase64 = publicKeyBase64,
            fingerprint = shortFingerprint(publicKeyBase64),
            conflictsWithTrustedKey = conflicts
        )
    }

    /** Trusts this signer on this phone. */
    fun trustSigner(signer: UntrustedSigner): Boolean {
        if (signer.conflictsWithTrustedKey) return false
        return trustedIssuerRegistry.registerIssuer(signer.issuerId, signer.publicKeyBase64)
    }

    private fun normalizeKey(publicKeyBase64: String): String? {
        return try {
            Base64.encodeToString(Base64.decode(publicKeyBase64, Base64.DEFAULT), Base64.NO_WRAP)
        } catch (_: Exception) {
            null
        }
    }

    private fun shortFingerprint(publicKeyBase64: String): String {
        return try {
            val keyBytes = Base64.decode(publicKeyBase64, Base64.DEFAULT)
            val hex = MessageDigest.getInstance("SHA-256")
                .digest(keyBytes)
                .joinToString("") { "%02X".format(it) }
            hex.take(16).chunked(4).joinToString("-")
        } catch (_: Exception) {
            "unavailable"
        }
    }

    // ---------------------------------------------------------
    // INTERNAL
    // ---------------------------------------------------------

    private suspend fun load(uri: Uri, fileName: String): LoadedDocument {
        val bytes = withContext(Dispatchers.IO) {
            context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                ?: throw IllegalStateException("Cannot read selected file.")
        }
        if (bytes.isEmpty()) {
            throw IllegalStateException("The selected file is empty.")
        }

        val format = DocumentFormatV4.fromFileNameOrMime(fileName, context.contentResolver.getType(uri))

        val manifest: IntegrityManifestV4? = withContext(Dispatchers.Default) {
            when (format) {
                DocumentFormatV4.PDF -> integrityManager.extractManifestFromPdfBytes(bytes)
                DocumentFormatV4.DOCX -> integrityManager.extractManifestFromDocxBytes(bytes)
                DocumentFormatV4.PNG,
                DocumentFormatV4.JPG,
                DocumentFormatV4.JPEG,
                DocumentFormatV4.WEBP,
                DocumentFormatV4.BMP ->
                    integrityManager.extractManifestAndCleanImageBytes(bytes)?.second
                else -> null
            }
        }

        return LoadedDocument(bytes, format, manifest)
    }

    private fun mimeTypeFor(format: DocumentFormatV4, ext: String): String {
        return when (format) {
            DocumentFormatV4.PDF -> "application/pdf"
            DocumentFormatV4.DOCX ->
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            else -> when (ext.lowercase()) {
                "jpg", "jpeg" -> "image/jpeg"
                "webp" -> "image/webp"
                "bmp" -> "image/bmp"
                else -> "image/png"
            }
        }
    }
}
