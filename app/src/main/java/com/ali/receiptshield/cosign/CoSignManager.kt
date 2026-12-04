package com.ali.receiptshield.cosign

import android.content.Context
import android.net.Uri
import com.ali.receiptshield.crypto.DocumentFormatV4
import com.ali.receiptshield.crypto.IntegrityManifestV4
import com.ali.receiptshield.crypto.ReceiptSecurityManager
import com.ali.receiptshield.crypto.RsV4IntegrityManager
import com.ali.receiptshield.crypto.VerificationStatus
import com.ali.receiptshield.data.StampRepository
import com.ali.receiptshield.files.StampFileHelper
import com.ali.receiptshield.verification.VerificationHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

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
    val roster: List<CoSignRosterEntry>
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
 * All co-signing logic lives here, separate from the single-file stamp flow.
 * Failures are thrown as IllegalStateException with a message that is safe
 * to show to the user.
 */
class CoSignManager(
    private val context: Context,
    private val securityManager: ReceiptSecurityManager,
    private val integrityManager: RsV4IntegrityManager,
    private val verificationHelper: VerificationHelper,
    private val repository: StampRepository,
    private val fileHelper: StampFileHelper
) {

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
            roster = if (manifest != null) buildRoster(manifest) else emptyList()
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

    suspend fun addMySignature(uri: Uri): CoSignResult {
        val fileName = fileHelper.getFileName(uri)

        // Verify the whole document before touching it. This checks the original
        // QR signature, QR/manifest binding, document integrity, and the trust
        // status of the originator and any signers already present.
        // A document that is authentic but still waiting for signatures
        // (PENDING_COSIGNATURES) is exactly what a co-signer needs to open.
        val preflight = verificationHelper.verifyStampedFile(uri, fileName)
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

        // The original manifest issuerId is never changed. The active issuer
        // is recorded only on the new signature.
        val newManifest = withContext(Dispatchers.Default) {
            securityManager.signFinalManifestV4(
                manifest = manifest,
                signerIssuerId = activeIssuer
            )
        }

        val updatedBytes = withContext(Dispatchers.IO) {
            when (document.format) {
                DocumentFormatV4.PDF ->
                    integrityManager.updateManifestInPdfBytes(document.bytes, newManifest)
                DocumentFormatV4.DOCX ->
                    integrityManager.updateManifestInDocxBytes(document.bytes, newManifest)
                DocumentFormatV4.PNG,
                DocumentFormatV4.JPG,
                DocumentFormatV4.JPEG,
                DocumentFormatV4.WEBP,
                DocumentFormatV4.BMP ->
                    integrityManager.updateManifestInImageBytes(document.bytes, newManifest)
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

        return CoSignResult(
            outputFile = outputFile,
            mimeType = mimeTypeFor(document.format, ext),
            manifest = newManifest,
            signedAs = activeIssuer,
            stillMissing = newManifest.missingRequiredCoSigners()
        )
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
