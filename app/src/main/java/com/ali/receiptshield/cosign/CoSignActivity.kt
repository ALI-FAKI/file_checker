package com.ali.receiptshield.cosign

import android.content.DialogInterface
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.ali.receiptshield.crypto.ReceiptSecurityManager
import com.ali.receiptshield.crypto.RsV4IntegrityManager
import com.ali.receiptshield.crypto.TrustedIssuerRegistry
import com.ali.receiptshield.data.StampRepository
import com.ali.receiptshield.databinding.ActivityCosignBinding
import com.ali.receiptshield.files.DocumentStampHelper
import com.ali.receiptshield.files.StampFileHelper
import com.ali.receiptshield.qr.QrPlacement
import com.ali.receiptshield.qr.QrPlacementEditorActivity
import com.ali.receiptshield.signature.DocumentSignature
import com.ali.receiptshield.signature.SignatureEditorActivity
import com.ali.receiptshield.signature.SignaturePlacement
import com.ali.receiptshield.signature.SignaturePlacementEditorActivity
import com.ali.receiptshield.verification.VerificationHelper
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.coroutines.resume

/**
 * The Co-Sign hub. Kept separate from the single-file stamp screen.
 *
 * 1. Start a co-signed document: pick who must sign (from people you already know,
 *    or just type their ID), then hand back to the main screen, which runs the
 *    normal stamp flow with that list attached.
 * 2. Add my signature: verify a received file, then sign it. If someone on the
 *    file is new to this phone, ask once, right here, whether to trust them.
 * 3. Check status: see who has signed and who is still missing.
 */
class CoSignActivity : AppCompatActivity() {

    companion object {
        /** Result extra: ArrayList<String> of issuer IDs that must co-sign. */
        const val EXTRA_REQUIRED_SIGNERS = "com.ali.receiptshield.cosign.REQUIRED_SIGNERS"

        /** Result extra: absolute path of a freshly signed file to verify. */
        const val EXTRA_VERIFY_FILE_PATH = "com.ali.receiptshield.cosign.VERIFY_FILE_PATH"

        private val GREEN = Color.rgb(46, 125, 50)
        private val ORANGE = Color.rgb(245, 124, 0)
        private val RED = Color.rgb(198, 40, 40)
    }

    private lateinit var binding: ActivityCosignBinding
    private lateinit var repository: StampRepository
    private lateinit var fileHelper: StampFileHelper
    private lateinit var trustedIssuerRegistry: TrustedIssuerRegistry
    private lateinit var manager: CoSignManager

    private val dateFormatter = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())
    private var lastResult: CoSignResult? = null
    private var lastCheckedUri: Uri? = null
    private var statusUntrusted: UntrustedSigner? = null
    private var reviewPendingUri: Uri? = null
    private var pendingSignUri: Uri? = null
    private var pendingSignatureFile: File? = null
    private var pendingSignaturePlacement: SignaturePlacement? = null
    private var pendingWantsSignature = false
    private var pendingWantsSeal = false

    private val pickFileToSign =
        registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
            uri?.let { confirmSigning(it) }
        }

    private val pickFileToCheck =
        registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
            uri?.let { runStatusCheck(it) }
        }

    // Drawing step 1: the person draws their signature.
    private val signatureEditorLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val uri = pendingSignUri
            if (result.resultCode != RESULT_OK || uri == null) {
                clearPendingSign()
                Toast.makeText(this, "Signing cancelled", Toast.LENGTH_SHORT).show()
                return@registerForActivityResult
            }

            val path = result.data?.getStringExtra(SignatureEditorActivity.EXTRA_SIGNATURE_PATH)
            val file = if (path.isNullOrBlank()) null else File(path)

            if (file == null || !file.exists() || file.length() == 0L) {
                clearPendingSign()
                Toast.makeText(this, "Your signature was not created", Toast.LENGTH_SHORT).show()
                return@registerForActivityResult
            }

            pendingSignatureFile = file
            launchPlacementEditor(uri, file)
        }

    // Drawing step 2: the person places the signature on the real page.
    private val placementEditorLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val uri = pendingSignUri
            val data = result.data

            if (result.resultCode != RESULT_OK || uri == null || data == null) {
                clearPendingSign()
                Toast.makeText(this, "Signing cancelled", Toast.LENGTH_SHORT).show()
                return@registerForActivityResult
            }

            pendingSignaturePlacement = SignaturePlacement(
                pageIndex = data.getIntExtra(SignaturePlacementEditorActivity.EXTRA_PAGE_INDEX, 0),
                x = data.getFloatExtra(SignaturePlacementEditorActivity.EXTRA_X, 0.12f),
                y = data.getFloatExtra(SignaturePlacementEditorActivity.EXTRA_Y, 0.78f),
                width = data.getFloatExtra(SignaturePlacementEditorActivity.EXTRA_WIDTH, 0.32f)
            ).normalized()

            if (pendingWantsSeal) {
                launchSealPlacementEditor(uri)
            } else {
                finishDrawFlow(null)
            }
        }

    // Drawing step 3 (only when a QR seal was chosen): the person places the seal.
    private val sealPlacementLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val data = result.data

            if (result.resultCode != RESULT_OK || pendingSignUri == null || data == null) {
                clearPendingSign()
                Toast.makeText(this, "Signing cancelled", Toast.LENGTH_SHORT).show()
                return@registerForActivityResult
            }

            val placement = QrPlacement(
                pageIndex = data.getIntExtra(QrPlacementEditorActivity.EXTRA_PAGE_INDEX, 0),
                x = data.getFloatExtra(QrPlacementEditorActivity.EXTRA_X, 0.68f),
                y = data.getFloatExtra(QrPlacementEditorActivity.EXTRA_Y, 0.72f),
                width = data.getFloatExtra(QrPlacementEditorActivity.EXTRA_WIDTH, 0.22f)
            ).normalized()

            finishDrawFlow(placement)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityCosignBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val securityManager = ReceiptSecurityManager()
        val integrityManager = RsV4IntegrityManager(securityManager)
        repository = StampRepository(this)
        fileHelper = StampFileHelper(this)
        trustedIssuerRegistry = TrustedIssuerRegistry(applicationContext)

        val documentStampHelper = DocumentStampHelper(this, securityManager, integrityManager)
        val verificationHelper = VerificationHelper(
            this,
            securityManager,
            dateFormatter,
            documentStampHelper,
            integrityManager
        )

        manager = CoSignManager(
            context = this,
            securityManager = securityManager,
            integrityManager = integrityManager,
            verificationHelper = verificationHelper,
            trustedIssuerRegistry = trustedIssuerRegistry,
            repository = repository,
            fileHelper = fileHelper
        )

        binding.btnBack.setOnClickListener { finish() }
        binding.btnStartCoSign.setOnClickListener { startCoSignedDocument() }
        binding.btnAddSignature.setOnClickListener { pickFileToSign.launch("*/*") }
        binding.btnCheckStatus.setOnClickListener { pickFileToCheck.launch("*/*") }

        binding.btnShareResult.setOnClickListener {
            val result = lastResult ?: return@setOnClickListener
            startActivity(
                Intent.createChooser(
                    fileHelper.buildShareIntent(result.outputFile, result.mimeType),
                    "Share signed file"
                )
            )
        }

        binding.btnVerifyResult.setOnClickListener {
            val result = lastResult ?: return@setOnClickListener
            setResult(
                RESULT_OK,
                Intent().putExtra(EXTRA_VERIFY_FILE_PATH, result.outputFile.absolutePath)
            )
            finish()
        }

        binding.btnSaveResult.setOnClickListener { saveResult() }
        binding.btnOpenResult.setOnClickListener { openResult() }

        binding.btnTrustResult.setOnClickListener { trustFromStatus() }
    }

    override fun onResume() {
        super.onResume()
        binding.tvActiveIssuer.text = "Signing as: ${repository.getIssuerId()}"

        // Coming back from viewing the document: ask again whether to sign it.
        val reviewed = reviewPendingUri
        if (reviewed != null) {
            reviewPendingUri = null
            confirmSigning(reviewed)
        }
    }

    // ---------------------------------------------------------
    // 1. START A CO-SIGNED DOCUMENT
    // ---------------------------------------------------------

    private fun startCoSignedDocument() {
        val activeIssuer = repository.getIssuerId().trim()

        // People this phone already knows. Anyone else can be added by typing their ID.
        val known = trustedIssuerRegistry.getAllTrustedIssuers()
            .map { it.issuerId.trim() }
            .filter { it.isNotBlank() && it != activeIssuer }
            .distinct()
            .sorted()

        showSignerPicker(activeIssuer, known, emptySet())
    }

    private fun showSignerPicker(
        activeIssuer: String,
        candidates: List<String>,
        selected: Set<String>
    ) {
        val checked = BooleanArray(candidates.size) { candidates[it] in selected }

        val builder = AlertDialog.Builder(this).setTitle("Who must sign?")

        if (candidates.isEmpty()) {
            builder.setMessage(
                "Nobody is in your list yet.\n\n" +
                    "Tap \"Add by ID\" and type the Issuer ID of each person who must sign. " +
                    "They can see their ID at the top of their own Co-Sign screen, next to \"Signing as\"."
            )
        } else {
            builder.setMultiChoiceItems(candidates.toTypedArray(), checked) { _, which, isChecked ->
                checked[which] = isChecked
            }
        }

        val dialog = builder
            .setPositiveButton("Continue", null)
            .setNeutralButton("Add by ID", null)
            .setNegativeButton("Cancel", null)
            .create()

        // Click listeners are set after show() so an empty selection keeps the dialog open.
        dialog.setOnShowListener {
            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val chosen = candidates.filterIndexed { index, _ -> checked[index] }
                if (chosen.isEmpty()) {
                    Toast.makeText(this, "Select or add at least one co-signer", Toast.LENGTH_SHORT).show()
                } else {
                    dialog.dismiss()
                    setResult(
                        RESULT_OK,
                        Intent().putStringArrayListExtra(
                            EXTRA_REQUIRED_SIGNERS,
                            ArrayList(chosen)
                        )
                    )
                    finish()
                }
            }

            dialog.getButton(DialogInterface.BUTTON_NEUTRAL).setOnClickListener {
                val current = candidates.filterIndexed { index, _ -> checked[index] }.toSet()
                dialog.dismiss()
                promptForSignerId(activeIssuer, candidates, current)
            }
        }

        dialog.show()
    }

    private fun promptForSignerId(
        activeIssuer: String,
        candidates: List<String>,
        selected: Set<String>
    ) {
        val input = EditText(this).apply {
            hint = "e.g. SHOP_ZANZIBAR_02"
            setSingleLine()
            setPadding(48, 32, 48, 32)
        }

        val dialog = AlertDialog.Builder(this)
            .setTitle("Add a co-signer")
            .setMessage("Type their Issuer ID exactly as it appears on their phone. Capital letters matter.")
            .setView(input)
            .setPositiveButton("Add", null)
            .setNegativeButton("Back", null)
            .create()

        dialog.setOnShowListener {
            input.requestFocus()

            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val id = input.text.toString().trim()
                when {
                    id.isEmpty() ->
                        Toast.makeText(this, "Type an ID first", Toast.LENGTH_SHORT).show()
                    id == activeIssuer ->
                        Toast.makeText(this, "That's you. You sign first automatically.", Toast.LENGTH_SHORT).show()
                    else -> {
                        dialog.dismiss()
                        val updated = if (id in candidates) candidates else candidates + id
                        showSignerPicker(activeIssuer, updated, selected + id)
                    }
                }
            }

            dialog.getButton(DialogInterface.BUTTON_NEGATIVE).setOnClickListener {
                dialog.dismiss()
                showSignerPicker(activeIssuer, candidates, selected)
            }
        }

        // Back button or tapping outside also returns to the list.
        dialog.setOnCancelListener {
            showSignerPicker(activeIssuer, candidates, selected)
        }

        dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE)
        dialog.show()
    }

    // ---------------------------------------------------------
    // 2. ADD MY SIGNATURE
    // ---------------------------------------------------------

    /** Tell the person exactly what signing does, and let them read the document first. */
    private fun confirmSigning(uri: Uri) {
        val signer = repository.getIssuerId().trim()
        val name = fileHelper.getFileName(uri)
        val isWord = name.lowercase(Locale.ROOT).endsWith(".docx")

        val builder = AlertDialog.Builder(this).setTitle("Sign this document?")

        if (isWord) {
            builder
                .setMessage(
                    "$name\n\n" +
                        "ReceiptShield will first verify the file, then add your digital signature as $signer. " +
                        "Word files cannot show a signature or seal on the page yet.\n\n" +
                        "Your original file is not changed. You get a new signed copy."
                )
                .setPositiveButton("Sign") { _, _ -> runAddSignature(uri, null) }
        } else {
            builder
                .setMessage(
                    "$name\n\n" +
                        "Next you choose what goes on the page: your drawn signature, your QR seal, both, " +
                        "or nothing. ReceiptShield then verifies the file and signs it as $signer.\n\n" +
                        "Your original file is not changed. You get a new signed copy."
                )
                .setPositiveButton("Continue") { _, _ -> chooseMarks(uri) }
        }

        builder
            .setNeutralButton("Open first") { _, _ -> openForReview(uri) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** Signature, QR seal, both, or neither. Each is placed wherever the signer wants. */
    private fun chooseMarks(uri: Uri) {
        AlertDialog.Builder(this)
            .setTitle("What goes on the page?")
            .setItems(
                arrayOf(
                    "Signature and QR seal",
                    "Signature only",
                    "QR seal only",
                    "Nothing (digital signature only)"
                )
            ) { _, which ->
                when (which) {
                    0 -> startDrawFlow(uri, wantsSignature = true, wantsSeal = true)
                    1 -> startDrawFlow(uri, wantsSignature = true, wantsSeal = false)
                    2 -> startDrawFlow(uri, wantsSignature = false, wantsSeal = true)
                    else -> runAddSignature(uri, null)
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun startDrawFlow(uri: Uri, wantsSignature: Boolean, wantsSeal: Boolean) {
        clearPendingSign()
        pendingSignUri = uri
        pendingWantsSignature = wantsSignature
        pendingWantsSeal = wantsSeal

        if (wantsSignature) {
            signatureEditorLauncher.launch(Intent(this, SignatureEditorActivity::class.java))
        } else {
            launchSealPlacementEditor(uri)
        }
    }

    private fun launchPlacementEditor(documentUri: Uri, signatureFile: File) {
        val intent = Intent(this, SignaturePlacementEditorActivity::class.java).apply {
            putExtra(SignaturePlacementEditorActivity.EXTRA_DOCUMENT_URI, documentUri)
            putExtra(SignaturePlacementEditorActivity.EXTRA_SIGNATURE_PATH, signatureFile.absolutePath)
        }
        placementEditorLauncher.launch(intent)
    }

    private fun launchSealPlacementEditor(documentUri: Uri) {
        val intent = Intent(this, QrPlacementEditorActivity::class.java).apply {
            putExtra(QrPlacementEditorActivity.EXTRA_DOCUMENT_URI, documentUri)
            putExtra(QrPlacementEditorActivity.EXTRA_QR_CONTENT, "RS_V4:COSIGN_SEAL_PREVIEW")
        }
        sealPlacementLauncher.launch(intent)
    }

    /** All choices are made: build what to place and run the signing. */
    private fun finishDrawFlow(sealPlacement: QrPlacement?) {
        val uri = pendingSignUri
        val file = pendingSignatureFile
        val placement = pendingSignaturePlacement

        val signature = if (pendingWantsSignature && file != null && placement != null) {
            DocumentSignature(signatureFile = file, placement = placement)
        } else {
            null
        }

        clearPendingSign()

        if (uri == null || (signature == null && sealPlacement == null)) {
            Toast.makeText(this, "Nothing to place. Signing cancelled.", Toast.LENGTH_SHORT).show()
            return
        }

        runAddSignature(uri, VisualMark(signature = signature, qrPlacement = sealPlacement))
    }

    private fun clearPendingSign() {
        pendingSignUri = null
        pendingSignatureFile = null
        pendingSignaturePlacement = null
        pendingWantsSignature = false
        pendingWantsSeal = false
    }

    private fun openForReview(uri: Uri) {
        try {
            val mime = contentResolver.getType(uri) ?: "*/*"
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, mime)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            reviewPendingUri = uri
            startActivity(Intent.createChooser(intent, "Open to review"))
        } catch (_: Exception) {
            reviewPendingUri = null
            Toast.makeText(this, "No app found to open this file. You can still sign it.", Toast.LENGTH_LONG).show()
            confirmSigning(uri)
        }
    }

    private fun runAddSignature(uri: Uri, mark: VisualMark?) {
        lifecycleScope.launch {
            setBusy(true)
            hideResult()
            try {
                val result = manager.addMySignature(uri, mark) { signer -> askToTrust(signer) }
                lastResult = result
                showSignedResult(result, mark)
            } catch (e: Exception) {
                lastResult = null
                showResult(
                    title = "Could not sign this document",
                    color = RED,
                    body = e.message ?: "Unknown error.",
                    showActions = false
                )
            } finally {
                setBusy(false)
            }
        }
    }

    /** One simple question instead of exchanging registration packages. */
    private suspend fun askToTrust(signer: UntrustedSigner): Boolean =
        suspendCancellableCoroutine { continuation ->
            val dialog = AlertDialog.Builder(this)
                .setTitle("Trust ${signer.issuerId}?")
                .setMessage(
                    "This document was signed by ${signer.issuerId}, who this phone has not seen before.\n\n" +
                        "Fingerprint: ${signer.fingerprint}\n\n" +
                        "Only continue if you expect this document from them. " +
                        "To be extra sure, read the fingerprint to them on a call and check it matches."
                )
                .setPositiveButton("Trust and continue") { _, _ ->
                    if (continuation.isActive) continuation.resume(true)
                }
                .setNegativeButton("Cancel") { _, _ ->
                    if (continuation.isActive) continuation.resume(false)
                }
                .setOnCancelListener {
                    if (continuation.isActive) continuation.resume(false)
                }
                .create()

            continuation.invokeOnCancellation {
                runOnUiThread { if (dialog.isShowing) dialog.dismiss() }
            }

            dialog.show()
        }

    private fun showSignedResult(result: CoSignResult, mark: VisualMark?) {
        val required = result.manifest.requiredCoSigners
        val missing = result.stillMissing

        val body = buildString {
            append("Signed as: ${result.signedAs}\n")
            val placed = when {
                mark == null -> "Digital signature recorded. Nothing was placed on the page.\n"
                mark.signature != null && mark.qrPlacement != null ->
                    "Your signature and QR seal were placed on the page, and your digital signature was recorded.\n"
                mark.signature != null ->
                    "Your signature was placed on the page, and your digital signature was recorded.\n"
                else ->
                    "Your QR seal was placed on the page, and your digital signature was recorded.\n"
            }
            append(placed)
            append("New signed copy: ${result.outputFile.name}\n")
            append("Your original file was not changed. Use Save file or Share file to keep or send this new copy.\n\n")
            when {
                required.isNotEmpty() && missing.isEmpty() ->
                    append("All required co-signers have now signed. This document is complete.")
                missing.isNotEmpty() ->
                    append("Still waiting for: ${missing.joinToString(", ")}.\nSend this new copy to them next.")
                else ->
                    append("This document now has ${result.manifest.signatures.size} signatures.")
            }
            append("\n\nSigners\n")
            manager.buildRoster(result.manifest).forEach { entry ->
                append(rosterLine(entry)).append('\n')
            }
        }.trimEnd()

        showResult(
            title = if (missing.isEmpty()) "Signed — new copy created" else "Signed — others still to sign",
            color = if (missing.isEmpty()) GREEN else ORANGE,
            body = body,
            showActions = true
        )
    }

    private fun saveResult() {
        val result = lastResult ?: return
        lifecycleScope.launch {
            try {
                val location = fileHelper.saveToDevice(result.outputFile, result.mimeType)
                Toast.makeText(this@CoSignActivity, "Saved to $location", Toast.LENGTH_LONG).show()
            } catch (e: Exception) {
                Toast.makeText(this@CoSignActivity, "Save failed: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun openResult() {
        val result = lastResult ?: return
        try {
            startActivity(
                Intent.createChooser(
                    fileHelper.buildOpenIntent(result.outputFile, result.mimeType),
                    "Open file"
                )
            )
        } catch (_: Exception) {
            Toast.makeText(this, "No app found to open this file type", Toast.LENGTH_SHORT).show()
        }
    }

    // ---------------------------------------------------------
    // 3. CHECK STATUS
    // ---------------------------------------------------------

    private fun runStatusCheck(uri: Uri) {
        lastCheckedUri = uri
        lifecycleScope.launch {
            setBusy(true)
            hideResult()
            try {
                val status = manager.inspect(uri)
                lastResult = null
                showStatus(status)
            } catch (e: Exception) {
                lastResult = null
                showResult(
                    title = "Could not read this document",
                    color = RED,
                    body = e.message ?: "Unknown error.",
                    showActions = false
                )
            } finally {
                setBusy(false)
            }
        }
    }

    private fun showStatus(status: CoSignStatus) {
        val manifest = status.manifest

        val body = if (status.rosterIsTrustworthy && manifest != null) {
            buildString {
                append("File: ${status.fileName}\n")
                append("Receipt ID: ${manifest.receiptId}\n\n")

                val required = manifest.requiredCoSigners
                if (required.isEmpty()) {
                    append("No co-signers are required for this document. Anyone with a trusted issuer can still add a signature.\n\n")
                } else {
                    val signedCount = required.size - manifest.missingRequiredCoSigners().size
                    append("Required co-signers signed: $signedCount of ${required.size}\n\n")
                }

                append("Signers\n")
                status.roster.forEach { entry ->
                    append(rosterLine(entry)).append('\n')
                }
            }.trimEnd()
        } else {
            // The document did not pass verification, so its signer list cannot be trusted.
            status.verificationMessage
        }

        showResult(
            title = status.verificationTitle,
            color = status.verificationColor,
            body = body,
            showActions = false
        )

        // Someone on the file is new to this phone: offer a one-tap way to trust them.
        val untrustedId = status.untrustedIssuerId
        val untrustedKey = status.untrustedPublicKeyBase64
        if (untrustedId != null && untrustedKey != null) {
            val signer = manager.describeUntrusted(untrustedId, untrustedKey)
            statusUntrusted = signer
            binding.btnTrustResult.text = "Trust ${signer.issuerId}"
            binding.btnTrustResult.visibility = View.VISIBLE
        }
    }

    private fun trustFromStatus() {
        val signer = statusUntrusted ?: return

        if (signer.conflictsWithTrustedKey) {
            AlertDialog.Builder(this)
                .setTitle("Different key for ${signer.issuerId}")
                .setMessage(
                    "This phone already trusts a different key for '${signer.issuerId}'. " +
                        "The file may not really be from them, so it will not be trusted.\n\n" +
                        "If they genuinely changed phones, remove their old entry in " +
                        "Issuer tab > Manage Trusted Issuers first."
                )
                .setPositiveButton("OK", null)
                .show()
            return
        }

        lifecycleScope.launch {
            if (askToTrust(signer)) {
                if (manager.trustSigner(signer)) {
                    lastCheckedUri?.let { runStatusCheck(it) }
                } else {
                    Toast.makeText(
                        this@CoSignActivity,
                        "Could not trust ${signer.issuerId}: their key is not valid.",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }
    }

    private fun rosterLine(entry: CoSignRosterEntry): String {
        val role = when (entry.role) {
            CoSignRole.ORIGINATOR -> "started this document"
            CoSignRole.REQUIRED -> "required"
            CoSignRole.EXTRA -> "extra signer"
        }

        val signedAt = entry.signedAtMillis
        return if (signedAt != null) {
            "✓ ${entry.issuerId} — $role, signed ${dateFormatter.format(Date(signedAt))}"
        } else {
            "○ ${entry.issuerId} — $role, still waiting"
        }
    }

    // ---------------------------------------------------------
    // RESULT CARD / BUSY STATE
    // ---------------------------------------------------------

    private fun showResult(title: String, color: Int, body: String, showActions: Boolean) {
        binding.tvResultTitle.text = title
        binding.tvResultTitle.setTextColor(color)
        binding.tvResultBody.text = body
        binding.resultActions.visibility = if (showActions) View.VISIBLE else View.GONE
        binding.cardResult.visibility = View.VISIBLE
    }

    private fun hideResult() {
        binding.cardResult.visibility = View.GONE
        binding.resultActions.visibility = View.GONE
        binding.btnTrustResult.visibility = View.GONE
        statusUntrusted = null
    }

    private fun setBusy(busy: Boolean) {
        binding.progressBar.visibility = if (busy) View.VISIBLE else View.GONE
        binding.btnStartCoSign.isEnabled = !busy
        binding.btnAddSignature.isEnabled = !busy
        binding.btnCheckStatus.isEnabled = !busy
    }
}
