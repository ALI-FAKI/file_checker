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
import com.ali.receiptshield.verification.VerificationHelper
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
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

    private val pickFileToSign =
        registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
            uri?.let { runAddSignature(it) }
        }

    private val pickFileToCheck =
        registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
            uri?.let { runStatusCheck(it) }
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

        binding.btnTrustResult.setOnClickListener { trustFromStatus() }
    }

    override fun onResume() {
        super.onResume()
        binding.tvActiveIssuer.text = "Signing as: ${repository.getIssuerId()}"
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

    private fun runAddSignature(uri: Uri) {
        lifecycleScope.launch {
            setBusy(true)
            hideResult()
            try {
                val result = manager.addMySignature(uri) { signer -> askToTrust(signer) }
                lastResult = result
                showSignedResult(result)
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

    private fun showSignedResult(result: CoSignResult) {
        val required = result.manifest.requiredCoSigners
        val missing = result.stillMissing

        val body = buildString {
            append("Signed as: ${result.signedAs}\n")
            append("Saved as: ${result.outputFile.name}\n\n")
            when {
                required.isNotEmpty() && missing.isEmpty() ->
                    append("All required co-signers have now signed. This document is complete.")
                missing.isNotEmpty() ->
                    append("Still waiting for: ${missing.joinToString(", ")}.\nSend this file to them next.")
                else ->
                    append("This document now has ${result.manifest.signatures.size} signatures.")
            }
        }

        showResult(
            title = if (missing.isEmpty()) "Signature added" else "Signature added — others still to sign",
            color = if (missing.isEmpty()) GREEN else ORANGE,
            body = body,
            showActions = true
        )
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
