package com.ali.receiptshield.cosign

import android.content.DialogInterface
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.view.View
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The Co-Sign hub. Kept separate from the single-file stamp screen.
 *
 * 1. Start a co-signed document: pick who must sign, then hand back to the
 *    main screen, which runs the normal stamp flow with that list attached.
 * 2. Add my signature: verify a received file, then sign it.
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

        // Co-signers are chosen from the trusted issuer list so each person's
        // public key is already known and checked on this device.
        val candidates = trustedIssuerRegistry.getAllTrustedIssuers()
            .map { it.issuerId.trim() }
            .filter { it.isNotBlank() && it != activeIssuer }
            .distinct()
            .sorted()

        if (candidates.isEmpty()) {
            AlertDialog.Builder(this)
                .setTitle("No co-signers available")
                .setMessage(
                    "There is nobody to choose yet. A co-signer must first be added to " +
                        "your trusted issuers: ask them to export their registration, then " +
                        "import it in the Issuer tab."
                )
                .setPositiveButton("OK", null)
                .show()
            return
        }

        val checked = BooleanArray(candidates.size)

        val dialog = AlertDialog.Builder(this)
            .setTitle("Who must sign?")
            .setMultiChoiceItems(candidates.toTypedArray(), checked) { _, which, isChecked ->
                checked[which] = isChecked
            }
            .setPositiveButton("Continue", null)
            .setNegativeButton("Cancel", null)
            .create()

        // Set the click listener after show() so an empty selection keeps the dialog open.
        dialog.setOnShowListener {
            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val chosen = candidates.filterIndexed { index, _ -> checked[index] }
                if (chosen.isEmpty()) {
                    Toast.makeText(this, "Select at least one co-signer", Toast.LENGTH_SHORT).show()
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
        }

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
                val result = manager.addMySignature(uri)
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
    }

    private fun setBusy(busy: Boolean) {
        binding.progressBar.visibility = if (busy) View.VISIBLE else View.GONE
        binding.btnStartCoSign.isEnabled = !busy
        binding.btnAddSignature.isEnabled = !busy
        binding.btnCheckStatus.isEnabled = !busy
    }
}
