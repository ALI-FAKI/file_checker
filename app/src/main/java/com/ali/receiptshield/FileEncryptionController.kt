package com.ali.receiptshield

import android.net.Uri
import android.text.InputType
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.ali.receiptshield.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.UUID
import kotlin.math.min

class FileEncryptionController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding
) {

    companion object {
        private const val MAX_ENCRYPTION_FILE_SIZE =
            200L * 1024L * 1024L

        private const val BUFFER_SIZE = 64 * 1024

        private const val MAX_ATTEMPTS = 3
        private const val INITIAL_LOCK_MINUTES = 15L
        private const val MAX_LOCK_MINUTES = 24L * 60L

        private const val SECURITY_PREFS =
            "receiptshield_decryption_security"
    }

    private var selectedFile: File? = null
    private var selectedFileName: String = ""
    private var pendingResultFile: File? = null

    private val securityPreferences =
        activity.getSharedPreferences(
            SECURITY_PREFS,
            AppCompatActivity.MODE_PRIVATE
        )

    private val encryptionDirectory: File
        get() = File(activity.cacheDir, "receiptshield_encryption")

    private val pickEncryptionFile =
        activity.registerForActivityResult(
            ActivityResultContracts.OpenDocument()
        ) { uri ->
            if (uri != null) {
                importSelectedFile(uri)
            }
        }

    private val saveEncryptionResult =
        activity.registerForActivityResult(
            ActivityResultContracts.CreateDocument(
                "application/octet-stream"
            )
        ) { destinationUri ->
            if (destinationUri != null) {
                saveResultToUri(destinationUri)
            }
        }

    init {
        setupActions()
    }

    fun showEncryptionScreen() {
        binding.sectionStamp.visibility = View.GONE
        binding.sectionVerify.visibility = View.GONE
        binding.sectionHistory.visibility = View.GONE
        binding.sectionSettings.visibility = View.GONE
        binding.sectionEncrypt.visibility = View.VISIBLE

        binding.scrollContent.scrollTo(0, 0)
    }

    private fun setupActions() {

        binding.btnPickEncryptionFile.setOnClickListener {
            pickEncryptionFile.launch(arrayOf("*/*"))
        }

        binding.btnEncryptFile.setOnClickListener {
            encryptSelectedFile()
        }

        binding.btnDecryptFile.setOnClickListener {
            decryptSelectedFile()
        }

        binding.btnSaveEncryptedFile.setOnClickListener {

            val file = pendingResultFile

            if (file == null || !file.exists()) {
                showStatus(
                    "There is no result file to save.",
                    true
                )
                return@setOnClickListener
            }

            saveEncryptionResult.launch(file.name)
        }
    }

    // ============================================================
    // FILE IMPORT
    // ============================================================

    private fun importSelectedFile(uri: Uri) {

        activity.lifecycleScope.launch {

            setBusy(true, "Importing selected file...")

            try {

                val imported = withContext(Dispatchers.IO) {

                    val originalName = getDisplayName(uri)
                    val safeName = sanitizeFileName(originalName)

                    val directory = encryptionDirectory

                    if (!directory.exists() && !directory.mkdirs()) {
                        throw Exception(
                            "Could not create temporary storage."
                        )
                    }

                    val importDirectory = File(
                        directory,
                        "input_${UUID.randomUUID()}"
                    )

                    if (!importDirectory.mkdirs()) {
                        throw Exception(
                            "Could not create temporary import directory."
                        )
                    }

                    val destination = File(
                        importDirectory,
                        safeName
                    )

                    activity.contentResolver
                        .openInputStream(uri)?.use { input ->

                            FileOutputStream(destination).use { output ->

                                val buffer = ByteArray(BUFFER_SIZE)
                                var totalBytes = 0L

                                while (true) {

                                    val count = input.read(buffer)

                                    if (count == -1) break

                                    totalBytes += count

                                    if (
                                        totalBytes >
                                        MAX_ENCRYPTION_FILE_SIZE
                                    ) {
                                        throw Exception(
                                            "File exceeds the 200 MB encryption limit."
                                        )
                                    }

                                    output.write(buffer, 0, count)
                                }

                                output.flush()
                            }

                        } ?: throw Exception(
                        "Unable to open the selected file."
                    )

                    ImportedFile(
                        destination,
                        originalName
                    )
                }

                selectedFile?.delete()

                selectedFile = imported.file
                selectedFileName = imported.displayName
                pendingResultFile = null

                binding.tvEncryptionFileName.text =
                    "Selected file:\n${imported.displayName}"

                binding.btnSaveEncryptedFile.visibility =
                    View.GONE

                showStatus(
                    "File ready. Choose Encrypt or Decrypt.",
                    false
                )

            } catch (e: Exception) {

                showStatus(
                    "File selection failed: " +
                        (e.message ?: "Unknown error"),
                    true
                )

            } finally {

                setBusy(false, null)
            }
        }
    }

    // ============================================================
    // ENCRYPTION
    // ============================================================

    private fun encryptSelectedFile() {

        val input = selectedFile

        if (input == null || !input.exists()) {
            showStatus(
                "Please choose a file first.",
                true
            )
            return
        }

        val password = binding.etEncryptionPassword.text
            ?.toString()
            .orEmpty()

        val confirmation =
            binding.etConfirmEncryptionPassword.text
                ?.toString()
                .orEmpty()

        if (password.length < 4) {
            showStatus(
                "Password must contain at least 4 characters.",
                true
            )
            return
        }

        if (password != confirmation) {
            showStatus(
                "The passwords do not match.",
                true
            )
            return
        }

        val passwordChars = password.toCharArray()

        val useCompression =
            binding.rgEncryptionCompression.checkedRadioButtonId ==
                R.id.rbCompressionDeflate

        binding.etEncryptionPassword.text?.clear()
        binding.etConfirmEncryptionPassword.text?.clear()

        activity.lifecycleScope.launch {

            setBusy(
                true,
                "Encrypting file with AES-256..."
            )

            try {

                val output = withContext(Dispatchers.IO) {

                    val directory = encryptionDirectory

                    if (!directory.exists() && !directory.mkdirs()) {
                        throw Exception(
                            "Could not create encryption directory."
                        )
                    }

                    val outputName =
                        "${sanitizeFileName(selectedFileName)}.secure.zip"

                    val outputFile = File(
                        directory,
                        "encrypted_${UUID.randomUUID()}_$outputName"
                    )

                    WinZipAesFileManager.encrypt(
                        inputFile = input,
                        outputZip = outputFile,
                        password = passwordChars,
                        useCompression = useCompression
                    )

                    outputFile
                }

                pendingResultFile = output

                binding.btnSaveEncryptedFile.visibility =
                    View.VISIBLE

                val compressionName =
                    if (useCompression) "Deflate" else "None"

                showStatus(
                    "ENCRYPTION SUCCESSFUL\n\n" +
                        "File: ${output.name}\n" +
                        "Encryption: WinZip AES-256\n" +
                        "Compression: $compressionName\n\n" +
                        "Your file is password-protected. " +
                        "Save the result to keep it.",
                    false
                )

            } catch (e: Exception) {

                showStatus(
                    "Encryption failed: " +
                        (e.message ?: "Unknown error"),
                    true
                )

            } finally {

                passwordChars.fill('\u0000')
                setBusy(false, null)
            }
        }
    }

    // ============================================================
    // DECRYPTION - PASSWORD PROMPT
    // ============================================================

    private fun decryptSelectedFile() {

        val input = selectedFile

        if (input == null || !input.exists()) {
            showStatus(
                "Please choose an encrypted ZIP file first.",
                true
            )
            return
        }

        activity.lifecycleScope.launch {

            setBusy(
                true,
                "Checking encrypted file security..."
            )

            try {

                val fingerprint = withContext(Dispatchers.IO) {
                    calculateFingerprint(input)
                }

                val lockUntil = getLockUntil(fingerprint)
                val currentTime = System.currentTimeMillis()

                if (lockUntil > currentTime) {

                    val remaining = formatRemainingTime(
                        lockUntil - currentTime
                    )

                    showStatus(
                        "FILE TEMPORARILY LOCKED\n\n" +
                            "Too many incorrect password attempts.\n\n" +
                            "Try again in $remaining.",
                        true
                    )

                    return@launch
                }

                showDecryptionPasswordDialog(
                    input,
                    fingerprint
                )

            } catch (e: Exception) {

                showStatus(
                    "Could not prepare decryption: " +
                        (e.message ?: "Unknown error"),
                    true
                )

            } finally {

                setBusy(false, null)
            }
        }
    }

    private fun showDecryptionPasswordDialog(
        input: File,
        fingerprint: String
    ) {

        val passwordInput = EditText(activity).apply {
            hint = "Enter file password"
            inputType =
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_VARIATION_PASSWORD
            setSingleLine(true)
        }

        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL

            val padding = (24 * resources.displayMetrics.density).toInt()

            setPadding(
                padding,
                8,
                padding,
                0
            )

            addView(
                passwordInput,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            )
        }

        val dialog = AlertDialog.Builder(activity)
            .setTitle("Decrypt file")
            .setMessage(
                "Enter the password used to protect this file."
            )
            .setView(container)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Decrypt", null)
            .create()

        dialog.setOnShowListener {

            dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener {

                    val password =
                        passwordInput.text.toString()

                    if (password.length < 4) {
                        passwordInput.error =
                            "Password must contain at least 4 characters."
                        return@setOnClickListener
                    }

                    dialog.dismiss()

                    decryptWithPassword(
                        input,
                        fingerprint,
                        password
                    )
                }
        }

        dialog.show()
    }

    // ============================================================
    // DECRYPTION - ATTEMPT HANDLING
    // ============================================================

    private fun decryptWithPassword(
        input: File,
        fingerprint: String,
        password: String
    ) {

        val passwordChars = password.toCharArray()

        activity.lifecycleScope.launch {

            setBusy(
                true,
                "Decrypting secure file..."
            )

            try {

                val output = withContext(Dispatchers.IO) {

                    val directory = File(
                        encryptionDirectory,
                        "decrypted_${UUID.randomUUID()}"
                    )

                    if (!directory.exists() && !directory.mkdirs()) {
                        throw Exception(
                            "Could not create temporary output directory."
                        )
                    }

                    WinZipAesFileManager.decrypt(
                        inputZip = input,
                        outputDirectory = directory,
                        password = passwordChars
                    )
                }

                clearSecurityState(fingerprint)

                pendingResultFile = output

                binding.btnSaveEncryptedFile.visibility =
                    View.VISIBLE

                showStatus(
                    "DECRYPTION SUCCESSFUL\n\n" +
                        "Recovered file: ${output.name}\n\n" +
                        "The original file is ready. " +
                        "Save the result to keep it.",
                    false
                )

            } catch (e: Exception) {

                if (
                    e is WinZipAesFileManager
                        .IncorrectFilePasswordException
                ) {

                    val result = recordIncorrectAttempt(fingerprint)

                    if (result.locked) {

                        showStatus(
                            "FILE TEMPORARILY LOCKED\n\n" +
                                "You entered an incorrect password " +
                                "3 times.\n\n" +
                                "Try again in " +
                                formatRemainingTime(result.lockDurationMillis) +
                                ".",
                            true
                        )

                    } else {

                        showStatus(
                            "Incorrect password.\n\n" +
                                "${result.attemptsRemaining} attempts remaining.",
                            true
                        )
                    }

                } else {

                    showStatus(
                        "Decryption failed:\n" +
                            (e.message ?: "The ZIP file may be damaged."),
                        true
                    )
                }

            } finally {

                passwordChars.fill('\u0000')
                setBusy(false, null)
            }
        }
    }

    // ============================================================
    // FILE-SPECIFIC SECURITY
    // ============================================================

    private data class AttemptResult(
        val locked: Boolean,
        val attemptsRemaining: Int,
        val lockDurationMillis: Long
    )

    private fun securityKey(
        fingerprint: String,
        field: String
    ): String {
        return "file_${fingerprint}_$field"
    }

    private fun getLockUntil(fingerprint: String): Long {
        return securityPreferences.getLong(
            securityKey(fingerprint, "lock_until"),
            0L
        )
    }

    private fun recordIncorrectAttempt(
        fingerprint: String
    ): AttemptResult {

        val attemptsKey = securityKey(
            fingerprint,
            "attempts"
        )

        val lockCountKey = securityKey(
            fingerprint,
            "lock_count"
        )

        val lockUntilKey = securityKey(
            fingerprint,
            "lock_until"
        )

        val attempts =
            securityPreferences.getInt(attemptsKey, 0) + 1

        if (attempts < MAX_ATTEMPTS) {

            securityPreferences.edit()
                .putInt(attemptsKey, attempts)
                .apply()

            return AttemptResult(
                locked = false,
                attemptsRemaining = MAX_ATTEMPTS - attempts,
                lockDurationMillis = 0L
            )
        }

        val previousLockCount =
            securityPreferences.getInt(lockCountKey, 0)

        val newLockCount = previousLockCount + 1

        val multiplier = 1L shl min(
            newLockCount - 1,
            7
        )

        val lockMinutes = min(
            INITIAL_LOCK_MINUTES * multiplier,
            MAX_LOCK_MINUTES
        )

        val lockDurationMillis =
            lockMinutes * 60L * 1000L

        val lockUntil =
            System.currentTimeMillis() + lockDurationMillis

        securityPreferences.edit()
            .putInt(attemptsKey, 0)
            .putInt(lockCountKey, newLockCount)
            .putLong(lockUntilKey, lockUntil)
            .apply()

        return AttemptResult(
            locked = true,
            attemptsRemaining = 0,
            lockDurationMillis = lockDurationMillis
        )
    }

    private fun clearSecurityState(fingerprint: String) {

        securityPreferences.edit()
            .remove(securityKey(fingerprint, "attempts"))
            .remove(securityKey(fingerprint, "lock_count"))
            .remove(securityKey(fingerprint, "lock_until"))
            .apply()
    }

    private fun calculateFingerprint(file: File): String {

        val digest = MessageDigest.getInstance("SHA-256")

        FileInputStream(file).use { input ->

            val buffer = ByteArray(BUFFER_SIZE)

            while (true) {

                val count = input.read(buffer)

                if (count == -1) break

                digest.update(buffer, 0, count)
            }
        }

        return digest.digest().joinToString("") {
            "%02x".format(it)
        }
    }

    private fun formatRemainingTime(
        milliseconds: Long
    ): String {

        val totalMinutes =
            (milliseconds + 59_999L) / 60_000L

        return if (totalMinutes >= 60L) {

            val hours = totalMinutes / 60L
            val minutes = totalMinutes % 60L

            if (minutes == 0L) {
                "$hours hour(s)"
            } else {
                "$hours hour(s) and $minutes minute(s)"
            }

        } else {

            "$totalMinutes minute(s)"
        }
    }

    // ============================================================
    // SAVE RESULT
    // ============================================================

    private fun saveResultToUri(destinationUri: Uri) {

        val source = pendingResultFile

        if (source == null || !source.exists()) {
            showStatus(
                "The result file is no longer available.",
                true
            )
            return
        }

        activity.lifecycleScope.launch {

            setBusy(true, "Saving result...")

            try {

                withContext(Dispatchers.IO) {

                    activity.contentResolver
                        .openOutputStream(destinationUri, "w")
                        ?.use { output ->

                            source.inputStream().use { input ->
                                input.copyTo(
                                    output,
                                    BUFFER_SIZE
                                )
                            }

                            output.flush()

                        } ?: throw Exception(
                        "Unable to open the destination."
                    )
                }

                Toast.makeText(
                    activity,
                    "File saved successfully.",
                    Toast.LENGTH_LONG
                ).show()

                showStatus(
                    "File saved successfully:\n${source.name}",
                    false
                )

            } catch (e: Exception) {

                showStatus(
                    "Save failed: " +
                        (e.message ?: "Unknown error"),
                    true
                )

            } finally {

                setBusy(false, null)
            }
        }
    }

    // ============================================================
    // UTILITIES
    // ============================================================

    private fun getDisplayName(uri: Uri): String {

        var name: String? = null

        activity.contentResolver.query(
            uri,
            arrayOf(
                android.provider.OpenableColumns.DISPLAY_NAME
            ),
            null,
            null,
            null
        )?.use { cursor ->

            if (cursor.moveToFirst()) {

                val index = cursor.getColumnIndex(
                    android.provider.OpenableColumns.DISPLAY_NAME
                )

                if (index >= 0) {
                    name = cursor.getString(index)
                }
            }
        }

        return name?.takeIf {
            it.isNotBlank()
        } ?: "selected_file"
    }

    private fun sanitizeFileName(name: String): String {

        val clean = name
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(
                Regex("[^A-Za-z0-9._-]"),
                "_"
            )
            .trim('.')

        return clean.ifBlank {
            "selected_file"
        }
    }

    private fun setBusy(
        busy: Boolean,
        message: String?
    ) {

        binding.progressBar.visibility =
            if (busy) View.VISIBLE else View.GONE

        binding.btnPickEncryptionFile.isEnabled = !busy
        binding.btnEncryptFile.isEnabled = !busy
        binding.btnDecryptFile.isEnabled = !busy
        binding.btnSaveEncryptedFile.isEnabled = !busy

        if (message != null) {
            binding.tvEncryptionStatus.text = message
        }
    }

    private fun showStatus(
        message: String,
        isError: Boolean
    ) {

        binding.tvEncryptionStatus.text = message

        binding.tvEncryptionStatus.setTextColor(
            if (isError) {
                android.graphics.Color.RED
            } else {
                android.graphics.Color.parseColor("#0F9D58")
            }
        )
    }

    private data class ImportedFile(
        val file: File,
        val displayName: String
    )
}
