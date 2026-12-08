package com.ali.receiptshield

import android.net.Uri
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.ali.receiptshield.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.util.UUID

class FileEncryptionController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding
) {

    companion object {
        private const val MAX_ENCRYPTION_FILE_SIZE =
            200L * 1024L * 1024L

        private const val BUFFER_SIZE = 64 * 1024
    }

    private var selectedFile: File? = null
    private var selectedFileName: String = ""
    private var pendingResultFile: File? = null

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

                    // Use a unique directory but preserve the original
                    // sanitized filename inside it.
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

                    if (
                        !destination.exists() ||
                        destination.length() == 0L
                    ) {
                        destination.delete()

                        throw Exception(
                            "The selected file is empty or unreadable."
                        )
                    }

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

        if (password.isBlank()) {
            showStatus(
                "Enter an encryption password.",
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

        if (password.length < 8) {
            showStatus(
                "Use a password with at least 8 characters.",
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

                showStatus(
                    "ENCRYPTION SUCCESSFUL\n\n" +
                        "File: ${output.name}\n" +
                        "Encryption: WinZip AES-256\n" +
                        "Compression: " +
                        if (useCompression) "Deflate\n\n"
                        else "None\n\n" +
                        "Your file is now password-protected. " +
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

    private fun decryptSelectedFile() {

        val input = selectedFile

        if (input == null || !input.exists()) {
            showStatus(
                "Please choose an encrypted ZIP file first.",
                true
            )
            return
        }

        val password = binding.etEncryptionPassword.text
            ?.toString()
            .orEmpty()

        if (password.isBlank()) {
            showStatus(
                "Enter the password used to encrypt this file.",
                true
            )
            return
        }

        val passwordChars = password.toCharArray()

        binding.etEncryptionPassword.text?.clear()
        binding.etConfirmEncryptionPassword.text?.clear()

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

                showStatus(
                    "Decryption failed. Check the password " +
                        "and ensure the ZIP file is valid.\n\n" +
                        (e.message ?: "Unknown error"),
                    true
                )

            } finally {

                passwordChars.fill('\u0000')
                setBusy(false, null)
            }
        }
    }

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
