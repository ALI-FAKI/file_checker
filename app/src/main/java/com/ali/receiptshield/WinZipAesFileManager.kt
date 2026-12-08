
package com.ali.receiptshield

import net.lingala.zip4j.ZipFile
import net.lingala.zip4j.exception.WrongPasswordException
import net.lingala.zip4j.model.ZipParameters
import net.lingala.zip4j.model.enums.AesKeyStrength
import net.lingala.zip4j.model.enums.CompressionMethod
import net.lingala.zip4j.model.enums.EncryptionMethod
import java.io.File
import java.io.FileOutputStream

/**
 * Offline WinZip AES-256 file encryption and decryption.
 *
 * Compatible format target: Python pyzipper WZ_AES.
 */
object WinZipAesFileManager {

    private const val BUFFER_SIZE = 64 * 1024

    /**
     * Specific exception used by the controller to identify
     * an incorrect password without counting unrelated errors.
     */
    class IncorrectFilePasswordException(
        message: String = "Incorrect file password."
    ) : Exception(message)

    @Throws(Exception::class)
    fun encrypt(
        inputFile: File,
        outputZip: File,
        password: CharArray,
        useCompression: Boolean
    ): File {

        validatePassword(password)

        require(inputFile.exists() && inputFile.isFile) {
            "The selected input file does not exist."
        }

        require(inputFile.canonicalFile != outputZip.canonicalFile) {
            "Input and output files must be different."
        }

        outputZip.parentFile?.let {
            if (!it.exists() && !it.mkdirs()) {
                throw IllegalStateException(
                    "Could not create output directory."
                )
            }
        }

        require(!outputZip.exists()) {
            "The output file already exists."
        }

        val parameters = ZipParameters().apply {
            fileNameInZip = inputFile.name
            isEncryptFiles = true
            encryptionMethod = EncryptionMethod.AES
            aesKeyStrength = AesKeyStrength.KEY_STRENGTH_256

            compressionMethod = if (useCompression) {
                CompressionMethod.DEFLATE
            } else {
                CompressionMethod.STORE
            }
        }

        try {
            val zipFile = ZipFile(outputZip, password)
            zipFile.addFile(inputFile, parameters)

            if (!outputZip.exists() || outputZip.length() == 0L) {
                throw IllegalStateException(
                    "Encryption did not produce a valid output file."
                )
            }

            return outputZip

        } catch (exception: Exception) {
            outputZip.delete()
            throw exception
        }
    }

    @Throws(Exception::class)
    fun decrypt(
        inputZip: File,
        outputDirectory: File,
        password: CharArray
    ): File {

        validatePassword(password)

        require(inputZip.exists() && inputZip.isFile) {
            "The selected encrypted file does not exist."
        }

        if (!outputDirectory.exists() && !outputDirectory.mkdirs()) {
            throw IllegalStateException(
                "Could not create output directory."
            )
        }

        require(outputDirectory.isDirectory) {
            "The output location is not a directory."
        }

        val zipFile = ZipFile(inputZip, password)

        val headers = try {
            zipFile.fileHeaders
        } catch (exception: WrongPasswordException) {
            throw IncorrectFilePasswordException()
        }

        require(headers.size == 1) {
            "This archive must contain exactly one file."
        }

        val header = headers[0]

        require(!header.isDirectory) {
            "The archive does not contain a regular file."
        }

        require(header.isEncrypted) {
            "This ZIP archive is not password-encrypted."
        }

        val entryName = header.fileName

        require(isSafeFileName(entryName)) {
            "The archive contains an unsafe filename."
        }

        val outputFile = File(outputDirectory, entryName)

        require(
            outputFile.canonicalFile.parentFile ==
                outputDirectory.canonicalFile
        ) {
            "The archive contains an invalid output path."
        }

        require(!outputFile.exists()) {
            "A file with this name already exists."
        }

        try {
            zipFile.getInputStream(header).use { input ->

                FileOutputStream(outputFile).use { output ->

                    val buffer = ByteArray(BUFFER_SIZE)

                    while (true) {
                        val bytesRead = try {
                            input.read(buffer)
                        } catch (exception: WrongPasswordException) {
                            throw IncorrectFilePasswordException()
                        }

                        if (bytesRead == -1) {
                            break
                        }

                        output.write(buffer, 0, bytesRead)
                    }

                    output.flush()
                }
            }

            return outputFile

        } catch (exception: IncorrectFilePasswordException) {
            outputFile.delete()
            throw exception

        } catch (exception: WrongPasswordException) {
            outputFile.delete()
            throw IncorrectFilePasswordException()

        } catch (exception: Exception) {
            outputFile.delete()
            throw exception
        }
    }

    private fun validatePassword(password: CharArray) {
        require(password.size >= 4) {
            "Password must contain at least 4 characters."
        }
    }

    private fun isSafeFileName(name: String): Boolean {
        if (name.isBlank()) return false
        if (name == "." || name == "..") return false
        if (name.contains('/') || name.contains('\\')) return false
        if (name.contains('\u0000')) return false

        return true
    }
}
