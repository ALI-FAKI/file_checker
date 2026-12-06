package com.ali.receiptshield.cosign

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import com.ali.receiptshield.signature.DocumentSignature
import com.ali.receiptshield.signature.SignaturePlacementProcessor
import com.tom_roush.pdfbox.pdmodel.PDDocument
import com.tom_roush.pdfbox.pdmodel.PDPageContentStream
import com.tom_roush.pdfbox.pdmodel.graphics.image.LosslessFactory
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * Draws a co-signer's visible signature onto an already stamped document.
 * The caller records the digest of the result inside the co-signer's signature,
 * so the finished file can still be checked for tampering.
 */
object SignatureOverlay {

    private const val PDF_MANIFEST_PREFIX = "%RS_V4_MANIFEST:"

    /** The PDF without the ReceiptShield manifest that is stored after its last byte. */
    fun stripPdfManifest(pdfBytes: ByteArray): ByteArray {
        val text = String(pdfBytes, Charsets.ISO_8859_1)
        val start = text.lastIndexOf(PDF_MANIFEST_PREFIX)
        return if (start == -1) pdfBytes else pdfBytes.copyOfRange(0, start)
    }

    /** Draws the signature on the chosen page. The input must not contain the manifest. */
    fun drawOnPdf(pdfBytes: ByteArray, signature: DocumentSignature): ByteArray {
        val signatureBitmap = BitmapFactory.decodeFile(signature.signatureFile.absolutePath)
            ?: throw IllegalStateException("Unable to read your drawn signature.")

        try {
            val document = PDDocument.load(ByteArrayInputStream(pdfBytes))

            try {
                val placement = signature.placement.normalized()

                if (placement.pageIndex !in 0 until document.numberOfPages) {
                    throw IllegalStateException("The page you chose does not exist in this document.")
                }

                val page = document.getPage(placement.pageIndex)
                val pageBox = page.mediaBox

                val bounds = SignaturePlacementProcessor.calculateBounds(
                    placement,
                    pageBox.width,
                    pageBox.height,
                    signatureBitmap
                )

                if (!SignaturePlacementProcessor.fitsOnPage(bounds, pageBox.width, pageBox.height)) {
                    throw IllegalStateException(
                        "Your signature does not fit there. Move or shrink it and try again."
                    )
                }

                val image = LosslessFactory.createFromImage(document, signatureBitmap)

                val pdfX = pageBox.lowerLeftX + bounds.left
                val pdfY = pageBox.lowerLeftY + pageBox.height - bounds.bottom

                PDPageContentStream(
                    document,
                    page,
                    PDPageContentStream.AppendMode.APPEND,
                    true,
                    true
                ).use { stream ->
                    stream.drawImage(image, pdfX, pdfY, bounds.width, bounds.height)
                }

                val output = ByteArrayOutputStream()
                document.save(output)
                return output.toByteArray()

            } finally {
                document.close()
            }
        } finally {
            signatureBitmap.recycle()
        }
    }

    /** Draws the signature on the stamped image (PNG bytes without the manifest footer). */
    fun drawOnImage(cleanImageBytes: ByteArray, signature: DocumentSignature): ByteArray {
        val source = BitmapFactory.decodeByteArray(cleanImageBytes, 0, cleanImageBytes.size)
            ?: throw IllegalStateException("Could not read the document image.")

        val signatureBitmap = BitmapFactory.decodeFile(signature.signatureFile.absolutePath)
        if (signatureBitmap == null) {
            source.recycle()
            throw IllegalStateException("Unable to read your drawn signature.")
        }

        try {
            val result = source.copy(Bitmap.Config.ARGB_8888, true)
                ?: throw IllegalStateException("Could not prepare the image.")

            try {
                val placement = signature.placement.normalized()
                val canvas = Canvas(result)
                val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)

                val left = placement.x * result.width
                val top = placement.y * result.height

                val requestedWidth = placement.width * result.width
                val availableWidth = result.width - left
                val availableHeight = result.height - top

                val aspectRatio = signatureBitmap.height.toFloat() / signatureBitmap.width.toFloat()

                var width = requestedWidth.coerceAtMost(availableWidth)
                var height = width * aspectRatio

                if (height > availableHeight) {
                    height = availableHeight
                    width = height / aspectRatio
                }

                if (width <= 0f || height <= 0f) {
                    throw IllegalStateException("Your signature does not fit there. Move it and try again.")
                }

                canvas.drawBitmap(
                    signatureBitmap,
                    null,
                    RectF(left, top, left + width, top + height),
                    paint
                )

                val output = ByteArrayOutputStream()
                if (!result.compress(Bitmap.CompressFormat.PNG, 100, output)) {
                    throw IllegalStateException("Could not save the signed image.")
                }
                return output.toByteArray()

            } finally {
                result.recycle()
            }
        } finally {
            signatureBitmap.recycle()
            source.recycle()
        }
    }
}
