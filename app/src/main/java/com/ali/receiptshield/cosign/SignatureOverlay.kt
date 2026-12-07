package com.ali.receiptshield.cosign

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import com.ali.receiptshield.qr.QrPlacement
import com.ali.receiptshield.signature.DocumentSignature
import com.ali.receiptshield.signature.SignaturePlacementProcessor
import com.tom_roush.pdfbox.pdmodel.PDDocument
import com.tom_roush.pdfbox.pdmodel.PDPageContentStream
import com.tom_roush.pdfbox.pdmodel.graphics.image.LosslessFactory
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * Draws a co-signer's marks onto an already stamped document: a drawn signature,
 * a QR seal, or both, each placed where the signer chose. The caller records the
 * digest of the result inside the co-signer's signature, so the finished file can
 * still be checked for tampering.
 */
object SignatureOverlay {

    private const val PDF_MANIFEST_PREFIX = "%RS_V4_MANIFEST:"

    /** The PDF without the ReceiptShield manifest that is stored after its last byte. */
    fun stripPdfManifest(pdfBytes: ByteArray): ByteArray {
        val text = String(pdfBytes, Charsets.ISO_8859_1)
        val start = text.lastIndexOf(PDF_MANIFEST_PREFIX)
        return if (start == -1) pdfBytes else pdfBytes.copyOfRange(0, start)
    }

    /** Draws the marks on a PDF. The input must not contain the manifest. */
    fun drawOnPdf(
        pdfBytes: ByteArray,
        signature: DocumentSignature?,
        qrBitmap: Bitmap?,
        qrPlacement: QrPlacement?
    ): ByteArray {
        val signatureBitmap: Bitmap? = if (signature != null) {
            BitmapFactory.decodeFile(signature.signatureFile.absolutePath)
                ?: throw IllegalStateException("Unable to read your drawn signature.")
        } else {
            null
        }

        try {
            val document = PDDocument.load(ByteArrayInputStream(pdfBytes))

            try {
                if (qrBitmap != null && qrPlacement != null) {
                    drawSealOnPdf(document, qrBitmap, qrPlacement)
                }

                if (signature != null && signatureBitmap != null) {
                    drawSignatureOnPdf(document, signature, signatureBitmap)
                }

                val output = ByteArrayOutputStream()
                document.save(output)
                return output.toByteArray()

            } finally {
                document.close()
            }
        } finally {
            signatureBitmap?.recycle()
        }
    }

    private fun drawSealOnPdf(document: PDDocument, qrBitmap: Bitmap, placement: QrPlacement) {
        val safe = placement.normalized()

        if (safe.pageIndex !in 0 until document.numberOfPages) {
            throw IllegalStateException("The page you chose for your seal does not exist.")
        }

        val page = document.getPage(safe.pageIndex)
        val pageBox = page.mediaBox

        val qrSize = pageBox.width * safe.width
        val x = pageBox.width * safe.x
        val top = pageBox.height * safe.y
        val y = pageBox.height - top - qrSize

        if (x < 0f || y < 0f || x + qrSize > pageBox.width || y + qrSize > pageBox.height) {
            throw IllegalStateException("Your seal does not fit there. Move or shrink it and try again.")
        }

        val qrImage = LosslessFactory.createFromImage(document, qrBitmap)

        PDPageContentStream(
            document,
            page,
            PDPageContentStream.AppendMode.APPEND,
            true,
            true
        ).use { stream ->
            stream.drawImage(
                qrImage,
                pageBox.lowerLeftX + x,
                pageBox.lowerLeftY + y,
                qrSize,
                qrSize
            )
        }
    }

    private fun drawSignatureOnPdf(
        document: PDDocument,
        signature: DocumentSignature,
        signatureBitmap: Bitmap
    ) {
        val placement = signature.placement.normalized()

        if (placement.pageIndex !in 0 until document.numberOfPages) {
            throw IllegalStateException("The page you chose for your signature does not exist.")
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
            throw IllegalStateException("Your signature does not fit there. Move or shrink it and try again.")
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
    }

    /** Draws the marks on the stamped image (PNG bytes without the manifest footer). */
    fun drawOnImage(
        cleanImageBytes: ByteArray,
        signature: DocumentSignature?,
        qrBitmap: Bitmap?,
        qrPlacement: QrPlacement?
    ): ByteArray {
        val source = BitmapFactory.decodeByteArray(cleanImageBytes, 0, cleanImageBytes.size)
            ?: throw IllegalStateException("Could not read the document image.")

        val signatureBitmap: Bitmap? = if (signature != null) {
            val decoded = BitmapFactory.decodeFile(signature.signatureFile.absolutePath)
            if (decoded == null) {
                source.recycle()
                throw IllegalStateException("Unable to read your drawn signature.")
            }
            decoded
        } else {
            null
        }

        try {
            val result = source.copy(Bitmap.Config.ARGB_8888, true)
                ?: throw IllegalStateException("Could not prepare the image.")

            try {
                val canvas = Canvas(result)
                val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)

                if (qrBitmap != null && qrPlacement != null) {
                    drawSealOnImage(canvas, result, qrBitmap, qrPlacement, paint)
                }

                if (signature != null && signatureBitmap != null) {
                    drawSignatureOnImage(canvas, result, signatureBitmap, signature, paint)
                }

                val output = ByteArrayOutputStream()
                if (!result.compress(Bitmap.CompressFormat.PNG, 100, output)) {
                    throw IllegalStateException("Could not save the signed image.")
                }
                return output.toByteArray()

            } finally {
                result.recycle()
            }
        } finally {
            signatureBitmap?.recycle()
            source.recycle()
        }
    }

    private fun drawSealOnImage(
        canvas: Canvas,
        target: Bitmap,
        qrBitmap: Bitmap,
        placement: QrPlacement,
        paint: Paint
    ) {
        val safe = placement.normalized()

        val left = safe.x * target.width
        val top = safe.y * target.height

        val requestedSize = safe.width * target.width
        val availableWidth = target.width - left
        val availableHeight = target.height - top
        val size = requestedSize.coerceAtMost(minOf(availableWidth, availableHeight))

        if (size <= 0f) {
            throw IllegalStateException("Your seal does not fit there. Move it and try again.")
        }

        // A white backing keeps the seal readable on any picture.
        val backgroundPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            style = Paint.Style.FILL
        }
        val margin = (size * 0.05f).coerceAtLeast(10f)
        canvas.drawRoundRect(
            RectF(left - margin, top - margin, left + size + margin, top + size + margin),
            8f,
            8f,
            backgroundPaint
        )

        canvas.drawBitmap(qrBitmap, null, RectF(left, top, left + size, top + size), paint)
    }

    private fun drawSignatureOnImage(
        canvas: Canvas,
        target: Bitmap,
        signatureBitmap: Bitmap,
        signature: DocumentSignature,
        paint: Paint
    ) {
        val placement = signature.placement.normalized()

        val left = placement.x * target.width
        val top = placement.y * target.height

        val requestedWidth = placement.width * target.width
        val availableWidth = target.width - left
        val availableHeight = target.height - top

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
    }
}
