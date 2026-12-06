package com.ali.receiptshield.crypto

import org.json.JSONArray
import org.json.JSONObject

const val RECEIPT_VERSION_V4 = "RS_V4"

enum class DocumentFormatV4(val wireName: String) {
    PDF("PDF"),
    DOCX("DOCX"),
    IMAGE("IMAGE"),
    PNG("PNG"),
    JPG("JPG"),
    JPEG("JPEG"),
    WEBP("WEBP"),
    BMP("BMP"),
    UNKNOWN("UNKNOWN");

    companion object {
        fun fromFileNameOrMime(
            fileName: String,
            mimeType: String?
        ): DocumentFormatV4 {
            val name = fileName.lowercase()
            val mime = mimeType?.lowercase() ?: ""

            return when {
                name.endsWith(".pdf") || mime.contains("pdf") -> PDF
                name.endsWith(".docx") || mime.contains("wordprocessingml") -> DOCX
                name.endsWith(".png") || mime.contains("png") -> PNG
                name.endsWith(".jpg") -> JPG
                name.endsWith(".jpeg") || mime.contains("jpeg") -> JPEG
                name.endsWith(".webp") || mime.contains("webp") -> WEBP
                name.endsWith(".bmp") || mime.contains("bmp") -> BMP
                else -> UNKNOWN
            }
        }
    }
}

enum class StampModeV4 {
    EMBEDDED,
    DETACHED,
    QR_ONLY,
    QR_AND_SIGNATURE,
    SIGNATURE_ONLY
}

enum class InjectedArtifactType {
    METADATA_STREAM,
    SIGNATURE_IMAGE,
    QR_IMAGE,
    RELATIONSHIP,
    CONTENT_TYPE,
    MANIFEST,
    QR,
    SIGNATURE,
    UNKNOWN
}

enum class VerificationStatus {
    VERIFIED,
    AUTHENTIC,
    RECOMPRESSED,
    TAMPERED,
    DOCUMENT_TAMPERED,
    UNSUPPORTED_OR_CORRUPTED_FILE,
    INTEGRITY_MANIFEST_MISSING_OR_INVALID,
    SIGNATURE_ONLY_NO_CRYPTO_PROOF,
    INVALID_DIGITAL_SIGNATURE,
    QR_DOES_NOT_BELONG_TO_DOCUMENT,
    SIGNATURE_VALID_ISSUER_UNTRUSTED,
    PENDING_COSIGNATURES
}

data class PlacementMetaV4(
    val pageIndex: Int,
    val xRatio: Double,
    val yRatio: Double,
    val widthRatio: Double,
    val heightRatio: Double
)

data class SignatureMetaV4(
    val placement: PlacementMetaV4,
    val signatureDigestSha256: String
)

data class InjectedArtifactV4(
    val type: InjectedArtifactType,
    val identifier: String,
    val digestSha256: String
)

// A single co-signer record on the manifest
data class ManifestSignatureV4(
    val issuerId: String,
    val publicKeyBase64: String,
    val signatureBase64: String,
    val signedAtMillis: Long,

    // Set only when this signer drew a visible signature on the document.
    // It is the digest of the document exactly as this signer left it, and it is
    // covered by their signature. Empty for digital-only signatures.
    val documentDigestSha256: String = ""
)

data class IntegrityManifestV4(
    val version: String = RECEIPT_VERSION_V4,
    val receiptId: String,
    val createdAtMillis: Long,
    val documentFormat: DocumentFormatV4,
    val stampMode: StampModeV4,
    val originalDocSha256: String,
    val issuerId: String,
    val originalPerceptualHash: String = "",

    // Issuer IDs that must co-sign this document before it is complete.
    // Empty for normal single-signer stamps. Written to JSON only when
    // non-empty, so documents without co-signers are byte-for-byte unchanged.
    val requiredCoSigners: List<String> = emptyList(),

    val qrPlacement: PlacementMetaV4? = null,
    val signatureMeta: SignatureMetaV4? = null,
    val injectedArtifacts: List<InjectedArtifactV4> = emptyList(),

    // Multi-signer list (new documents)
    val signatures: List<ManifestSignatureV4> = emptyList(),

    // Legacy single-signature field (old documents).
    // Kept for backward compatibility so already-stamped files
    // can still be verified after upgrading the app.
    val finalManifestSignatureBase64: String = ""
) {

    /**
     * The digest the document must match right now: the one recorded by the most
     * recent signer who added a visible mark, or the original stamped digest.
     */
    fun currentDocumentDigest(originalArtifactDigest: String): String =
        signatures.lastOrNull { it.documentDigestSha256.isNotBlank() }
            ?.documentDigestSha256
            ?: originalArtifactDigest

    /**
     * Required co-signers that have not signed yet.
     * A signature counts only if its issuerId matches the required ID.
     */
    fun missingRequiredCoSigners(): List<String> =
        requiredCoSigners.filter { required ->
            signatures.none { it.issuerId.trim() == required.trim() }
        }

    /**
     * Complete serialized manifest, including signatures and the
     * legacy single-signature field (if present).
     */
    fun toCanonicalBytes(): ByteArray {
        return toJsonString(
            includeSignatures = true,
            includeFinalSignature = true
        ).toByteArray(Charsets.UTF_8)
    }

    /**
     * Canonical bytes used when signing the completed manifest.
     *
     * Both the new signatures list AND the legacy single-signature
     * field are excluded. This keeps the signing bytes stable across:
     *   - new multi-sig documents (signatures list empty at signing time)
     *   - old single-sig documents (legacy field excluded from signing)
     *
     * As long as the base fields are the same, both verification paths
     * produce byte-identical signing bytes.
     */
    fun toFinalManifestSigningBytes(): ByteArray {
        return toJsonString(
            includeSignatures = false,
            includeFinalSignature = false
        ).toByteArray(Charsets.UTF_8)
    }

    fun toJsonString(
        includeSignatures: Boolean = true,
        includeFinalSignature: Boolean = true
    ): String {
        return JSONObject().apply {
            put("version", version)
            put("receiptId", receiptId)
            put("createdAtMillis", createdAtMillis)
            put("documentFormat", documentFormat.name)
            put("stampMode", stampMode.name)
            put("originalDocSha256", originalDocSha256)
            put("issuerId", issuerId)
            put("originalPerceptualHash", originalPerceptualHash)

            if (requiredCoSigners.isNotEmpty()) {
                val requiredArray = JSONArray()
                requiredCoSigners.forEach { requiredArray.put(it) }
                put("requiredCoSigners", requiredArray)
            }

            qrPlacement?.let {
                put("qrPlacement", JSONObject().apply {
                    put("pageIndex", it.pageIndex)
                    put("xRatio", it.xRatio)
                    put("yRatio", it.yRatio)
                    put("widthRatio", it.widthRatio)
                    put("heightRatio", it.heightRatio)
                })
            }

            signatureMeta?.let {
                put("signatureMeta", JSONObject().apply {
                    put("signatureDigestSha256", it.signatureDigestSha256)
                    put("placement", JSONObject().apply {
                        put("pageIndex", it.placement.pageIndex)
                        put("xRatio", it.placement.xRatio)
                        put("yRatio", it.placement.yRatio)
                        put("widthRatio", it.placement.widthRatio)
                        put("heightRatio", it.placement.heightRatio)
                    })
                })
            }

            val artifactsArray = JSONArray()
            injectedArtifacts.forEach { artifact ->
                artifactsArray.put(JSONObject().apply {
                    put("type", artifact.type.name)
                    put("identifier", artifact.identifier)
                    put("digestSha256", artifact.digestSha256)
                })
            }
            put("injectedArtifacts", artifactsArray)

            if (includeSignatures) {
                val signaturesArray = JSONArray()
                signatures.forEach { sig ->
                    signaturesArray.put(JSONObject().apply {
                        put("issuerId", sig.issuerId)
                        put("publicKeyBase64", sig.publicKeyBase64)
                        put("signatureBase64", sig.signatureBase64)
                        put("signedAtMillis", sig.signedAtMillis)
                        if (sig.documentDigestSha256.isNotBlank()) {
                            put("documentDigestSha256", sig.documentDigestSha256)
                        }
                    })
                }
                put("signatures", signaturesArray)
            }

            if (includeFinalSignature && finalManifestSignatureBase64.isNotBlank()) {
                put("finalManifestSignatureBase64", finalManifestSignatureBase64)
            }
        }.toString()
    }

    companion object {

        fun fromJsonString(raw: String): IntegrityManifestV4? {
            return try {
                val json = JSONObject(raw)

                val qrPlacement = if (json.has("qrPlacement")) {
                    val placement = json.getJSONObject("qrPlacement")
                    PlacementMetaV4(
                        pageIndex = placement.getInt("pageIndex"),
                        xRatio = placement.getDouble("xRatio"),
                        yRatio = placement.getDouble("yRatio"),
                        widthRatio = placement.getDouble("widthRatio"),
                        heightRatio = placement.getDouble("heightRatio")
                    )
                } else {
                    null
                }

                val signatureMeta = if (json.has("signatureMeta")) {
                    val signature = json.getJSONObject("signatureMeta")
                    val placement = signature.getJSONObject("placement")
                    SignatureMetaV4(
                        signatureDigestSha256 = signature.getString("signatureDigestSha256"),
                        placement = PlacementMetaV4(
                            pageIndex = placement.getInt("pageIndex"),
                            xRatio = placement.getDouble("xRatio"),
                            yRatio = placement.getDouble("yRatio"),
                            widthRatio = placement.getDouble("widthRatio"),
                            heightRatio = placement.getDouble("heightRatio")
                        )
                    )
                } else {
                    null
                }

                val artifacts = mutableListOf<InjectedArtifactV4>()
                if (json.has("injectedArtifacts")) {
                    val array = json.getJSONArray("injectedArtifacts")
                    for (i in 0 until array.length()) {
                        val artifact = array.getJSONObject(i)
                        artifacts.add(
                            InjectedArtifactV4(
                                type = InjectedArtifactType.valueOf(artifact.getString("type")),
                                identifier = artifact.getString("identifier"),
                                digestSha256 = artifact.getString("digestSha256")
                            )
                        )
                    }
                }

                val requiredCoSigners = mutableListOf<String>()
                if (json.has("requiredCoSigners")) {
                    val array = json.getJSONArray("requiredCoSigners")
                    for (i in 0 until array.length()) {
                        val id = array.optString(i, "").trim()
                        if (id.isNotBlank()) requiredCoSigners.add(id)
                    }
                }

                val signatures = mutableListOf<ManifestSignatureV4>()
                if (json.has("signatures")) {
                    val array = json.getJSONArray("signatures")
                    for (i in 0 until array.length()) {
                        val sig = array.getJSONObject(i)
                        signatures.add(
                            ManifestSignatureV4(
                                issuerId = sig.getString("issuerId"),
                                publicKeyBase64 = sig.getString("publicKeyBase64"),
                                signatureBase64 = sig.getString("signatureBase64"),
                                signedAtMillis = sig.getLong("signedAtMillis"),
                                documentDigestSha256 = sig.optString("documentDigestSha256", "")
                            )
                        )
                    }
                }

                IntegrityManifestV4(
                    version = json.optString("version", RECEIPT_VERSION_V4),
                    receiptId = json.getString("receiptId"),
                    createdAtMillis = json.getLong("createdAtMillis"),
                    documentFormat = DocumentFormatV4.valueOf(json.getString("documentFormat")),
                    stampMode = StampModeV4.valueOf(json.getString("stampMode")),
                    originalDocSha256 = json.getString("originalDocSha256"),
                    issuerId = json.getString("issuerId"),
                    originalPerceptualHash = json.optString("originalPerceptualHash", ""),
                    requiredCoSigners = requiredCoSigners,
                    qrPlacement = qrPlacement,
                    signatureMeta = signatureMeta,
                    injectedArtifacts = artifacts,
                    signatures = signatures,
                    finalManifestSignatureBase64 = json.optString("finalManifestSignatureBase64", "")
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}

data class ReceiptPayloadV4(
    val version: String = RECEIPT_VERSION_V4,
    val receiptId: String,
    val issuerId: String,
    val publicKeyBase64: String,
    val timestampMillis: Long,
    val nonce: String,
    val documentFormat: DocumentFormatV4,
    val stampMode: StampModeV4,
    val integrityManifest: IntegrityManifestV4,
    val originalDocSha256: String,
    val manifestSha256: String,
    val qrPlacement: PlacementMetaV4? = null,
    val signatureMeta: SignatureMetaV4? = null,
    val digitalSignatureBase64: String = ""
) {

    fun toCanonicalSigningBytes(): ByteArray {
        val canonical = buildString {
            append(version).append('\n')
            append(receiptId).append('\n')
            append(issuerId).append('\n')
            append(timestampMillis).append('\n')
            append(nonce).append('\n')
            append(documentFormat.name).append('\n')
            append(stampMode.name).append('\n')
            append(originalDocSha256).append('\n')
            append(manifestSha256).append('\n')

            append(
                qrPlacement?.let {
                    "${it.pageIndex},${it.xRatio},${it.yRatio}," +
                        "${it.widthRatio},${it.heightRatio}"
                } ?: "none"
            ).append('\n')

            append(signatureMeta?.signatureDigestSha256 ?: "none")
        }
        return canonical.toByteArray(Charsets.UTF_8)
    }

    fun toQrJsonString(): String {
        return JSONObject().apply {
            put("version", version)
            put("receiptId", receiptId)
            put("issuerId", issuerId)
            put("publicKeyBase64", publicKeyBase64)
            put("timestampMillis", timestampMillis)
            put("nonce", nonce)
            put("documentFormat", documentFormat.name)
            put("stampMode", stampMode.name)
            put("originalDocSha256", originalDocSha256)
            put("manifestSha256", manifestSha256)
            put("digitalSignatureBase64", digitalSignatureBase64)
            put("integrityManifest", JSONObject(integrityManifest.toJsonString()))

            qrPlacement?.let {
                put("qrPlacement", JSONObject().apply {
                    put("pageIndex", it.pageIndex)
                    put("xRatio", it.xRatio)
                    put("yRatio", it.yRatio)
                    put("widthRatio", it.widthRatio)
                    put("heightRatio", it.heightRatio)
                })
            }

            signatureMeta?.let {
                put("signatureMeta", JSONObject().apply {
                    put("signatureDigestSha256", it.signatureDigestSha256)
                    put("placement", JSONObject().apply {
                        put("pageIndex", it.placement.pageIndex)
                        put("xRatio", it.placement.xRatio)
                        put("yRatio", it.placement.yRatio)
                        put("widthRatio", it.placement.widthRatio)
                        put("heightRatio", it.placement.heightRatio)
                    })
                })
            }
        }.toString()
    }

    companion object {
        fun fromQrJsonString(raw: String): ReceiptPayloadV4? {
            return try {
                val json = JSONObject(raw)
                val manifest = IntegrityManifestV4.fromJsonString(
                    json.getJSONObject("integrityManifest").toString()
                ) ?: return null

                val qrPlacement = if (json.has("qrPlacement")) {
                    val placement = json.getJSONObject("qrPlacement")
                    PlacementMetaV4(
                        pageIndex = placement.getInt("pageIndex"),
                        xRatio = placement.getDouble("xRatio"),
                        yRatio = placement.getDouble("yRatio"),
                        widthRatio = placement.getDouble("widthRatio"),
                        heightRatio = placement.getDouble("heightRatio")
                    )
                } else null

                val signatureMeta = if (json.has("signatureMeta")) {
                    val signature = json.getJSONObject("signatureMeta")
                    val placement = signature.getJSONObject("placement")
                    SignatureMetaV4(
                        signatureDigestSha256 = signature.getString("signatureDigestSha256"),
                        placement = PlacementMetaV4(
                            pageIndex = placement.getInt("pageIndex"),
                            xRatio = placement.getDouble("xRatio"),
                            yRatio = placement.getDouble("yRatio"),
                            widthRatio = placement.getDouble("widthRatio"),
                            heightRatio = placement.getDouble("heightRatio")
                        )
                    )
                } else null

                ReceiptPayloadV4(
                    version = json.optString("version", RECEIPT_VERSION_V4),
                    receiptId = json.getString("receiptId"),
                    issuerId = json.getString("issuerId"),
                    publicKeyBase64 = json.optString("publicKeyBase64", ""),
                    timestampMillis = json.getLong("timestampMillis"),
                    nonce = json.optString("nonce", ""),
                    documentFormat = DocumentFormatV4.valueOf(json.getString("documentFormat")),
                    stampMode = StampModeV4.valueOf(json.getString("stampMode")),
                    integrityManifest = manifest,
                    originalDocSha256 = json.getString("originalDocSha256"),
                    manifestSha256 = json.getString("manifestSha256"),
                    qrPlacement = qrPlacement,
                    signatureMeta = signatureMeta,
                    digitalSignatureBase64 = json.optString("digitalSignatureBase64", "")
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}
