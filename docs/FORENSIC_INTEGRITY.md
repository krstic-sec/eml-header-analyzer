# Forensic Evidence Integrity & Data Provenance

`EML.FORENSICS` strictly separates **immutable original evidence bytes** from **derived, normalized, sanitized, and redacted analysis representations**.

## 1. Operations Performed on the Original Artifact (`byte[]`)

Handled by `UploadSecurityValidator`, `OriginalArtifact`, and `CaseManagementService`:

1. **Bounded Streaming Ingestion:** Uploaded `.eml` streams are read up to hard byte ceilings (`25 MB` single artifact, `75 MB` cumulative batch) without trusting client `Content-Type` or filename extensions.
2. **Binary Magic & Header Control-Byte Validation:** Magic-byte signatures (PE/MZ, ELF, Mach-O, ZIP/PK, RAR, 7z, GZIP, PDF, PNG/JPEG/GIF/WebP, OLE2 `.msg`, SQLite) and NUL (`0x00`) / control-byte floods are inspected directly on raw bytes.
3. **Pre-Decoding SHA-256 Digest & Case ID:** `OriginalArtifact.fromUploadedBytes(...)` takes a defensive copy of the uploaded `byte[]` and computes the SHA-256 digest (`MessageDigest.getInstance("SHA-256")`) **before** any character-set decoding, BOM stripping, line-ending normalization, header unfolding, or MIME decoding. Legacy 8-bit ISO-8859-1 / Windows-1252 bytes, UTF-8 BOMs, and mixed `CRLF`/`CR`/`LF` sequences are hashed bit-for-bit identically to external forensic tools (`sha256sum`, `Get-FileHash -Algorithm SHA256`).
4. **Write-Once Evidence Preservation:** `CaseManagementService.preserveOriginalArtifact(...)` archives the untouched original `byte[]` in `${app.data.dir}/evidence/CASE-<SHA256_12>.eml` atomically (`write-once`), completely isolated from `${app.data.dir}/cases/` and `${app.data.dir}/reports/`. Subsequent case triage, analyst notes, verdict updates, or PII redaction never modify `evidence/CASE-<ID>.eml`. On retrieval (`getOriginalArtifactBytes`), the on-disk SHA-256 is re-verified against the recorded `CaseRecord.artifactSha256()`.

> **Transport Note for Pasted Text (`/api/analyze/raw`):** Raw header text pasted into the browser editor arrives over JSON already UTF-8 decoded by the browser. For binary-exact forensic chain-of-custody hashing, always ingest the `.eml` file via file upload (`/api/analyze/file` or `/api/analyze/batch`).

---

## 2. Operations Performed Exclusively on Derived Representations

Handled by `OriginalArtifact.decodeDerivedTextForParsing()`, `EmailHeaderUtils`, `AuthenticationAnalyzer`, `BodyAndAttachmentParserService`, `HtmlPreviewSanitizer`, `PiiRedactionService`, and `ReportExportService`:

1. **Derived Text Decoding:** Strict `UTF-8` `CharsetDecoder` (`CodingErrorAction.REPORT`) with automatic lossless `ISO-8859-1` fallback for legacy 8-bit non-UTF-8 emails so single-byte octets are not collapsed into `U+FFFD` during header/MIME parsing.
2. **Header Normalization & Unfolding (`EmailHeaderUtils.splitAndExtract`):** Strips leading UTF-8 BOM (`U+FEFF`), normalizes `\r\n` and `\r` to `\n`, unfolds RFC 5322 continuation lines, and enforces structural caps (`1,000` headers, `64 KB` per header).
3. **DKIM Canonicalization (`AuthenticationAnalyzer`):** Applies RFC 6376 `simple` or `relaxed` header/body canonicalization on temporary strings to verify `bh=` body hashes and RSA signatures.
4. **MIME Decoding & Sub-Artifact Inspection (`BodyAndAttachmentParserService`):** Splits multipart boundaries (bounded to depth `8`, `100` parts/container, `250` total parts, `50` attachments), decodes `base64` / `quoted-printable` part payloads into separate `byte[]` buffers (computing per-attachment SHA-256 over the decoded attachment payload), inspects ZIP streams via `ArchiveSafetyGuard`, and checks `ImageReader` dimensions (`<= 4096px`, `<= 9M` pixels) prior to ZXing QR decoding.
5. **HTML Preview Sanitization (`HtmlPreviewSanitizer`):** Executed **after** forensic extraction of links, tracking pixels, and HTML obfuscation indicators; produces a truncated (`<= 256 KB`), script-free, external-resource-free HTML string for rendering inside `<iframe sandbox="" referrerpolicy="no-referrer">`.
6. **IoC Defanging & Optional PII Redaction (`DefangUtils`, `PiiRedactionService`):** Transforms derived strings (`hxxp://`, `[.]`, `[REDACTED_RECIPIENT@domain.tld]`, `[INTERNAL_IP]`, `[INTERNAL_HOST]`) for safe display and export (`.md`, STIX 2.1 `.json`, `.yar`, `.cf`) without altering the preserved original evidence file.
