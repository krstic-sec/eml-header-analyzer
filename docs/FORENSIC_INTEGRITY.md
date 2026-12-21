# Forensic Evidence Integrity, Chain of Custody & Data Provenance

`EML.FORENSICS` (Phase 3) enforces a strict 7-tier separation between **preserved original evidence bytes**, **derived analysis structures**, **tamper-evident Chain of Custody logs**, and **exported reports**.

---

## 1. Seven-Tier Artifact Separation

| Tier | Representation | Storage / Lifecycle | Mutability |
| :--- | :--- | :--- | :--- |
| **1. Original Evidence** | Exact acquired byte stream (`byte[]`) | `${app.evidence.dir}/objects/<evidenceId>.eml` | **Write-once (`CREATE_NEW` / atomic move); never modified.** |
| **2. Working Copies** | Defensive heap copies (`OriginalArtifact.rawBytes()`) & `.tmp/` staging | Ephemeral heap / `${app.evidence.dir}/.tmp/` | Discarded after operation; staging swept on startup & `finally`. |
| **3. Parsed Email Representations** | Decoded `UTF-8` / `ISO-8859-1` text, unfolded `HeaderEntry`, `MimeNode` | Ephemeral in-memory during `EmlHeaderParserService.analyze` | Never written back over original evidence. |
| **4. Extracted Attachments** | Decoded `base64` / `quoted-printable` MIME part payloads | Ephemeral in-memory buffers; metadata & payload SHA-256 recorded in `AttachmentInfo` | Never persisted as executable files on disk. |
| **5. Derived Forensic Artifacts** | Defanged links, QR payloads, HTML findings, sanitized `<iframe sandbox="">` preview, timeline, IoC graph | Linked to parent `evidenceId` via `AnalysisResult` | Derived; regenerated cleanly under PII redaction without touching original evidence. |
| **6. Analysis Results** | `AnalysisResult` & `CaseRecord` JSON snapshots | `${app.reports.dir}/CASE-<ID>-full.json`, `${app.reports.dir}/evidence-<UUID>-full.json`, `${app.cases.dir}/CASE-<ID>.json` | Updated atomically via temp file + `ATOMIC_MOVE`. |
| **7. Exported Reports & Manifests** | `.md`, STIX 2.1 `.json`, `.yar`, `.cf` + detached `ReportIntegrityManifest` | `${app.reports.dir}/manifests/<manifestId>.json` | Each exported report receives its own SHA-256 in a detached manifest (zero circular self-hashing). |

---

## 2. Evidence Acquisition & Byte Representations

Handled by [`UploadSecurityValidator`](../src/main/java/com/eml/analyzer/security/UploadSecurityValidator.java), [`OriginalArtifact`](../src/main/java/com/eml/analyzer/model/OriginalArtifact.java), and [`EvidenceCustodyService`](../src/main/java/com/eml/analyzer/service/EvidenceCustodyService.java):

1. **Stable Evidence Identity (`UUID`):** Every distinct evidence payload receives a lowercase RFC 4122 UUID (`evidenceId`) independent of its filename.
2. **Pre-Decoding SHA-256 Calculation:**
   - **`FILE_UPLOAD` (`RAW_OCTET_STREAM`):** SHA-256 is computed over the exact uploaded byte stream **before** character-set decoding, UTF-8 BOM stripping, `CRLF`/`CR` normalization, RFC 5322 header unfolding, or MIME decoding.
   - **`RAW_EMAIL_INPUT` (`UTF-8_TEXT_BYTES`):** Raw RFC 5322 text submitted over JSON is hashed and preserved over its exact `UTF-8` code-unit byte sequence prior to BOM stripping, line-ending normalization, or header unfolding. (Note: browser text pasting already performs client-side UTF-8 decoding; for binary-exact wire preservation of legacy 8-bit charsets, use `FILE_UPLOAD`.)
3. **Duplicate Submission Handling:** When submitted bytes match the `originalSha256` of an existing preserved `EvidenceRecord`, the original `evidenceId`, preserved `.eml` object, original filename, and original UTC acquisition timestamp are retained without overwriting, and an `EVIDENCE_ACCESSED` (`DUPLICATE_SUBMISSION_DEDUPLICATED`) event is appended to the Chain of Custody.
4. **No Fabricated Metadata:** Because `EML.FORENSICS` operates as a single-user loopback desktop workbench (or shared Bearer-token remote service) without individual user accounts, `EvidenceRecord.operatorId` is explicitly recorded as `null` rather than inventing an identity.

---

## 3. Local Persistence Layout, Atomicity & Concurrency

Default root (`${app.data.dir}`, `${user.home}/EML-Forensics-Data`):

```text
EML-Forensics-Data/
├── config.json
├── cases/
│   └── CASE-<SHA256_12>.json                  # Case triage record + associated evidenceIds
├── evidence/
│   ├── .tmp/                                  # Isolated staging directory (swept on startup)
│   ├── objects/
│   │   └── <evidenceId>.eml                   # Write-once unmodified original evidence bytes
│   ├── records/
│   │   └── <evidenceId>.json                  # Committed EvidenceRecord metadata & verification summary
│   └── audit/
│       └── <evidenceId>.jsonl                 # Append-only UTF-8 JSON-Lines Chain of Custody log
└── reports/
    ├── CASE-<SHA256_12>-full.json             # Case analysis snapshot
    ├── evidence-<evidenceId>-full.json        # Per-evidence analysis snapshot
    └── manifests/
        └── <manifestId>.json                  # Detached ReportIntegrityManifest records
```

- **Three-Step Atomic Acquisition Commit:**
  1. Original bytes are written to `evidence/.tmp/<evidenceId>.eml.part`, flushed with `FileChannel.force(true)`, size-checked, and moved write-once to `evidence/objects/<evidenceId>.eml`.
  2. Genesis audit events (`#1 EVIDENCE_ACQUIRED`, `#2 HASH_CALCULATED`) are written and `fsync`-flushed to `evidence/audit/<evidenceId>.jsonl`.
  3. `evidence/records/<evidenceId>.json` is atomically committed via temp file + `ATOMIC_MOVE`. If any step fails or is interrupted prior to Step 3, uncommitted artifacts are rolled back so partial writes never produce misleading records.
- **Concurrency Serialization:** `acquisitionLock` serializes SHA-256 deduplication and initial commit; per-evidence `ReentrantLock`s serialize Chain of Custody appends and metadata updates so concurrent operations cannot fork or reorder the hash chain; per-case `ReentrantLock`s protect `CaseRecord` updates.
- **Retention & Case Deletion:** Deleting a case (`DELETE /api/cases/{caseId}`) removes the case triage file and case report snapshot while archiving associated evidence items (`processingStatus = ARCHIVED`, appending `EVIDENCE_ARCHIVED`) so preserved original bytes and Chain of Custody logs are never silently destroyed.

---

## 4. Chain of Custody Event Model & Canonical SHA-256 Hash Chain

Implemented in [`ChainOfCustodyEvent`](../src/main/java/com/eml/analyzer/model/ChainOfCustodyEvent.java) and [`CustodyHashChain`](../src/main/java/com/eml/analyzer/util/CustodyHashChain.java):

- **Append-Only History:** Historical events have no update or delete endpoints. Corrections append an immutable `CORRECTIVE_EVENT` referencing the prior `eventId`.
- **Canonical UTF-8 Serialization (`EML.FORENSICS.COC.V1`):**
  - Fixed field order: `sequenceNumber`, `eventId`, `evidenceId`, `caseId`, `eventType`, `timestampUtc` (`yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'`), `applicationVersion`, `previousEventHash`, `description`, and `metadata` entries sorted lexicographically by key (`TreeMap`).
  - `eventHash` is **excluded** from the canonical input to avoid circular dependencies.
  - Nullable strings are encoded bijectively: `null` encodes as `null`, while any non-null string encodes with its UTF-8 byte length prefix `s(<utf8ByteLength>):<value>`, preventing delimiter-injection collisions and distinguishing `null`, `""`, and `"null"`.
  - Sequence `#1` must have `eventType == EVIDENCE_ACQUIRED` and `previousEventHash == GENESIS_HASH` (`0000000000000000000000000000000000000000000000000000000000000000`).
- **Tamper Detection Coverage:** [`EvidenceIntegrityService.verifyAuditChain`](../src/main/java/com/eml/analyzer/service/EvidenceIntegrityService.java) detects modified event fields/metadata, deleted middle events, truncated tail events (cross-checked against `EvidenceRecord` sequence/head anchors without healing sequence gaps on failure), reordered events, broken `previousEventHash` links, forged `eventHash` values, empty chains, and corrupted JSON/metadata lines.

---

## 5. Independent Integrity Verification & Detached Report Hashing

- **Orthogonal Verification Dimensions:**
  1. **Original Evidence Byte Integrity (`EvidenceIntegrityStatus`):** `NOT_VERIFIED` (initial default), `INTEGRITY_VERIFIED`, `INTEGRITY_MISMATCH`, `EVIDENCE_MISSING`, `VERIFICATION_ERROR`.
  2. **Audit-Chain Integrity (`AuditChainStatus`):** `NOT_VERIFIED` (initial default), `AUDIT_CHAIN_VALID`, `AUDIT_CHAIN_INVALID`, `AUDIT_CHAIN_UNAVAILABLE`.
  3. **Threat Assessment (`RiskAssessment`):** Derived 6-category risk (`0–100`), confidence (`15–95%`), and coverage (`0–100%`).
  - Analysis completion **never** sets `INTEGRITY_VERIFIED` or `AUDIT_CHAIN_VALID`; verification statuses transition from `NOT_VERIFIED` only when explicit verification executes.
- **Detached Report Manifests (`ReportIntegrityManifest`):** [`ReportExportService.buildExportArtifact`](../src/main/java/com/eml/analyzer/service/ReportExportService.java) embeds current evidence metadata and verification states in the report, computes `reportSha256` over the exact exported UTF-8 report bytes, persists a detached manifest in `reports/manifests/<manifestId>.json`, and appends `REPORT_EXPORTED` without embedding the report's own SHA-256 inside itself.

---

## 6. Backup, Recovery & Known Security Limitations

1. **Tamper-Evident vs. Tamper-Proof Limitation:** The local SHA-256 hash chain and local evidence repository are **tamper-evident against accidental corruption or partial/naive modification**, **not tamper-proof**. An adversary with write access to `${app.data.dir}` can modify preserved `.eml` bytes, rewrite `records/<evidenceId>.json` and `audit/<evidenceId>.jsonl`, and recompute every SHA-256 hash consistently.
2. **No Non-Repudiation or Legal Admissibility Claim:** Local hash chaining without external hardware security modules (HSMs), offline write-once media, or RFC 3161 trusted timestamping authorities does not provide cryptographic non-repudiation or guarantee legal admissibility.
3. **Backup & Recovery Guidance:** Back up `evidence/objects/`, `evidence/records/`, `evidence/audit/`, `cases/`, and `reports/manifests/` together as a consistent snapshot (preferably to read-only / append-only external storage) while no acquisition is in flight. If `evidence/objects/<evidenceId>.eml` is lost without a backup, metadata remains readable and `verifyOriginalEvidence` deterministically reports `EVIDENCE_MISSING`. If `evidence/audit/<evidenceId>.jsonl` is lost, `verifyAuditChain` deterministically reports `AUDIT_CHAIN_UNAVAILABLE`.
