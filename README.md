# 🛡️ EML Header Analyzer (EML.FORENSICS) v2.0.0

**Email Forensics, Chain of Custody & Threat Intelligence Workbench**

> 🤖 **Development & AI Transparency Notice:** This application was built using an **AI-assisted development ("vibe coding") workflow** under the architectural direction, security requirements, and iterative review of the author (`krstic-sec`). Every module, scoring rule, integrity mechanism, and security control was inspected, tested, and validated to ensure full comprehension and defensive reliability.

A local Java-based email security and triage platform designed to support SOC analysts and Blue Team workflows through RFC 5322 header forensics, cryptographic authentication checks, MIME/HTML inspection, OSINT enrichment, tamper-evident Chain of Custody tracking, risk scoring, and structured incident reporting.

---

## 📋 Overview

Phishing and malicious emails remain one of the most common initial access vectors in cybersecurity incidents. Investigating suspicious messages typically requires analysts to manually inspect raw headers, verify SPF/DKIM/DMARC alignment, trace routing hops, decode QR codes or obfuscated HTML, preserve original evidence integrity, and query multiple threat intelligence feeds.

**EML Header Analyzer** consolidates these steps into a single self-contained local workbench—available both as a Spring Boot web application (`localhost:8080`) and as a standalone Windows desktop launcher (`EML-Forensics`). Rather than outputting a black-box risk label, it explains *why* a message is suspicious while strictly separating **Original Evidence Integrity**, **Audit Chain Integrity**, **Risk Score**, and **Evidence Confidence**.

### Key Objectives
* Centralize `.eml` and raw RFC 5322 header/MIME forensic parsing.
* Preserve raw original email evidence with stable UUIDs, SHA-256 verification, and a tamper-evident **Chain of Custody** audit trail.
* Distinguish between reported MTA `Authentication-Results` and independent cryptographic DKIM/ARC verification.
* Enrich IP, domain, URL, and file hash indicators across external OSINT and Threat Intelligence services.
* Correlate independent findings across six security domains to surface coordinated attack patterns.
* Separate **Evidence Integrity**, **Audit Chain Integrity**, **Risk Score**, **Evidence Confidence**, and **Automated Verdict**.
* Protect victim privacy with real-time, reversible **PII & Internal Infrastructure Redaction**.
* Persist local SOC cases and generate ready-to-use incident reports, integrity manifests, and detection drafts.

---

## 🚀 Core Features

### 1. Email Parsing & Header Forensics
* Single `.eml` file analysis, multi-file batch processing, and raw header/email pasting.
* RFC 5322 header unfolding with exact source-line mapping (hovering over findings highlights the corresponding raw header lines).
* SHA-256 artifact fingerprinting over exact raw bytes and automatic case ID generation (`CASE-<12_HEX>`).
* Detection of fake `Re:` / `Fwd:` thread hijacking (missing `In-Reply-To` and `References` headers).
* Sender identity alignment checks across `From`, `Return-Path`, and `Reply-To` with Public Suffix List (PSL) eTLD+1 resolution, Punycode/IDN homograph decoding, and brand impersonation/lure heuristics.

### 2. Cryptographic & Policy Authentication Analysis
* **SPF, DKIM & DMARC:** Parses receiving MTA `Authentication-Results` headers alongside live DNS policy lookups.
* **Independent DKIM Verification (RFC 6376):** Recomputes local body hashes (`bh=`) and verifies RSA signatures against live DNS public keys (`selector._domainkey.domain`).
* **ARC Chain Inspection:** Evaluates `ARC-Seal`, `ARC-Message-Signature`, and `ARC-Authentication-Results` headers across forwarding hops.

### 3. MIME, HTML & Attachment Inspection
* Recursive MIME tree traversal with RFC-compliant MIME parameter decoding, Base64, and Quoted-Printable decoding.
* Plain-text vs. HTML content comparison using Jaccard token similarity to flag filter-evasion divergence.
* Detection of hidden CSS text (`display:none`, `font-size:0`, `opacity:0`), `<form>`, `<input type="password">`, `<script>`, `data:text/html` smuggling, and `1x1` remote tracking pixels.
* **Quishing Detection:** Scans inline and attached images using **ZXing** to decode embedded QR code payloads.
* **Attachment Forensics:** Flags Unicode Right-to-Left Override (`U+202E`) filename spoofing, double extensions (e.g., `.pdf.exe`), high-risk file types (including Apple `.mobileconfig` profiles), and encrypted archives.

### 4. Chain of Custody, Evidence Integrity & Forensic Audit Trail
* **Evidence Acquisition & Preservation:** Assigns each acquired `.eml` or raw input a stable UUID (`Evidence ID`), preserves original unmodified bytes separately from working copies and derived artifacts, and records original SHA-256, byte size, UTC acquisition timestamp, acquisition method (`FILE_UPLOAD` / `RAW_EMAIL_INPUT`), and application version.
* **Tamper-Evident Audit Hash Chain:** Maintains an append-only, chronologically ordered Chain of Custody event history (`EVIDENCE_ACQUIRED`, `HASH_CALCULATED`, `ANALYSIS_STARTED`, `ANALYSIS_COMPLETED`, `EVIDENCE_ASSOCIATED_WITH_CASE`, `REPORT_EXPORTED`, `INTEGRITY_VERIFIED`, etc.) linked via deterministic UTF-8 canonical SHA-256 hashing anchored to a documented genesis hash (`0000...0000`). Corrections are appended as corrective events without rewriting history.
* **Independent Verification Workflows:**
  * **Original Evidence Integrity:** Re-hashes preserved original bytes against the acquisition SHA-256 (`INTEGRITY_VERIFIED`, `INTEGRITY_MISMATCH`, `EVIDENCE_MISSING`, `VERIFICATION_ERROR`, `NOT_VERIFIED`).
  * **Audit Chain Integrity:** Recomputes and validates the entire hash-linked event sequence to detect modified, deleted, reordered, or broken events (`AUDIT_CHAIN_VALID`, `AUDIT_CHAIN_INVALID`, `AUDIT_CHAIN_UNAVAILABLE`, `NOT_VERIFIED`).
* **Dedicated UI (`EVIDENCE & CUSTODY`):** Displays evidence metadata with one-click ID/hash copy, manual verification triggers, case association controls, an interactive Chain of Custody timeline, and three strictly separated status cards (**Original Evidence Integrity**, **Audit Chain Integrity**, and **Threat Assessment**).

### 5. OSINT & Threat Intelligence Enrichment

| Integration | Purpose |
| :--- | :--- |
| **DNS (JNDI)** | Live `SPF`, `DMARC`, `DKIM`, `MX`, `BIMI`, and reverse `PTR` lookups |
| **RDAP** | Domain registration date, registrar lookup, and newly registered domain flagging (`< 30` days) |
| **VirusTotal API v3** | Relay IP and attachment SHA-256 reputation (with sliding-window free-tier rate limiting) |
| **AbuseIPDB API v2** | IP abuse confidence score, report count, and Tor exit node detection |
| **URLhaus (abuse.ch)** | Malicious URL and payload hash intelligence |
| **Spamhaus ZEN** | Relay IP DNSBL reputation checks |

* **Explicit Lookup States:** Lookup failures, rate limits, disabled API keys, and air-gapped restrictions are tracked with distinct statuses (`CLEAN`, `MALICIOUS`, `SUSPICIOUS`, `NO_RESULT`, `LOOKUP_FAILED`, `RATE_LIMITED`, `DISABLED`, `AIR_GAPPED`) so unavailable checks are never treated as clean results.
* **Air-Gapped Mode:** One-click toggle in the top bar disables all outbound network requests for zero-egress static analysis.

### 6. Explainable Risk Scoring & Evidence Correlation
* Consolidates deduplicated findings across six categories (`IDENTITY`, `AUTHENTICATION`, `INFRASTRUCTURE`, `CONTENT`, `LINKS`, `ATTACHMENTS`) using diminishing weights within each category (`100%` primary, `65%` secondary, `40%` subsequent) to prevent score inflation from repeated signals.
* Maps findings to **MITRE ATT&CK®** techniques.
* **Single-Message Correlation:** Identifies multi-category attack clusters (`CORR-CRED-01`, `CORR-MAL-01`, `CORR-INFRA-01`, `CORR-EVADE-01`).
* **Batch Campaign Correlation:** Detects shared public IPs, ASNs, `X-Mailer` fingerprints, URLs, and domains across multiple `.eml` files.

### 7. Privacy-Aware PII Redaction, Case Persistence & Exports
* **PII Redaction (`[ REDACT PII: ON ]`):** Masks recipient addresses (`[REDACTED_RECIPIENT@domain.tld]`), internal RFC 1918/private IPs (`[INTERNAL_IP]`), and internal mail server hostnames (`[INTERNAL_HOST]`) while preserving external attacker indicators.
* **Persistent SOC Cases:** Stores case metadata, associated evidence items, analyst verdicts, triage classifications, notes, and full analysis snapshots locally under `${user.home}/EML-Forensics-Data/` for instant reopening (`OPEN ANALYSIS`).
* **Export Formats & Integrity Manifests:** Generates **Markdown** incident reports (`.md`), **STIX 2.1** JSON bundles, draft **YARA** rules (`.yar`), commented **Postfix** blocking rule drafts (`.cf`), and full **JSON** records—enriched with an **Evidence Integrity** section and a detached `ReportIntegrityManifest` (SHA-256 report hash without circular self-hashing).

---

## 🏗️ Architecture

```text
com.eml.analyzer
├── controller/   # REST API endpoints (AnalysisController, CaseController, EvidenceController)
├── service/      # Core orchestration, scoring, correlation, custody & integrity verification, enrichment, redaction & export
├── analyzer/     # Specialized engines (AuthenticationAnalyzer, RoutingTimelineAnalyzer)
├── security/     # Defensive controls (SsrfSafeUrlChecker, ArchiveSafetyGuard, FilenameSanitizer)
├── model/        # Immutable Java 21 record DTOs (AnalysisResult, CaseRecord, EvidenceRecord, ChainOfCustodyEvent, etc.)
├── util/         # RFC 5322 unfolding, CustodyHashChain, MIME parameter decoding, URL/IP/PSL domain utilities & defanging
└── integration/  # Normalized external lookup status definitions
```

---

## 🔒 Security Engineering

* **SSRF & DNS Rebinding Protection (`SsrfSafeUrlChecker`):** Restricts redirect tracing to `http`/`https`, enforces a 5-hop maximum, performs double DNS resolution before each hop, and blocks private, loopback, link-local, CGNAT, IPv4-mapped IPv6, and cloud metadata ranges.
* **ZIP Bomb & Archive Guard (`ArchiveSafetyGuard`):** Inspects ZIP/Office archives in memory under strict bounds (`10 MB` max extracted size, `500` entries max, `3` nesting levels, `100:1` compression ratio cap, `3,000 ms` budget) and detects encrypted archives.
* **Path Traversal Prevention (`FilenameSanitizer`):** Sanitizes untrusted filenames and enforces normalized base-directory checks before disk operations.
* **Local API & Upload Hardening:** Restricts sensitive local operations, enforces upload/resource bounds, validates identifiers, and never exposes raw filesystem paths through API responses.
* **Sandboxed Visual Preview:** Renders HTML email bodies inside `<iframe sandbox="">` with a strict `Content-Security-Policy` (`default-src 'none'; style-src 'unsafe-inline';`) to block scripts and remote pixel tracking.

---

## 🛠️ Technology Stack

* **Backend:** Java 21, Spring Boot 3.4.5, Maven
* **Image & QR Forensics:** Google ZXing 3.5.3
* **Testing:** JUnit 5 with deterministic synthetic `.eml` forensic test corpus (authentication, ARC, MIME, PSL, custody & integrity suites)
* **Frontend:** Vanilla HTML5, CSS3, JavaScript (ES6+, native SVG IOC graph)
* **Threat Intel & Standards:** JNDI DNS, RDAP, VirusTotal API v3, AbuseIPDB API v2, URLhaus API, Spamhaus ZEN, RFC 5322, RFC 6376, MITRE ATT&CK®, STIX 2.1

---

## 💻 Running Locally

### Prerequisites
* **Java Development Kit (JDK) 21**
* **Maven 3.9+**

### Build, Verify & Run
```bash
git clone [https://github.com/krstic-sec/eml-header-analyzer.git](https://github.com/krstic-sec/eml-header-analyzer.git)
cd eml-header-analyzer
mvn clean verify
java -jar target/eml-header-analyzer-2.0.0.jar
```

Open **`http://localhost:8080`** in your browser.

### Optional API Configuration
VirusTotal and AbuseIPDB keys can be configured directly via the **SETTINGS** modal in the UI (stored locally in `${user.home}/EML-Forensics-Data/config.json`) or passed as environment variables before startup:
* `VT_API_KEY` — VirusTotal API v3 key
* `ABUSEIPDB_API_KEY` — AbuseIPDB API v2 key

---

## ⚠️ Forensic Considerations & Limitations

* **Decision-Support Tool:** Automated risk scores and verdicts are triage aids and require human analyst confirmation.
* **Authentication Context:** An SPF, DKIM, or DMARC pass confirms domain infrastructure alignment, not benign sender intent. `Authentication-Results` headers reflect what the receiving mail server reported and may be forged if upstream relays are untrusted.
* **Local Hash Chain Limitations:** The local SHA-256 Chain of Custody hash chain is **tamper-evident, not tamper-proof**. An attacker with write access to the underlying local storage could rewrite the entire event history and recompute hashes. Local hash chaining alone does not guarantee legal admissibility, cryptographic non-repudiation, or external timestamping.
* **Rule Validation:** Generated YARA and Postfix rules are drafts and must be reviewed before operational deployment.

---

## 👤 Author

**Luka Krstić** (`krstic-sec`)
* **GitHub:** https://github.com/krstic-sec
* **LinkedIn:** https://www.linkedin.com/in/luka-krstic1/
* **TryHackMe:** https://tryhackme.com/p/KrsticSec
