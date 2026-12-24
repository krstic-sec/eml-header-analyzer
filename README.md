# EML Header Analyzer — EML.FORENSICS

**Version:** `2.0.0`  
**Stack:** Java 21 · Spring Boot 3.4.5 · Maven  
**Intended Use:** Blue Team operations, SOC triage, email security analysis, and local digital forensics.

**Email Forensics, Chain of Custody & Threat Intelligence Workbench**

> **Development & AI Transparency:** This application was built using an AI-assisted development workflow under the architectural direction, security requirements, and iterative review of the author (`krstic-sec`).

`EML.FORENSICS` is a local-first email forensics and phishing triage workbench. It acquires `.eml` files and raw RFC 5322 messages, preserves unmodified original evidence bytes alongside a tamper-evident local SHA-256 Chain of Custody log, performs independent protocol and cryptographic verification (`SPF`, `DKIM`, `DMARC`, `ARC`), inspects MIME structures, HTML obfuscation, URLs, QR codes, and archive attachments, and produces explainable risk assessments with separated **Risk**, **Confidence**, and **Coverage** metrics.

---

## Overview

Email triage typically requires switching between raw header viewers, DNS tools, reputation APIs, MIME decoders, and ad-hoc note files. Phishing and malicious emails remain common initial access vectors; investigation can require inspecting headers, verifying authentication alignment, tracing routing hops, decoding QR codes or obfuscated HTML, preserving evidence integrity, and consulting multiple threat-intelligence feeds. `EML.FORENSICS` consolidates those workflows into a local workbench while keeping analytical dimensions strictly separated:

- **Evidence Integrity** — Cryptographic SHA-256 verification of preserved original `.eml` bytes against the sealed acquisition digest.
- **Chain of Custody Integrity** — Verification of the append-only, hash-linked event sequence (`EML.FORENSICS.COC.V1`) independently of evidence bytes and threat score.
- **Risk Scoring** — Six-category severity scoring (`0–100`) driven by active, deduplicated forensic indicators.
- **Evidence Confidence** — Strength and corroboration of available evidence (`15–95%`), distinct from risk severity.
- **Analysis Coverage** — Percentage of applicable forensic checks (`0–100%`) that completed across 11 analysis areas.
- **Automated Verdicts** — Derived triage classifications (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) designed to support—not replace—human analyst judgment.

The workbench is available as a Spring Boot web application (`localhost:8080`) and a standalone Windows desktop launcher (`EML-Forensics`). Key objectives include centralizing `.eml` and raw RFC 5322 parsing; preserving original evidence with stable identifiers and an audit trail; distinguishing reported MTA `Authentication-Results` from independent verification; enriching indicators with OSINT and threat intelligence; correlating findings across security domains; protecting privacy through reversible PII and internal-infrastructure redaction; and persisting SOC cases with incident reports, integrity manifests, and detection drafts.

---

## Core Features

### Email Parsing & Authentication Verification
- **RFC 5322 Parsing:** Unfolds headers, normalizes `CRLF`/`CR` only on derived working copies, and enforces header count and size ceilings. Supports single-file analysis, multi-file batch processing, and raw header/email input.
- **Header Forensics:** Maps unfolded headers to exact source lines so findings can highlight corresponding raw lines; fingerprints exact raw bytes with SHA-256 and generates case IDs (`CASE-<12_HEX>`).
- **Sender & Thread Analysis:** Checks identity alignment across `From`, `Return-Path`, and `Reply-To`, and detects possible fake `Re:` / `Fwd:` thread hijacking when `In-Reply-To` and `References` are absent. Uses Public Suffix List (PSL) eTLD+1 resolution, Punycode/IDN homograph decoding, and brand impersonation/lure heuristics.
- **Three-Layer Authentication Separation:** Distinguishes historical receiving-server `Authentication-Results` claims (`mtaReported`) from local engine verification (`independentVerification`) and analysis-time DNS records (`currentDns`).
- **DKIM (RFC 6376 / RFC 8301 / RFC 8463):** `simple` and `relaxed` header/body canonicalization, `rsa-sha256` and `ed25519-sha256` verification, legacy `rsa-sha1` flagging, bottom-up `h=` header selection, `l=` body-length abuse detection, and DNS public-key lookup.
- **SPF (RFC 7208):** Recursive evaluation (`ip4`, `ip6`, `a`, `mx`, `include`, `redirect=`) enforcing the 10-DNS-lookup limit and circular-include detection.
- **DMARC (RFC 7489) & ARC (RFC 8617):** Exact and organizational-domain `_dmarc` fallback, strict/relaxed `aspf` and `adkim` alignment, and ARC chain/seal inspection.
- **Domain Intelligence:** Offline Mozilla Public Suffix List (PSL) `eTLD+1` extraction and Punycode/IDN validation via Guava `InternetDomainName` (`ICANN` registry mode, zero network I/O).

### MIME, HTML, URL, QR & Attachment Forensics
- **MIME Inspection (RFC 2045 / 2046 / 2047 / 2231):** Bounded recursive parsing (including nested `message/rfc822`), malformed/unclosed boundary detection, magic-byte vs. `Content-Type` mismatch checks (`PE`, `ELF`, `LNK`, `ZIP`, `HTML`), RTLO (`U+202E`) and double-extension detection, and `.mobileconfig` profile detection.
- **HTML & URL Analysis:** Detects deceptive anchor mismatches (`displayHost` vs. `targetHost`), embedded-credential URLs, hidden `1x1` tracking pixels, credential-harvesting `<form>` tags, zero-font/hidden text obfuscation, and on-demand SSRF-safe HTTP/HTTPS redirect tracing.
- **QR Code Decoding ("Quishing"):** Extracts and decodes inline QR images using ZXing with pre-allocation image dimension guards.
- **Sandboxed Visual Preview:** Renders sanitized HTML inside `<iframe sandbox="" referrerpolicy="no-referrer">` after server-side stripping of scripts, event handlers, and external fetches.

### Enrichment, Scoring, Custody & Exports
- **DNS & IP Enrichment:** Live DNS (`SPF`, `DMARC`, `DKIM`, `MX`, `BIMI`, `PTR`), Spamhaus ZEN DNSBL, RDAP domain age (`rdap.org`), abuse.ch URLhaus, and optional VirusTotal API v3 / AbuseIPDB API v2 integrations with per-lookup provenance (`UTC` timestamps, cache freshness, `300s` TTL, `3600s` stale fallback, and provider disagreement detection). Lookup failures, rate limits, disabled keys, and air-gapped restrictions remain distinct states and are never treated as clean results.
- **Explainable Scoring & Correlation:** Six fixed categories (`IDENTITY`, `AUTHENTICATION`, `INFRASTRUCTURE`, `CONTENT`, `LINKS`, `ATTACHMENTS`) with descending-weight diminishing returns (`100%` / `65%` / `40%`), non-destructive duplicate suppression, and seven correlation patterns (`CREDENTIAL_HARVESTING`, `MALICIOUS_ATTACHMENT`, `BRAND_IMPERSONATION`, `PAYMENT_FRAUD`, `ACCOUNT_TAKEOVER`, `INFRASTRUCTURE_ABUSE`, `SENDER_SPOOFING`). Batch analysis can also correlate shared public IPs, ASNs, `X-Mailer` fingerprints, URLs, and domains across messages.
- **MITRE ATT&CK Mapping:** Maps observed forensic findings to relevant ATT&CK techniques.
- **PII Redaction:** Server-side transformation produces redacted derived analysis results and exports without modifying original evidence; masks recipient addresses, internal RFC 1918/private IPs, and internal mail server hostnames while preserving external attacker indicators.
- **Evidence Preservation & Chain of Custody:** Write-once raw byte storage (`evidence/objects/<evidenceId>.eml`), sealed acquisition SHA-256 computed prior to decoding, and append-only hash-linked audit logs (`evidence/audit/<evidenceId>.jsonl`). Acquisition records include evidence ID, byte size, UTC timestamp, method, and application version. Canonical SHA-256 event hashing is anchored to a documented genesis hash; corrections are appended rather than rewriting history. Evidence-byte integrity and audit-chain integrity can be verified independently.
- **Local Case Management:** Persistent local cases (`OPEN` / `IN_REVIEW` / `CLOSED`), analyst verdicts, finding review classifications, notes, and case-to-evidence association history.
- **Exports & Detached Manifests:** Backend-generated **Markdown**, **JSON**, **STIX 2.1**, **YARA**, and **Postfix** draft rules, with detached SHA-256 `ReportIntegrityManifest` records on tracked evidence exports.

---

## Architecture

`EML.FORENSICS` uses a Spring Boot 3.4.5 backend serving a static single-page web interface (`index.html`, `app.js`, `styles.css`) with zero external frontend frameworks or CDNs.

```text
### Enrichment, Scoring, Custody & Exports
- **DNS & IP Enrichment:** Live DNS (`SPF`, `DMARC`, `DKIM`, `MX`, `BIMI`, `PTR`), Spamhaus ZEN DNSBL, RDAP domain age (`rdap.org`), abuse.ch URLhaus, and optional VirusTotal API v3 / AbuseIPDB API v2 integrations with per-lookup provenance (`UTC` timestamps, cache freshness, `300s` TTL, `3600s` stale fallback, and provider disagreement detection). Lookup failures, rate limits, disabled keys, and air-gapped restrictions remain distinct states and are never treated as clean results.
- **Explainable Scoring & Correlation:** Six fixed categories (`IDENTITY`, `AUTHENTICATION`, `INFRASTRUCTURE`, `CONTENT`, `LINKS`, `ATTACHMENTS`) with descending-weight diminishing returns (`100%` / `65%` / `40%`), non-destructive duplicate suppression, and seven correlation patterns (`CREDENTIAL_HARVESTING`, `MALICIOUS_ATTACHMENT`, `BRAND_IMPERSONATION`, `PAYMENT_FRAUD`, `ACCOUNT_TAKEOVER`, `INFRASTRUCTURE_ABUSE`, `SENDER_SPOOFING`). Batch analysis can also correlate shared public IPs, ASNs, `X-Mailer` fingerprints, URLs, and domains across messages.
- **MITRE ATT&CK Mapping:** Maps observed forensic findings to relevant ATT&CK techniques.
- **PII Redaction:** Server-side transformation produces redacted derived analysis results and exports without modifying original evidence; masks recipient addresses, internal RFC 1918/private IPs, and internal mail server hostnames while preserving external attacker indicators.
- **Evidence Preservation & Chain of Custody:** Write-once raw byte storage (`evidence/objects/<evidenceId>.eml`), sealed acquisition SHA-256 computed prior to decoding, and append-only hash-linked audit logs (`evidence/audit/<evidenceId>.jsonl`). Acquisition records include evidence ID, byte size, UTC timestamp, method, and application version. Canonical SHA-256 event hashing is anchored to a documented genesis hash; corrections are appended rather than rewriting history. Evidence-byte integrity and audit-chain integrity can be verified independently.
- **Local Case Management:** Persistent local cases (`OPEN` / `IN_REVIEW` / `CLOSED`), analyst verdicts, finding review classifications, notes, and case-to-evidence association history.
- **Exports & Detached Manifests:** Backend-generated **Markdown**, **JSON**, **STIX 2.1**, **YARA**, and **Postfix** draft rules, with detached SHA-256 `ReportIntegrityManifest` records on tracked evidence exports.
```

---

## Security Engineering

### Security Engineering
- **SSRF & DNS Rebinding Mitigation:** `SsrfSafeUrlChecker` restricts schemes to `http`/`https`, rejects embedded credentials and internal/loopback/link-local/metadata/private IPv4 & IPv6 ranges (including IPv4-mapped IPv6 and transition ranges), resolves hostnames once, and connects directly to the validated pinned IP address while preserving TLS hostname verification and SNI.
- **Bounded HTTP & Chunked Transfer Handling:** Response reading uses overflow-safe subtraction bounds (`chunkSize > maxBytes - total`) and incremental `4,096`-byte streaming buffers instead of upfront `new byte[chunkSize]` allocations.
- **Archive & Upload Safety:** Streaming byte ceilings (`25 MB` per file / raw text, `75 MB` batch), magic-byte validation, ZIP bomb guards (compressed size, compression ratio, entry count, and nesting depth limits), and pre-allocation PNG/image dimension checks before QR decoding.
- **Path Traversal Protection:** Identifier validation and `FilenameSanitizer` prevent directory traversal in evidence records, case files, and attachment display names.
- **Local API Access Controls:** `LocalApiSecurityFilter` enforces loopback-only client IPs (`127.0.0.1` / `::1`) in desktop mode, `Host` header allowlisting, matrix-parameter (`;`) rejection (`403 Forbidden`), `Sec-Fetch-Site` enforcement, port-strict `Origin` and `Referer` validation (blocking cross-port localhost requests such as `:3000` → `:8080`), per-boot `SameSite=Strict` + `X-CSRF-Token` checks on state-changing `/api/**` calls, and restrictive `Content-Security-Policy` headers.
- **Config Permissions & Path Redaction:** `LocalConfigService` applies owner-only permissions (`rw-------` / `rwx------` via POSIX attributes, with graceful Windows fallback) and redacts custom non-home directory paths to `[DATA_DIR]/<leafName>`.
- **Remote Bearer Authentication:** In the `remote` profile, startup fails closed unless `EML_REMOTE_API_TOKEN` is at least 24 characters. All `/api/**` calls require constant-time verified `Authorization: Bearer <token>`. Remote clients are blocked (`403 Forbidden`) from `/api/settings` and `/api/shutdown` even with a valid token. The Web UI prompts on `401` and holds the token strictly in volatile JavaScript closure memory (never `localStorage`, `sessionStorage`, `IndexedDB`, or cookies).
- **Headless & Remote Startup Behavior:** `EmlHeaderAnalyzerApplication` suppresses desktop AWT/browser launch when the `remote` profile, `app.desktop.open-browser=false`, or `java.awt.headless=true` is active, and verifies an already-busy port actually responds as `EML.FORENSICS` (`GET /api/security/csrf`) before opening a browser and exiting.

These controls reduce common local and network attack surfaces, though no local application can claim absolute security against a compromised host OS or administrator.

---

## Network and Privacy Model

### Operating Profiles
- **Default Desktop Mode (`127.0.0.1:8080`):** Binds strictly to loopback (`server.address=127.0.0.1`). No LAN exposure.
- **Isolated `remote` Profile (`--spring.profiles.active=remote`):** Binds to `${SERVER_ADDRESS:0.0.0.0}:${SERVER_PORT:8080}`, disables desktop browser launch, mandates `EML_REMOTE_API_TOKEN` (≥ 24 chars), and disables remote access to `/api/settings` and `/api/shutdown`.
- **Air-Gapped Mode (`MODE: AIR-GAPPED` / `airGapped=true`):** Suppresses all outbound DNS, RDAP, DNSBL, URLhaus, VirusTotal, AbuseIPDB, and GeoIP lookups.

### External Network Egress Matrix

| Integration | Protocol | Default (`ONLINE` Mode) | `AIR-GAPPED` Mode | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Live DNS (`SPF`, `DMARC`, `DKIM`, `MX`, `BIMI`, `PTR`) | DNS (`53`) | Enabled | Disabled (`NOT_CHECKED`) | System resolver via JNDI `DnsContextFactory`. |
| Spamhaus ZEN DNSBL | DNS (`53`) | Enabled | Disabled (`NOT_CHECKED`) | Public relay IPv4 hops only. |
| RDAP Domain Age (`rdap.org`) | HTTPS (`443`) | Enabled | Disabled (`NOT_CHECKED`) | Via IP-pinned `SsrfSafeUrlChecker`. |
| abuse.ch URLhaus | HTTPS (`443`) | Enabled | Disabled (`NOT_CHECKED`) | Extracted URLs and attachment SHA-256 hashes. |
| VirusTotal API v3 | HTTPS (`443`) | Opt-in (`VT_API_KEY`) | Disabled (`NOT_CHECKED`) | Reported as `UNAVAILABLE` when unconfigured. |
| AbuseIPDB API v2 | HTTPS (`443`) | Opt-in (`ABUSEIPDB_API_KEY`) | Disabled (`NOT_CHECKED`) | Reported as `UNAVAILABLE` when unconfigured. |
| URL Redirect Trace (`POST /api/url/trace`) | HTTP/HTTPS | Analyst-triggered only | Blocked | Max 5 hops; IP-pinned per hop. |
| Public IP GeoIP (`ip-api.com`) | Cleartext HTTP (`80`) | **Disabled by default** | Disabled (`NOT_CHECKED`) | Controlled via `app.enrichment.cleartext-geoip-enabled` / `EML_CLEARTEXT_GEOIP_ENABLED=true`. |

Unavailable, disabled, unconfigured, timed-out, errored, and unknown (`404`) lookups are classified as `UNAVAILABLE`, `NOT_CHECKED`, `TIMEOUT`, `ERROR`, or `UNKNOWN`—**never** as `CLEAN`.

---

## Technology Stack

Verified from [pom.xml](pom.xml):

| Component | Artifact / Version |
| :--- | :--- |
| Language | Java `21` (`maven.compiler.release=21`) |
| Framework | Spring Boot `3.4.5` (`spring-boot-starter-web`, `spring-boot-starter-test`) |
| Public Suffix List / Domain Parsing | `com.google.guava:guava:33.4.8-jre` |
| QR Code Decoding | `com.google.zxing:core:3.5.3`, `com.google.zxing:javase:3.5.3` |
| Build Tool | Apache Maven (`3.9+` recommended) |

---

## Installation and Running

### Prerequisites
- **JDK 21** (or newer with Java 21 release target)
- **Apache Maven 3.9+**

### Build & Verify

Standard shell:
```bash
mvn clean verify
```

Offline build (when dependencies are already cached in `~/.m2/repository`):
```bash
mvn -o clean verify
```

Windows PowerShell (example when `JAVA_HOME` is not set system-wide):
```powershell
$env:JAVA_HOME = "C:\path\to\jdk-21"
mvn -o clean verify
```

### Run the Packaged JAR

Desktop loopback mode (default `http://127.0.0.1:8080`):
```bash
java -jar target/eml-header-analyzer-2.0.0.jar
```

Custom port and headless startup:
```bash
java -jar target/eml-header-analyzer-2.0.0.jar --server.port=9090 --app.desktop.open-browser=false
```

Isolated `remote` profile:
```bash
EML_REMOTE_API_TOKEN="replace-with-random-token-at-least-24-chars" \\
  java -Djava.awt.headless=true -jar target/eml-header-analyzer-2.0.0.jar --spring.profiles.active=remote
```

Windows PowerShell:
```powershell
$env:EML_REMOTE_API_TOKEN = "replace-with-random-token-at-least-24-chars"
java -Djava.awt.headless=true -jar target\eml-header-analyzer-2.0.0.jar --spring.profiles.active=remote
```

### Container Build (Dockerfile)

The provided [Dockerfile](Dockerfile) uses a multi-stage `eclipse-temurin:21` build running `mvn -B clean verify`, runs as a non-root `soc` user, enables the `remote` profile with `-Djava.awt.headless=true`, and uses `exec java` as PID 1.

```bash
docker build -t eml-forensics:2.0.0 .
docker run --rm -p 127.0.0.1:8080:8080 \\
  -e EML_REMOTE_API_TOKEN="replace-with-random-token-at-least-24-chars" \\
  -v eml-forensics-data:/app/data \\
  eml-forensics:2.0.0
```

> **Note:** Docker build and runtime execution were **not** executed during verification on this Windows host because Docker is not installed.

VirusTotal and AbuseIPDB keys can also be configured through the **SETTINGS** modal and stored locally in `${user.home}/EML-Forensics-Data/config.json`, or supplied as `VT_API_KEY` and `ABUSEIPDB_API_KEY` environment variables.

---

## Configuration Reference

| Property | Environment Variable | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `server.address` | `SERVER_ADDRESS` (`remote` profile) | `127.0.0.1` (`0.0.0.0` in `remote`) | Bind address. |
| `server.port` | `SERVER_PORT` (`remote` profile) | `8080` | HTTP port. |
| `app.data.dir` | — | `${user.home}/EML-Forensics-Data` | Base directory for persistent data. |
| `app.desktop.open-browser` | — | `true` (`false` in `remote`) | Auto-open browser on desktop launch. |
| `app.enrichment.live-enabled` | — | `true` | Enable/disable live enrichment globally. |
| `app.enrichment.cleartext-geoip-enabled` | `EML_CLEARTEXT_GEOIP_ENABLED` | `false` | Explicit opt-in for cleartext `http://ip-api.com` GeoIP lookups. |
| `app.remote.enabled` | — | `false` (`true` in `remote`) | Enable isolated remote Bearer-auth mode. |
| `app.remote.api-token` | `EML_REMOTE_API_TOKEN` | `""` | Required Bearer token (≥ 24 chars) in `remote` profile. |
| `app.remote.allowed-origins` | `EML_REMOTE_ALLOWED_ORIGINS` | `""` | Comma-separated extra allowed origins in `remote` profile. |
| `virustotal.api.key` | `VT_API_KEY` | `""` | Optional VirusTotal v3 API key (fallback if unset in `config.json`). |
| `abuseipdb.api.key` | `ABUSEIPDB_API_KEY` | `""` | Optional AbuseIPDB v2 API key (fallback if unset in `config.json`). |

---

## REST API Endpoints

### Analysis, Trace, Redaction & Exports (`AnalysisController`)
- `POST /api/analyze/file` — Acquire and analyze a single `.eml` upload (`multipart/form-data`).
- `POST /api/analyze/batch` — Acquire, analyze, and correlate multiple `.eml` files (`multipart/form-data`).
- `POST /api/analyze/raw` — Acquire and analyze raw RFC 5322 text (`application/json`).
- `POST /api/redact` — Return a PII-redacted derived `AnalysisResult`.
- `POST /api/url/trace` — On-demand SSRF-safe, IP-pinned HTTP/HTTPS redirect trace.
- `POST /api/export/markdown` — Generate a Markdown forensic report.
- `POST /api/export/stix` — Generate a STIX 2.1 JSON bundle.
- `POST /api/export/yara` — Generate a draft YARA rule.
- `POST /api/export/postfix` — Generate draft Postfix header/sender rules.

### Evidence & Chain of Custody (`EvidenceController`)
- `GET /api/evidence` — List preserved `EvidenceRecord` items.
- `GET /api/evidence/{evidenceId}` — Retrieve acquisition metadata.
- `GET /api/evidence/{evidenceId}/custody` — Retrieve append-only Chain of Custody events.
- `GET /api/evidence/{evidenceId}/verification` — Retrieve latest verification summary.
- `POST /api/evidence/{evidenceId}/verify-integrity` — Re-hash preserved original bytes on disk against acquisition SHA-256.
- `POST /api/evidence/{evidenceId}/verify-audit-chain` — Validate full canonical `EML.FORENSICS.COC.V1` SHA-256 hash chain.
- `POST /api/evidence/{evidenceId}/associate-case` — Associate or reassign evidence to a case.
- `POST /api/evidence/{evidenceId}/corrective-event` — Append a non-destructive `CORRECTIVE_EVENT`.
- `GET /api/evidence/{evidenceId}/analysis` — Retrieve persisted analysis snapshot for the evidence item.
- `POST /api/evidence/{evidenceId}/export` — Generate a tracked report export with a detached SHA-256 manifest.
- `GET /api/evidence/{evidenceId}/manifests` — List detached `ReportIntegrityManifest` records.

### Case Management (`CaseController`)
- `GET /api/cases` — List persisted cases.
- `GET /api/cases/{caseId}` — Retrieve case metadata.
- `GET /api/cases/{caseId}/analysis` — Retrieve saved case analysis snapshot.
- `PUT /api/cases/{caseId}/verdict` — Update investigation status, analyst verdict, and reasoning.
- `POST /api/cases/{caseId}/notes` — Append an analyst note.
- `PUT /api/cases/{caseId}/findings/{findingId}` — Classify a finding (`UNREVIEWED`, `BENIGN`, `SUSPICIOUS`, `MALICIOUS`).
- `GET /api/cases/{caseId}/evidence` — List evidence records associated with a case.
- `POST /api/cases/{caseId}/evidence` — Associate an evidence item with a case.
- `GET /api/cases/{caseId}/custody` — Retrieve case-scoped Chain of Custody events.
- `GET /api/cases/{caseId}/export` — Export case record JSON.
- `DELETE /api/cases/{caseId}` — Delete case triage metadata (archives associated evidence rather than deleting preserved original bytes).

### System (`DesktopSystemController`)
- `GET /api/security/csrf` — Issue per-boot CSRF token for loopback state-changing requests.
- `GET /api/settings` — Read local threat-intelligence API key configuration status (loopback-only).
- `PUT /api/settings` — Update or clear local threat-intelligence API keys (loopback-only).
- `POST /api/shutdown` — Gracefully shut down the local desktop server (loopback-only).

---

## Testing and Verification

Recorded verification results from the completed build:

| Verification | Result |
| :--- | :--- |
| Maven clean verify | `BUILD SUCCESS` |
| Tests executed | `265` |
| Tests passed | `265` |
| Failures | `0` |
| Errors | `0` |
| Skipped | `0` |
| Compiler / deprecation warnings | `0` |
| Desktop JAR startup | Verified |
| Remote JAR startup | Verified |
| Bearer authentication | Verified |
| Cross-port `Origin` protection | Verified |
| Docker build | Not executed (Docker unavailable on host) |

### Synthetic Detection Benchmark (25 Scenarios)

`DetectionBenchmarkTest` evaluates a small, offline 25-scenario synthetic `.eml` corpus (`riskScore >= 25`):

- **TP:** `13` · **TN:** `11` · **FP:** `0` · **FN:** `1`
- **Precision:** `1.0000` · **Recall:** `0.9286` · **F1:** `0.9630`

> This is a small synthetic regression benchmark used to detect unintended scoring changes—not an industry-standard evaluation or a guarantee of production phishing detection performance. The single false negative (`ADV-02`) is a pure-text conversational social-engineering email from a genuinely compromised account passing `SPF`, `DKIM`, and `DMARC` with no URLs, attachments, or brand/billing lures.

---

## Forensic Limitations

1. **Human Analyst Review Required:** Automated verdicts and risk scores are triage aids and require human verification.
2. **Authentication Success ≠ Sender Legitimacy:** Passing `SPF`, `DKIM`, and `DMARC` verifies infrastructure authorization, not benign intent; compromised accounts and attacker-registered domains routinely pass all three.
3. **Tamper-Evident, Not Tamper-Proof:** Local SHA-256 hash-linked Chain of Custody logs detect accidental corruption or partial tampering, but an actor with write access to `${app.data.dir}` can rewrite files and recompute the chain.
4. **No Legal Admissibility Guarantee:** Local hash chaining without HSMs, offline WORM storage, or trusted external timestamping provides no guarantee of legal admissibility or cryptographic non-repudiation.
5. **Draft Detection Artifacts:** Generated YARA rules and Postfix header checks must be reviewed and tested before production deployment.
6. **External Intelligence Availability:** Provider outages, rate limits, air-gapping, and unconfigured API keys limit enrichment coverage; missing or unknown results never indicate safety.

Further documentation:
- [docs/FORENSIC_INTEGRITY.md](docs/FORENSIC_INTEGRITY.md)
- [docs/FORENSIC_VERIFICATION_AND_SCORING.md](docs/FORENSIC_VERIFICATION_AND_SCORING.md)

---

## Author

- **Repository:** [https://github.com/krstic-sec/eml-header-analyzer](https://github.com/krstic-sec/eml-header-analyzer)
- **GitHub:** [krstic-sec](https://github.com/krstic-sec)
- **LinkedIn:** [Luka Krstić](https://www.linkedin.com/in/luka-krstic1/)
- **TryHackMe:** [KrsticSec](https://tryhackme.com/p/KrsticSec)

This project was developed with AI-assisted coding support under author-directed architecture, security requirements, iterative auditing, and verification against the live implementation and automated test suite.
