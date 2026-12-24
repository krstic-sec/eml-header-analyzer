# EML.FORENSICS — Protocol Verification, Provenance, Analytical Quality & Scoring Specification

This document records the exact protocol verification behavior, Threat-Intelligence provenance model, finding correlation and deduplication rules, independent Risk / Confidence / Coverage calculation methodologies, deterministic benchmark results, and known analytical limitations implemented in **EML.FORENSICS** (through Phase 4).

> **Analytical Boundaries:** `EML.FORENSICS` does not claim perfect phishing detection. A high `Confidence` score indicates strong evidentiary corroboration across independent protocol and telemetry layers, not guaranteed classification correctness. Full `Coverage` (`100%`) and `CLEAN` external lookups do **not** guarantee that an email is safe (for example, conversational Business Email Compromise sent from a genuinely compromised account can pass every protocol and reputation check).

---

## 1. Three-Layer Authentication Separation & Standardized `AuthState`

Every authentication result is classified using the 10-state [`AuthState`](../src/main/java/com/eml/analyzer/model/AuthState.java) enum without collapsing distinct protocol outcomes into generic `PASS` or `FAIL`:

- `PASS` — Cryptographic verification or protocol authorization succeeded.
- `FAIL` — Definite verification failure (e.g., SPF `-all`, DKIM `BODY_HASH_MISMATCH` / `SIGNATURE_FAILED` / `KEY_REVOKED`, DMARC alignment failure, ARC `CRYPTO_FAIL` / `cv=fail`).
- `SOFTFAIL` — SPF `~all` transitional non-authorization (scored at lower severity/weight than `FAIL`).
- `NEUTRAL` — SPF `?all` or neutral assertion (`0` risk points).
- `NONE` — No signature, policy, or DNS record published (including historical MTA `dmarc=bestguesspass`, which indicates no DMARC record was published and is never treated as a verified `PASS`; `0` standalone risk points unless DMARC policy alignment fails).
- `TEMPERROR` — Transient DNS failure or timeout (`0` risk points; lowers Coverage and Confidence).
- `PERMERROR` — Permanent syntax/evaluation error (e.g., `> 10` SPF DNS lookups, circular `include:`, multiple `v=spf1` or `v=DMARC1` records, missing/invalid DKIM public key in DNS).
- `NOT_EVALUATED` — Protocol was not evaluated (e.g., absent `Authentication-Results` clause, SPF without connecting client IP, or unverified SPF macro).
- `UNAVAILABLE` — Verification could not complete because external DNS was air-gapped, disabled, or failed (`VERIFICATION_INCOMPLETE` / `REPORTED_PASS_UNVERIFIED`).
- `INVALID` — Malformed header/signature structure (e.g., duplicate RFC 5322 `From` headers, `DKIM-Signature` missing `v=1` or `From` in `h=`, out-of-bounds `l=`, or structurally broken ARC chain).

[`AuthenticationLayerSummary`](../src/main/java/com/eml/analyzer/model/AuthenticationLayerSummary.java) strictly separates three layers:
1. **`mtaReported` (Historical Message Headers):** Scoped to the topmost receiving `authserv-id` (RFC 8601 §5) with nested RFC 5322 `(comments)` stripped. **Never** used as proof that independent verification succeeded.
2. **`independentVerification` (`EML.FORENSICS` Engine):** Local RFC 6376 / RFC 8301 / RFC 8463 cryptographic DKIM verification (`rsa-sha256`, `ed25519-sha256`, legacy `rsa-sha1`), recursive RFC 7208 SPF evaluation, independent RFC 7489 DMARC alignment (`aspf`/`adkim` strict & relaxed), and RFC 8617 ARC structural + cryptographic verification.
3. **`currentDns` (Analysis-Time DNS Observations):** Live TXT/MX/A/AAAA lookups retrieved during analysis (explicitly distinguished from historical DNS state at original message delivery time).

---

## 2. MIME, Attachment, URL, HTML & Targeted Phishing Forensics

- **Original Evidence Preservation:** [`OriginalArtifact`](../src/main/java/com/eml/analyzer/model/OriginalArtifact.java) and [`EvidenceCustodyService`](../src/main/java/com/eml/analyzer/service/EvidenceCustodyService.java) compute the acquisition `SHA-256` over exact original bytes prior to charset decoding, CRLF normalization, or MIME unpacking. Attachment `SHA-256` digests represent decoded attachment payload bytes and reference their parent `Evidence ID`.
- **MIME (RFC 2045 / RFC 2046 / RFC 2231 / RFC 2047):**
  - Line-anchored multipart boundary splitting prevents prefix collisions across nested boundaries, ignores preamble/epilogue text, honors `multipart/digest` `message/rfc822` defaults, and recursively inspects `message/rfc822` parts up to `MAX_MIME_DEPTH = 8`.
  - Missing, unmatched, or unclosed boundaries emit `MIME-MALFORMED-BOUNDARY` / `MIME-UNCLOSED-BOUNDARY` findings and fall back to scanning raw body content so links cannot hide behind malformed MIME headers.
  - Decodes RFC 2231 extended parameters (`filename*=charset'lang'%XX`), multi-segment continuations (`filename*0*=...; filename*1=...`), and RFC 2047 encoded-words (`=?charset?B/Q?...?=`) while sanitizing filesystem/display names via [`FilenameSanitizer`](../src/main/java/com/eml/analyzer/security/FilenameSanitizer.java).
  - Detects RTLO (`U+202E`), double extensions, duplicate filenames across MIME parts, 0-byte attachments, truncated/malformed Base64 & Quoted-Printable streams, encrypted ZIPs, ZIP bombs, and magic-byte vs. `Content-Type` masquerading (`MZ` PE, `ELF`, `.lnk`, `ZIP`, `HTML`).
- **URL & HTML Forensics:**
  - Decodes named, decimal (`&#104;`), and hex (`&#x68;`) HTML character references and unreserved RFC 3986 percent-encoding; strips WHATWG tab/CR/LF obfuscation inside URL attributes; refangs `hxxp(s)://` and `[.]` indicators for host inspection while emitting defanged IoCs.
  - Parses URL authority directly to flag embedded credentials (`https://brand.com@evil.example` -> actual host `evil.example`) and raw Unicode / Punycode (`xn--...`) IDN domains.
  - Extracts URLs across closed and unclosed `<a>`, `<area>`, `<form action>`, `<button formaction>`, `<iframe>`, `<meta http-equiv="refresh">`, `ping` lists, `srcset`, and custom redirect attributes, explicitly separating `visibleUrl` / `displayHost` from `normalizedUrl` / `targetHost`.
- **Targeted Phishing Detectors ([`PhishingContentAnalyzer`](../src/main/java/com/eml/analyzer/analyzer/PhishingContentAnalyzer.java)):**
  - **`ATT-MOBILECONFIG` (`ATTACHMENTS`, `HIGH`, base weight `34`):** Case-insensitive `.mobileconfig` suffix detection regardless of declared MIME `Content-Type` or `Content-Disposition`; suppresses duplicate `ATT-SUSP-*` extension scoring on the same attachment and never parses or installs profile XML/plist payloads.
  - **`CNT-BRAND-IMPERSONATION` (`CONTENT`, `HIGH`, base weight `24`):** Whole-token brand matching across HTML text, plain text, `<img alt>`, image filenames, and attachment filenames against the centralized 7-brand registrable `From` domain (`eTLD+1`) allowlist (Microsoft, Apple, PayPal, Google, Amazon, Netflix, DHL). Emits at most one consolidated finding per message.
  - **`CNT-BILLING-LURE` (`CONTENT`, `HIGH` base weight `20` or `MEDIUM` base weight `14`):** Two-part gate requiring **both** normalized multi-word billing/account-action lure phrases **and** sender-domain or authentication inconsistency.

---

## 3. Threat-Intelligence Provenance, Explicit Result States, Freshness & Disagreements

Every external DNS, RDAP, DNSBL, and Threat-Intelligence query produces an immutable [`LookupProvenance`](../src/main/java/com/eml/analyzer/model/LookupProvenance.java) record retaining:
- `lookupType` and standardized `iocType` (`DOMAIN`, `IP`, `URL`, `FILE_HASH`, `EMAIL`)
- `queriedValue` and `dataSource` (`Current DNS`, `Current DNS (PTR)`, `RDAP Registry (rdap.org)`, `Spamhaus ZEN DNSBL`, `VirusTotal API v3`, `AbuseIPDB API v2`, `abuse.ch URLhaus v1`, `ip-api.com (opt-in cleartext HTTP GeoIP, disabled by default)`)
- UTC ISO-8601 `lookupTimestamp`
- Raw `LookupStatus` (`resultState`) and standardized 9-state [`ThreatIntelVerdict`](../src/main/java/com/eml/analyzer/integration/ThreatIntelVerdict.java) (`standardizedVerdict`)
- `returnedResult`, optional integer `providerScore` (e.g., AbuseIPDB `abuseConfidenceScore` `0–100` or VirusTotal malicious engine count), `freshnessSeconds`, `ttlSeconds`, `cached`, `stale`, `failureDetail`, and structured `sourceMetadata`

### 3.1 Standardized `ThreatIntelVerdict` Classification

| `ThreatIntelVerdict` | Underlying `LookupStatus` | Analytical Meaning |
| :--- | :--- | :--- |
| `MALICIOUS` | `MALICIOUS` | Positively classified malicious by the provider (e.g., VT `malicious > 0`, AbuseIPDB `>= 50%` or Tor exit, URLhaus `listed`, Spamhaus listed). |
| `SUSPICIOUS` | `SUSPICIOUS` | Elevated risk below hard malicious threshold (e.g., VT `suspicious > 0` with `0` malicious, AbuseIPDB `25–49%`, RDAP newly registered `< 30` days). |
| `CLEAN` | `CLEAN` | Provider actively inspected/known-indexed the indicator with zero malicious/suspicious hits (e.g., VT `found && malicious == 0 && suspicious == 0`, AbuseIPDB `< 25%`, Spamhaus not listed, RDAP aged `>= 30` days). |
| `UNKNOWN` | `NO_RESULT` | Indicator absent from provider database (e.g., VT HTTP `404`, URLhaus `no_results`, RDAP HTTP `404`). **Never treated as `CLEAN`.** |
| `UNAVAILABLE` | `DISABLED`, `RATE_LIMITED` | API key not configured, local offline mode, or provider HTTP `429` / rate-slot limit reached. **Never treated as `CLEAN`.** |
| `TIMEOUT` | `TIMEOUT` | Socket, HTTP, or bounded executor deadline expired. **Never cached on cold lookups; never treated as `CLEAN`.** |
| `ERROR` | `LOOKUP_FAILED` | Non-200/404/429 HTTP error, SSRF policy block, or transport exception. **Never treated as `CLEAN`.** |
| `NOT_CHECKED` | `AIR_GAPPED`, `NOT_APPLICABLE` | Air-gapped zero-egress mode active, private/RFC 1918 IP skipped, or per-analysis lookup cap reached. **Never treated as `CLEAN`.** |
| `STALE` | `STALE` | Prior completed cache entry (`300s < age < 3600s`) served as degraded fallback during a live provider outage (`TIMEOUT` / `LOOKUP_FAILED` / `RATE_LIMITED`). **Never presented as fresh or `CLEAN`.** |

### 3.2 Cache Freshness vs. Outage Resilience
- [`VirusTotalService`](../src/main/java/com/eml/analyzer/service/VirusTotalService.java), [`AbuseIpDbService`](../src/main/java/com/eml/analyzer/service/AbuseIpDbService.java), [`UrlHausService`](../src/main/java/com/eml/analyzer/service/UrlHausService.java), and [`RdapService`](../src/main/java/com/eml/analyzer/service/RdapService.java) maintain a `300s` (`CACHE_TTL_MS`) fresh cache window and a `3600s` (`STALE_WINDOW_MS`) outage-fallback retention window.
- Cold transient failures (`TIMEOUT`, `LOOKUP_FAILED`, `RATE_LIMITED`) are **never** written to cache.
- If a previously cached entry's `300s` fresh TTL has expired and a refresh attempt fails due to a transient outage within the `3600s` retention window, the service preserves the cached entry without corruption and returns a `LookupStatus.STALE` (`ThreatIntelVerdict.STALE`) result carrying the original telemetry and outage reason. Once the provider recovers, the next lookup replaces the entry with fresh telemetry.

### 3.3 Multi-Provider Disagreement Detection
- `EmlHeaderParserService.detectProviderDisagreements(...)` compares multi-provider verdicts per public relay IP (`Spamhaus ZEN`, `VirusTotal`, `AbuseIPDB`) and per attachment `SHA-256` (`VirusTotal`, `URLhaus`).
- When at least one provider returns an adverse verdict (`MALICIOUS` or `SUSPICIOUS`) while at least one other provider actively returns `CLEAN`, a [`ProviderDisagreement`](../src/main/java/com/eml/analyzer/model/ProviderDisagreement.java) (`MALICIOUS_VS_CLEAN` or `SUSPICIOUS_VS_CLEAN`) is emitted.
- Individual provider results are preserved verbatim without averaging incompatible provider scales. Note that `UNKNOWN` (`NO_RESULT`, e.g., URLhaus unlisted) is **not** a `CLEAN` assertion and therefore does not trigger a false disagreement against a `MALICIOUS` VirusTotal detection.

---

## 4. Finding Correlation & Non-Destructive Deduplication

### 4.1 Non-Destructive Deduplication
`RiskScoringService.applyNonDestructiveDeduplication(...)` prevents duplicate underlying indicators from inflating `Risk` or `Confidence` while keeping every original finding and its raw `evidence` visible in `AnalysisResult.findings`:
- **Repeated Deceptive / Obfuscated Hyperlink Domains (`LNK-DECEPTIVE-*`, `LNK-CREDENTIAL-*`):** Keyed by normalized registrable target domain (`eTLD+1`, falling back to host/IP literal). Multiple HTML buttons or links targeting the same malicious domain score the primary finding once; secondary findings are marked `duplicateSuppressed = true`, `duplicateOfFindingId = <primaryId>`, `appliedWeight = 0`.
- **Cross-Stage & Multi-Link Punycode / IDN Domains (`IDN-PUNY-*`, `LNK-PUNY-*`):** Keyed by normalized registrable Punycode domain across sender headers and body links so the same homograph domain in `From` and body URLs is not double-scored, while distinct IDN domains in the same message remain independently scored.
- **Duplicate QR Payloads (`LNK-QUISH-*`):** Identical decoded QR payloads across multiple inline images are scored once.
- **Duplicate Attachment Payloads (`ATT-*`):** Identical attachment `SHA-256` digests repeated across multiple MIME parts within the same rule family are scored once, whereas independent detections by distinct providers (`ATT-VT-*` and `ATT-URLHAUS-*`) remain active as corroborating evidence subject to within-category diminishing returns.
- **Consolidated Lure & Brand Detectors:** `CNT-BRAND-IMPERSONATION`, `CNT-BILLING-LURE`, and `ATT-MOBILECONFIG` consolidate multiple occurrences across Subject, plain-text, HTML, and attachment surfaces into single findings.

### 4.2 Standardized Correlation Groups
[`EvidenceCorrelationService`](../src/main/java/com/eml/analyzer/service/EvidenceCorrelationService.java) operates strictly on active, non-suppressed positive findings (`baseWeight > 0 && !duplicateSuppressed`) and requires `>= 2` independent active signals (never classifying an email into an attack campaign from a single weak indicator). Supported [`CorrelationGroup`](../src/main/java/com/eml/analyzer/model/CorrelationGroup.java) patterns:
1. `CREDENTIAL_HARVESTING` (`CORR-CRED-01`, `CORR-EVADE-01`)
2. `MALICIOUS_ATTACHMENT` (`CORR-MAL-01`)
3. `BRAND_IMPERSONATION` (`CORR-BRAND-01`)
4. `PAYMENT_FRAUD` (`CORR-PAY-01`)
5. `ACCOUNT_TAKEOVER` (`CORR-ATO-01`)
6. `INFRASTRUCTURE_ABUSE` (`CORR-INFRA-01`)
7. `SENDER_SPOOFING` (`CORR-SPOOF-01`)

Each [`EvidenceCorrelation`](../src/main/java/com/eml/analyzer/model/EvidenceCorrelation.java) exposes `correlationId`, `correlationGroup`, `findingIds`, `categoriesInvolved`, `sharedIocs` (prioritizing IOCs shared across `>= 2` findings), `supportingEvidence`, and `analystExplanation`, and cross-links `relatedFindingIds` and `correlationIds` back onto participating `Finding` records.

---

## 5. Independent Risk, Confidence & Coverage Methodologies

`Risk`, `Confidence`, and `Coverage` represent orthogonal analytical dimensions in [`RiskAssessment`](../src/main/java/com/eml/analyzer/model/RiskAssessment.java) and are never combined into a single composite number.

### 5.1 Risk Calculation (`0–100`)
- **Six Fixed Categories:** `IDENTITY`, `AUTHENTICATION`, `INFRASTRUCTURE`, `CONTENT`, `LINKS`, `ATTACHMENTS`.
- **Initial vs. Final Category Scores:**
  - `initialCategoryScores`: Raw sum of `baseWeight` per category across positive findings (capped at `100` per category) prior to duplicate suppression and diminishing returns.
  - `categoryScores`: Final sum of `appliedWeight` per category (capped at `100` per category) after duplicate suppression (`appliedWeight = 0`) and monotonic diminishing returns.
- **Monotonic Within-Category Diminishing Returns:** Active non-suppressed findings within each category are ranked by `baseWeight` **descending** (preserving deterministic rule order on ties). Rank `#1` receives `1.00` (`100%`), Rank `#2` receives `0.65` (`65%`), and Rank `#3+` receive `0.40` (`40%`), rounded to nearest integer (`min 1`). Sorting by descending `baseWeight` guarantees monotonicity: adding a low-weight indicator (such as a `5`-point tracking pixel) can never displace a high-weight phishing finding or reduce a message's Risk score.
- **Anti-Double-Counting Multi-Category Correlation Bonus:** `+6` points when `>= 1` correlation spans `>= 2` distinct categories; `+12` points maximum **only** when `>= 2` correlations span `>= 3` distinct active categories (preventing overlapping correlation groups on the same two categories from double-counting).
- **Zero-Penalty Missing Telemetry Invariant:** Informational, unavailable, air-gapped, unconfigured, or timed-out checks carry `0` risk weight and do not consume diminishing-return slots.
- **Verdict Thresholds:**
  - `0–24`: `LOW` (`BENIGN_LOW_RISK` when independent auth verification succeeded and `Confidence >= 50%` and `Coverage >= 50%`; otherwise `UNVERIFIED_LOW_RISK`)
  - `25–49`: `MEDIUM` (`SUSPICIOUS`)
  - `50–74`: `HIGH` (`HIGHLY_SUSPICIOUS`)
  - `75–100`: `CRITICAL` (`LIKELY_MALICIOUS`)

### 5.2 Confidence Calculation (`15–95%`)
Confidence measures how strongly verified evidence supports the analytical conclusion, starting from a `38%` baseline:
- **Independent Verification vs. MTA Claims:**
  - Independent cryptographic DKIM (`PASS` / `FAIL` / `INVALID`): `+18` (`-6` if public key unavailable).
  - Independent RFC 7208 SPF (`PASS` / `FAIL` / `SOFTFAIL` / `PERMERROR`): `+14` (`-10` on `TEMPERROR`, `-6` if unavailable online).
  - Live DMARC DNS policy discovery (`PUBLISHED` / `NOT_PUBLISHED`): `+10` (`-8` on `LOOKUP_FAILED`).
  - Historical MTA `Authentication-Results` header: `+6` when corroborated by independent SPF/DKIM verification, but only `+2` when uncorroborated (explicitly distinguishing receiving-server claims from independent verification).
- **Routing & External Telemetry:** `+8` when `Received` hops are present (`-10` when absent); `-14` in `airGapped` mode; `+6` when RDAP completes; `-8` on TI timeouts/errors; `-4` when `STALE` cached TI is used during an outage.
- **Specificity, Deduplication & Heuristic Penalty:** Counts only non-suppressed findings (`!duplicateSuppressed`). If `riskScore >= 25` relies purely on heuristic/header signals without high-specificity cryptographic, protocol, magic-byte, deceptive-domain, or TI findings (and without full independent SPF+DKIM verification), Confidence is penalized by `-10` and correlation boost is capped at `+4` (versus `+10` for corroborated multi-category correlations).
- **Contradictory Evidence & Provider Disagreements:**
  - When independent `SPF=PASS`, cryptographic `DKIM=PASS`, and `DMARC=PASS` all succeed despite `riskScore >= 25` (e.g., compromised legitimate account or abused authorized sender), Confidence receives `-18` and its ceiling is capped at `74%` (`MEDIUM`).
  - When `intelDisagreements` are present across TI providers, Confidence receives `-12` and its ceiling is capped at `80%`.
- **Classification Bands:** `75–95% = HIGH`, `50–74% = MEDIUM`, `15–49% = LOW`.

### 5.3 Coverage Calculation (`0–100%` Across 11 Analysis Areas)
Coverage evaluates 11 explicit analysis areas using [`CoverageCheckState`](../src/main/java/com/eml/analyzer/model/CoverageCheckState.java) (`COMPLETED`, `FAILED`, `UNAVAILABLE`, `SKIPPED`, `NOT_APPLICABLE`):

| Area ID | Analysis Area | Weight | Applicability Rule |
| :--- | :--- | :---: | :--- |
| `HEADER_PARSING` | Header Parsing | `10` | Always applicable. |
| `AUTHENTICATION_ANALYSIS` | Authentication Analysis | `16` | Always applicable (`SKIPPED` if air-gapped; `FAILED` on DNS timeout/lookup error). |
| `DNS_ANALYSIS` | DNS Analysis | `16` | Applicable when `From` contains a sender domain (`NOT_APPLICABLE` otherwise). |
| `ROUTING_ANALYSIS` | Routing Analysis | `10` | Always applicable (`UNAVAILABLE` when `0` `Received` headers exist). |
| `CONTENT_INSPECTION` | Content Inspection | `8` | Always applicable (`FAILED` if MIME truncated at safety bound). |
| `HTML_INSPECTION` | HTML Inspection | `6` | Applicable only when a `text/html` body/signals exist (`NOT_APPLICABLE` on plain-text email). |
| `URL_EXTRACTION` | URL Extraction | `6` | Always applicable across text, HTML, and QR images. |
| `URL_REPUTATION_CHECKS` | URL Reputation Checks | `10` | Applicable only when `>= 1` URL was extracted (`NOT_APPLICABLE` when no links exist). |
| `ATTACHMENT_INSPECTION` | Attachment Inspection | `8` | Applicable only when `>= 1` attachment exists (`NOT_APPLICABLE` on attachment-less email). |
| `ARCHIVE_INSPECTION` | Archive Inspection | `6` | Applicable only when `>= 1` archive attachment (`.zip`/`.gz`/`.tar`) exists (`UNAVAILABLE` on encrypted ZIP; `FAILED` on archive bomb halt). |
| `THREAT_INTELLIGENCE_LOOKUPS` | Threat-Intelligence Lookups | `16` | Applicable when public relay IPs, registrable domains, or attachments exist (`UNAVAILABLE` if `VirusTotal` or `AbuseIPDB` API keys are unconfigured, rate-limited, or stale; `FAILED` on lookup timeout/error). |

- **Aggregation Formula:** Areas marked `NOT_APPLICABLE` are excluded from both numerator and denominator:
  $$\text{CoverageScore} = \text{round}\left(100 \times \frac{\sum_{i \in \text{COMPLETED}} w_i}{\sum_{i \notin \text{NOT\_APPLICABLE}} w_i}\right)$$
- **Coverage Levels:** `STATIC_ONLY` when `airGapped` or `< 40%`; `PARTIAL` (`40–64%`); `HIGH` (`65–84%`); `FULL` (`85–100%`).

---

## 6. Deterministic Detection Benchmark Methodology & Measured Results

[`DetectionBenchmarkEvaluator`](../src/main/java/com/eml/analyzer/benchmark/DetectionBenchmarkEvaluator.java) and [`DetectionBenchmarkTest`](../src/test/java/com/eml/analyzer/benchmark/DetectionBenchmarkTest.java) execute a 100% offline, deterministic 25-scenario synthetic `.eml` corpus using the standard detection cutoff `riskScore >= 25` (`MEDIUM` / `SUSPICIOUS` and above):
- **Definitions ([`ConfusionMatrix`](../src/main/java/com/eml/analyzer/benchmark/ConfusionMatrix.java)):**
  - $\text{Precision} = \frac{TP}{TP + FP}$ (`0.0` if $TP + FP = 0$)
  - $\text{Recall} = \frac{TP}{TP + FN}$ (`0.0` if $TP + FN = 0$)
  - $F_1 = \frac{2 \times (\text{Precision} \times \text{Recall})}{\text{Precision} + \text{Recall}}$ (`0.0` if $\text{Precision} + \text{Recall} = 0$)

### 6.1 Measured Corpus Results (`DetectionThreshold = 25`)

| Scope | Total | TP | TN | FP | FN | Precision | Recall | F1 Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **OVERALL CORPUS** | **25** | **13** | **11** | **0** | **1** | **1.0000** | **0.9286** | **0.9630** |
| `LEGITIMATE` (business, billing, account update, brand comms, marketing w/ pixel, newsletter, PDF attachment, missing MTA header) | 8 | 0 | 8 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| `PHISHING` (brand impersonation, HTML credential harvest, fake billing, 24h suspension lure, Reply-To BEC, spoofed sender, PE-in-PDF attachment, `.mobileconfig`) | 8 | 8 | 0 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `ADVANCED` (compromised domain passing SPF/DKIM/DMARC + link/form, pure conversational compromised-account BEC, `rnicrosoft` lookalike, Cyrillic IDN homograph, malformed legacy MIME, forged MTA pass vs failed crypto, DNS outage, unavailable TI, mixed ESP + unaligned bank spoof) | 9 | 5 | 3 | 0 | 1 | 1.0000 | 0.8333 | 0.9091 |

### 6.2 Calibration Findings
- **Threshold Preservation:** Existing verdict thresholds (`25 MEDIUM`, `50 HIGH`, `75 CRITICAL`) and base rule weights achieved `0` false positives across all 11 benign/degraded scenarios (including marketing mail with tracking pixels `LEGIT-05` [`riskScore = 9`], malformed legacy MIME `ADV-05` [`riskScore = 7`], complete DNS outage `ADV-07` [`riskScore = 0`, `UNVERIFIED_LOW_RISK`], and unconfigured TI keys `ADV-08` [`riskScore = 0`]) and `13/14` true positives across attack scenarios, so existing thresholds and base weights were preserved unchanged.
- **Scoring Corrections Validated by Regression Tests:**
  1. Ordering active findings by descending `baseWeight` before applying `1.0 / 0.65 / 0.40` diminishing returns eliminated non-monotonic score drops when low-weight findings (`CNT-PIXEL`) co-occurred with high-weight phishing indicators (`CNT-BRAND-IMPERSONATION`, `CNT-BILLING-LURE`).
  2. Non-destructive duplicate suppression prevented repeated HTML links to the same domain, cross-stage IDN repeats, and duplicate MIME attachment parts from inflating category scores.
- **Documented False Negative (`ADV-02`):** A pure conversational plain-text BEC opener (*"Are you at your desk right now? Let me know as soon as you have two minutes..."*) sent from a genuinely compromised internal account with passing `SPF`, cryptographic `DKIM`, and `DMARC`, aligned headers, zero URLs, zero attachments, and no external brand or billing-card keywords scores `0` (`FN`). Detecting pure conversational social engineering from an authenticated internal mailbox requires organizational communication-graph or behavioral baselines outside single-message `.eml` forensics.

---

## 7. Remaining Analytical & Protocol Limitations

1. **Compromised Legitimate Accounts & Conversational BEC:** When an attacker sends plain-text social engineering from a genuinely compromised mailbox or authorized tenant without deceptive URLs, attachments, Reply-To diversion, or brand/payment lure patterns (`ADV-02`), single-message protocol and content forensics cannot distinguish the message from legitimate correspondence.
2. **Historical vs. Present DNS State:** Cryptographic DKIM/ARC and RFC 7208 SPF verification query **current** DNS records at analysis time. Legitimate DKIM key rotation after original delivery results in `KEY_NOT_FOUND` (`PERMERROR`).
3. **Static `.eml` Envelope Limitations for SPF:** Raw `.eml` files do not preserve the live SMTP TCP peer socket or `EHLO` identity directly; independent SPF extracts the candidate client IP from `Received-SPF` (`client-ip=`) or the earliest external `Received` hop.
4. **SPF Macros & `exists:` / `ptr`:** Dynamic RFC 7208 macros (`%{i}`, `%{s}`, etc.), `exists:`, and `ptr` mechanisms count toward the 10-DNS-lookup limit and return `INCOMPLETE` (`AuthState.NOT_EVALUATED`) rather than guessing `PASS` or `FAIL`.
5. **BIMI VMC Certificates:** BIMI inspection validates `default._bimi.<domain>` TXT syntax (`v=BIMI1`) without downloading or validating X.509 VMC certificate chains.
6. **JNDI DNS Wire TTL:** Standard Java `DnsContextFactory` does not expose authoritative DNS wire TTLs; `LookupProvenance.ttlSeconds` reflects the local `300s` cache freshness window (`0s` when serving degraded `STALE` fallback).
7. **Encrypted Payloads & Non-ZIP Archives:** S/MIME, OpenPGP, password-protected ZIPs (`ARCHIVE_INSPECTION = UNAVAILABLE`), and `.rar`/`.7z` containers are flagged structurally without decrypting or unpacking inner entries.
8. **Brand Allowlist Scope & Free-Mail / Multi-Tenant Cloud Boundaries:** `CNT-BRAND-IMPERSONATION` covers the 7 configured brands and cannot detect abuse of free consumer webmail domains (`@gmail.com`, `@outlook.com`) or unlisted brands. `DomainUtils.extractRegistrableDomain` uses Guava `InternetDomainName` against the ICANN Registry section (`PSL_PRIVATE_SECTION_ENABLED = false`) with Mozilla PSL Rule #2 `*` fallback, so multi-tenant PaaS subdomains (`*.appspot.com`, `*.amazonaws.com`) resolve to their parent ICANN `eTLD+1`.
9. **Local Chain of Custody Tamper-Evidence Boundary:** As documented in [`FORENSIC_INTEGRITY.md`](FORENSIC_INTEGRITY.md), local SHA-256 hash-linked audit chains and detached report manifests are tamper-evident, not tamper-proof against an adversary with write access to the local storage directory.
