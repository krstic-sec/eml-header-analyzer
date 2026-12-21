# EML.FORENSICS — Protocol Verification, Provenance & Scoring Specification

This document records the exact protocol verification behavior, telemetry provenance guarantees, scoring rules, and known protocol limitations implemented in **EML.FORENSICS** (Phase 2).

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

## 2. MIME, Attachment, URL & HTML Forensics

- **Original Evidence Preservation:** [`OriginalArtifact`](../src/main/java/com/eml/analyzer/model/OriginalArtifact.java) computes the artifact `SHA-256` over raw uploaded bytes prior to any charset decoding, CRLF normalization, or MIME unpacking. Attachment `SHA-256` digests represent the decoded attachment payload bytes.
- **MIME (RFC 2045 / RFC 2046 / RFC 2231 / RFC 2047):**
  - Line-anchored multipart boundary splitting prevents prefix collisions across nested boundaries, ignores preamble/epilogue text, honors `multipart/digest` `message/rfc822` defaults, and recursively inspects `message/rfc822` parts up to `MAX_MIME_DEPTH = 8`.
  - Missing, unmatched, or unclosed boundaries emit `MIME-MALFORMED-BOUNDARY` / `MIME-UNCLOSED-BOUNDARY` findings and fall back to scanning raw body content so links cannot hide behind malformed MIME headers.
  - Decodes RFC 2231 extended parameters (`filename*=charset'lang'%XX`), multi-segment continuations (`filename*0*=...; filename*1=...`), and RFC 2047 encoded-words (`=?charset?B/Q?...?=`) while sanitizing filesystem/display names via [`FilenameSanitizer`](../src/main/java/com/eml/analyzer/security/FilenameSanitizer.java).
  - Detects RTLO (`U+202E`), double extensions, duplicate filenames across MIME parts, 0-byte attachments, truncated/malformed Base64 & Quoted-Printable streams, encrypted ZIPs, ZIP bombs, and magic-byte vs. `Content-Type` masquerading (`MZ` PE, `ELF`, `.lnk`, `ZIP`, `HTML`).
- **URL & HTML Forensics:**
  - Decodes named, decimal (`&#104;`), and hex (`&#x68;`) HTML character references and unreserved RFC 3986 percent-encoding; strips WHATWG tab/CR/LF obfuscation inside URL attributes; refangs `hxxp(s)://` and `[.]` indicators for host inspection while emitting defanged IoCs.
  - Parses URL authority directly to flag embedded credentials (`https://brand.com@evil.example` $\rightarrow$ actual host `evil.example`) and raw Unicode / Punycode (`xn--...`) IDN domains.
  - Extracts URLs across closed and unclosed `<a>`, `<area>`, `<form action>`, `<button formaction>`, `<iframe>`, `<meta http-equiv="refresh">`, `ping` lists, `srcset`, and custom redirect attributes, explicitly separating `visibleUrl` / `displayHost` from `normalizedUrl` / `targetHost`.
  - Never claims a URL destination is safe based on display text, domain appearance, or absence from a blocklist.
- **Targeted Phishing Content & Attachment Detectors ([`PhishingContentAnalyzer`](../src/main/java/com/eml/analyzer/analyzer/PhishingContentAnalyzer.java)):**
  - **`ATT-MOBILECONFIG` (`ATTACHMENTS`, `HIGH`, base weight `34`):** Case-insensitive `.mobileconfig` filename suffix detection from parsed attachment metadata regardless of declared MIME `Content-Type` or `Content-Disposition` (`inline` / `attachment`). Suppresses duplicate `ATT-SUSP-*` extension scoring on the same attachment and never parses, executes, or installs profile XML/plist payloads.
  - **`CNT-BRAND-IMPERSONATION` (`CONTENT`, `HIGH`, base weight `24`):** Whole-token brand matching (`(?iu)(?<![\p{L}\p{N}])...(?![\p{L}\p{N}])`, stripping embedded `user@domain` strings) across HTML body text, plain-text body, `<img alt>` attributes, image filenames, and attachment filenames against a centralized registrable `From` domain (`eTLD+1`) allowlist:
    - **Microsoft:** `microsoft.com`, `office.com`, `office365.com`, `live.com`, `outlook.com`, `hotmail.com`, `onmicrosoft.com`, `msn.com`, `azure.com`, `microsoftonline.com`, `sharepoint.com`, `visualstudio.com`, `skype.com`, `microsoftstore.com`, `xbox.com`
    - **Apple:** `apple.com`, `icloud.com`, `me.com`, `mac.com`, `itunes.com`, `cdn-apple.com`, `apple.news`
    - **PayPal:** `paypal.com`, `paypal.me`, `paypal-communication.com`, `paypal-communications.com`, `braintreepayments.com`, `venmo.com`
    - **Google:** `google.com`, `gmail.com`, `googlemail.com`, `youtube.com`, `withgoogle.com`, `abc.xyz`, `android.com`, `appspot.com`, `googleusercontent.com`, `google.co.uk`
    - **Amazon:** `amazon.com`, `amazon.co.uk`, `amazon.de`, `amazon.fr`, `amazon.it`, `amazon.es`, `amazon.ca`, `amazon.co.jp`, `amazon.com.au`, `amazon.com.br`, `amazon.in`, `amazonses.com`, `amazonaws.com`, `primevideo.com`, `aws.com`
    - **Netflix:** `netflix.com`, `netflix.net`, `nflxso.net`, `nflxext.com`, `nflximg.net`
    - **DHL:** `dhl.com`, `dhl.de`, `dhl.co.uk`, `dhl-news.com`, `dpdhl.com`, `dhl.fr`, `dhl.nl`
    - Emits at most one consolidated finding per message even when multiple brands or surfaces match.
  - **`CNT-BILLING-LURE` (`CONTENT`, `HIGH` base weight `20` or `MEDIUM` base weight `14`):** Two-part gate requiring **both** (1) normalized multi-word billing/account-action lure phrases (`>= 2` phrases such as `billing information`, `payment method`, `service terms`, or `>= 1` explicit action/suspension phrase such as `update your payment`, `account suspended`, `review your billing`) **and** (2) sender-domain or authentication inconsistency (`CNT-BRAND-IMPERSONATION`, `From` vs `Reply-To` mismatch, cross-brand `From` vs `Return-Path` mismatch, definite SPF/DKIM/DMARC failure, or contextual DMARC weakness `BESTGUESSPASS` / `NONE` / non-brand missing DMARC). Routine billing emails from official brand domains without domain/auth mismatches do not trigger `CNT-BILLING-LURE`.

---

## 3. External Lookup Provenance

Every external DNS, RDAP, DNSBL, and Threat-Intelligence query produces a [`LookupProvenance`](../src/main/java/com/eml/analyzer/model/LookupProvenance.java) entry recording `lookupType`, `queriedValue`, `dataSource`, ISO-8601 `lookupTimestamp`, [`LookupStatus`](../src/main/java/com/eml/analyzer/integration/LookupStatus.java) (`CLEAN`, `MALICIOUS`, `SUSPICIOUS`, `NO_RESULT`, `TIMEOUT`, `LOOKUP_FAILED`, `RATE_LIMITED`, `NOT_APPLICABLE`, `DISABLED`, `AIR_GAPPED`), `returnedResult`, `freshnessSeconds`, `ttlSeconds` (`300s` local cache window), `failureDetail`, and `cached`.

- Transient errors (`TIMEOUT`, `LOOKUP_FAILED`, `RATE_LIMITED`) are **never cached** and **never interpreted as `CLEAN`**.
- Absence of an indicator from URLhaus or VirusTotal (`HTTP 404`) is recorded as `NO_RESULT`, not `CLEAN`.

---

## 4. Risk, Confidence & Coverage Separation

| Dimension | Range | Meaning | Behavior on Missing / Timed-Out Checks |
| :--- | :---: | :--- | :--- |
| **Risk** | `0–100` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) | Severity of observed positive threat indicators (diminishing returns `1.0` / `0.65` / `0.40` per category + `+6`/`+12` multi-category correlation bonus). | **`0` points added or subtracted.** Missing `Authentication-Results`, air-gapped mode, or DNS/TI timeouts never inflate or reduce `riskScore`. |
| **Confidence** | `15–95%` (`LOW`, `MEDIUM`, `HIGH`) | Evidentiary strength supporting the assessment. | Drops when DNS/TI lookups time out, fail, or run air-gapped; rises when independent cryptographic DKIM, RFC 7208 SPF, DMARC, and multi-category telemetry complete. |
| **Coverage** | `0–100%` (`STATIC_ONLY`, `PARTIAL`, `HIGH`, `FULL`) | Fraction of applicable forensic check domains completed with definitive telemetry. | Explicitly tracks `completedChecks / totalIntendedChecks` and lists incomplete domains. |
| **Automated Verdict** | Enum string | Triage classification. | When `riskLevel == LOW`, returns `BENIGN_LOW_RISK` **only** if verification completed (`coverage >= 50%`, `confidence >= 50%`, auth verified); returns `UNVERIFIED_LOW_RISK` when DNS/auth checks were unavailable or incomplete. |

---

## 5. Remaining Protocol Limitations & Features Parsed Without Independent Verification

1. **Historical vs. Present DNS State:** Cryptographic DKIM/ARC and RFC 7208 SPF verification query **current** DNS records at analysis time. If a legitimate sender rotated or deleted a DKIM selector key after the email was originally delivered, independent verification reports `KEY_NOT_FOUND` (`PERMERROR`).
2. **Static `.eml` Envelope Limitations for SPF:** Raw `.eml` files do not preserve the live SMTP TCP peer socket or `EHLO` string directly; independent SPF extracts the candidate client IP from `Received-SPF` (`client-ip=`) or the earliest external `Received` hop, which can be inaccurate if outer forwarding relays stripped or forged bottom `Received` headers.
3. **SPF Macros & `exists:` / `ptr`:** Dynamic RFC 7208 macros (`%{i}`, `%{s}`, etc.), `exists:`, and `ptr` mechanisms are not expanded against live DNS; they still count toward the 10-DNS-lookup limit and return `INCOMPLETE` (`AuthState.NOT_EVALUATED`) rather than guessing `PASS` or `FAIL`.
4. **BIMI VMC Certificates:** BIMI DNS inspection checks `default._bimi.<domain>` TXT syntax (`v=BIMI1`) only; it does not download or validate Verified Mark Certificate (VMC) X.509 PEM chains.
5. **JNDI DNS Wire TTL:** Standard Java `DnsContextFactory` does not expose authoritative DNS wire TTL values; `LookupProvenance.ttlSeconds` reports the local 300-second resolver/TI cache freshness window.
6. **Encrypted Bodies & Nested Non-ZIP Archives:** S/MIME (`application/pkcs7-mime`), OpenPGP-encrypted bodies, password-protected ZIP contents, and `.rar`/`.7z` internal entries are flagged by magic bytes/headers without decrypting or unpacking proprietary archive codecs.
7. **Brand Allowlist Scope & Compromised / Free-Mail Brand Domains:** `CNT-BRAND-IMPERSONATION` specifically detects brand-vs-sender-domain mismatches across the configured brand allowlist. It does not prove safety when an attacker abuses a compromised tenant or free consumer webmail domain operated by that brand (e.g., `@gmail.com`, `@outlook.com`, `@onmicrosoft.com`), nor does it cover brands outside the configured catalog or image-only logos lacking `alt` text and descriptive filenames.
8. **Public Suffix List (`eTLD+1`) Resolution & Multi-Tenant Cloud Hosting Boundaries:** [`DomainUtils.extractRegistrableDomain`](../src/main/java/com/eml/analyzer/util/DomainUtils.java) resolves organizational/registrable domains offline via Guava [`InternetDomainName`](https://guava.dev/releases/33.4.8-jre/api/docs/com/google/common/net/InternetDomainName.html) (compiled Mozilla Public Suffix List trie, zero network/disk I/O) strictly against the **ICANN Registry** section (`PSL_PRIVATE_SECTION_ENABLED = false`), with Mozilla PSL Algorithm Rule #2 (`*` last-two-labels fallback) for unlisted or RFC 2606 reserved TLDs (e.g., `.example`, `.invalid`). Bare public suffixes, single-label hosts, IP literals, and malformed Punycode (`xn--`) labels return `null`. Keeping the PSL `PRIVATE` section disabled preserves RFC 7489 `_dmarc.<org-domain>` fallback, RDAP root queries, and brand allowlist matching on domains such as `events.withgoogle.com` $\rightarrow$ `withgoogle.com`; as a documented trade-off, distinct tenant subdomains hosted on shared cloud/PaaS suffixes (e.g., `*.appspot.com`, `*.googleusercontent.com`, `*.amazonaws.com`, `*.azurewebsites.net`, `*.github.io`) collapse to their parent ICANN `eTLD+1` rather than per-tenant boundaries.
