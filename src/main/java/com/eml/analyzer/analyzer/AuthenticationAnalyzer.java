package com.eml.analyzer.analyzer;

import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.AuthState;
import com.eml.analyzer.model.AuthenticationLayerSummary;
import com.eml.analyzer.model.AuthenticationLayerSummary.CurrentDnsLayer;
import com.eml.analyzer.model.AuthenticationLayerSummary.IndependentVerificationLayer;
import com.eml.analyzer.model.AuthenticationLayerSummary.MtaReportedLayer;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.DnsDkimKeyRecord;
import com.eml.analyzer.model.DnsDmarcRecord;
import com.eml.analyzer.model.DnsSpfRecord;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.eml.analyzer.util.IpAddressUtils;
import org.springframework.stereotype.Component;

import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Protocol-accurate Email Authentication &amp; Alignment Engine:
 * 1. RFC 8601 MTA-reported {@code Authentication-Results} / {@code Received-SPF} parsing (scoped to top-most
 *    receiving {@code authserv-id} and immune to parenthesized comment injection).
 * 2. RFC 6376 / RFC 8301 / RFC 8463 independent cryptographic DKIM verification ({@code simple}/{@code relaxed}
 *    header &amp; body canonicalization, bottom-up duplicate header selection, folded {@code b=} tag stripping,
 *    {@code l=} body-length octet truncation &amp; unsigned-tail detection, {@code rsa-sha256}/{@code rsa-sha1}/
 *    {@code ed25519-sha256}, and 9 mutually exclusive verification outcomes).
 * 3. RFC 7489 DMARC identifier alignment ({@code aspf} &amp; {@code adkim} relaxed/strict modes) explicitly separated
 *    from raw SPF/DKIM pass results and from DNS DMARC policy discovery.
 * 4. RFC 8617 ARC structural chain validation ({@code i=1..N}, {@code cv=none} on {@code i=1}, {@code cv=pass} on
 *    {@code i>1}, forbidden {@code h=} in {@code ARC-Seal}) plus cryptographic verification when DNS keys exist,
 *    explicitly reporting {@code verificationLevel} and never labeling unverified chains as cryptographically verified.
 */
@Component
public class AuthenticationAnalyzer {

    // ASN.1 SubjectPublicKeyInfo DER header for a 32-byte raw Ed25519 public key (OID 1.3.101.112)
    private static final byte[] ED25519_SPKI_PREFIX = new byte[]{
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private static final Pattern RECEIVED_SPF_PATTERN = Pattern.compile(
            "(?is)^\\s*(pass|fail|softfail|neutral|none|temperror|permerror)\\b(.*)$"
    );
    private static final Pattern TAG_PAIR = Pattern.compile("(?is)(?:^|;)\\s*([a-z0-9_]+)\\s*=\\s*([^;]*)");
    private static final Pattern B_TAG_VALUE_STRIP = Pattern.compile("(?is)(:|;)([ \\t\\r\\n]*b[ \\t\\r\\n]*=)[^;]*");
    private static final Pattern CLIENT_IP_IN_SPF = Pattern.compile("(?i)\\bclient-ip\\s*=\\s*([^;\\s()]+)");
    private static final Pattern ENVELOPE_FROM_IN_SPF = Pattern.compile("(?i)\\benvelope-from\\s*=\\s*([^;\\s()]+)");
    private static final Pattern SMTP_MAILFROM_IN_AR = Pattern.compile("(?i)\\bsmtp\\.mailfrom\\s*=\\s*([^;\\s()]+)");
    private static final Pattern SMTP_HELO_IN_AR = Pattern.compile("(?i)\\bsmtp\\.helo\\s*=\\s*([^;\\s()]+)");
    private static final Pattern HEADER_D_IN_AR = Pattern.compile("(?i)\\bheader\\.(?:d|i)\\s*=\\s*([^;\\s()]+)");

    // =========================================================================
    // 1. RFC 8601 MTA AUTHENTICATION-RESULTS PARSING
    // =========================================================================

    public AuthResults parseMtaAuthenticationResults(List<HeaderEntry> headers) {
        List<String> allAuthHeaders = EmailHeaderUtils.findAllHeaders(headers, "Authentication-Results");
        List<String> arcAuthHeaders = EmailHeaderUtils.findAllHeaders(headers, "ARC-Authentication-Results");
        List<String> receivedSpfHeaders = EmailHeaderUtils.findAllHeaders(headers, "Received-SPF");

        // Scope Authentication-Results to the top-most receiving authserv-id to prevent bottom-injected forgery
        List<String> trustedAuthHeaders = scopeToTopAuthServId(allAuthHeaders);

        List<String> combined = new ArrayList<>(allAuthHeaders);
        if (combined.isEmpty() && !arcAuthHeaders.isEmpty()) {
            combined.addAll(arcAuthHeaders);
        }

        AuthProtocolStatus spf = extractProtocolStatus("SPF", trustedAuthHeaders, "Authentication-Results");
        AuthProtocolStatus dkim = extractProtocolStatus("DKIM", trustedAuthHeaders, "Authentication-Results");
        AuthProtocolStatus dmarc = extractProtocolStatus("DMARC", trustedAuthHeaders, "Authentication-Results");

        if (trustedAuthHeaders.isEmpty() && !arcAuthHeaders.isEmpty()) {
            List<String> topArc = List.of(arcAuthHeaders.get(0));
            if ("NONE".equals(spf.status()) && spf.sourceHeader() == null)
                spf = extractProtocolStatus("SPF", topArc, "ARC-Authentication-Results");
            if ("NONE".equals(dkim.status()) && dkim.sourceHeader() == null)
                dkim = extractProtocolStatus("DKIM", topArc, "ARC-Authentication-Results");
            if ("NONE".equals(dmarc.status()) && dmarc.sourceHeader() == null)
                dmarc = extractProtocolStatus("DMARC", topArc, "ARC-Authentication-Results");
        }

        if ("NONE".equals(spf.status()) && spf.sourceHeader() == null && !receivedSpfHeaders.isEmpty()) {
            String topRspf = receivedSpfHeaders.get(0);
            String uncommented = stripRfc5322Comments(topRspf);
            Matcher m = RECEIVED_SPF_PATTERN.matcher(uncommented);
            if (m.matches()) {
                String status = m.group(1).toUpperCase(Locale.ROOT);
                AuthState state = AuthState.fromMtaReportedToken(status, true);
                spf = new AuthProtocolStatus("SPF", status, state.name(), state == AuthState.PASS,
                        topRspf.trim(), "Received-SPF", state, "MTA_REPORTED_HEADER");
            } else if (!uncommented.isBlank()) {
                spf = new AuthProtocolStatus("SPF", "INVALID", AuthState.INVALID.name(), false,
                        topRspf.trim(), "Received-SPF", AuthState.INVALID, "MTA_REPORTED_HEADER");
            }
        }
        return new AuthResults(spf, dkim, dmarc, combined, null, null);
    }

    /**
     * Extracts the connecting sender IP for independent SPF evaluation from Received-SPF {@code client-ip=}
     * or the earliest external {@code Received} hop.
     */
    public String extractCandidateSpfClientIp(List<HeaderEntry> headers) {
        for (String rspf : EmailHeaderUtils.findAllHeaders(headers, "Received-SPF")) {
            Matcher m = CLIENT_IP_IN_SPF.matcher(stripRfc5322Comments(rspf));
            if (m.find()) {
                String candidate = cleanToken(m.group(1));
                if (IpAddressUtils.isIpLiteral(candidate)) {
                    String unbracketed = candidate.startsWith("[") && candidate.endsWith("]")
                            ? candidate.substring(1, candidate.length() - 1) : candidate;
                    return unbracketed;
                }
            }
        }
        List<HeaderEntry> received = new ArrayList<>(EmailHeaderUtils.findAllHeaderEntries(headers, "Received"));
        Collections.reverse(received);
        for (HeaderEntry hop : received) {
            for (IpEntry ip : IpAddressUtils.extractIps(hop.value())) {
                if (!ip.internal()) {
                    return ip.ip();
                }
            }
        }
        return null;
    }

    /**
     * Extracts the RFC 7208 SPF identity domain (RFC 5321 MAIL FROM / Return-Path, or smtp.mailfrom /
     * envelope-from / smtp.helo when Return-Path is absent or null sender {@code <>}).
     */
    public String extractSpfIdentityDomain(List<HeaderEntry> headers, AddressInfo returnPath, AddressInfo from) {
        if (returnPath != null && returnPath.domain() != null && !returnPath.domain().isBlank()) {
            return normalizeDomain(returnPath.domain());
        }
        for (String rspf : EmailHeaderUtils.findAllHeaders(headers, "Received-SPF")) {
            Matcher m = ENVELOPE_FROM_IN_SPF.matcher(stripRfc5322Comments(rspf));
            if (m.find()) {
                String dom = DomainUtils.extractDomainFromEmail(cleanToken(m.group(1)));
                if (dom != null) return normalizeDomain(dom);
            }
        }
        for (String ar : scopeToTopAuthServId(EmailHeaderUtils.findAllHeaders(headers, "Authentication-Results"))) {
            String cleanAr = stripRfc5322Comments(ar);
            Matcher mf = SMTP_MAILFROM_IN_AR.matcher(cleanAr);
            if (mf.find()) {
                String rawMf = cleanToken(mf.group(1));
                String dom = rawMf.contains("@") ? DomainUtils.extractDomainFromEmail(rawMf) : rawMf;
                if (dom != null && dom.contains(".")) return normalizeDomain(dom);
            }
            Matcher helo = SMTP_HELO_IN_AR.matcher(cleanAr);
            if (helo.find()) {
                String hDom = cleanToken(helo.group(1));
                if (hDom != null && hDom.contains(".")) return normalizeDomain(hDom);
            }
        }
        if (from != null && from.domain() != null && !from.domain().isBlank()) {
            return normalizeDomain(from.domain());
        }
        return null;
    }

    /**
     * Collects all signature headers ({@code DKIM-Signature}, {@code ARC-Message-Signature}, {@code ARC-Seal})
     * whose {@code s=._domainkey.d=} public keys should be queried in DNS.
     */
    public List<String> collectAllSignatureHeadersForKeyLookup(List<HeaderEntry> headers) {
        List<String> all = new ArrayList<>();
        all.addAll(EmailHeaderUtils.findAllHeaders(headers, "DKIM-Signature"));
        all.addAll(EmailHeaderUtils.findAllHeaders(headers, "ARC-Message-Signature"));
        all.addAll(EmailHeaderUtils.findAllHeaders(headers, "ARC-Seal"));
        return all;
    }

    // =========================================================================
    // 2. RFC 6376 / RFC 8301 / RFC 8463 INDEPENDENT DKIM VERIFICATION
    // =========================================================================

    public List<DkimVerificationResult> verifyDkimSignatures(
            List<HeaderEntry> headers,
            List<String> rawHeaderLines,
            String rawBody,
            List<DnsDkimKeyRecord> fetchedKeys,
            boolean airGapped
    ) {
        List<HeaderEntry> dkimHeaders = EmailHeaderUtils.findAllHeaderEntries(headers, "DKIM-Signature");
        if (dkimHeaders.isEmpty()) {
            return List.of();
        }

        List<DkimVerificationResult> results = new ArrayList<>(dkimHeaders.size());
        for (HeaderEntry dkimEntry : dkimHeaders) {
            results.add(verifySingleDkimSignature(headers, rawHeaderLines, rawBody, dkimEntry, fetchedKeys, airGapped));
        }
        return results;
    }

    private DkimVerificationResult verifySingleDkimSignature(
            List<HeaderEntry> headers,
            List<String> rawHeaderLines,
            String rawBody,
            HeaderEntry dkimEntry,
            List<DnsDkimKeyRecord> fetchedKeys,
            boolean airGapped
    ) {
        ParsedTags parsed = parseTagListStrict(dkimEntry.value());
        Map<String, String> tags = parsed.tags();

        String selector = stripAllWhitespace(tags.getOrDefault("s", ""));
        String domain = normalizeDomain(stripAllWhitespace(tags.getOrDefault("d", "")));
        if (domain == null) domain = "";
        String alg = stripAllWhitespace(tags.getOrDefault("a", "")).toLowerCase(Locale.ROOT);
        String rawCanon = stripAllWhitespace(tags.getOrDefault("c", "simple/simple")).toLowerCase(Locale.ROOT);
        String hTag = tags.getOrDefault("h", "");
        List<String> signedHeaders = hTag.isBlank()
                ? List.of()
                : Arrays.stream(hTag.split(":")).map(AuthenticationAnalyzer::trimWsp).filter(s -> !s.isEmpty()).toList();

        if (!parsed.duplicateTags().isEmpty()) {
            return new DkimVerificationResult(
                    selector, domain, alg, rawCanon, signedHeaders, false, false, false,
                    "MALFORMED_SIGNATURE",
                    "Duplicate tag(s) in DKIM-Signature (" + String.join(", ", parsed.duplicateTags()) + "); invalid per RFC 6376 §3.2.",
                    "A DKIM tag-list must not contain duplicate tag names.",
                    null, null, 0, null
            );
        }

        // Validate required tags per RFC 6376 §3.5 & §6.1.1
        String vTag = stripAllWhitespace(tags.get("v"));
        String bhExpected = stripAllWhitespace(tags.get("bh"));
        String sigBase64 = stripAllWhitespace(tags.get("b"));

        List<String> missing = new ArrayList<>();
        if (vTag == null || vTag.isEmpty()) missing.add("v");
        if (alg.isEmpty()) missing.add("a");
        if (domain.isEmpty()) missing.add("d");
        if (selector.isEmpty()) missing.add("s");
        if (signedHeaders.isEmpty()) missing.add("h");
        if (bhExpected == null || bhExpected.isEmpty()) missing.add("bh");
        if (sigBase64 == null || sigBase64.isEmpty()) missing.add("b");

        if (!missing.isEmpty()) {
            return new DkimVerificationResult(
                    selector, domain, alg, rawCanon, signedHeaders, false, false, false,
                    "MALFORMED_SIGNATURE",
                    "Missing required DKIM-Signature tag(s): " + String.join(", ", missing) + " (RFC 6376 §3.5).",
                    "All of v, a, b, bh, d, h, and s are mandatory.",
                    null, null, 0, null
            );
        }

        if (!"1".equals(vTag)) {
            return new DkimVerificationResult(
                    selector, domain, alg, rawCanon, signedHeaders, false, false, false,
                    "MALFORMED_SIGNATURE",
                    "Unsupported or invalid DKIM version tag v=" + vTag + " (must be v=1 per RFC 6376 §3.5).",
                    null, null, null, 0, null
            );
        }

        boolean signsFrom = signedHeaders.stream().anyMatch(h -> "from".equalsIgnoreCase(h));
        if (!signsFrom) {
            return new DkimVerificationResult(
                    selector, domain, alg, rawCanon, signedHeaders, false, false, false,
                    "MALFORMED_SIGNATURE",
                    "DKIM-Signature h= tag omits required From header field (rejected per RFC 6376 §5.4 / §6.1.1).",
                    "A signature that does not bind the From header cannot authenticate sender identity.",
                    null, null, 0, null
            );
        }

        // Validate canonicalization c=header/body (RFC 6376 §3.5: single token c=relaxed means relaxed/simple)
        String[] canonParts = rawCanon.isEmpty() ? new String[]{"simple", "simple"} : rawCanon.split("/", -1);
        if (canonParts.length > 2) {
            return new DkimVerificationResult(
                    selector, domain, alg, rawCanon, signedHeaders, false, false, false,
                    "MALFORMED_SIGNATURE",
                    "Malformed canonicalization tag c=" + rawCanon + ".",
                    null, null, null, 0, null
            );
        }
        String headerCanon = canonParts[0].isEmpty() ? "simple" : canonParts[0];
        String bodyCanon = canonParts.length == 2 && !canonParts[1].isEmpty() ? canonParts[1] : "simple";
        String normalizedCanon = headerCanon + "/" + bodyCanon;
        if ((!headerCanon.equals("simple") && !headerCanon.equals("relaxed"))
                || (!bodyCanon.equals("simple") && !bodyCanon.equals("relaxed"))) {
            return new DkimVerificationResult(
                    selector, domain, alg, rawCanon, signedHeaders, false, false, false,
                    "MALFORMED_SIGNATURE",
                    "Unknown canonicalization algorithm c=" + rawCanon + " (only simple and relaxed are defined in RFC 6376).",
                    null, null, null, 0, null
            );
        }

        // Validate algorithm a= before hashing
        boolean isRsaSha256 = "rsa-sha256".equals(alg);
        boolean isRsaSha1 = "rsa-sha1".equals(alg);
        boolean isEd25519Sha256 = "ed25519-sha256".equals(alg);
        if (!isRsaSha256 && !isRsaSha1 && !isEd25519Sha256) {
            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders, false, false, false,
                    "UNSUPPORTED_ALGORITHM",
                    "Algorithm '" + alg + "' is not supported (supported: rsa-sha256, ed25519-sha256, legacy rsa-sha1).",
                    "RFC 8301 / RFC 8463 standardize rsa-sha256 and ed25519-sha256.",
                    null, null, 0, null
            );
        }

        // Validate Base64 syntax of bh= and b=
        byte[] expectedBhBytes = decodeBase64Strict(bhExpected);
        byte[] sigBytes = decodeBase64Strict(sigBase64);
        if (expectedBhBytes == null || expectedBhBytes.length == 0 || sigBytes == null || sigBytes.length == 0) {
            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders, false, false, false,
                    "MALFORMED_SIGNATURE",
                    "Malformed Base64 encoding in DKIM bh= or b= tag.",
                    null, null, null, 0, null
            );
        }

        // Body canonicalization + optional l= body-length octet semantics (RFC 6376 §3.4.3, §3.4.4, §3.5, §3.7)
        String canonicalBody = canonicalizeBody(rawBody != null ? rawBody : "", bodyCanon);
        byte[] canonicalBodyBytes = canonicalBody.getBytes(StandardCharsets.UTF_8);
        int canonicalByteLen = canonicalBodyBytes.length;

        Integer declaredBodyLen = null;
        int unsignedTrailingBytes = 0;
        byte[] bytesToHash = canonicalBodyBytes;

        if (tags.containsKey("l")) {
            String rawL = stripAllWhitespace(tags.get("l"));
            if (rawL == null || rawL.isEmpty() || !rawL.matches("^\\d{1,10}$")) {
                return new DkimVerificationResult(
                        selector, domain, alg, normalizedCanon, signedHeaders, false, false, false,
                        "MALFORMED_SIGNATURE",
                        "Invalid body-length tag l=" + tags.get("l") + " (must be non-negative decimal integer).",
                        null, null, canonicalByteLen, 0, null
                );
            }
            long parsedL;
            try {
                parsedL = Long.parseLong(rawL);
            } catch (NumberFormatException nfe) {
                parsedL = Long.MAX_VALUE;
            }
            if (parsedL < 0 || parsedL > canonicalByteLen) {
                return new DkimVerificationResult(
                        selector, domain, alg, normalizedCanon, signedHeaders, false, false, false,
                        "MALFORMED_SIGNATURE",
                        "Declared DKIM body length l=" + parsedL + " exceeds actual canonicalized body length ("
                                + canonicalByteLen + " octets; invalid per RFC 6376 §3.5 / §6.1.1).",
                        "A signature claiming more body octets than present in the message is invalid.",
                        parsedL <= Integer.MAX_VALUE ? (int) parsedL : null,
                        canonicalByteLen, 0, null
                );
            }
            declaredBodyLen = (int) parsedL;
            unsignedTrailingBytes = canonicalByteLen - declaredBodyLen;
            bytesToHash = Arrays.copyOf(canonicalBodyBytes, declaredBodyLen);
        }

        String hashAlg = isRsaSha1 ? "SHA-1" : "SHA-256";
        String computedBh = computeBase64Hash(bytesToHash, hashAlg);
        boolean bodyHashVerified = computedBh.equals(bhExpected);

        String lengthAdvisory = "";
        if (declaredBodyLen != null) {
            lengthAdvisory = unsignedTrailingBytes > 0
                    ? (" WARNING: l=" + declaredBodyLen + " signed only the first " + declaredBodyLen + " of "
                            + canonicalByteLen + " body octets, leaving " + unsignedTrailingBytes + " trailing octets UNSIGNED (RFC 6376 §8.2).")
                    : (" (l=" + declaredBodyLen + " covers full canonicalized body of " + canonicalByteLen + " octets.)");
        }
        String sha1Advisory = isRsaSha1
                ? " Weak legacy rsa-sha1 algorithm detected (deprecated by RFC 8301 §3.1)."
                : "";

        String bodyHashNote = (bodyHashVerified
                ? "Computed " + hashAlg + " body hash matches bh= tag."
                : "Computed " + hashAlg + " body hash does NOT match bh= tag (body modified after signing or spoofed).")
                + lengthAdvisory;

        // Locate DNS public key record for (selector, domain)
        final String selRef = selector;
        final String domRef = domain;
        DnsDkimKeyRecord keyRec = fetchedKeys == null ? null : fetchedKeys.stream()
                .filter(k -> selRef.equalsIgnoreCase(k.selector()) && domRef.equalsIgnoreCase(k.domain()))
                .findFirst().orElse(null);

        if (airGapped) {
            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders,
                    false, bodyHashVerified, false,
                    bodyHashVerified ? "VERIFICATION_INCOMPLETE" : "BODY_HASH_MISMATCH",
                    bodyHashNote + " Cryptographic signature check skipped in air-gapped mode." + sha1Advisory,
                    "Air-gapped mode prevents live DNS TXT public key retrieval; only local bh= body hash was evaluated.",
                    declaredBodyLen, canonicalByteLen, unsignedTrailingBytes, null
            );
        }

        if (keyRec == null || keyRec.lookupFailed()) {
            String dnsErr = (keyRec != null && keyRec.error() != null) ? keyRec.error() : "DNS lookup not completed";
            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders,
                    false, bodyHashVerified, false,
                    bodyHashVerified ? "VERIFICATION_INCOMPLETE" : "BODY_HASH_MISMATCH",
                    bodyHashNote + " Cryptographic check could not be completed (" + dnsErr + ")." + sha1Advisory,
                    "Transient DNS failure or offline resolver prevented public key retrieval; do not treat as proof of missing key.",
                    declaredBodyLen, canonicalByteLen, unsignedTrailingBytes, null
            );
        }

        if (!keyRec.found()) {
            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders,
                    false, bodyHashVerified, false,
                    "KEY_NOT_FOUND",
                    bodyHashNote + " No DKIM TXT record exists at " + selector + "._domainkey." + domain + ".",
                    "Domain does not currently publish a DKIM key for selector '" + selector + "' (spoofed selector or rotated/removed key).",
                    declaredBodyLen, canonicalByteLen, unsignedTrailingBytes, null
            );
        }

        // Validate DNS key record syntax & key material (RFC 6376 §3.6.1 / RFC 8463)
        KeyParseResult keyParse = parseDnsPublicKey(keyRec.record(), isEd25519Sha256 ? "ed25519" : "rsa");
        if (keyParse.status != null) {
            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders,
                    true, bodyHashVerified, false,
                    keyParse.status,
                    bodyHashNote + " " + keyParse.errorDetail,
                    keyParse.limitation,
                    declaredBodyLen, canonicalByteLen, unsignedTrailingBytes, keyParse.keyBits
            );
        }

        // Perform cryptographic verification over RFC 6376 §3.7 canonicalized signing input
        try {
            String signingInput = buildDkimSigningInput(headers, rawHeaderLines, dkimEntry, signedHeaders, headerCanon);
            String jcaSigAlg = isEd25519Sha256 ? "Ed25519" : (isRsaSha1 ? "SHA1withRSA" : "SHA256withRSA");
            Signature verifier = Signature.getInstance(jcaSigAlg);
            verifier.initVerify(keyParse.publicKey);
            verifier.update(signingInput.getBytes(StandardCharsets.UTF_8));
            boolean sigValid = verifier.verify(sigBytes);

            String keySizeNote = (keyParse.keyBits != null && !isEd25519Sha256 && keyParse.keyBits < 1024)
                    ? " Weak RSA key size (" + keyParse.keyBits + " bits < 1024-bit RFC 8301 minimum)."
                    : "";

            String status;
            if (!sigValid) {
                status = "SIGNATURE_FAILED";
            } else if (!bodyHashVerified) {
                status = "BODY_HASH_MISMATCH";
            } else {
                status = "VERIFIED";
            }

            String detail = bodyHashNote + (sigValid
                    ? " Cryptographic " + alg + " signature verified against DNS public key."
                    : " Cryptographic " + alg + " signature FAILED verification against DNS public key.")
                    + sha1Advisory + keySizeNote;

            String limitation = unsignedTrailingBytes > 0
                    ? "Body length tag l=" + declaredBodyLen + " leaves " + unsignedTrailingBytes + " trailing bytes unauthenticated."
                    : "Verified against the currently published DNS public key for " + selector + "._domainkey." + domain + ".";

            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders,
                    true, bodyHashVerified, sigValid, status, detail, limitation,
                    declaredBodyLen, canonicalByteLen, unsignedTrailingBytes, keyParse.keyBits
            );
        } catch (Exception e) {
            return new DkimVerificationResult(
                    selector, domain, alg, normalizedCanon, signedHeaders,
                    true, bodyHashVerified, false,
                    "SIGNATURE_FAILED",
                    bodyHashNote + " Cryptographic signature verification rejected input (" + e.getClass().getSimpleName() + ").",
                    "Signature byte length or structure incompatible with the published DNS public key.",
                    declaredBodyLen, canonicalByteLen, unsignedTrailingBytes, keyParse.keyBits
            );
        }
    }

    private record KeyParseResult(PublicKey publicKey, Integer keyBits, String status, String errorDetail, String limitation) {}

    private KeyParseResult parseDnsPublicKey(String rawKeyRecord, String expectedKeyType) {
        if (rawKeyRecord == null || rawKeyRecord.isBlank()) {
            return new KeyParseResult(null, null, "KEY_NOT_FOUND", "Empty DNS TXT record.", null);
        }
        ParsedTags parsed = parseTagListStrict(rawKeyRecord);
        if (!parsed.duplicateTags().isEmpty()) {
            return new KeyParseResult(null, null, "INVALID_PUBLIC_KEY",
                    "Malformed DKIM DNS key record: duplicate tag(s) " + String.join(", ", parsed.duplicateTags()) + ".",
                    "RFC 6376 §3.2 forbids duplicate tags in DKIM key records.");
        }
        Map<String, String> keyTags = parsed.tags();

        if (keyTags.containsKey("v")) {
            String v = stripAllWhitespace(keyTags.get("v"));
            if (!"DKIM1".equals(v)) {
                return new KeyParseResult(null, null, "INVALID_PUBLIC_KEY",
                        "Invalid DKIM key version tag v=" + v + " (must be v=DKIM1 per RFC 6376 §3.6.1).",
                        null);
            }
        }

        String kTag = stripAllWhitespace(keyTags.getOrDefault("k", "rsa")).toLowerCase(Locale.ROOT);
        if (kTag.isEmpty()) kTag = "rsa";
        if (!expectedKeyType.equals(kTag)) {
            return new KeyParseResult(null, null, "INVALID_PUBLIC_KEY",
                    "DNS key type k=" + kTag + " does not match signature algorithm key type (" + expectedKeyType + ").",
                    null);
        }

        if (!keyTags.containsKey("p")) {
            return new KeyParseResult(null, null, "INVALID_PUBLIC_KEY",
                    "DKIM DNS record is missing required p= public key tag.",
                    null);
        }

        String pubKeyB64 = stripAllWhitespace(keyTags.get("p"));
        if (pubKeyB64 == null || pubKeyB64.isEmpty()) {
            return new KeyParseResult(null, null, "KEY_REVOKED",
                    "DKIM public key has been explicitly revoked in DNS (empty p= tag per RFC 6376 §3.6.1).",
                    "Revoked keys must never be accepted for verification.");
        }

        byte[] keyBytes = decodeBase64Strict(pubKeyB64);
        if (keyBytes == null || keyBytes.length == 0) {
            return new KeyParseResult(null, null, "INVALID_PUBLIC_KEY",
                    "DKIM DNS p= tag contains invalid Base64 data.",
                    null);
        }

        try {
            if ("ed25519".equals(expectedKeyType)) {
                // RFC 8463 §4: p= contains raw 32-octet Ed25519 public key (also accept full 44-byte X.509 SPKI DER)
                byte[] spki;
                if (keyBytes.length == 32) {
                    spki = new byte[ED25519_SPKI_PREFIX.length + 32];
                    System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
                    System.arraycopy(keyBytes, 0, spki, ED25519_SPKI_PREFIX.length, 32);
                } else if (keyBytes.length == 44) {
                    spki = keyBytes;
                } else {
                    return new KeyParseResult(null, null, "INVALID_PUBLIC_KEY",
                            "Invalid Ed25519 public key length (" + keyBytes.length + " bytes; RFC 8463 requires 32 raw octets).",
                            null);
                }
                PublicKey pk = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
                return new KeyParseResult(pk, 256, null, null, null);
            } else {
                PublicKey pk = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(keyBytes));
                int bits = (pk instanceof RSAPublicKey rsaPk) ? rsaPk.getModulus().bitLength() : 0;
                if (bits > 0 && bits < 512) {
                    return new KeyParseResult(null, bits, "INVALID_PUBLIC_KEY",
                            "RSA public key size (" + bits + " bits) is below minimum cryptographic threshold.",
                            null);
                }
                return new KeyParseResult(pk, bits > 0 ? bits : null, null, null, null);
            }
        } catch (Exception e) {
            return new KeyParseResult(null, null, "INVALID_PUBLIC_KEY",
                    "DNS p= public key could not be parsed as valid " + expectedKeyType.toUpperCase(Locale.ROOT)
                            + " key (" + e.getClass().getSimpleName() + ").",
                    null);
        }
    }

    // =========================================================================
    // 3. RFC 7489 DMARC IDENTIFIER ALIGNMENT & MESSAGE EVALUATION
    // =========================================================================

    public DmarcEvaluationResult evaluateDmarc(
            List<HeaderEntry> headers,
            AddressInfo from,
            AddressInfo returnPath,
            AuthResults mtaAuth,
            List<DkimVerificationResult> dkimVerifications,
            LiveDnsReport liveDns,
            boolean airGapped
    ) {
        // RFC 7489 §6.6.1: verify exactly one RFC 5322 From header with a single valid domain
        List<HeaderEntry> fromHeaders = EmailHeaderUtils.findAllHeaderEntries(headers, "From");
        if (fromHeaders.size() > 1) {
            return new DmarcEvaluationResult(
                    from != null ? from.domain() : null,
                    from != null ? from.registrableDomain() : null,
                    "INVALID_HEADER", null, null, "r", "r",
                    null, "NONE", "NONE", false, false, false,
                    List.of(), "NONE", false, false, false,
                    "PERMERROR",
                    "Multiple (" + fromHeaders.size() + ") RFC 5322 From headers present; rejected per RFC 7489 §6.6.1."
            );
        }

        String fromDomain = (from != null && from.present()) ? normalizeDomain(from.domain()) : null;
        if (fromDomain == null || fromDomain.isBlank()) {
            return new DmarcEvaluationResult(
                    null, null, "INVALID_HEADER", null, null, "r", "r",
                    null, "NONE", "NONE", false, false, false,
                    List.of(), "NONE", false, false, false,
                    "PERMERROR",
                    "Missing or unparseable RFC 5322 From domain; DMARC cannot evaluate."
            );
        }
        // Reject multiple distinct mailbox domains inside a single From header (e.g. From: a@x.com, b@y.com)
        if (fromHeaders.size() == 1 && hasMultipleMailboxDomains(fromHeaders.get(0).value())) {
            return new DmarcEvaluationResult(
                    fromDomain, DomainUtils.extractRegistrableDomain(fromDomain),
                    "INVALID_HEADER", null, null, "r", "r",
                    null, "NONE", "NONE", false, false, false,
                    List.of(), "NONE", false, false, false,
                    "PERMERROR",
                    "Multiple author domains inside RFC 5322 From header; rejected per RFC 7489 §6.6.1."
            );
        }

        String fromOrgDomain = DomainUtils.extractRegistrableDomain(fromDomain);

        DnsDmarcRecord dmarcDns = liveDns != null ? liveDns.dmarc() : null;
        DnsSpfRecord spfDns = liveDns != null ? liveDns.spf() : null;

        String aspf = (dmarcDns != null && dmarcDns.found() && dmarcDns.aspf() != null) ? dmarcDns.aspf() : "r";
        String adkim = (dmarcDns != null && dmarcDns.found() && dmarcDns.adkim() != null) ? dmarcDns.adkim() : "r";

        String policyDiscoveryStatus;
        String publishedPolicy = null;
        String effectivePolicy = null;

        if (airGapped || (liveDns != null && liveDns.airGapped())) {
            policyDiscoveryStatus = "AIR_GAPPED";
        } else if (dmarcDns == null) {
            policyDiscoveryStatus = "LOOKUP_FAILED";
        } else if (dmarcDns.found()) {
            policyDiscoveryStatus = "PUBLISHED";
            publishedPolicy = dmarcDns.policy();
            boolean isSubdomain = fromOrgDomain != null && !fromOrgDomain.equalsIgnoreCase(fromDomain);
            effectivePolicy = (isSubdomain && dmarcDns.subdomainPolicy() != null && !dmarcDns.subdomainPolicy().isBlank())
                    ? dmarcDns.subdomainPolicy()
                    : dmarcDns.policy();
        } else if ("INVALID_POLICY".equals(dmarcDns.status())) {
            policyDiscoveryStatus = "INVALID_POLICY";
        } else if ("LOOKUP_FAILED".equals(dmarcDns.status()) || "DISABLED".equals(dmarcDns.status())) {
            policyDiscoveryStatus = dmarcDns.status();
        } else {
            policyDiscoveryStatus = "NOT_PUBLISHED";
        }

        // --- A. Separate SPF Authentication vs. SPF Alignment (STRICTLY INDEPENDENT — NEVER MTA HEADERS) ---
        String spfDomain = extractSpfIdentityDomain(headers, returnPath, null);
        String spfAuthStatus;
        String spfAuthSource;
        AuthState independentSpfState = AuthState.fromIndependentSpf(spfDns);
        boolean spfEvaluatedIndependently = spfDns != null
                && spfDns.evaluationResult() != null
                && Set.of("PASS", "FAIL", "SOFTFAIL", "NEUTRAL", "PERMERROR", "TEMPERROR", "NONE")
                        .contains(spfDns.evaluationResult().toUpperCase(Locale.ROOT));

        if (spfEvaluatedIndependently) {
            spfAuthStatus = spfDns.evaluationResult().toUpperCase(Locale.ROOT);
            spfAuthSource = "INDEPENDENT_RFC7208";
            if (spfDns.evaluatedDomain() != null) {
                spfDomain = spfDns.evaluatedDomain();
            }
        } else {
            spfAuthStatus = independentSpfState.name();
            spfAuthSource = (spfDns != null && spfDns.evaluationResult() != null)
                    ? "INDEPENDENT_INCOMPLETE (" + spfDns.evaluationResult() + ")"
                    : "UNAVAILABLE";
        }

        // Historical MTA Authentication-Results headers must NEVER satisfy independent SPF authentication
        boolean spfAuthenticated = "INDEPENDENT_RFC7208".equals(spfAuthSource) && "PASS".equalsIgnoreCase(spfAuthStatus);
        boolean spfAligned = spfDomain != null && isDomainAligned(spfDomain, fromDomain, aspf);
        boolean spfDmarcPass = spfAuthenticated && spfAligned;

        // --- B. Separate DKIM Authentication vs. DKIM Alignment (STRICTLY CRYPTOGRAPHIC — NEVER MTA HEADERS) ---
        List<String> passingDkimDomains = new ArrayList<>();
        String dkimAuthSource = "NONE";
        boolean anyIncompleteDkim = false;

        if (dkimVerifications != null && !dkimVerifications.isEmpty()) {
            for (DkimVerificationResult dv : dkimVerifications) {
                if ("VERIFIED".equals(dv.status()) && dv.domain() != null && !dv.domain().isBlank()) {
                    passingDkimDomains.add(normalizeDomain(dv.domain()));
                    dkimAuthSource = "INDEPENDENT_RFC6376";
                } else if ("VERIFICATION_INCOMPLETE".equals(dv.status())) {
                    anyIncompleteDkim = true;
                }
            }
            if (passingDkimDomains.isEmpty()) {
                dkimAuthSource = anyIncompleteDkim ? "INDEPENDENT_INCOMPLETE" : "INDEPENDENT_RFC6376_FAILED";
            }
        }

        boolean dkimAuthenticated = !passingDkimDomains.isEmpty();
        boolean dkimAligned = passingDkimDomains.stream().anyMatch(d -> isDomainAligned(d, fromDomain, adkim));
        boolean dkimDmarcPass = dkimAuthenticated && dkimAligned;

        // --- C. Overall DMARC Outcome (strictly separated from policy discovery and historical MTA headers!) ---
        boolean anyAlignedPass = spfDmarcPass || dkimDmarcPass;
        String evaluationResult;
        StringBuilder expl = new StringBuilder();

        if ("INVALID_POLICY".equals(policyDiscoveryStatus)) {
            evaluationResult = "PERMERROR";
            expl.append("Published DMARC policy record is syntactically invalid (")
                    .append(dmarcDns != null ? dmarcDns.error() : "RFC 7489 violation").append("). ");
        } else if ("NOT_PUBLISHED".equals(policyDiscoveryStatus)) {
            evaluationResult = "NO_POLICY";
            expl.append("No DMARC TXT record is published for ").append(fromDomain)
                    .append("; DMARC enforcement cannot pass without a published policy. ");
        } else if (!"PUBLISHED".equals(policyDiscoveryStatus)) {
            // AIR_GAPPED, DISABLED, or LOOKUP_FAILED: live policy & strict/relaxed flags could not be fetched from DNS
            evaluationResult = "INDETERMINATE";
            expl.append("Live DMARC DNS policy discovery unavailable (").append(policyDiscoveryStatus)
                    .append("); alignment evaluated using default relaxed (r) rules. ");
        } else if (anyAlignedPass) {
            evaluationResult = "PASS";
            expl.append("DMARC PASS under published policy p=").append(effectivePolicy).append(": ");
        } else {
            boolean spfCouldPotentiallyAlignAndPass = (spfDomain == null || isDomainAligned(spfDomain, fromDomain, aspf))
                    && (independentSpfState == AuthState.NOT_EVALUATED
                            || independentSpfState == AuthState.UNAVAILABLE
                            || independentSpfState == AuthState.TEMPERROR);
            boolean dkimCouldPotentiallyAlignAndPass = anyIncompleteDkim && dkimVerifications.stream()
                    .filter(d -> "VERIFICATION_INCOMPLETE".equals(d.status()))
                    .anyMatch(d -> d.domain() != null && isDomainAligned(d.domain(), fromDomain, adkim));
            boolean authUnknown = spfCouldPotentiallyAlignAndPass || dkimCouldPotentiallyAlignAndPass;

            evaluationResult = authUnknown ? "INDETERMINATE" : "FAIL";
            expl.append("DMARC ").append(evaluationResult)
                    .append(" against published policy p=").append(effectivePolicy)
                    .append(authUnknown
                            ? " (independent verification incomplete; historical MTA headers are never treated as proof): "
                            : " (a published DMARC policy does NOT mean the message passed DMARC): ");
        }

        String mtaContext = "";
        if (mtaAuth != null && (mtaAuth.spf().sourceHeader() != null || mtaAuth.dkim().sourceHeader() != null || mtaAuth.dmarc().sourceHeader() != null)) {
            mtaContext = String.format(" Historical MTA header reported [spf=%s, dkim=%s, dmarc=%s] (kept separate from independent verification).",
                    mtaAuth.spf().status(), mtaAuth.dkim().status(), mtaAuth.dmarc().status());
        }

        expl.append(String.format(
                "SPF[status=%s via %s, domain=%s, aligned(%s)=%s -> dmarc=%s]; "
                        + "DKIM[authenticated=%s via %s, domains=%s, aligned(%s)=%s -> dmarc=%s].%s",
                spfAuthStatus, spfAuthSource, spfDomain != null ? spfDomain : "<none>", aspf, spfAligned, spfDmarcPass ? "PASS" : "FAIL",
                dkimAuthenticated, dkimAuthSource, passingDkimDomains.isEmpty() ? "[]" : passingDkimDomains.toString(),
                adkim, dkimAligned, dkimDmarcPass ? "PASS" : "FAIL", mtaContext
        ));

        return new DmarcEvaluationResult(
                fromDomain,
                fromOrgDomain,
                policyDiscoveryStatus,
                publishedPolicy,
                effectivePolicy,
                aspf,
                adkim,
                spfDomain,
                spfAuthStatus,
                spfAuthSource,
                spfAuthenticated,
                spfAligned,
                spfDmarcPass,
                List.copyOf(passingDkimDomains),
                dkimAuthSource,
                dkimAuthenticated,
                dkimAligned,
                dkimDmarcPass,
                evaluationResult,
                expl.toString()
        );
    }

    /**
     * RFC 7489 Section 3.1 Identifier Alignment:
     * - Strict ({@code "s"}): exact ASCII FQDN match.
     * - Relaxed ({@code "r"}, default): organizational / registrable domain match.
     */
    public static boolean isDomainAligned(String authenticatedDomain, String fromDomain, String mode) {
        String normAuth = normalizeDomain(authenticatedDomain);
        String normFrom = normalizeDomain(fromDomain);
        if (normAuth == null || normFrom == null) {
            return false;
        }
        if ("s".equalsIgnoreCase(mode)) {
            return normAuth.equals(normFrom);
        }
        String orgAuth = DomainUtils.extractRegistrableDomain(normAuth);
        String orgFrom = DomainUtils.extractRegistrableDomain(normFrom);
        return orgAuth != null && orgAuth.equalsIgnoreCase(orgFrom);
    }

    // =========================================================================
    // 4. RFC 8617 ARC CHAIN STRUCTURAL & CRYPTOGRAPHIC VERIFICATION
    // =========================================================================

    public ArcValidationResult inspectArcChain(List<HeaderEntry> headers) {
        return verifyArcChain(headers, null, null, null, true);
    }

    public ArcValidationResult verifyArcChain(
            List<HeaderEntry> headers,
            List<String> rawHeaderLines,
            String rawBody,
            List<DnsDkimKeyRecord> fetchedKeys,
            boolean airGapped
    ) {
        List<HeaderEntry> sealEntries = EmailHeaderUtils.findAllHeaderEntries(headers, "ARC-Seal");
        List<HeaderEntry> amsEntries = EmailHeaderUtils.findAllHeaderEntries(headers, "ARC-Message-Signature");
        List<HeaderEntry> aarEntries = EmailHeaderUtils.findAllHeaderEntries(headers, "ARC-Authentication-Results");

        if (sealEntries.isEmpty() && amsEntries.isEmpty() && aarEntries.isEmpty()) {
            return new ArcValidationResult(false, 0, "NOT_PRESENT", List.of(),
                    "No ARC headers present.", "NOT_APPLICABLE", false);
        }

        int maxCount = Math.max(sealEntries.size(), Math.max(amsEntries.size(), aarEntries.size()));
        List<String> sealSummaries = new ArrayList<>();

        Map<Integer, HeaderEntry> sealsByInst = new TreeMap<>();
        Map<Integer, HeaderEntry> amsByInst = new TreeMap<>();
        Map<Integer, HeaderEntry> aarByInst = new TreeMap<>();
        List<String> structuralErrors = new ArrayList<>();

        for (HeaderEntry se : sealEntries) {
            ParsedTags pt = parseTagListStrict(se.value());
            if (!pt.duplicateTags().isEmpty()) {
                structuralErrors.add("Duplicate tag in ARC-Seal");
            }
            Map<String, String> tags = pt.tags();
            Integer inst = parseArcInstance(tags.get("i"));
            String cv = stripAllWhitespace(tags.getOrDefault("cv", "missing")).toLowerCase(Locale.ROOT);
            String d = stripAllWhitespace(tags.getOrDefault("d", "unknown"));
            sealSummaries.add("i=" + (inst != null ? inst : "?") + " d=" + d + " cv=" + cv);

            // RFC 8617 §4.1.3: ARC-Seal MUST NOT contain an h= tag
            if (tags.containsKey("h")) {
                structuralErrors.add("ARC-Seal i=" + (inst != null ? inst : "?") + " contains forbidden h= tag (RFC 8617 §4.1.3)");
            }
            if (inst == null) {
                structuralErrors.add("Invalid or out-of-range i= instance tag in ARC-Seal (RFC 8617 requires 1..50)");
            } else if (sealsByInst.put(inst, se) != null) {
                structuralErrors.add("Duplicate ARC-Seal for instance i=" + inst);
            }
        }

        for (HeaderEntry ams : amsEntries) {
            Map<String, String> tags = parseTagListStrict(ams.value()).tags();
            Integer inst = parseArcInstance(tags.get("i"));
            if (inst == null) {
                structuralErrors.add("Invalid i= instance tag in ARC-Message-Signature");
            } else if (amsByInst.put(inst, ams) != null) {
                structuralErrors.add("Duplicate ARC-Message-Signature for instance i=" + inst);
            }
            String h = tags.getOrDefault("h", "");
            boolean signsArcSeal = Arrays.stream(h.split(":")).map(AuthenticationAnalyzer::trimWsp)
                    .anyMatch(hdr -> "arc-seal".equalsIgnoreCase(hdr));
            if (signsArcSeal) {
                structuralErrors.add("ARC-Message-Signature i=" + inst + " signs ARC-Seal (forbidden per RFC 8617 §4.1.2)");
            }
        }

        for (HeaderEntry aar : aarEntries) {
            Integer inst = extractAarInstance(aar.value());
            if (inst == null) {
                structuralErrors.add("Missing or invalid i= instance tag in ARC-Authentication-Results");
            } else if (aarByInst.put(inst, aar) != null) {
                structuralErrors.add("Duplicate ARC-Authentication-Results for instance i=" + inst);
            }
        }

        if (sealEntries.size() != amsEntries.size() || sealEntries.size() != aarEntries.size()) {
            return new ArcValidationResult(
                    true, maxCount, "INCOMPLETE_CHAIN", sealSummaries,
                    "Mismatched ARC set counts (AS=" + sealEntries.size() + ", AMS=" + amsEntries.size()
                            + ", AAR=" + aarEntries.size() + "); incomplete chain per RFC 8617 §5.2.",
                    "STRUCTURAL_FAILURE", false
            );
        }

        int n = sealEntries.size();
        for (int i = 1; i <= n; i++) {
            if (!sealsByInst.containsKey(i) || !amsByInst.containsKey(i) || !aarByInst.containsKey(i)) {
                structuralErrors.add("Missing contiguous ARC set for instance i=" + i + " (expected 1.." + n + ")");
            }
        }

        if (!structuralErrors.isEmpty()) {
            return new ArcValidationResult(
                    true, n, "INVALID_CHAIN", sealSummaries,
                    "ARC structural validation failed: " + String.join("; ", structuralErrors) + ".",
                    "STRUCTURAL_FAILURE", false
            );
        }

        // RFC 8617 §5.2.1 cv= state machine check across contiguous i = 1..N
        for (int i = 1; i <= n; i++) {
            Map<String, String> sealTags = parseTagListStrict(sealsByInst.get(i).value()).tags();
            String cv = stripAllWhitespace(sealTags.getOrDefault("cv", "")).toLowerCase(Locale.ROOT);
            if ("fail".equals(cv)) {
                return new ArcValidationResult(
                        true, n, "FAIL", sealSummaries,
                        "ARC-Seal i=" + i + " explicitly reports cv=fail.",
                        "PARSED_ONLY_UNVERIFIED", false
                );
            }
            if (i == 1 && !"none".equals(cv)) {
                return new ArcValidationResult(
                        true, n, "FAIL", sealSummaries,
                        "Invalid ARC chain: ARC-Seal i=1 has cv=" + cv + " (RFC 8617 §5.2.1 requires cv=none at i=1).",
                        "STRUCTURAL_FAILURE", false
                );
            }
            if (i > 1 && !"pass".equals(cv)) {
                return new ArcValidationResult(
                        true, n, "FAIL", sealSummaries,
                        "Invalid ARC chain: ARC-Seal i=" + i + " has cv=" + cv + " (RFC 8617 §5.2.1 requires cv=pass for i>1).",
                        "STRUCTURAL_FAILURE", false
                );
            }
        }

        // Attempt full cryptographic verification ONLY when raw headers/body and DNS keys are available
        if (airGapped || rawHeaderLines == null || fetchedKeys == null || fetchedKeys.isEmpty()) {
            return new ArcValidationResult(
                    true, n, "REPORTED_PASS_UNVERIFIED", sealSummaries,
                    "ARC header chain (" + n + " set(s)) is structurally valid and reports passing cv= tags, "
                            + "but was NOT cryptographically verified (DNS keys unavailable or air-gapped mode).",
                    "PARSED_ONLY_UNVERIFIED", false
            );
        }

        // 1. Verify highest ARC-Message-Signature(N) (same signing/body-hash rules as DKIM, exceptFrom not mandatory)
        HeaderEntry latestAms = amsByInst.get(n);
        ArcCryptoStepOutcome amsCheck = verifyArcMessageSignature(headers, rawHeaderLines, rawBody, latestAms, fetchedKeys);
        if (amsCheck.missingKey) {
            return new ArcValidationResult(
                    true, n, "REPORTED_PASS_UNVERIFIED", sealSummaries,
                    "ARC header chain (" + n + " set(s)) reports passing cv= tags, but cryptographic verification could not be completed ("
                            + amsCheck.detail + "). Never treat as cryptographically verified.",
                    "PARSED_ONLY_UNVERIFIED", false
            );
        }
        if (!amsCheck.verified) {
            return new ArcValidationResult(
                    true, n, "CRYPTO_FAIL", sealSummaries,
                    "Cryptographic verification of ARC-Message-Signature (i=" + n + ") FAILED: " + amsCheck.detail,
                    "CRYPTOGRAPHICALLY_VERIFIED", false
            );
        }

        // 2. Verify every ARC-Seal(k) for k = 1..N (RFC 8617 §5.1.1 relaxed header canonicalization)
        for (int k = 1; k <= n; k++) {
            ArcCryptoStepOutcome sealCheck = verifySingleArcSeal(k, aarByInst, amsByInst, sealsByInst, rawHeaderLines, fetchedKeys);
            if (sealCheck.missingKey) {
                return new ArcValidationResult(
                        true, n, "REPORTED_PASS_UNVERIFIED", sealSummaries,
                        "ARC-Message-Signature (i=" + n + ") verified, but ARC-Seal (i=" + k + ") key was unavailable ("
                                + sealCheck.detail + "); full chain is NOT cryptographically verified.",
                        "PARSED_ONLY_UNVERIFIED", false
                );
            }
            if (!sealCheck.verified) {
                return new ArcValidationResult(
                        true, n, "CRYPTO_FAIL", sealSummaries,
                        "Cryptographic verification of ARC-Seal (i=" + k + ") FAILED: " + sealCheck.detail,
                        "CRYPTOGRAPHICALLY_VERIFIED", false
                );
            }
        }

        return new ArcValidationResult(
                true, n, "CRYPTO_VERIFIED", sealSummaries,
                "Cryptographically verified complete ARC chain (" + n + " set(s)): ARC-Message-Signature (i=" + n
                        + ") and all ARC-Seal signatures (i=1.." + n + ") passed against DNS public keys.",
                "CRYPTOGRAPHICALLY_VERIFIED", true
        );
    }

    private record ArcCryptoStepOutcome(boolean verified, boolean missingKey, String detail) {}

    private ArcCryptoStepOutcome verifyArcMessageSignature(
            List<HeaderEntry> headers,
            List<String> rawHeaderLines,
            String rawBody,
            HeaderEntry amsEntry,
            List<DnsDkimKeyRecord> fetchedKeys
    ) {
        Map<String, String> tags = parseTagListStrict(amsEntry.value()).tags();
        String selector = stripAllWhitespace(tags.getOrDefault("s", ""));
        String domain = normalizeDomain(stripAllWhitespace(tags.getOrDefault("d", "")));
        String alg = stripAllWhitespace(tags.getOrDefault("a", "rsa-sha256")).toLowerCase(Locale.ROOT);
        String rawCanon = stripAllWhitespace(tags.getOrDefault("c", "relaxed/relaxed")).toLowerCase(Locale.ROOT);
        String bhExpected = stripAllWhitespace(tags.getOrDefault("bh", ""));
        String sigB64 = stripAllWhitespace(tags.getOrDefault("b", ""));
        String hTag = tags.getOrDefault("h", "");
        List<String> signedHeaders = hTag.isBlank()
                ? List.of()
                : Arrays.stream(hTag.split(":")).map(AuthenticationAnalyzer::trimWsp).filter(s -> !s.isEmpty()).toList();

        if (selector.isEmpty() || domain == null || domain.isEmpty() || bhExpected.isEmpty() || sigB64.isEmpty() || signedHeaders.isEmpty()) {
            return new ArcCryptoStepOutcome(false, false, "Missing required tag in ARC-Message-Signature");
        }

        boolean isEd = "ed25519-sha256".equals(alg);
        boolean isRsa256 = "rsa-sha256".equals(alg);
        boolean isRsa1 = "rsa-sha1".equals(alg);
        if (!isEd && !isRsa256 && !isRsa1) {
            return new ArcCryptoStepOutcome(false, false, "Unsupported ARC algorithm " + alg);
        }

        String[] cp = rawCanon.split("/", -1);
        String hCanon = cp[0].isEmpty() ? "relaxed" : cp[0];
        String bCanon = (cp.length > 1 && !cp[1].isEmpty()) ? cp[1] : "simple";

        byte[] canonicalBodyBytes = canonicalizeBody(rawBody != null ? rawBody : "", bCanon).getBytes(StandardCharsets.UTF_8);
        String computedBh = computeBase64Hash(canonicalBodyBytes, isRsa1 ? "SHA-1" : "SHA-256");
        if (!computedBh.equals(bhExpected)) {
            return new ArcCryptoStepOutcome(false, false, "ARC-Message-Signature body hash bh= mismatch");
        }

        DnsDkimKeyRecord keyRec = fetchedKeys.stream()
                .filter(k -> selector.equalsIgnoreCase(k.selector()) && domain.equalsIgnoreCase(k.domain()))
                .findFirst().orElse(null);
        if (keyRec == null || keyRec.lookupFailed() || !keyRec.found()) {
            return new ArcCryptoStepOutcome(false, true, "DNS public key unavailable for " + selector + "._domainkey." + domain);
        }

        KeyParseResult kp = parseDnsPublicKey(keyRec.record(), isEd ? "ed25519" : "rsa");
        if (kp.publicKey == null) {
            return new ArcCryptoStepOutcome(false, false, kp.errorDetail);
        }
        byte[] sigBytes = decodeBase64Strict(sigB64);
        if (sigBytes == null) {
            return new ArcCryptoStepOutcome(false, false, "Invalid Base64 in ARC-Message-Signature b= tag");
        }

        try {
            String signingInput = buildDkimSigningInput(headers, rawHeaderLines, amsEntry, signedHeaders, hCanon);
            Signature verifier = Signature.getInstance(isEd ? "Ed25519" : (isRsa1 ? "SHA1withRSA" : "SHA256withRSA"));
            verifier.initVerify(kp.publicKey);
            verifier.update(signingInput.getBytes(StandardCharsets.UTF_8));
            return verifier.verify(sigBytes)
                    ? new ArcCryptoStepOutcome(true, false, "Verified")
                    : new ArcCryptoStepOutcome(false, false, "RSA/Ed25519 signature mismatch");
        } catch (Exception e) {
            return new ArcCryptoStepOutcome(false, false, e.getClass().getSimpleName());
        }
    }

    private ArcCryptoStepOutcome verifySingleArcSeal(
            int targetInstance,
            Map<Integer, HeaderEntry> aarByInst,
            Map<Integer, HeaderEntry> amsByInst,
            Map<Integer, HeaderEntry> sealsByInst,
            List<String> rawHeaderLines,
            List<DnsDkimKeyRecord> fetchedKeys
    ) {
        HeaderEntry sealEntry = sealsByInst.get(targetInstance);
        Map<String, String> tags = parseTagListStrict(sealEntry.value()).tags();
        String selector = stripAllWhitespace(tags.getOrDefault("s", ""));
        String domain = normalizeDomain(stripAllWhitespace(tags.getOrDefault("d", "")));
        String alg = stripAllWhitespace(tags.getOrDefault("a", "rsa-sha256")).toLowerCase(Locale.ROOT);
        String sigB64 = stripAllWhitespace(tags.getOrDefault("b", ""));

        if (selector.isEmpty() || domain == null || domain.isEmpty() || sigB64.isEmpty()) {
            return new ArcCryptoStepOutcome(false, false, "Missing required tag in ARC-Seal i=" + targetInstance);
        }
        boolean isEd = "ed25519-sha256".equals(alg);
        boolean isRsa256 = "rsa-sha256".equals(alg);
        boolean isRsa1 = "rsa-sha1".equals(alg);
        if (!isEd && !isRsa256 && !isRsa1) {
            return new ArcCryptoStepOutcome(false, false, "Unsupported ARC-Seal algorithm " + alg);
        }

        DnsDkimKeyRecord keyRec = fetchedKeys.stream()
                .filter(k -> selector.equalsIgnoreCase(k.selector()) && domain.equalsIgnoreCase(k.domain()))
                .findFirst().orElse(null);
        if (keyRec == null || keyRec.lookupFailed() || !keyRec.found()) {
            return new ArcCryptoStepOutcome(false, true, "DNS public key unavailable for " + selector + "._domainkey." + domain);
        }

        KeyParseResult kp = parseDnsPublicKey(keyRec.record(), isEd ? "ed25519" : "rsa");
        if (kp.publicKey == null) {
            return new ArcCryptoStepOutcome(false, false, kp.errorDetail);
        }
        byte[] sigBytes = decodeBase64Strict(sigB64);
        if (sigBytes == null) {
            return new ArcCryptoStepOutcome(false, false, "Invalid Base64 in ARC-Seal b= tag");
        }

        // RFC 8617 §5.1.1: ARC-Seal ALWAYS uses 'relaxed' header canonicalization across i = 1..targetInstance
        StringBuilder sb = new StringBuilder();
        for (int j = 1; j < targetInstance; j++) {
            sb.append(canonicalizeHeaderLine(extractRawHeaderBlock(rawHeaderLines, aarByInst.get(j)), "relaxed")).append("\r\n");
            sb.append(canonicalizeHeaderLine(extractRawHeaderBlock(rawHeaderLines, amsByInst.get(j)), "relaxed")).append("\r\n");
            sb.append(canonicalizeHeaderLine(extractRawHeaderBlock(rawHeaderLines, sealsByInst.get(j)), "relaxed")).append("\r\n");
        }
        sb.append(canonicalizeHeaderLine(extractRawHeaderBlock(rawHeaderLines, aarByInst.get(targetInstance)), "relaxed")).append("\r\n");
        sb.append(canonicalizeHeaderLine(extractRawHeaderBlock(rawHeaderLines, amsByInst.get(targetInstance)), "relaxed")).append("\r\n");
        String rawTargetSeal = extractRawHeaderBlock(rawHeaderLines, sealEntry);
        String strippedSeal = stripSignatureBValue(rawTargetSeal);
        sb.append(canonicalizeHeaderLine(strippedSeal, "relaxed"));

        try {
            Signature verifier = Signature.getInstance(isEd ? "Ed25519" : (isRsa1 ? "SHA1withRSA" : "SHA256withRSA"));
            verifier.initVerify(kp.publicKey);
            verifier.update(sb.toString().getBytes(StandardCharsets.UTF_8));
            return verifier.verify(sigBytes)
                    ? new ArcCryptoStepOutcome(true, false, "Verified")
                    : new ArcCryptoStepOutcome(false, false, "Signature mismatch on ARC-Seal i=" + targetInstance);
        } catch (Exception e) {
            return new ArcCryptoStepOutcome(false, false, e.getClass().getSimpleName());
        }
    }

    // =========================================================================
    // RFC 6376 CANONICALIZATION & CRYPTO HELPERS
    // =========================================================================

    public String canonicalizeBody(String body, String mode) {
        String crlf = body.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n");
        if ("relaxed".equals(mode)) {
            if (crlf.isEmpty()) {
                return "";
            }
            String[] lines = crlf.split("\r\n", -1);
            // If input ended with \r\n, split(..., -1) includes a trailing "" sentinel after the last \r\n
            int limit = (lines.length > 0 && crlf.endsWith("\r\n") && lines[lines.length - 1].isEmpty())
                    ? lines.length - 1
                    : lines.length;

            List<String> canonLines = new ArrayList<>(limit);
            for (int i = 0; i < limit; i++) {
                // RFC 6376 §3.4.4(a): ignore all WSP at end of line; (b): reduce WSP sequences to single SP
                String line = stripTrailingWsp(lines[i]).replaceAll("[ \t]+", " ");
                canonLines.add(line);
            }
            // RFC 6376 §3.4.4(c): ignore all empty lines at the end of the message body
            int lastNonEmpty = canonLines.size() - 1;
            while (lastNonEmpty >= 0 && canonLines.get(lastNonEmpty).isEmpty()) {
                lastNonEmpty--;
            }
            if (lastNonEmpty < 0) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i <= lastNonEmpty; i++) {
                sb.append(canonLines.get(i)).append("\r\n");
            }
            return sb.toString();
        }

        // RFC 6376 §3.4.3 'simple' body canonicalization:
        // Completely empty body or body consisting solely of empty lines canonicalizes to a single CRLF ("\r\n")
        if (crlf.isEmpty()) {
            return "\r\n";
        }
        String out = crlf;
        while (out.endsWith("\r\n\r\n")) {
            out = out.substring(0, out.length() - 2);
        }
        if (!out.endsWith("\r\n")) {
            out = out + "\r\n";
        }
        return out;
    }

    public String buildDkimSigningInput(
            List<HeaderEntry> headers,
            List<String> rawHeaderLines,
            HeaderEntry signatureEntry,
            List<String> signedHeaders,
            String headerCanon
    ) {
        StringBuilder sb = new StringBuilder();
        Map<String, Integer> usageCounters = new HashMap<>();

        for (String hName : signedHeaders) {
            String lower = hName.toLowerCase(Locale.ROOT);
            List<HeaderEntry> matches = EmailHeaderUtils.findAllHeaderEntries(headers, lower);
            int used = usageCounters.getOrDefault(lower, 0);
            int idx = matches.size() - 1 - used; // RFC 6376 §5.4.2 bottom-up selection
            if (idx >= 0) {
                usageCounters.put(lower, used + 1);
                String rawBlock = extractRawHeaderBlock(rawHeaderLines, matches.get(idx));
                sb.append(canonicalizeHeaderLine(rawBlock, headerCanon)).append("\r\n");
            }
        }

        // Append DKIM-Signature (or ARC-Message-Signature) with b= value deleted and NO trailing CRLF
        String rawSig = extractRawHeaderBlock(rawHeaderLines, signatureEntry);
        String strippedB = stripSignatureBValue(rawSig);
        sb.append(canonicalizeHeaderLine(strippedB, headerCanon));
        return sb.toString();
    }

    public String stripSignatureBValue(String rawSignatureHeader) {
        return B_TAG_VALUE_STRIP.matcher(rawSignatureHeader).replaceFirst("$1$2");
    }

    private String extractRawHeaderBlock(List<String> rawHeaderLines, HeaderEntry entry) {
        if (rawHeaderLines == null || entry.startLine() <= 0 || entry.endLine() > rawHeaderLines.size()) {
            return entry.name() + ": " + entry.value();
        }
        StringBuilder sb = new StringBuilder();
        for (int i = entry.startLine(); i <= entry.endLine(); i++) {
            if (i > entry.startLine()) sb.append("\r\n");
            sb.append(rawHeaderLines.get(i - 1));
        }
        return sb.toString();
    }

    public String canonicalizeHeaderLine(String rawHeader, String mode) {
        if ("relaxed".equals(mode)) {
            int colon = rawHeader.indexOf(':');
            if (colon < 0) return rawHeader;
            // RFC 6376 §3.4.2:
            // 1. Lowercase header field name & delete WSP before colon
            String name = trimWsp(rawHeader.substring(0, colon)).toLowerCase(Locale.ROOT);
            // 2. Unfold continuation lines (remove CRLF immediately preceding WSP)
            String unfolded = rawHeader.substring(colon + 1).replaceAll("\r?\n(?=[ \t])", "");
            // 3. Collapse sequences of one or more WSP (SP / HTAB) to a single SP
            String collapsed = unfolded.replaceAll("[ \t]+", " ");
            // 4 & 5. Delete WSP at end of value and immediately after colon (strictly SP/HTAB, not control chars)
            String cleanValue = trimWsp(collapsed);
            return name + ":" + cleanValue;
        }
        return rawHeader;
    }

    private String computeBase64Hash(byte[] input, String algorithm) {
        try {
            MessageDigest md = MessageDigest.getInstance(algorithm);
            return Base64.getEncoder().encodeToString(md.digest(input));
        } catch (Exception e) {
            return "";
        }
    }

    private static byte[] decodeBase64Strict(String b64WithoutWhitespace) {
        if (b64WithoutWhitespace == null || b64WithoutWhitespace.isEmpty()) return null;
        try {
            return Base64.getDecoder().decode(b64WithoutWhitespace);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private record ParsedTags(Map<String, String> tags, Set<String> duplicateTags) {}

    private static ParsedTags parseTagListStrict(String headerVal) {
        Map<String, String> map = new LinkedHashMap<>();
        Set<String> duplicates = new LinkedHashSet<>();
        if (headerVal == null) return new ParsedTags(map, duplicates);
        Matcher m = TAG_PAIR.matcher(headerVal);
        while (m.find()) {
            String key = m.group(1).trim().toLowerCase(Locale.ROOT);
            String val = m.group(2).trim();
            if (map.containsKey(key)) {
                duplicates.add(key);
            } else {
                map.put(key, val);
            }
        }
        return new ParsedTags(map, duplicates);
    }

    private static Integer parseArcInstance(String rawI) {
        String clean = stripAllWhitespace(rawI);
        if (clean == null || !clean.matches("^\\d{1,2}$")) return null;
        int val = Integer.parseInt(clean);
        return (val >= 1 && val <= 50) ? val : null;
    }

    private static Integer extractAarInstance(String aarValue) {
        if (aarValue == null) return null;
        String uncommented = stripRfc5322Comments(aarValue);
        int semi = uncommented.indexOf(';');
        String prefix = semi >= 0 ? uncommented.substring(0, semi) : uncommented;
        Matcher m = Pattern.compile("(?i)\\bi\\s*=\\s*(\\d{1,2})\\b").matcher(prefix);
        if (!m.find()) return null;
        int val = Integer.parseInt(m.group(1));
        return (val >= 1 && val <= 50) ? val : null;
    }

    private List<String> scopeToTopAuthServId(List<String> authHeaders) {
        if (authHeaders == null || authHeaders.isEmpty()) return List.of();
        String topAuthServId = extractAuthServId(authHeaders.get(0));
        if (topAuthServId == null || topAuthServId.isEmpty()) {
            return List.of(authHeaders.get(0));
        }
        List<String> scoped = new ArrayList<>();
        for (String hdr : authHeaders) {
            String id = extractAuthServId(hdr);
            if (topAuthServId.equalsIgnoreCase(id)) {
                scoped.add(hdr);
            }
        }
        return scoped;
    }

    private static String extractAuthServId(String headerValue) {
        if (headerValue == null) return null;
        String uncommented = stripRfc5322Comments(headerValue).trim();
        int semi = uncommented.indexOf(';');
        if (semi < 0) return null;
        String prefix = uncommented.substring(0, semi).trim();
        // Strip optional RFC 8601 authres-version integer after authserv-id (e.g. "mx.example.org 1;")
        String[] parts = prefix.split("\\s+");
        return parts.length > 0 ? parts[0].trim().toLowerCase(Locale.ROOT) : null;
    }

    public AuthenticationLayerSummary buildLayerSummary(
            List<HeaderEntry> headers,
            AuthResults mtaAuth,
            List<DkimVerificationResult> dkimVerifications,
            ArcValidationResult arcValidation,
            DmarcEvaluationResult dmarcEval,
            LiveDnsReport liveDns
    ) {
        List<String> scopedAr = scopeToTopAuthServId(EmailHeaderUtils.findAllHeaders(headers, "Authentication-Results"));
        String authServId = scopedAr.isEmpty() ? null : extractAuthServId(scopedAr.get(0));
        AuthProtocolStatus mtaArc = extractProtocolStatus("ARC", scopedAr, "Authentication-Results");
        boolean mtaPresent = (mtaAuth != null && !mtaAuth.rawAuthenticationHeaders().isEmpty())
                || (mtaAuth != null && mtaAuth.spf() != null && mtaAuth.spf().sourceHeader() != null);

        MtaReportedLayer mtaLayer = new MtaReportedLayer(
                mtaPresent,
                authServId,
                mtaAuth != null && mtaAuth.spf() != null ? mtaAuth.spf().standardizedState() : AuthState.NOT_EVALUATED,
                mtaAuth != null && mtaAuth.dkim() != null ? mtaAuth.dkim().standardizedState() : AuthState.NOT_EVALUATED,
                mtaAuth != null && mtaAuth.dmarc() != null ? mtaAuth.dmarc().standardizedState() : AuthState.NOT_EVALUATED,
                mtaArc.standardizedState(),
                mtaPresent
                        ? "Historical authentication claims reported by receiving MTA header(s); not independent cryptographic proof."
                        : "No Authentication-Results or Received-SPF header present in message."
        );

        IndependentVerificationLayer indLayer = new IndependentVerificationLayer(
                AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null),
                AuthState.fromIndependentDkimList(dkimVerifications),
                AuthState.fromIndependentDmarc(dmarcEval),
                AuthState.fromIndependentArc(arcValidation),
                "Independent protocol and cryptographic verification performed directly by EML.FORENSICS."
        );

        boolean dnsQueried = liveDns != null && !liveDns.airGapped()
                && (liveDns.spf() == null || (!"AIR_GAPPED".equals(liveDns.spf().evaluationResult())
                        && !"DISABLED".equals(liveDns.spf().evaluationResult())));
        Map<String, String> dkimKeyMap = new LinkedHashMap<>();
        if (liveDns != null && liveDns.dkimKeys() != null) {
            for (DnsDkimKeyRecord k : liveDns.dkimKeys()) {
                dkimKeyMap.put(k.queryHost(), k.status());
            }
        }
        String spfDnsStatus = (liveDns == null || liveDns.spf() == null) ? "UNAVAILABLE"
                : (liveDns.spf().found()
                        ? "PUBLISHED (" + (liveDns.spf().allQualifier() != null ? liveDns.spf().allQualifier() : "no-all") + ")"
                        : (liveDns.spf().evaluationResult() != null ? liveDns.spf().evaluationResult() : "NOT_PUBLISHED"));
        String dmarcDnsStatus = (liveDns == null || liveDns.dmarc() == null) ? "UNAVAILABLE" : liveDns.dmarc().status();

        CurrentDnsLayer dnsLayer = new CurrentDnsLayer(
                dnsQueried,
                liveDns != null ? liveDns.targetDomain() : null,
                spfDnsStatus,
                dmarcDnsStatus,
                dkimKeyMap,
                liveDns != null && liveDns.mxFound(),
                dnsQueried
                        ? "Current DNS records retrieved during analysis (reflects present DNS state, separate from historical delivery headers)."
                        : "Live DNS queries were not executed (air-gapped or offline mode)."
        );

        return new AuthenticationLayerSummary(mtaLayer, indLayer, dnsLayer);
    }

    private AuthProtocolStatus extractProtocolStatus(String protocol, List<String> authHeaders, String sourceName) {
        Pattern methodAtSegmentStart = Pattern.compile(
                "(?is)^\\s*" + Pattern.quote(protocol.toLowerCase(Locale.ROOT)) + "\\s*=\\s*([a-zA-Z0-9_-]+)\\b.*$"
        );
        for (String header : authHeaders) {
            String uncommented = stripRfc5322Comments(header);
            String[] segments = uncommented.split(";");
            // Index 0 is authserv-id; resinfo clauses start at index 1
            for (int i = 1; i < segments.length; i++) {
                String trimmed = segments[i].trim();
                Matcher matcher = methodAtSegmentStart.matcher(trimmed);
                if (matcher.matches()) {
                    String status = matcher.group(1).toUpperCase(Locale.ROOT);
                    AuthState state = AuthState.fromMtaReportedToken(status, true);
                    return new AuthProtocolStatus(protocol, status, state.name(), state == AuthState.PASS,
                            trimmed, sourceName, state, "MTA_REPORTED_HEADER");
                }
            }
        }
        return new AuthProtocolStatus(protocol, "NONE", AuthState.NOT_EVALUATED.name(), false,
                "No result reported in Authentication-Results header.", null,
                AuthState.NOT_EVALUATED, "NOT_REPORTED_IN_HEADERS");
    }

    private List<String> extractMtaPassingDkimDomains(List<HeaderEntry> headers) {
        List<String> domains = new ArrayList<>();
        Pattern dkimPassSegment = Pattern.compile("(?is)^\\s*dkim\\s*=\\s*pass\\b(.*)$");
        for (String ar : scopeToTopAuthServId(EmailHeaderUtils.findAllHeaders(headers, "Authentication-Results"))) {
            String uncommented = stripRfc5322Comments(ar);
            String[] segments = uncommented.split(";");
            for (int i = 1; i < segments.length; i++) {
                Matcher pm = dkimPassSegment.matcher(segments[i].trim());
                if (pm.matches()) {
                    Matcher dm = HEADER_D_IN_AR.matcher(pm.group(1));
                    if (dm.find()) {
                        String raw = cleanToken(dm.group(1));
                        String dom = raw.contains("@") ? DomainUtils.extractDomainFromEmail(raw) : normalizeDomain(raw);
                        if (dom != null && !dom.isBlank()) {
                            domains.add(dom);
                        }
                    }
                }
            }
        }
        return domains;
    }

    private static boolean hasMultipleMailboxDomains(String rawFromValue) {
        if (rawFromValue == null || !rawFromValue.contains(",")) return false;
        String uncommented = stripRfc5322Comments(rawFromValue);
        Matcher m = Pattern.compile("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@([A-Za-z0-9.-]+\\.[A-Za-z]{2,})").matcher(uncommented);
        Set<String> domains = new LinkedHashSet<>();
        while (m.find()) {
            String d = normalizeDomain(m.group(1));
            if (d != null) domains.add(d);
        }
        return domains.size() > 1;
    }

    public static String stripRfc5322Comments(String input) {
        if (input == null || input.indexOf('(') < 0) return input != null ? input : "";
        StringBuilder out = new StringBuilder(input.length());
        int depth = 0;
        boolean inQuotes = false;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '\\' && i + 1 < input.length()) {
                if (depth == 0) {
                    out.append(c).append(input.charAt(i + 1));
                }
                i++;
                continue;
            }
            if (depth == 0 && c == '"') {
                inQuotes = !inQuotes;
                out.append(c);
                continue;
            }
            if (!inQuotes) {
                if (c == '(') {
                    depth++;
                    if (depth == 1) out.append(' ');
                    continue;
                }
                if (c == ')' && depth > 0) {
                    depth--;
                    continue;
                }
            }
            if (depth == 0) {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static String normalizeDomain(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank()) return null;
        String clean = rawDomain.trim();
        if (clean.endsWith(".")) clean = clean.substring(0, clean.length() - 1);
        if (clean.isEmpty()) return null;
        try {
            return IDN.toASCII(clean, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return clean.toLowerCase(Locale.ROOT);
        }
    }

    private static String cleanToken(String raw) {
        if (raw == null) return "";
        return raw.trim().replaceAll("^[<\"']+|[>\"']+$", "").trim();
    }

    private static String stripAllWhitespace(String s) {
        return s == null ? null : s.replaceAll("\\s+", "");
    }

    private static String trimWsp(String s) {
        if (s == null || s.isEmpty()) return "";
        int start = 0;
        int end = s.length();
        while (start < end && (s.charAt(start) == ' ' || s.charAt(start) == '\t')) start++;
        while (end > start && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) end--;
        return s.substring(start, end);
    }

    private static String stripTrailingWsp(String s) {
        int end = s.length();
        while (end > 0 && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) end--;
        return s.substring(0, end);
    }
}
