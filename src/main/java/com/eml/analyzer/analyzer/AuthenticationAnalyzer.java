package com.eml.analyzer.analyzer;

import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DnsDkimKeyRecord;
import com.eml.analyzer.model.HeaderEntry;
import com.eml.analyzer.util.EmailHeaderUtils;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Separates three distinct authentication signals:
 * 1. MTA-reported Authentication-Results (SPF / DKIM / DMARC reported by receiving infrastructure).
 * 2. Independent cryptographic DKIM signature & body-hash verification (RFC 6376 canonicalization).
 * 3. ARC chain inspection (ARC-Seal / ARC-Message-Signature / ARC-Authentication-Results).
 */
@Component
public class AuthenticationAnalyzer {

    private static final Pattern RECEIVED_SPF_PATTERN = Pattern.compile(
            "(?i)^\\s*(pass|fail|softfail|neutral|none|temperror|permerror)\\b(.*)$"
    );
    private static final Pattern TAG_PAIR = Pattern.compile("(?i)(?:^|;)\\s*([a-z0-9_]+)\\s*=\\s*([^;]*)");

    public AuthResults parseMtaAuthenticationResults(List<HeaderEntry> headers) {
        List<String> authHeaders = EmailHeaderUtils.findAllHeaders(headers, "Authentication-Results");
        List<String> arcAuthHeaders = EmailHeaderUtils.findAllHeaders(headers, "ARC-Authentication-Results");
        List<String> receivedSpfHeaders = EmailHeaderUtils.findAllHeaders(headers, "Received-SPF");

        List<String> combined = new ArrayList<>(authHeaders);
        if (combined.isEmpty() && !arcAuthHeaders.isEmpty()) combined.addAll(arcAuthHeaders);

        AuthProtocolStatus spf = extractProtocolStatus("SPF", authHeaders);
        AuthProtocolStatus dkim = extractProtocolStatus("DKIM", authHeaders);
        AuthProtocolStatus dmarc = extractProtocolStatus("DMARC", authHeaders);

        if ("NONE".equals(spf.status()) && spf.sourceHeader() == null && !arcAuthHeaders.isEmpty())
            spf = extractProtocolStatus("SPF", arcAuthHeaders);
        if ("NONE".equals(dkim.status()) && dkim.sourceHeader() == null && !arcAuthHeaders.isEmpty())
            dkim = extractProtocolStatus("DKIM", arcAuthHeaders);
        if ("NONE".equals(dmarc.status()) && dmarc.sourceHeader() == null && !arcAuthHeaders.isEmpty())
            dmarc = extractProtocolStatus("DMARC", arcAuthHeaders);

        if ("NONE".equals(spf.status()) && spf.sourceHeader() == null && !receivedSpfHeaders.isEmpty()) {
            Matcher m = RECEIVED_SPF_PATTERN.matcher(receivedSpfHeaders.get(0));
            if (m.matches()) {
                String status = m.group(1).toUpperCase(Locale.ROOT);
                String level = classifyAuthLevel(status);
                spf = new AuthProtocolStatus("SPF", status, level, "PASS".equals(level), receivedSpfHeaders.get(0).trim(), "Received-SPF");
            }
        }
        return new AuthResults(spf, dkim, dmarc, combined);
    }

    /**
     * Performs independent RFC 6376 DKIM body-hash and cryptographic RSA signature verification
     * using fetched DNS public keys (when available).
     */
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

        List<DkimVerificationResult> results = new ArrayList<>();
        for (HeaderEntry dkimEntry : dkimHeaders) {
            Map<String, String> tags = parseTagList(dkimEntry.value());
            String selector = tags.getOrDefault("s", "");
            String domain = tags.getOrDefault("d", "");
            String alg = tags.getOrDefault("a", "rsa-sha256").toLowerCase(Locale.ROOT);
            String canon = tags.getOrDefault("c", "simple/simple").toLowerCase(Locale.ROOT);
            String bhExpected = tags.getOrDefault("bh", "").replaceAll("\\s+", "");
            String sigBase64 = tags.getOrDefault("b", "").replaceAll("\\s+", "");
            String hTag = tags.getOrDefault("h", "");
            List<String> signedHeaders = hTag.isBlank()
                    ? List.of()
                    : Arrays.stream(hTag.split(":")).map(String::trim).filter(s -> !s.isEmpty()).toList();

            String[] canonParts = canon.split("/");
            String headerCanon = canonParts.length > 0 && !canonParts[0].isBlank() ? canonParts[0] : "simple";
            String bodyCanon = canonParts.length > 1 && !canonParts[1].isBlank() ? canonParts[1] : "simple";

            // 1. Body hash verification (can always run locally even in air-gapped mode!)
            String hashAlg = alg.endsWith("sha1") ? "SHA-1" : "SHA-256";
            boolean bodyHashVerified = false;
            String bodyHashNote;
            if (bhExpected.isBlank()) {
                bodyHashNote = "Missing bh= body hash tag in DKIM-Signature.";
            } else {
                String canonicalBody = canonicalizeBody(rawBody != null ? rawBody : "", bodyCanon);
                String computedBh = computeBase64Hash(canonicalBody, hashAlg);
                bodyHashVerified = computedBh.equals(bhExpected);
                bodyHashNote = bodyHashVerified
                        ? "Computed " + hashAlg + " body hash matches bh= tag."
                        : "Computed " + hashAlg + " body hash does NOT match bh= tag (body may have been modified in transit or spoofed).";
            }

            // 2. Locate fetched DNS public key for this selector/domain
            DnsDkimKeyRecord keyRec = fetchedKeys == null ? null : fetchedKeys.stream()
                    .filter(k -> selector.equalsIgnoreCase(k.selector()) && domain.equalsIgnoreCase(k.domain()))
                    .findFirst().orElse(null);

            if (airGapped) {
                results.add(new DkimVerificationResult(
                        selector, domain, alg, headerCanon + "/" + bodyCanon, signedHeaders,
                        false, bodyHashVerified, false,
                        bodyHashVerified ? "BODY_HASH_ONLY" : "BODY_HASH_MISMATCH",
                        bodyHashNote + " Cryptographic signature check skipped in air-gapped mode.",
                        "Air-gapped mode prevents live DNS TXT public key retrieval; only local bh= body hash was checked."
                ));
                continue;
            }

            if (keyRec == null || !keyRec.found() || !keyRec.hasPublicKey()) {
                results.add(new DkimVerificationResult(
                        selector, domain, alg, headerCanon + "/" + bodyCanon, signedHeaders,
                        false, bodyHashVerified, false,
                        "KEY_UNAVAILABLE",
                        bodyHashNote + " DNS public key unavailable for " + selector + "._domainkey." + domain + ".",
                        "Cannot perform cryptographic verification without a valid DNS DKIM public key (key may be rotated, revoked, or absent)."
                ));
                continue;
            }

            // 3. Cryptographic signature verification over canonicalized signed headers
            if (!alg.startsWith("rsa-")) {
                results.add(new DkimVerificationResult(
                        selector, domain, alg, headerCanon + "/" + bodyCanon, signedHeaders,
                        true, bodyHashVerified, false,
                        "UNSUPPORTED_ALGORITHM",
                        bodyHashNote + " Algorithm '" + alg + "' is not supported by local RSA verifier.",
                        "Local verifier supports rsa-sha256 and rsa-sha1."
                ));
                continue;
            }

            try {
                Map<String, String> keyTags = parseTagList(keyRec.record());
                String pubKeyB64 = keyTags.getOrDefault("p", "").replaceAll("\\s+", "");
                byte[] keyBytes = Base64.getDecoder().decode(pubKeyB64);
                PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(keyBytes));

                String signingInput = buildDkimSigningInput(headers, rawHeaderLines, dkimEntry, signedHeaders, headerCanon);
                String jcaSigAlg = alg.endsWith("sha1") ? "SHA1withRSA" : "SHA256withRSA";
                Signature verifier = Signature.getInstance(jcaSigAlg);
                verifier.initVerify(publicKey);
                verifier.update(signingInput.getBytes(StandardCharsets.UTF_8));
                boolean sigValid = verifier.verify(Base64.getDecoder().decode(sigBase64));

                String status;
                if (sigValid && bodyHashVerified) status = "VERIFIED";
                else if (!bodyHashVerified) status = "BODY_HASH_MISMATCH";
                else status = "SIGNATURE_INVALID";

                String detail = bodyHashNote + (sigValid
                        ? " Cryptographic RSA signature verified against live DNS public key."
                        : " Cryptographic RSA signature verification FAILED against live DNS public key.");

                results.add(new DkimVerificationResult(
                        selector, domain, alg, headerCanon + "/" + bodyCanon, signedHeaders,
                        true, bodyHashVerified, sigValid, status, detail,
                        "Note: Verification uses the currently published DNS public key; key rotation since original delivery can cause historical signatures to fail."
                ));
            } catch (Exception e) {
                results.add(new DkimVerificationResult(
                        selector, domain, alg, headerCanon + "/" + bodyCanon, signedHeaders,
                        true, bodyHashVerified, false,
                        "SIGNATURE_INVALID",
                        bodyHashNote + " Signature verification failed: " + e.getClass().getSimpleName(),
                        "Malformed Base64 signature or incompatible DNS public key encoding."
                ));
            }
        }
        return results;
    }

    public ArcValidationResult inspectArcChain(List<HeaderEntry> headers) {
        List<String> seals = EmailHeaderUtils.findAllHeaders(headers, "ARC-Seal");
        List<String> msgSigs = EmailHeaderUtils.findAllHeaders(headers, "ARC-Message-Signature");
        List<String> authRes = EmailHeaderUtils.findAllHeaders(headers, "ARC-Authentication-Results");

        if (seals.isEmpty() && msgSigs.isEmpty() && authRes.isEmpty()) {
            return new ArcValidationResult(false, 0, "NOT_PRESENT", List.of(), "No ARC headers present.");
        }

        List<String> sealStatuses = new ArrayList<>();
        boolean anyFail = false;
        boolean anyPass = false;
        for (String seal : seals) {
            Map<String, String> tags = parseTagList(seal);
            String inst = tags.getOrDefault("i", "?");
            String cv = tags.getOrDefault("cv", "unknown").toLowerCase(Locale.ROOT);
            String d = tags.getOrDefault("d", "unknown");
            sealStatuses.add("i=" + inst + " d=" + d + " cv=" + cv);
            if ("fail".equals(cv)) anyFail = true;
            if ("pass".equals(cv)) anyPass = true;
        }

        int count = Math.max(seals.size(), Math.max(msgSigs.size(), authRes.size()));
        String status;
        if (anyFail) status = "FAIL";
        else if (seals.size() != msgSigs.size() || seals.size() != authRes.size()) status = "INCOMPLETE_CHAIN";
        else if (anyPass) status = "PASS_REPORTED";
        else status = "NONE_REPORTED";

        String note = "ARC header chain parsed (" + count + " instance(s)). Chain validation reflects reported cv= seals; cryptographic ARC seal re-verification requires historical intermediate DNS keys.";
        return new ArcValidationResult(true, count, status, sealStatuses, note);
    }

    private String canonicalizeBody(String body, String mode) {
        String crlf = body.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n");
        if ("relaxed".equals(mode)) {
            String[] lines = crlf.split("\r\n", -1);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i].replaceAll("[ \t]+$", "").replaceAll("[ \t]+", " ");
                sb.append(line).append("\r\n");
            }
            String out = sb.toString();
            while (out.endsWith("\r\n\r\n")) {
                out = out.substring(0, out.length() - 2);
            }
            return out.equals("\r\n") ? "" : out;
        }
        // simple canonicalization
        String out = crlf;
        while (out.endsWith("\r\n\r\n")) {
            out = out.substring(0, out.length() - 2);
        }
        if (!out.endsWith("\r\n")) {
            out = out + "\r\n";
        }
        return out;
    }

    private String buildDkimSigningInput(
            List<HeaderEntry> headers,
            List<String> rawHeaderLines,
            HeaderEntry dkimEntry,
            List<String> signedHeaders,
            String headerCanon
    ) {
        StringBuilder sb = new StringBuilder();
        Map<String, Integer> usageCounters = new HashMap<>();

        for (String hName : signedHeaders) {
            String lower = hName.toLowerCase(Locale.ROOT);
            List<HeaderEntry> matches = EmailHeaderUtils.findAllHeaderEntries(headers, lower);
            int used = usageCounters.getOrDefault(lower, 0);
            int idx = matches.size() - 1 - used; // RFC 6376 bottom-up header selection
            if (idx >= 0) {
                usageCounters.put(lower, used + 1);
                String rawBlock = extractRawHeaderBlock(rawHeaderLines, matches.get(idx));
                sb.append(canonicalizeHeaderLine(rawBlock, headerCanon)).append("\r\n");
            }
        }

        // Append DKIM-Signature header itself with b= value stripped (no trailing CRLF)
        String rawDkim = extractRawHeaderBlock(rawHeaderLines, dkimEntry);
        String strippedB = rawDkim.replaceFirst("(?is)(;\\s*b\\s*=)[^;]*", "$1");
        sb.append(canonicalizeHeaderLine(strippedB, headerCanon));
        return sb.toString();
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

    private String canonicalizeHeaderLine(String rawHeader, String mode) {
        if ("relaxed".equals(mode)) {
            int colon = rawHeader.indexOf(':');
            if (colon < 0) return rawHeader;
            String name = rawHeader.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = rawHeader.substring(colon + 1)
                    .replaceAll("\r?\n[ \t]+", " ")
                    .replaceAll("[ \t]+", " ")
                    .trim();
            return name + ":" + value;
        }
        return rawHeader;
    }

    private String computeBase64Hash(String input, String algorithm) {
        try {
            MessageDigest md = MessageDigest.getInstance(algorithm);
            return Base64.getEncoder().encodeToString(md.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return "";
        }
    }

    private Map<String, String> parseTagList(String headerVal) {
        Map<String, String> map = new HashMap<>();
        if (headerVal == null) return map;
        Matcher m = TAG_PAIR.matcher(headerVal);
        while (m.find()) {
            map.put(m.group(1).trim().toLowerCase(Locale.ROOT), m.group(2).trim());
        }
        return map;
    }

    private AuthProtocolStatus extractProtocolStatus(String protocol, List<String> authHeaders) {
        Pattern tokenPattern = Pattern.compile("(?i)\\b" + protocol.toLowerCase(Locale.ROOT) + "\\s*=\\s*([a-zA-Z0-9_-]+)");
        for (String header : authHeaders) {
            for (String segment : header.split(";")) {
                String trimmed = segment.trim();
                Matcher matcher = tokenPattern.matcher(trimmed);
                if (matcher.find()) {
                    String status = matcher.group(1).toUpperCase(Locale.ROOT);
                    String level = classifyAuthLevel(status);
                    return new AuthProtocolStatus(protocol, status, level, "PASS".equals(level), trimmed, "Authentication-Results");
                }
            }
        }
        return new AuthProtocolStatus(protocol, "NONE", "WARN", false, "No result reported in Authentication-Results header.", null);
    }

    private String classifyAuthLevel(String status) {
        if ("PASS".equalsIgnoreCase(status)) return "PASS";
        if (status.contains("FAIL") || status.contains("PERMERROR")) return "FAIL";
        return "WARN";
    }
}
