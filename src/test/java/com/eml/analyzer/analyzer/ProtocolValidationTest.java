package com.eml.analyzer.analyzer;

import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.DnsDkimKeyRecord;
import com.eml.analyzer.model.DnsDmarcRecord;
import com.eml.analyzer.model.DnsSpfRecord;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.service.DnsForensicsService;
import com.eml.analyzer.util.DomainUtils;
import com.eml.analyzer.util.EmailHeaderUtils;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Deterministic, offline protocol validation test suite for Phase 2 Email Authentication Accuracy:
 * - RFC 6376 / RFC 8301 / RFC 8463 DKIM canonicalization, bottom-up duplicate header selection,
 *   folded b= stripping, l= body-length octet truncation & unsigned-tail warning, Ed25519, and 9 distinct states.
 * - RFC 7208 SPF recursive mechanism evaluation (ip4, ip6, a, mx, include, redirect=, all),
 *   10-DNS-lookup limit, per-MX 10-target limit, cycle detection, multiple-record permerror, and unsupported macros.
 * - RFC 7489 DMARC alignment (strict vs. relaxed aspf/adkim) strictly separated from raw SPF/DKIM pass and policy discovery.
 * - RFC 8601 MTA Authentication-Results authserv-id scoping & comment-injection immunity.
 * - RFC 8617 ARC structural validation (i=1..N, cv=none on i=1, cv=pass on i>1, forbidden h= in ARC-Seal),
 *   cryptographic verification when keys exist, and honest PARSED_ONLY_UNVERIFIED reporting when keys are absent.
 */
class ProtocolValidationTest {

    private final AuthenticationAnalyzer analyzer = new AuthenticationAnalyzer();

    // =========================================================================
    // 1. DKIM (RFC 6376 / RFC 8301 / RFC 8463)
    // =========================================================================

    @Test
    void dkimSimpleAndRelaxedCanonicalizationFoldedBTagAndFirstPositionBTagVerifyAccurately() throws Exception {
        KeyPair rsaKey = generateRsa2048();
        DnsDkimKeyRecord dnsKey = buildRsaDnsKeyRecord("sel1", "example.com", rsaKey);

        // A. simple/simple with folded headers, folded b= at the end, and trailing blank lines in body
        String bodySimple = "Hello DKIM simple canonicalization!\r\nSecond line with trailing spaces   \r\n\r\n\r\n";
        String canonBodySimple = analyzer.canonicalizeBody(bodySimple, "simple");
        assertThat(canonBodySimple).isEqualTo("Hello DKIM simple canonicalization!\r\nSecond line with trailing spaces   \r\n");
        String bhSimple = sha256B64(canonBodySimple);

        String headersBeforeSigSimple =
                "From: \"Alice\" <alice@example.com>\r\n"
                        + "To: bob@company.org\r\n"
                        + "Subject: Folded\r\n\tSubject Line\r\n"
                        + "Date: Thu, 18 Dec 2026 00:10:00 +0100\r\n";
        String dkimTemplateSimple =
                "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.com; s=sel1;\r\n"
                        + "\th=From:To:Subject:Date; bh=" + bhSimple + ";\r\n"
                        + "\tb=";
        String sigSimple = signRsaSha256(rsaKey.getPrivate(), headersBeforeSigSimple + dkimTemplateSimple);
        // Fold the signature across two lines to test folded b= handling
        String foldedSig = sigSimple.substring(0, 40) + "\r\n\t" + sigSimple.substring(40);
        String fullSimpleEml = headersBeforeSigSimple + dkimTemplateSimple + foldedSig + "\r\n\r\n" + bodySimple;

        EmailHeaderUtils.SplitEml splitSimple = EmailHeaderUtils.splitAndExtract(fullSimpleEml);
        List<DkimVerificationResult> resSimple = analyzer.verifyDkimSignatures(
                splitSimple.headers(), splitSimple.rawHeaderLines(), splitSimple.rawBody(), List.of(dnsKey), false);
        assertThat(resSimple).hasSize(1);
        assertThat(resSimple.get(0).status()).isEqualTo("VERIFIED");
        assertThat(resSimple.get(0).bodyHashVerified()).isTrue();
        assertThat(resSimple.get(0).signatureVerified()).isTrue();
        assertThat(resSimple.get(0).keyBits()).isEqualTo(2048);

        // B. relaxed/relaxed with obsolete WSP before colon, b= as FIRST tag right after ':', and whitespace-only body
        String bodyRelaxed = "   \t  \r\n\r\n";
        String canonBodyRelaxed = analyzer.canonicalizeBody(bodyRelaxed, "relaxed");
        assertThat(canonBodyRelaxed).isEmpty(); // RFC 6376 §3.4.4: empty/WSP-only body -> 0 octets
        String bhRelaxed = sha256B64(canonBodyRelaxed);

        String rawFrom = "From :   alice@example.com   ";
        String rawSubj = "Subject:\r\n\tRelaxed   \t  Header   Test  ";
        String dkimFirstBPrefix = "DKIM-Signature: b=";
        String dkimFirstBSuffix = "; v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel1; h=from:subject; bh=" + bhRelaxed;

        String signingInputRelaxed =
                analyzer.canonicalizeHeaderLine(rawFrom, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(rawSubj, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(dkimFirstBPrefix + dkimFirstBSuffix, "relaxed");
        String sigRelaxed = signRsaSha256(rsaKey.getPrivate(), signingInputRelaxed);

        String fullRelaxedEml = rawFrom + "\r\n" + rawSubj + "\r\n"
                + dkimFirstBPrefix + sigRelaxed + dkimFirstBSuffix + "\r\n\r\n" + bodyRelaxed;
        EmailHeaderUtils.SplitEml splitRelaxed = EmailHeaderUtils.splitAndExtract(fullRelaxedEml);
        List<DkimVerificationResult> resRelaxed = analyzer.verifyDkimSignatures(
                splitRelaxed.headers(), splitRelaxed.rawHeaderLines(), splitRelaxed.rawBody(), List.of(dnsKey), false);
        assertThat(resRelaxed).hasSize(1);
        assertThat(resRelaxed.get(0).status()).isEqualTo("VERIFIED");
    }

    @Test
    void dkimEd25519Sha256VerifiesRaw32ByteRfc8463PublicKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
        KeyPair edKey = kpg.generateKeyPair();
        byte[] spki = edKey.getPublic().getEncoded();
        // Extract raw 32-byte Ed25519 key as published in RFC 8463 DNS TXT p= records
        byte[] raw32 = Arrays.copyOfRange(spki, spki.length - 32, spki.length);
        String pB64 = Base64.getEncoder().encodeToString(raw32);
        DnsDkimKeyRecord edDnsKey = new DnsDkimKeyRecord(
                "ed2026", "ed-domain.example", "ed2026._domainkey.ed-domain.example",
                true, "v=DKIM1; k=ed25519; p=" + pB64, "ed25519", true, "KEY_PRESENT", null, false);

        String body = "Ed25519 signed message body.\r\n";
        String bh = sha256B64(analyzer.canonicalizeBody(body, "relaxed"));
        String hdrFrom = "From: security@ed-domain.example";
        String dkimNoSig = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=ed-domain.example; s=ed2026; h=from; bh=" + bh + "; b=";

        String signingInput = analyzer.canonicalizeHeaderLine(hdrFrom, "relaxed") + "\r\n"
                + analyzer.canonicalizeHeaderLine(dkimNoSig, "relaxed");
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(edKey.getPrivate());
        signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
        String bVal = Base64.getEncoder().encodeToString(signer.sign());

        String eml = hdrFrom + "\r\n" + dkimNoSig + bVal + "\r\n\r\n" + body;
        EmailHeaderUtils.SplitEml split = EmailHeaderUtils.splitAndExtract(eml);
        List<DkimVerificationResult> res = analyzer.verifyDkimSignatures(
                split.headers(), split.rawHeaderLines(), split.rawBody(), List.of(edDnsKey), false);
        assertThat(res).hasSize(1);
        assertThat(res.get(0).status()).isEqualTo("VERIFIED");
        assertThat(res.get(0).keyBits()).isEqualTo(256);
    }

    @Test
    void dkimMultipleSameNameHeadersSelectBottomUpAndIgnoreOversignedMissingHeader() throws Exception {
        KeyPair rsaKey = generateRsa2048();
        DnsDkimKeyRecord dnsKey = buildRsaDnsKeyRecord("s1", "example.org", rsaKey);

        String recMiddle = "Received: from mid.example.org ([198.51.100.2]) by gw.example.org; Thu, 18 Dec 2026 00:02:00 +0000";
        String recBottom = "Received: from origin.example.org ([198.51.100.1]) by mid.example.org; Thu, 18 Dec 2026 00:01:00 +0000";
        String fromHdr = "From: sender@example.org";
        String subjHdr = "Subject: Bottom-up order check";
        String body = "Body text.\r\n";
        String bh = sha256B64(body);

        // Sign h=From:Received:Received:Subject:Subject (2 Received headers bottom-up + oversigned 2nd Subject)
        String dkimPrefix = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=example.org; s=s1; "
                + "h=From:Received:Received:Subject:Subject; bh=" + bh + "; b=";

        String signingInput =
                analyzer.canonicalizeHeaderLine(fromHdr, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(recBottom, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(recMiddle, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(subjHdr, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(dkimPrefix, "relaxed");
        String sig = signRsaSha256(rsaKey.getPrivate(), signingInput);

        // Prepend a NEW top Received header AFTER signing (as receiving MTAs do in transit)
        String recTopAddedAfterSigning = "Received: from gw.example.org ([198.51.100.3]) by mx.recipient.org; Thu, 18 Dec 2026 00:03:00 +0000";
        String deliveredEml = recTopAddedAfterSigning + "\r\n"
                + recMiddle + "\r\n"
                + recBottom + "\r\n"
                + fromHdr + "\r\n"
                + subjHdr + "\r\n"
                + dkimPrefix + sig + "\r\n\r\n" + body;

        EmailHeaderUtils.SplitEml split = EmailHeaderUtils.splitAndExtract(deliveredEml);
        List<DkimVerificationResult> res = analyzer.verifyDkimSignatures(
                split.headers(), split.rawHeaderLines(), split.rawBody(), List.of(dnsKey), false);
        assertThat(res).hasSize(1);
        assertThat(res.get(0).status()).isEqualTo("VERIFIED");

        // Verify that if a second Subject header is injected later, the oversigned Subject:Subject catches it and FAILS!
        String injectedSecondSubjectEml = "Subject: Injected Top Subject\r\n" + deliveredEml;
        EmailHeaderUtils.SplitEml splitInjected = EmailHeaderUtils.splitAndExtract(injectedSecondSubjectEml);
        List<DkimVerificationResult> resInjected = analyzer.verifyDkimSignatures(
                splitInjected.headers(), splitInjected.rawHeaderLines(), splitInjected.rawBody(), List.of(dnsKey), false);
        assertThat(resInjected.get(0).status()).isEqualTo("SIGNATURE_FAILED");
    }

    @Test
    void dkimBodyLengthTagTruncatesOctetsFlagsUnsignedTailAndRejectsOutOfBoundsLength() throws Exception {
        KeyPair rsaKey = generateRsa2048();
        DnsDkimKeyRecord dnsKey = buildRsaDnsKeyRecord("s1", "list-sender.example", rsaKey);

        String signedPrefix = "Original signed content.\r\n"; // 26 UTF-8 octets
        int signedLen = signedPrefix.getBytes(StandardCharsets.UTF_8).length;
        String bh = sha256B64(signedPrefix);

        String fromHdr = "From: news@list-sender.example";
        String dkimPrefix = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=list-sender.example; s=s1; "
                + "l=" + signedLen + "; h=from; bh=" + bh + "; b=";
        String sig = signRsaSha256(rsaKey.getPrivate(),
                analyzer.canonicalizeHeaderLine(fromHdr, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(dkimPrefix, "relaxed"));

        // Append mailing-list footer after the signed l= octets
        String appendedFooter = "-- \r\nAppended unsigned footer\r\n";
        String emlWithFooter = fromHdr + "\r\n" + dkimPrefix + sig + "\r\n\r\n" + signedPrefix + appendedFooter;
        EmailHeaderUtils.SplitEml split = EmailHeaderUtils.splitAndExtract(emlWithFooter);
        DkimVerificationResult res = analyzer.verifyDkimSignatures(
                split.headers(), split.rawHeaderLines(), split.rawBody(), List.of(dnsKey), false).get(0);

        assertThat(res.status()).isEqualTo("VERIFIED");
        assertThat(res.declaredBodyLength()).isEqualTo(signedLen);
        assertThat(res.unsignedTrailingBytes()).isEqualTo(appendedFooter.getBytes(StandardCharsets.UTF_8).length);
        assertThat(res.detail()).contains("UNSIGNED");

        // Declared l= larger than actual body -> MALFORMED_SIGNATURE (RFC 6376 §3.5)
        String oversizedLEml = fromHdr + "\r\n"
                + "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=list-sender.example; s=s1; l=99999; h=from; bh="
                + bh + "; b=" + sig + "\r\n\r\n" + signedPrefix;
        EmailHeaderUtils.SplitEml splitOver = EmailHeaderUtils.splitAndExtract(oversizedLEml);
        DkimVerificationResult resOver = analyzer.verifyDkimSignatures(
                splitOver.headers(), splitOver.rawHeaderLines(), splitOver.rawBody(), List.of(dnsKey), false).get(0);
        assertThat(resOver.status()).isEqualTo("MALFORMED_SIGNATURE");
        assertThat(resOver.detail()).contains("exceeds actual canonicalized body length");
    }

    @Test
    void dkimDistinguishesAllFailureInvalidKeyMissingKeyRevokedKeyAndIncompleteStates() throws Exception {
        KeyPair rsaKey = generateRsa2048();
        DnsDkimKeyRecord validDnsKey = buildRsaDnsKeyRecord("sel", "bank.example", rsaKey);

        String fromHdr = "From: alerts@bank.example";
        String subjHdr = "Subject: Original Subject";
        String body = "Authentic body.\r\n";
        String bh = sha256B64(body);
        String dkimPrefix = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=bank.example; s=sel; h=from:subject; bh=" + bh + "; b=";
        String validSig = signRsaSha256(rsaKey.getPrivate(),
                analyzer.canonicalizeHeaderLine(fromHdr, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(subjHdr, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(dkimPrefix, "relaxed"));

        // 1. SIGNATURE_FAILED (header modified after signing, body hash still matches, valid key)
        EmailHeaderUtils.SplitEml tamperedHdr = EmailHeaderUtils.splitAndExtract(
                fromHdr + "\r\nSubject: TAMPERED SUBJECT\r\n" + dkimPrefix + validSig + "\r\n\r\n" + body);
        DkimVerificationResult sigFailed = analyzer.verifyDkimSignatures(
                tamperedHdr.headers(), tamperedHdr.rawHeaderLines(), tamperedHdr.rawBody(), List.of(validDnsKey), false).get(0);
        assertThat(sigFailed.status()).isEqualTo("SIGNATURE_FAILED");
        assertThat(sigFailed.bodyHashVerified()).isTrue();
        assertThat(sigFailed.signatureVerified()).isFalse();

        // 2. BODY_HASH_MISMATCH
        EmailHeaderUtils.SplitEml tamperedBody = EmailHeaderUtils.splitAndExtract(
                fromHdr + "\r\n" + subjHdr + "\r\n" + dkimPrefix + validSig + "\r\n\r\nTAMPERED BODY\r\n");
        DkimVerificationResult bhFailed = analyzer.verifyDkimSignatures(
                tamperedBody.headers(), tamperedBody.rawHeaderLines(), tamperedBody.rawBody(), List.of(validDnsKey), false).get(0);
        assertThat(bhFailed.status()).isEqualTo("BODY_HASH_MISMATCH");

        // 3. MALFORMED_SIGNATURE (From omitted from h=, missing tags, duplicate tags)
        EmailHeaderUtils.SplitEml noFromSigned = EmailHeaderUtils.splitAndExtract(
                fromHdr + "\r\n" + subjHdr + "\r\nDKIM-Signature: v=1; a=rsa-sha256; d=bank.example; s=sel; h=subject; bh="
                        + bh + "; b=" + validSig + "\r\n\r\n" + body);
        assertThat(analyzer.verifyDkimSignatures(
                noFromSigned.headers(), noFromSigned.rawHeaderLines(), noFromSigned.rawBody(), List.of(validDnsKey), false)
                .get(0).status()).isEqualTo("MALFORMED_SIGNATURE");

        // 4. UNSUPPORTED_ALGORITHM
        EmailHeaderUtils.SplitEml badAlg = EmailHeaderUtils.splitAndExtract(
                fromHdr + "\r\nDKIM-Signature: v=1; a=dsa-sha1; d=bank.example; s=sel; h=from; bh="
                        + bh + "; b=" + validSig + "\r\n\r\n" + body);
        assertThat(analyzer.verifyDkimSignatures(
                badAlg.headers(), badAlg.rawHeaderLines(), badAlg.rawBody(), List.of(validDnsKey), false)
                .get(0).status()).isEqualTo("UNSUPPORTED_ALGORITHM");

        // Authentic message for key-state differentiation checks (5..8)
        EmailHeaderUtils.SplitEml validMsg = EmailHeaderUtils.splitAndExtract(
                fromHdr + "\r\n" + subjHdr + "\r\n" + dkimPrefix + validSig + "\r\n\r\n" + body);

        // 5. KEY_NOT_FOUND (NXDOMAIN / empty DNS TXT)
        DnsDkimKeyRecord missingKey = new DnsDkimKeyRecord(
                "sel", "bank.example", "sel._domainkey.bank.example", false, null, null, false, "KEY_NOT_FOUND", "No TXT", false);
        assertThat(analyzer.verifyDkimSignatures(
                validMsg.headers(), validMsg.rawHeaderLines(), validMsg.rawBody(), List.of(missingKey), false)
                .get(0).status()).isEqualTo("KEY_NOT_FOUND");

        // 6. KEY_REVOKED (empty p= tag)
        DnsDkimKeyRecord revokedKey = new DnsDkimKeyRecord(
                "sel", "bank.example", "sel._domainkey.bank.example", true, "v=DKIM1; k=rsa; p=", "rsa", false, "KEY_REVOKED", "Revoked", false);
        assertThat(analyzer.verifyDkimSignatures(
                validMsg.headers(), validMsg.rawHeaderLines(), validMsg.rawBody(), List.of(revokedKey), false)
                .get(0).status()).isEqualTo("KEY_REVOKED");

        // 7. INVALID_PUBLIC_KEY (corrupt ASN.1 key bytes in p=)
        DnsDkimKeyRecord corruptKey = new DnsDkimKeyRecord(
                "sel", "bank.example", "sel._domainkey.bank.example", true, "v=DKIM1; k=rsa; p=AAAA", "rsa", true, "KEY_PRESENT", null, false);
        assertThat(analyzer.verifyDkimSignatures(
                validMsg.headers(), validMsg.rawHeaderLines(), validMsg.rawBody(), List.of(corruptKey), false)
                .get(0).status()).isEqualTo("INVALID_PUBLIC_KEY");

        // 8. VERIFICATION_INCOMPLETE (DNS lookup failure/timeout vs air-gapped mode)
        DnsDkimKeyRecord dnsTimeoutKey = new DnsDkimKeyRecord(
                "sel", "bank.example", "sel._domainkey.bank.example", false, null, null, false, "LOOKUP_FAILED", "DNS timeout", true);
        assertThat(analyzer.verifyDkimSignatures(
                validMsg.headers(), validMsg.rawHeaderLines(), validMsg.rawBody(), List.of(dnsTimeoutKey), false)
                .get(0).status()).isEqualTo("VERIFICATION_INCOMPLETE");
        assertThat(analyzer.verifyDkimSignatures(
                validMsg.headers(), validMsg.rawHeaderLines(), validMsg.rawBody(), List.of(), true)
                .get(0).status()).isEqualTo("VERIFICATION_INCOMPLETE");
    }

    // =========================================================================
    // 2. SPF (RFC 7208 MECHANISMS, RECURSION, 10-LOOKUP CAP & UNSUPPORTED MACROS)
    // =========================================================================

    @Test
    void spfEvaluatesIp4Ip6AMxIncludeAndRedirectMechanismsDeterministically() {
        Map<String, List<String>> zone = new HashMap<>();
        zone.put("TXT:corp.example", List.of("v=spf1 ip4:198.51.100.0/24 ip6:2001:db8:cafe::/48 a:mail.corp.example/28 mx include:_spf.esp.example redirect=_spf.fallback.example"));
        zone.put("A:mail.corp.example", List.of("203.0.113.16"));
        zone.put("MX:corp.example", List.of("10 mx01.corp.example."));
        zone.put("A:mx01.corp.example", List.of("203.0.113.99"));
        zone.put("TXT:_spf.esp.example", List.of("v=spf1 ip4:192.0.2.50 ~all")); // Note: inner ~all must NOT terminate parent!
        zone.put("TXT:_spf.fallback.example", List.of("v=spf1 ip4:198.18.0.10 -all"));

        DnsForensicsService dns = createFakeDns(zone);

        // ip4 CIDR match
        assertThat(dns.evaluateSpf("corp.example", "198.51.100.77").evaluationResult()).isEqualTo("PASS");
        // ip6 CIDR match
        assertThat(dns.evaluateSpf("corp.example", "2001:db8:cafe::42").evaluationResult()).isEqualTo("PASS");
        // a:domain/cidr match (203.0.113.16/28 covers .16..31)
        assertThat(dns.evaluateSpf("corp.example", "203.0.113.25").evaluationResult()).isEqualTo("PASS");
        // mx match
        assertThat(dns.evaluateSpf("corp.example", "203.0.113.99").evaluationResult()).isEqualTo("PASS");
        // include match
        assertThat(dns.evaluateSpf("corp.example", "192.0.2.50").evaluationResult()).isEqualTo("PASS");
        // Inner ~all in include:_spf.esp.example does NOT match include -> falls through to redirect=_spf.fallback.example!
        assertThat(dns.evaluateSpf("corp.example", "198.18.0.10").evaluationResult()).isEqualTo("PASS");
        assertThat(dns.evaluateSpf("corp.example", "198.18.0.250").evaluationResult()).isEqualTo("FAIL");
    }

    @Test
    void spfEnforcesTenLookupLimitMxTargetCapCycleDetectionMultipleRecordsAndUnsupportedMacros() {
        Map<String, List<String>> zone = new HashMap<>();

        // 1. 11-hop include chain (> 10 DNS-querying mechanisms -> PERMERROR)
        for (int i = 1; i <= 11; i++) {
            zone.put("TXT:hop" + i + ".limit.example", List.of("v=spf1 include:hop" + (i + 1) + ".limit.example -all"));
        }
        zone.put("TXT:hop12.limit.example", List.of("v=spf1 ip4:198.51.100.1 -all"));

        // 2. Infinite recursion cycle (cyc1 -> cyc2 -> cyc1 -> PERMERROR)
        zone.put("TXT:cyc1.example", List.of("v=spf1 include:cyc2.example -all"));
        zone.put("TXT:cyc2.example", List.of("v=spf1 include:cyc1.example -all"));

        // 3. Multiple v=spf1 records on same domain -> PERMERROR
        zone.put("TXT:dup.example", List.of("v=spf1 ip4:198.51.100.1 -all", "v=spf1 include:_spf.other.example -all"));

        // 4. MX record with 11 targets (> 10 per-MX limit -> PERMERROR)
        zone.put("TXT:bigmx.example", List.of("v=spf1 mx -all"));
        zone.put("MX:bigmx.example", List.of(
                "10 m1.bigmx.example", "10 m2.bigmx.example", "10 m3.bigmx.example", "10 m4.bigmx.example",
                "10 m5.bigmx.example", "10 m6.bigmx.example", "10 m7.bigmx.example", "10 m8.bigmx.example",
                "10 m9.bigmx.example", "10 m10.bigmx.example", "10 m11.bigmx.example"
        ));

        // 5. Unsupported exists:%{i} macro -> INCOMPLETE (never misreported as PASS or FAIL)
        zone.put("TXT:macro.example", List.of("v=spf1 exists:%{i}._spf.macro.example -all"));

        DnsForensicsService dns = createFakeDns(zone);

        DnsSpfRecord limitRes = dns.evaluateSpf("hop1.limit.example", "198.51.100.1");
        assertThat(limitRes.evaluationResult()).isEqualTo("PERMERROR");
        assertThat(limitRes.dnsLookupCount()).isGreaterThan(DnsForensicsService.SPF_MAX_DNS_LOOKUPS);

        assertThat(dns.evaluateSpf("cyc1.example", "198.51.100.1").evaluationResult()).isEqualTo("PERMERROR");
        assertThat(dns.evaluateSpf("dup.example", "198.51.100.1").evaluationResult()).isEqualTo("PERMERROR");
        assertThat(dns.evaluateSpf("bigmx.example", "198.51.100.1").evaluationResult()).isEqualTo("PERMERROR");

        DnsSpfRecord macroRes = dns.evaluateSpf("macro.example", "198.51.100.1");
        assertThat(macroRes.evaluationResult()).isEqualTo("INCOMPLETE");
        assertThat(macroRes.unsupportedMechanisms()).containsExactly("exists:%{i}._spf.macro.example");
    }

    // =========================================================================
    // 3. DMARC (RFC 7489 ALIGNMENT, RELAXED VS STRICT, POLICY VS EVALUATION)
    // =========================================================================

    @Test
    void dmarcSeparatesPolicyDiscoveryFromEvaluationAndValidatesRelaxedVsStrictAlignment() {
        Map<String, List<String>> zone = new HashMap<>();
        zone.put("TXT:_dmarc.microsoft-spoof-target.example", List.of("v=DMARC1; p=reject; rua=mailto:dmarc@microsoft-spoof-target.example"));
        zone.put("TXT:_dmarc.strict-bank.example", List.of("v=DMARC1; p=reject; adkim=s; aspf=s"));
        zone.put("TXT:_dmarc.relaxed-bank.example", List.of("v=DMARC1; p=quarantine; sp=reject; adkim=r; aspf=r"));
        zone.put("TXT:attacker-mailer.xyz", List.of("v=spf1 ip4:185.220.101.47 -all"));

        DnsForensicsService dns = createFakeDns(zone);

        // Case A: Published p=reject policy + SPF=PASS & DKIM=VERIFIED on attacker domain != From domain -> DMARC FAIL!
        String spoofEml = """
                Return-Path: <bounce@attacker-mailer.xyz>
                Received: from mta.attacker-mailer.xyz ([185.220.101.47]) by mx.company.rs; Thu, 18 Dec 2026 00:10:00 +0100
                Authentication-Results: attacker-forged.xyz; spf=pass; dkim=pass; dmarc=pass
                From: "Security Team" <security@microsoft-spoof-target.example>
                To: victim@company.rs
                Subject: Spoofed From with Passing Unaligned SPF/DKIM

                Body
                """;
        // Prepend real receiving gateway Authentication-Results above the attacker's forged bottom header
        String deliveredSpoof = "Authentication-Results: mx.company.rs; spf=pass (comment: dmarc=pass) smtp.mailfrom=bounce@attacker-mailer.xyz\r\n" + spoofEml;
        EmailHeaderUtils.SplitEml splitA = EmailHeaderUtils.splitAndExtract(deliveredSpoof);
        AuthResults mtaA = analyzer.parseMtaAuthenticationResults(splitA.headers());

        // Confirm RFC 8601 scoping ignored both the (comment: dmarc=pass) and the bottom forged dmarc=pass!
        assertThat(mtaA.dmarc().status()).isEqualTo("NONE");

        AddressInfo fromA = DomainUtils.parseAddress(EmailHeaderUtils.findFirstHeader(splitA.headers(), "From"));
        AddressInfo rpA = DomainUtils.parseAddress(EmailHeaderUtils.findFirstHeader(splitA.headers(), "Return-Path"));
        LiveDnsReport liveA = dns.performLiveChecks(fromA.domain(), rpA.domain(), "185.220.101.47", List.of(), false);

        // Policy discovery found p=reject (status POLICY_REJECT, never "PASS")
        assertThat(liveA.dmarc().found()).isTrue();
        assertThat(liveA.dmarc().status()).isEqualTo("POLICY_REJECT");

        DkimVerificationResult unalignedVerifiedDkim = new DkimVerificationResult(
                "s1", "attacker-mailer.xyz", "rsa-sha256", "relaxed/relaxed", List.of("from"),
                true, true, true, "VERIFIED", "Verified on attacker domain", null);
        DmarcEvaluationResult evalA = analyzer.evaluateDmarc(
                splitA.headers(), fromA, rpA, mtaA, List.of(unalignedVerifiedDkim), liveA, false);

        assertThat(evalA.policyDiscoveryStatus()).isEqualTo("PUBLISHED");
        assertThat(evalA.effectivePolicy()).isEqualTo("reject");
        assertThat(evalA.spfAuthenticated()).isTrue();
        assertThat(evalA.spfAligned()).isFalse();
        assertThat(evalA.dkimAuthenticated()).isTrue();
        assertThat(evalA.dkimAligned()).isFalse();
        assertThat(evalA.evaluationResult()).isEqualTo("FAIL");

        // Case B: Subdomain mail.strict-bank.example vs From alerts@strict-bank.example under strict (adkim=s, aspf=s) -> FAIL,
        // whereas under relaxed (adkim=r, aspf=r) on sub.relaxed-bank.example -> PASS (with sp=reject effective policy!)
        DnsDmarcRecord strictRec = dns.lookupDmarc("strict-bank.example");
        assertThat(AuthenticationAnalyzer.isDomainAligned("mail.strict-bank.example", "strict-bank.example", strictRec.adkim())).isFalse();
        assertThat(AuthenticationAnalyzer.isDomainAligned("strict-bank.example", "strict-bank.example", strictRec.adkim())).isTrue();

        DnsDmarcRecord relaxedSubRec = dns.lookupDmarc("alerts.relaxed-bank.example");
        assertThat(relaxedSubRec.organizationalFallback()).isTrue();
        assertThat(AuthenticationAnalyzer.isDomainAligned("mail.relaxed-bank.example", "alerts.relaxed-bank.example", relaxedSubRec.adkim())).isTrue();

        // Case C: Domain with NO published DMARC policy -> NO_POLICY (never PASS even when DKIM aligns)
        LiveDnsReport noPolicyDns = dns.performLiveChecks("unprotected.example", "unprotected.example", null, List.of(), false);
        EmailHeaderUtils.SplitEml splitNoPol = EmailHeaderUtils.splitAndExtract("From: ceo@unprotected.example\r\nTo: a@b.com\r\n\r\nHi");
        DkimVerificationResult alignedDkim = new DkimVerificationResult(
                "s1", "unprotected.example", "rsa-sha256", "relaxed/relaxed", List.of("from"),
                true, true, true, "VERIFIED", "Verified", null);
        DmarcEvaluationResult evalNoPol = analyzer.evaluateDmarc(
                splitNoPol.headers(), DomainUtils.parseAddress("ceo@unprotected.example"), AddressInfo.missing(),
                analyzer.parseMtaAuthenticationResults(splitNoPol.headers()), List.of(alignedDkim), noPolicyDns, false);
        assertThat(evalNoPol.policyDiscoveryStatus()).isEqualTo("NOT_PUBLISHED");
        assertThat(evalNoPol.dkimDmarcPass()).isTrue();
        assertThat(evalNoPol.evaluationResult()).isEqualTo("NO_POLICY");
    }

    // =========================================================================
    // 4. ARC (RFC 8617 STRUCTURAL RULES, CRYPTO VERIFICATION & LEVEL HONESTY)
    // =========================================================================

    @Test
    void arcReportsHonestVerificationLevelEnforcesCvChainRulesAndVerifiesCryptographicSeals() throws Exception {
        KeyPair hop1Key = generateRsa2048();
        KeyPair hop2Key = generateRsa2048();
        DnsDkimKeyRecord dnsHop1 = buildRsaDnsKeyRecord("arc1", "forwarder1.example", hop1Key);
        DnsDkimKeyRecord dnsHop2 = buildRsaDnsKeyRecord("arc2", "forwarder2.example", hop2Key);

        String baseFrom = "From: author@origin.example";
        String baseSubj = "Subject: Forwarded via 2 ARC hops";
        String body = "ARC protected body.\r\n";
        String bh = sha256B64(analyzer.canonicalizeBody(body, "relaxed"));

        // --- Hop 1 (i=1, cv=none) ---
        String aar1 = "ARC-Authentication-Results: i=1; forwarder1.example; spf=pass; dkim=pass";
        String ams1Prefix = "ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=forwarder1.example; s=arc1; h=from:subject; bh=" + bh + "; b=";
        String ams1Sig = signRsaSha256(hop1Key.getPrivate(),
                analyzer.canonicalizeHeaderLine(baseFrom, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(baseSubj, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(ams1Prefix, "relaxed"));
        String ams1 = ams1Prefix + ams1Sig;

        String as1Prefix = "ARC-Seal: i=1; a=rsa-sha256; cv=none; d=forwarder1.example; s=arc1; b=";
        String as1Sig = signRsaSha256(hop1Key.getPrivate(),
                analyzer.canonicalizeHeaderLine(aar1, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(ams1, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(as1Prefix, "relaxed"));
        String as1 = as1Prefix + as1Sig;

        // --- Hop 2 (i=2, cv=pass) ---
        String aar2 = "ARC-Authentication-Results: i=2; forwarder2.example; arc=pass; dkim=pass";
        String ams2Prefix = "ARC-Message-Signature: i=2; a=rsa-sha256; c=relaxed/relaxed; d=forwarder2.example; s=arc2; h=from:subject; bh=" + bh + "; b=";
        String ams2Sig = signRsaSha256(hop2Key.getPrivate(),
                analyzer.canonicalizeHeaderLine(baseFrom, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(baseSubj, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(ams2Prefix, "relaxed"));
        String ams2 = ams2Prefix + ams2Sig;

        String as2Prefix = "ARC-Seal: i=2; a=rsa-sha256; cv=pass; d=forwarder2.example; s=arc2; b=";
        String as2Sig = signRsaSha256(hop2Key.getPrivate(),
                analyzer.canonicalizeHeaderLine(aar1, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(ams1, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(as1, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(aar2, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(ams2, "relaxed") + "\r\n"
                        + analyzer.canonicalizeHeaderLine(as2Prefix, "relaxed"));
        String as2 = as2Prefix + as2Sig;

        String validArcEml = as2 + "\r\n" + ams2 + "\r\n" + aar2 + "\r\n"
                + as1 + "\r\n" + ams1 + "\r\n" + aar1 + "\r\n"
                + baseFrom + "\r\n" + baseSubj + "\r\n\r\n" + body;
        EmailHeaderUtils.SplitEml split = EmailHeaderUtils.splitAndExtract(validArcEml);

        // 1. Without DNS keys (or in air-gapped mode): MUST NOT claim cryptographic verification!
        ArcValidationResult parsedOnly = analyzer.verifyArcChain(
                split.headers(), split.rawHeaderLines(), split.rawBody(), List.of(), true);
        assertThat(parsedOnly.present()).isTrue();
        assertThat(parsedOnly.instanceCount()).isEqualTo(2);
        assertThat(parsedOnly.cryptographicallyVerified()).isFalse();
        assertThat(parsedOnly.verificationLevel()).isEqualTo("PARSED_ONLY_UNVERIFIED");
        assertThat(parsedOnly.chainValidationStatus()).isEqualTo("REPORTED_PASS_UNVERIFIED");

        // 2. With valid DNS keys for both hops: full cryptographic ARC chain verification succeeds
        ArcValidationResult cryptoOk = analyzer.verifyArcChain(
                split.headers(), split.rawHeaderLines(), split.rawBody(), List.of(dnsHop1, dnsHop2), false);
        assertThat(cryptoOk.cryptographicallyVerified()).isTrue();
        assertThat(cryptoOk.verificationLevel()).isEqualTo("CRYPTOGRAPHICALLY_VERIFIED");
        assertThat(cryptoOk.chainValidationStatus()).isEqualTo("CRYPTO_VERIFIED");

        // 3. Tamper with Hop 1 ARC-Authentication-Results -> ARC-Seal cryptographic check catches tampering!
        EmailHeaderUtils.SplitEml tamperedArc = EmailHeaderUtils.splitAndExtract(
                validArcEml.replace("spf=pass; dkim=pass", "spf=fail; dkim=fail"));
        ArcValidationResult cryptoFail = analyzer.verifyArcChain(
                tamperedArc.headers(), tamperedArc.rawHeaderLines(), tamperedArc.rawBody(), List.of(dnsHop1, dnsHop2), false);
        assertThat(cryptoFail.cryptographicallyVerified()).isFalse();
        assertThat(cryptoFail.chainValidationStatus()).isEqualTo("CRYPTO_FAIL");

        // 4. Structural RFC 8617 §5.2.1 violation: i=1 with cv=pass (must be cv=none!)
        EmailHeaderUtils.SplitEml badCv1 = EmailHeaderUtils.splitAndExtract(
                "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=forwarder1.example; s=arc1; b=AAAA\r\n"
                        + ams1 + "\r\n" + aar1 + "\r\n" + baseFrom + "\r\n\r\n" + body);
        ArcValidationResult badCvRes = analyzer.inspectArcChain(badCv1.headers());
        assertThat(badCvRes.chainValidationStatus()).isEqualTo("FAIL");
        assertThat(badCvRes.verificationLevel()).isEqualTo("STRUCTURAL_FAILURE");
        assertThat(badCvRes.cryptographicallyVerified()).isFalse();
    }

    // =========================================================================
    // CRYPTO & IN-MEMORY DNS TEST HELPERS
    // =========================================================================

    private static DnsForensicsService createFakeDns(Map<String, List<String>> records) {
        return new DnsForensicsService((host, type) -> {
            String key = type.toUpperCase(Locale.ROOT) + ":" + host.toLowerCase(Locale.ROOT);
            return records.getOrDefault(key, List.of());
        }, true);
    }

    private static KeyPair generateRsa2048() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    private static DnsDkimKeyRecord buildRsaDnsKeyRecord(String selector, String domain, KeyPair kp) {
        String pB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        return new DnsDkimKeyRecord(
                selector, domain, selector + "._domainkey." + domain,
                true, "v=DKIM1; k=rsa; p=" + pB64, "rsa", true, "KEY_PRESENT", null, false);
    }

    private static String signRsaSha256(PrivateKey privateKey, String signingInput) throws Exception {
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(privateKey);
        sig.update(signingInput.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(sig.sign());
    }

    private static String sha256B64(String text) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }
}
