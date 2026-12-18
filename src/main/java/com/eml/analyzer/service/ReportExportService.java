package com.eml.analyzer.service;

import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.ForensicTimelineEvent;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.MitreTechnique;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.model.ReceivedHop;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Unified export engine generating:
 * - Markdown Investigation Report (.md)
 * - Validated STIX 2.1 JSON Bundle (with Cyber Observables, Indicators, Relationships, and Report)
 * - YARA Rule Suggestion (.yar — marked for analyst review)
 * - Postfix Blocking Rules Suggestion (.cf — marked for analyst review, never auto-applied)
 */
@Service
public class ReportExportService {

    private final ObjectMapper mapper;

    public ReportExportService(ObjectMapper objectMapper) {
        this.mapper = objectMapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
    }

    public String generateMarkdown(AnalysisResult result) {
        StringBuilder md = new StringBuilder();
        md.append("# Email Forensics Workbench — Investigation Report\n\n");
        md.append("> ").append(escapeMd(result.socVerdict())).append("\n\n");

        md.append("## Case Metadata\n\n");
        md.append("| Field | Value |\n| :--- | :--- |\n");
        md.append("| **Case ID** | `").append(escapeInline(nonNull(result.caseId()))).append("` |\n");
        md.append("| **Artifact** | `").append(escapeInline(result.sourceName())).append("` |\n");
        md.append("| **Original Artifact SHA-256** | `").append(escapeInline(result.sha256())).append("` _(computed over raw original bytes prior to decoding/normalization)_ |\n");
        md.append("| **Risk Score** | **").append(result.riskScore()).append("/100 (").append(result.riskLevel()).append(")** |\n");
        md.append("| **Evidence Confidence** | **").append(result.riskAssessment().confidence()).append(" (").append(result.riskAssessment().confidenceScore()).append("%)** |\n");
        md.append("| **Automated Verdict** | `").append(result.riskAssessment().automatedVerdict()).append("` _(requires human analyst confirmation)_ |\n");
        md.append("| **Analysis Mode** | `").append(result.airGapped() ? "AIR-GAPPED (STATIC ONLY)" : "ONLINE ENRICHMENT").append("` |\n");
        md.append("| **PII Redaction** | `").append(result.piiRedacted() ? "ON (RECIPIENT & INTERNAL INFRA REDACTED)" : "OFF").append("` |\n");
        md.append("| **Analyzed At** | `").append(escapeInline(result.analyzedAt())).append("` (").append(result.processingTimeMs()).append(" ms) |\n");
        md.append("| **Recipient (To)** | `").append(escapeInline(nonNull(result.to()))).append("` |\n");
        md.append("| **Subject** | ").append(escapeTable(result.subject())).append(" |\n");

        if (!result.correlations().isEmpty()) {
            md.append("\n## Evidence Correlations\n\n");
            for (EvidenceCorrelation c : result.correlations()) {
                md.append("- **[").append(c.severity()).append("] ").append(c.patternName()).append("** (")
                        .append(c.independentSignalCount()).append(" independent categories: `")
                        .append(String.join(", ", c.categoriesInvolved())).append("`): ")
                        .append(c.analystExplanation()).append(" _").append(c.confidenceNote()).append("_\n");
            }
        }

        if (!result.mitreTechniques().isEmpty()) {
            md.append("\n## MITRE ATT&CK® Mapping\n\n");
            for (MitreTechnique m : result.mitreTechniques()) {
                md.append("- **[`").append(m.id()).append("`] ").append(m.name()).append("** _(").append(m.tactic()).append(")_ — ").append(m.description()).append("\n");
            }
        }

        md.append("\n## Standardized Findings\n\n");
        if (result.findings().isEmpty()) {
            md.append("- No anomalous findings detected.\n");
        } else {
            md.append("| ID | Category | Severity | Confidence | Finding | Remediation |\n| :--- | :--- | :---: | :---: | :--- | :--- |\n");
            for (Finding f : result.findings()) {
                md.append("| `").append(f.id()).append("` | `").append(f.category()).append("` | **").append(f.severity())
                        .append("** | `").append(f.confidence()).append("` | ").append(escapeTable(f.title()))
                        .append(" | ").append(escapeTable(f.recommendation())).append(" |\n");
            }
        }

        md.append("\n## Sender Identity & Authentication\n\n| Field | Raw Value | Domain |\n| :--- | :--- | :--- |\n");
        appendAddr(md, "From", result.from());
        appendAddr(md, "Return-Path", result.returnPath());
        appendAddr(md, "Reply-To", result.replyTo());

        md.append("\n| Protocol | Reported Status | Details |\n| :--- | :---: | :--- |\n");
        appendAuth(md, result.authenticationResults().spf());
        appendAuth(md, result.authenticationResults().dkim());
        appendAuth(md, result.authenticationResults().dmarc());

        DmarcEvaluationResult dmarcEval = result.authenticationResults().dmarcEvaluation();
        if (dmarcEval != null) {
            md.append("\n### Independent DMARC Alignment & Evaluation (RFC 7489)\n\n");
            md.append("- **Message DMARC Outcome:** **`").append(escapeInline(dmarcEval.evaluationResult())).append("`**")
                    .append(" _(Policy Discovery: `").append(escapeInline(dmarcEval.policyDiscoveryStatus())).append("`")
                    .append(dmarcEval.effectivePolicy() != null ? ", effective `p=" + escapeInline(dmarcEval.effectivePolicy()) + "`" : "")
                    .append(")_\n");
            md.append("- **SPF Alignment (`aspf=").append(escapeInline(dmarcEval.aspfMode())).append("`):** ")
                    .append("Auth=`").append(escapeInline(dmarcEval.spfAuthStatus())).append("` (`")
                    .append(escapeInline(nonNull(dmarcEval.spfIdentityDomain()))).append("`), Aligned=`")
                    .append(dmarcEval.spfAligned()).append("` -> **").append(dmarcEval.spfDmarcPass() ? "PASS" : "FAIL").append("**\n");
            md.append("- **DKIM Alignment (`adkim=").append(escapeInline(dmarcEval.adkimMode())).append("`):** ")
                    .append("Authenticated=`").append(dmarcEval.dkimAuthenticated()).append("` (`")
                    .append(escapeInline(dmarcEval.authenticatedDkimDomains().toString())).append("`), Aligned=`")
                    .append(dmarcEval.dkimAligned()).append("` -> **").append(dmarcEval.dkimDmarcPass() ? "PASS" : "FAIL").append("**\n");
        }

        if (!result.dkimVerifications().isEmpty()) {
            md.append("\n### Independent Cryptographic DKIM Verification (RFC 6376)\n\n");
            for (DkimVerificationResult d : result.dkimVerifications()) {
                md.append("- `s=").append(d.selector()).append(" d=").append(d.domain())
                        .append(" a=").append(d.algorithm()).append("`: **").append(d.status())
                        .append("** (bodyHash=").append(d.bodyHashVerified()).append(", signature=").append(d.signatureVerified())
                        .append(d.unsignedTrailingBytes() > 0 ? ", unsignedTail=" + d.unsignedTrailingBytes() + "B" : "")
                        .append(") — ").append(d.detail()).append("\n");
            }
        }

        ArcValidationResult arc = result.arcValidation();
        if (arc != null && arc.present()) {
            md.append("\n### ARC Chain Inspection (RFC 8617)\n\n");
            md.append("- **Status:** `").append(escapeInline(arc.chainValidationStatus()))
                    .append("` | **Verification Level:** `").append(escapeInline(nonNull(arc.verificationLevel())))
                    .append("` (`cryptographicallyVerified=").append(arc.cryptographicallyVerified()).append("`)\n");
            md.append("- **Detail:** ").append(escapeMd(arc.note())).append("\n");
        }

        LiveDnsReport dns = result.liveDns();
        if (dns != null && !dns.airGapped()) {
            md.append("\n### Live DNS & RDAP (Current State at Analysis Time)\n\n");
            md.append("- **SPF TXT & RFC 7208 Evaluation:** ")
                    .append(dns.spf().found() ? "`" + escapeInline(dns.spf().record()) + "`" : "_" + escapeTable(dns.spf().error()) + "_")
                    .append(" — Eval: **`").append(escapeInline(nonNull(dns.spf().evaluationResult()))).append("`**")
                    .append(" (lookups: `").append(dns.spf().dnsLookupCount()).append("/10`")
                    .append(dns.spf().evaluatedClientIp() != null ? ", IP: `" + escapeInline(dns.spf().evaluatedClientIp()) + "`" : "")
                    .append(")\n");
            md.append("- **DMARC Policy Discovery:** ")
                    .append(dns.dmarc().found()
                            ? "`" + escapeInline(dns.dmarc().status()) + "` (`p=" + dns.dmarc().policy() + "`, `adkim=" + dns.dmarc().adkim() + "`, `aspf=" + dns.dmarc().aspf() + "`) `" + escapeInline(dns.dmarc().record()) + "`"
                            : "`" + escapeInline(dns.dmarc().status()) + "` — _" + escapeTable(dns.dmarc().error()) + "_")
                    .append("\n");
            md.append("- **MX Records:** ").append(dns.mxFound() ? "`" + escapeInline(String.join(", ", dns.mxRecords())) + "`" : "_None_").append("\n");
            md.append("- **BIMI:** ").append(dns.bimiFound() ? "`" + escapeInline(dns.bimiRecord()) + "`" : "_Not published_").append("\n");
        }
        for (RdapDomainInfo r : result.rdapChecks()) {
            md.append("- **RDAP (`").append(escapeInline(nonNull(r.domain()))).append("`):** ")
                    .append(r.found() ? "Registered `" + r.registrationDate() + "` (Age: **" + r.ageDays() + " days**)" : "_" + escapeTable(r.error()) + "_")
                    .append("\n");
        }

        md.append("\n## Received Routing Chain\n\n");
        if (!result.receivedHops().isEmpty()) {
            md.append("| Hop | IP | PTR | Geo | ASN | Delta |\n| :---: | :--- | :--- | :--- | :--- | :---: |\n");
            for (ReceivedHop hop : result.receivedHops()) {
                String ips = hop.enrichedIps().stream().map(i -> "`" + i.ip() + "`").collect(Collectors.joining(", "));
                String ptrs = hop.enrichedIps().stream().map(IpEnrichment::ptrRecord).collect(Collectors.joining(", "));
                String geos = hop.enrichedIps().stream().map(i -> i.country() + ", " + i.city()).collect(Collectors.joining("; "));
                String asns = hop.enrichedIps().stream().map(IpEnrichment::asn).collect(Collectors.joining("; "));
                String delta = hop.delaySeconds() != null ? hop.delaySeconds() + "s" + (hop.clockSkewDetected() ? " SKEW" : "") : "—";
                md.append("| #").append(hop.hopNumber()).append(" | ").append(ips.isEmpty() ? "—" : ips)
                        .append(" | `").append(escapeInline(ptrs)).append("` | ").append(escapeTable(geos))
                        .append(" | `").append(escapeInline(asns)).append("` | `").append(delta).append("` |\n");
            }
        }

        if (result.timeline() != null && !result.timeline().isEmpty()) {
            md.append("\n## Forensic Timeline\n\n");
            md.append("| # | Category | Timestamp | Actor | Summary |\n| :---: | :--- | :--- | :--- | :--- |\n");
            for (ForensicTimelineEvent ev : result.timeline()) {
                md.append("| #").append(ev.sequence())
                        .append(" | `").append(escapeInline(ev.timeCategory())).append("`")
                        .append(" | `").append(escapeInline(nonNull(ev.timestamp()))).append("`")
                        .append(" | `").append(escapeInline(nonNull(ev.actor()))).append("`")
                        .append(" | ").append(escapeTable(ev.summary())).append(" |\n");
            }
        }

        md.append("\n## Extracted Links (Defanged) & Attachments\n\n");
        for (ExtractedLink l : result.extractedLinks()) {
            md.append("- **").append(l.deceptiveMismatch() ? "DECEPTIVE" : "URL").append(":** `").append(escapeInline(l.defangedUrl())).append("` — ").append(escapeTable(l.note())).append("\n");
        }
        for (AttachmentInfo a : result.attachments()) {
            md.append("- **ATTACHMENT (`").append(escapeInline(a.filename().replace("\u202E", "[U+202E]"))).append("`):** `SHA-256: ").append(a.sha256()).append("` — ").append(escapeTable(a.riskNote())).append("\n");
        }

        return md.toString();
    }

    /**
     * Generates a semantically valid STIX 2.1 JSON Bundle containing:
     * Identity, Cyber Observable Objects (ipv4-addr, domain-name, url, file),
     * Indicator SDOs, Relationship SROs (based-on), and a summarizing Report SDO.
     */
    public String generateStix21Bundle(AnalysisResult result) {
        String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        String identityId = "identity--" + UUID.randomUUID();
        List<Map<String, Object>> objects = new ArrayList<>();
        List<String> reportRefs = new ArrayList<>();

        Map<String, Object> identity = new LinkedHashMap<>();
        identity.put("type", "identity");
        identity.put("spec_version", "2.1");
        identity.put("id", identityId);
        identity.put("created", now);
        identity.put("modified", now);
        identity.put("name", "Email Forensics Workbench");
        identity.put("identity_class", "system");
        objects.add(identity);

        // Public IPs -> ipv4-addr / ipv6-addr SCO + indicator + relationship
        Set<String> seenIps = new LinkedHashSet<>();
        for (IpEntry ip : result.orderedIpAddresses()) {
            if (!ip.internal() && seenIps.add(ip.ip())) {
                String scoType = "IPv6".equalsIgnoreCase(ip.version()) ? "ipv6-addr" : "ipv4-addr";
                String scoId = scoType + "--" + UUID.randomUUID();
                objects.add(Map.of("type", scoType, "spec_version", "2.1", "id", scoId, "value", ip.ip()));
                reportRefs.add(scoId);

                String pattern = "[" + scoType + ":value = '" + escapePattern(ip.ip()) + "']";
                Map<String, Object> ind = buildIndicator(identityId, now, "Email Relay IP: " + ip.ip(), pattern, List.of("anomalous-activity"), result.mitreTechniques());
                objects.add(ind);
                reportRefs.add((String) ind.get("id"));
                objects.add(buildRelationship(identityId, now, (String) ind.get("id"), "based-on", scoId));
            }
        }

        // Domains
        Set<String> seenDomains = new LinkedHashSet<>();
        if (result.returnPath() != null && result.returnPath().domain() != null) seenDomains.add(result.returnPath().domain());
        if (result.replyTo() != null && result.replyTo().domain() != null) seenDomains.add(result.replyTo().domain());
        if (result.from() != null && result.from().domain() != null && result.hasDomainMismatch()) seenDomains.add(result.from().domain());
        for (String dom : seenDomains) {
            String scoId = "domain-name--" + UUID.randomUUID();
            objects.add(Map.of("type", "domain-name", "spec_version", "2.1", "id", scoId, "value", dom));
            reportRefs.add(scoId);

            Map<String, Object> ind = buildIndicator(identityId, now, "Email Domain IOC: " + dom, "[domain-name:value = '" + escapePattern(dom) + "']", List.of("anomalous-activity"), result.mitreTechniques());
            objects.add(ind);
            reportRefs.add((String) ind.get("id"));
            objects.add(buildRelationship(identityId, now, (String) ind.get("id"), "based-on", scoId));
        }

        // URLs
        Set<String> seenUrls = new LinkedHashSet<>();
        for (ExtractedLink link : result.extractedLinks()) {
            if (link.rawUrl() != null && seenUrls.add(link.rawUrl())) {
                String scoId = "url--" + UUID.randomUUID();
                objects.add(Map.of("type", "url", "spec_version", "2.1", "id", scoId, "value", link.rawUrl()));
                reportRefs.add(scoId);

                List<String> types = link.deceptiveMismatch() ? List.of("malicious-activity") : List.of("anomalous-activity");
                Map<String, Object> ind = buildIndicator(identityId, now, "Extracted URL: " + link.defangedUrl(), "[url:value = '" + escapePattern(link.rawUrl()) + "']", types, result.mitreTechniques());
                objects.add(ind);
                reportRefs.add((String) ind.get("id"));
                objects.add(buildRelationship(identityId, now, (String) ind.get("id"), "based-on", scoId));
            }
        }

        // Attachment & EML Files
        addFileStix(objects, reportRefs, identityId, now, result.sourceName(), result.sha256(), result.riskScore() >= 50, result.mitreTechniques());
        for (AttachmentInfo att : result.attachments()) {
            addFileStix(objects, reportRefs, identityId, now, att.filename().replace("\u202E", "[U+202E]"), att.sha256(), att.suspicious(), result.mitreTechniques());
        }

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("type", "report");
        report.put("spec_version", "2.1");
        report.put("id", "report--" + UUID.randomUUID());
        report.put("created_by_ref", identityId);
        report.put("created", now);
        report.put("modified", now);
        report.put("name", "Email Forensics Report: " + result.sourceName() + " (Risk " + result.riskScore() + "/100)");
        report.put("description", result.socVerdict());
        report.put("report_types", List.of("threat-report"));
        report.put("published", now);
        report.put("object_refs", reportRefs);
        objects.add(report);

        Map<String, Object> bundle = new LinkedHashMap<>();
        bundle.put("type", "bundle");
        bundle.put("id", "bundle--" + UUID.randomUUID());
        bundle.put("objects", objects);

        try {
            return mapper.writeValueAsString(bundle);
        } catch (Exception e) {
            return "{\"error\":\"Failed to serialize STIX 2.1 bundle\"}";
        }
    }

    /**
     * Generates a draft YARA detection rule from observed artifacts (clearly labeled as analyst-review suggestion).
     */
    public String generateYaraRule(AnalysisResult result) {
        String ruleSuffix = result.sha256().substring(0, 8);
        StringBuilder yara = new StringBuilder();
        yara.append("/*\n");
        yara.append(" * GENERATED SUGGESTION — REQUIRES ANALYST REVIEW BEFORE PRODUCTION DEPLOYMENT\n");
        yara.append(" * Source Artifact: ").append(result.sourceName()).append("\n");
        yara.append(" * Artifact SHA-256: ").append(result.sha256()).append("\n");
        yara.append(" * Automated Assessment: ").append(result.riskAssessment().automatedVerdict())
                .append(" (Risk ").append(result.riskScore()).append("/100)\n");
        yara.append(" */\n\n");
        yara.append("rule EmailForensics_Suspicious_").append(ruleSuffix).append(" {\n");
        yara.append("    meta:\n");
        yara.append("        author = \"Email Forensics Workbench (Draft Suggestion)\"\n");
        yara.append("        date = \"").append(result.analyzedAt()).append("\"\n");
        yara.append("        sha256 = \"").append(result.sha256()).append("\"\n");
        yara.append("        risk_score = ").append(result.riskScore()).append("\n");
        yara.append("        review_required = true\n");
        yara.append("    strings:\n");

        int idx = 1;
        if (result.returnPath() != null && result.returnPath().domain() != null && result.hasDomainMismatch()) {
            yara.append("        $rp_domain_").append(idx++).append(" = \"")
                    .append(escapeYara(result.returnPath().domain())).append("\" ascii nocase\n");
        }
        if (result.replyTo() != null && result.replyTo().domain() != null && result.hasDomainMismatch()) {
            yara.append("        $rt_domain_").append(idx++).append(" = \"")
                    .append(escapeYara(result.replyTo().domain())).append("\" ascii nocase\n");
        }
        if (result.xMailer() != null && !result.xMailer().isBlank()) {
            yara.append("        $mailer_").append(idx++).append(" = \"")
                    .append(escapeYara(result.xMailer())).append("\" ascii nocase\n");
        }
        for (ExtractedLink l : result.extractedLinks()) {
            if (l.targetHost() != null && idx <= 8) {
                yara.append("        $url_host_").append(idx++).append(" = \"")
                        .append(escapeYara(l.targetHost())).append("\" ascii nocase\n");
            }
        }
        for (AttachmentInfo a : result.attachments()) {
            if (a.suspicious() && idx <= 10) {
                yara.append("        $att_name_").append(idx++).append(" = \"")
                        .append(escapeYara(a.filename().replace("\u202E", ""))).append("\" ascii nocase\n");
            }
        }
        if (idx == 1 && result.subject() != null && !result.subject().isBlank()) {
            yara.append("        $subject_1 = \"").append(escapeYara(result.subject())).append("\" ascii nocase\n");
        }

        yara.append("    condition:\n");
        yara.append(idx > 2 ? "        2 of them\n" : "        any of them\n");
        yara.append("}\n");
        return yara.toString();
    }

    /**
     * Generates draft Postfix header_checks & client CIDR blocking rules (strictly labeled as analyst suggestions).
     */
    public String generatePostfixRules(AnalysisResult result) {
        StringBuilder pf = new StringBuilder();
        pf.append("# ============================================================================\n");
        pf.append("# POSTFIX BLOCKING RULE SUGGESTIONS — DO NOT AUTO-APPLY WITHOUT ANALYST REVIEW\n");
        pf.append("# Case: ").append(nonNull(result.caseId())).append(" | Artifact: ").append(result.sourceName()).append("\n");
        pf.append("# Risk Score: ").append(result.riskScore()).append("/100 (").append(result.riskAssessment().automatedVerdict()).append(")\n");
        pf.append("# ============================================================================\n\n");

        pf.append("# --- Suggested /etc/postfix/client_access.cidr (Public Relay IPs) ---\n");
        boolean anyIp = false;
        for (IpEntry ip : result.orderedIpAddresses()) {
            if (!ip.internal()) {
                anyIp = true;
                pf.append("# Review before uncommenting:\n");
                pf.append("# ").append(ip.ip()).append("    REJECT Blocked by SOC investigation ").append(nonNull(result.caseId())).append("\n");
            }
        }
        if (!anyIp) pf.append("# (No external public relay IPs observed)\n");

        pf.append("\n# --- Suggested /etc/postfix/header_checks (PCRE) ---\n");
        if (result.returnPath() != null && result.returnPath().domain() != null && result.hasDomainMismatch()) {
            pf.append("# /^Return-Path:.*@").append(escapeRegex(result.returnPath().domain()))
                    .append("/i    REJECT Spoofed Return-Path domain (").append(nonNull(result.caseId())).append(")\n");
        }
        if (result.replyTo() != null && result.replyTo().domain() != null && result.hasDomainMismatch()) {
            pf.append("# /^Reply-To:.*@").append(escapeRegex(result.replyTo().domain()))
                    .append("/i    REJECT Suspicious Reply-To domain (").append(nonNull(result.caseId())).append(")\n");
        }
        for (ExtractedLink l : result.extractedLinks()) {
            if (l.deceptiveMismatch() && l.targetHost() != null) {
                pf.append("# (Body check suggestion) /").append(escapeRegex(l.targetHost()))
                        .append("/i    REJECT Deceptive phishing link host (").append(nonNull(result.caseId())).append(")\n");
            }
        }
        return pf.toString();
    }

    private void addFileStix(
            List<Map<String, Object>> objects, List<String> refs, String identityId, String now,
            String filename, String sha256, boolean suspicious, List<MitreTechnique> mitre
    ) {
        String scoId = "file--" + UUID.randomUUID();
        Map<String, Object> fileSco = new LinkedHashMap<>();
        fileSco.put("type", "file");
        fileSco.put("spec_version", "2.1");
        fileSco.put("id", scoId);
        fileSco.put("name", filename);
        fileSco.put("hashes", Map.of("SHA-256", sha256));
        objects.add(fileSco);
        refs.add(scoId);

        Map<String, Object> ind = buildIndicator(
                identityId, now, "File Hash: " + filename,
                "[file:hashes.'SHA-256' = '" + sha256 + "']",
                List.of(suspicious ? "malicious-activity" : "benign"), mitre
        );
        objects.add(ind);
        refs.add((String) ind.get("id"));
        objects.add(buildRelationship(identityId, now, (String) ind.get("id"), "based-on", scoId));
    }

    private Map<String, Object> buildIndicator(
            String identityId, String now, String name, String pattern, List<String> types, List<MitreTechnique> mitre
    ) {
        Map<String, Object> ind = new LinkedHashMap<>();
        ind.put("type", "indicator");
        ind.put("spec_version", "2.1");
        ind.put("id", "indicator--" + UUID.randomUUID());
        ind.put("created_by_ref", identityId);
        ind.put("created", now);
        ind.put("modified", now);
        ind.put("name", name);
        ind.put("indicator_types", types);
        ind.put("pattern", pattern);
        ind.put("pattern_type", "stix");
        ind.put("valid_from", now);
        if (mitre != null && !mitre.isEmpty()) {
            List<Map<String, String>> refs = new ArrayList<>();
            for (MitreTechnique m : mitre) {
                refs.add(Map.of("source_name", "mitre-attack", "external_id", m.id(), "url", m.url()));
            }
            ind.put("external_references", refs);
        }
        return ind;
    }

    private Map<String, Object> buildRelationship(String identityId, String now, String sourceRef, String relType, String targetRef) {
        Map<String, Object> rel = new LinkedHashMap<>();
        rel.put("type", "relationship");
        rel.put("spec_version", "2.1");
        rel.put("id", "relationship--" + UUID.randomUUID());
        rel.put("created_by_ref", identityId);
        rel.put("created", now);
        rel.put("modified", now);
        rel.put("relationship_type", relType);
        rel.put("source_ref", sourceRef);
        rel.put("target_ref", targetRef);
        return rel;
    }

    private void appendAddr(StringBuilder md, String label, AddressInfo info) {
        if (info == null || !info.present()) {
            md.append("| **").append(label).append("** | _Not present_ | — |\n");
            return;
        }
        md.append("| **").append(label).append("** | ").append(escapeTable(info.raw()))
                .append(" | `").append(escapeInline(nonNull(info.domain()))).append("` |\n");
    }

    private void appendAuth(StringBuilder md, AuthProtocolStatus auth) {
        md.append("| **").append(auth.protocol()).append("** | `").append(auth.status())
                .append("` | ").append(escapeTable(auth.details())).append(" |\n");
    }

    private String nonNull(String s) { return (s == null || s.isBlank()) ? "—" : s; }
    private String escapeTable(String v) { return (v == null || v.isBlank()) ? "—" : v.replace("|", "\\|").replace("\n", " ").replace("\r", " ").trim(); }
    private String escapeInline(String v) { return v == null ? "" : v.replace("`", "'").replace("|", "\\|").replace("\n", " ").replace("\r", " ").trim(); }
    private String escapeMd(String v) { return v == null ? "" : v.replace("\n", " ").replace("\r", " ").trim(); }
    private String escapePattern(String v) { return v.replace("\\", "\\\\").replace("'", "\\'"); }
    private String escapeYara(String v) { return v.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", ""); }
    private String escapeRegex(String v) { return v.replace(".", "\\."); }
}
