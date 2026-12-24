package com.eml.analyzer.service;

import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.ArcValidationResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuditChainStatus;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.CoverageCheckItem;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.EvidenceCorrelation;
import com.eml.analyzer.model.EvidenceIntegrityStatus;
import com.eml.analyzer.model.EvidenceIntegritySummary;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.ForensicTimelineEvent;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.LookupProvenance;
import com.eml.analyzer.model.MitreTechnique;
import com.eml.analyzer.model.ProviderDisagreement;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.model.ReceivedHop;
import com.eml.analyzer.model.ReportIntegrityManifest;
import com.eml.analyzer.model.RiskAssessment;
import com.eml.analyzer.model.RiskAssessment.ScoreContribution;
import com.eml.analyzer.security.FilenameSanitizer;
import com.eml.analyzer.util.ApplicationVersion;
import com.eml.analyzer.util.CustodyHashChain;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Unified export engine generating:
 * <ul>
 *   <li>Markdown Investigation Report ({@code .md})</li>
 *   <li>Validated STIX 2.1 JSON Bundle (Cyber Observables, Indicators, Relationships, and Report)</li>
 *   <li>YARA Rule Suggestion ({@code .yar} — marked for analyst review)</li>
 *   <li>Postfix Blocking Rules Suggestion ({@code .cf} — marked for analyst review, never auto-applied)</li>
 *   <li>Detached {@link ReportIntegrityManifest} carrying the report's independent SHA-256 digest without circular self-hashing</li>
 * </ul>
 */
@Service
public class ReportExportService {

    public record GeneratedReportArtifact(
            String format,
            String filename,
            String mediaType,
            String content,
            byte[] utf8Bytes,
            ReportIntegrityManifest manifest
    ) {}

    private final ObjectMapper mapper;

    public ReportExportService(ObjectMapper objectMapper) {
        this.mapper = objectMapper.copy()
                .enable(SerializationFeature.INDENT_OUTPUT)
                .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
    }

    public String generateMarkdown(AnalysisResult result) {
        return generateMarkdown(result, CustodyHashChain.nowUtc());
    }

    public String generateMarkdown(AnalysisResult result, String reportGeneratedAtUtc) {
        String effectiveReportTs = (reportGeneratedAtUtc == null || reportGeneratedAtUtc.isBlank())
                ? CustodyHashChain.nowUtc()
                : reportGeneratedAtUtc;
        EvidenceIntegritySummary ev = resolveEvidenceSummary(result);

        StringBuilder md = new StringBuilder();
        md.append("# Email Forensics Workbench — Investigation Report\n\n");
        md.append("> ").append(escapeMd(result.socVerdict())).append("\n\n");

        md.append("## 1. Original Evidence & Integrity Verification\n\n");
        md.append("> **Provenance Separation Notice:** Original evidence metadata (pre-decoding byte digest and acquisition record), ")
                .append("explicit post-acquisition integrity verification results, derived forensic artifacts (decoded MIME parts, normalized URLs, ")
                .append("defanged IoCs), and automated threat-assessment findings are maintained independently. ")
                .append("Analysis completion never implies current storage integrity unless status is `INTEGRITY_VERIFIED`. ")
                .append("Local SHA-256 audit chains are tamper-evident, not tamper-proof. ")
                .append("This report's own SHA-256 digest is issued in a detached integrity manifest to prevent circular self-hashing.\n\n");

        md.append("| Field | Value |\n| :--- | :--- |\n");
        md.append("| **Evidence ID** | `").append(escapeInline(nonNull(ev.evidenceId()))).append("` |\n");
        md.append("| **Associated Case ID** | `").append(escapeInline(nonNull(ev.caseId()))).append("` |\n");
        md.append("| **Original Filename** | `").append(escapeInline(nonNull(ev.originalFilename()))).append("` |\n");
        md.append("| **Original File Size** | `").append(ev.originalSizeBytes() > 0 ? ev.originalSizeBytes() + " bytes" : "—").append("` |\n");
        md.append("| **Original SHA-256** | `").append(escapeInline(nonNull(ev.originalSha256())))
                .append("` _(computed over exact original bytes prior to decoding/normalization)_ |\n");
        String acqMethodDesc = ev.acquisitionMethod() != null
                ? ev.acquisitionMethod().name() + (ev.byteRepresentation() != null ? " (" + ev.byteRepresentation() + ")" : "")
                : "—";
        md.append("| **Acquisition Method** | `").append(escapeInline(acqMethodDesc)).append("` |\n");
        md.append("| **Acquisition Timestamp (UTC)** | `").append(escapeInline(nonNull(ev.acquiredAtUtc()))).append("` |\n");
        md.append("| **Analysis Timestamp** | `").append(escapeInline(nonNull(ev.analyzedAtUtc()))).append("` |\n");
        String integrityVal = ev.evidenceIntegrityStatus().name()
                + (ev.lastIntegrityVerifiedAtUtc() != null ? " (verified at " + ev.lastIntegrityVerifiedAtUtc() + ")" : "");
        String auditVal = ev.auditChainStatus().name()
                + (ev.lastAuditVerifiedAtUtc() != null ? " (verified at " + ev.lastAuditVerifiedAtUtc() + ")" : "");
        md.append("| **Original Evidence Integrity Status** | **`").append(escapeInline(integrityVal)).append("`** |\n");
        md.append("| **Audit-Chain Verification Status** | **`").append(escapeInline(auditVal)).append("`** |\n");
        String cocRef = ev.custodyEventCount() > 0
                ? (ev.custodyEventCount() + " event(s)" + (ev.latestCustodyEventHash() != null ? " · head SHA-256: " + ev.latestCustodyEventHash() : ""))
                : "—";
        md.append("| **Chain of Custody Reference** | `").append(escapeInline(cocRef)).append("` |\n");
        md.append("| **Application Version** | `").append(escapeInline(nonNull(ev.applicationVersion()))).append("` |\n");
        md.append("| **Report Generation Timestamp (UTC)** | `").append(escapeInline(effectiveReportTs)).append("` |\n");

        RiskAssessment ra = result.riskAssessment();
        md.append("\n## 2. Assessment Summary — Risk, Confidence & Coverage (Derived Analysis)\n\n");
        md.append("| Field | Value |\n| :--- | :--- |\n");
        md.append("| **Case ID** | `").append(escapeInline(nonNull(result.caseId()))).append("` |\n");
        md.append("| **Artifact** | `").append(escapeInline(result.sourceName())).append("` |\n");
        md.append("| **Overall Risk Score** | **").append(result.riskScore()).append("/100 (").append(result.riskLevel()).append(")** |\n");
        md.append("| **Confidence Score** | **").append(ra.confidence()).append(" (").append(ra.confidenceScore()).append("%)** — ").append(escapeTable(ra.confidenceRationale())).append(" |\n");
        md.append("| **Coverage Score** | **").append(nonNull(ra.coverage())).append(" (").append(ra.coverageScore()).append("% — ")
                .append(ra.completedChecks()).append("/").append(ra.totalIntendedChecks()).append(" applicable areas)** |\n");
        md.append("| **Final Automated Verdict** | `").append(ra.automatedVerdict()).append("` _(requires human analyst confirmation)_ |\n");
        md.append("| **Analysis Mode** | `").append(result.airGapped() ? "AIR-GAPPED (STATIC ONLY)" : "ONLINE ENRICHMENT").append("` |\n");
        md.append("| **PII Redaction** | `").append(result.piiRedacted() ? "ON (RECIPIENT & INTERNAL INFRA REDACTED)" : "OFF").append("` |\n");
        md.append("| **Analyzed At** | `").append(escapeInline(result.analyzedAt())).append("` (").append(result.processingTimeMs()).append(" ms) |\n");
        md.append("| **Recipient (To)** | `").append(escapeInline(nonNull(result.to()))).append("` |\n");
        md.append("| **Subject** | ").append(escapeTable(result.subject())).append(" |\n");

        if (ra.metricDefinitions() != null && !ra.metricDefinitions().isEmpty()) {
            md.append("\n### Analytical Metric Definitions\n\n");
            ra.metricDefinitions().forEach((k, v) ->
                    md.append("- **").append(escapeMd(k)).append(":** ").append(escapeMd(v)).append("\n"));
        }

        if (ra.primaryScoreDrivers() != null && !ra.primaryScoreDrivers().isEmpty()) {
            md.append("\n### Primary Assessment Drivers\n\n");
            for (String driver : ra.primaryScoreDrivers()) {
                md.append("- ").append(escapeMd(driver)).append("\n");
            }
        }

        if (ra.assessmentImprovementHints() != null && !ra.assessmentImprovementHints().isEmpty()) {
            md.append("\n### Recommended Evidence to Improve Assessment\n\n");
            for (String hint : ra.assessmentImprovementHints()) {
                md.append("- ").append(escapeMd(hint)).append("\n");
            }
        }

        md.append("\n## 3. Six-Category Risk Breakdown & Explainable Scoring\n\n");
        md.append("| Category | Initial Raw Score | Final Applied Score | Contributing Signals | Category Explanation |\n");
        md.append("| :--- | :---: | :---: | :--- | :--- |\n");
        Map<String, Integer> initCats = ra.initialCategoryScores() != null && !ra.initialCategoryScores().isEmpty()
                ? ra.initialCategoryScores() : result.categoryScores();
        Map<String, Integer> finalCats = ra.categoryScores() != null && !ra.categoryScores().isEmpty()
                ? ra.categoryScores() : result.categoryScores();
        for (String cat : List.of("Identity", "Authentication", "Infrastructure", "Content", "Links", "Attachments")) {
            int initVal = initCats.getOrDefault(cat, 0);
            int finVal = finalCats.getOrDefault(cat, 0);
            List<ScoreContribution> catContribs = ra.scoreBreakdown().stream()
                    .filter(sc -> cat.equalsIgnoreCase(sc.category()) && sc.rawWeight() > 0)
                    .toList();
            String sigSummary = catContribs.isEmpty()
                    ? "—"
                    : catContribs.stream()
                            .map(sc -> sc.duplicateSuppressed()
                                    ? ("`" + sc.findingId() + "` (0, dup of `" + sc.duplicateOfFindingId() + "`)")
                                    : ("`" + sc.findingId() + "` (+" + sc.appliedWeight() + ")"))
                            .collect(Collectors.joining(", "));
            String catExp = catContribs.isEmpty()
                    ? "No positive suspicious indicators observed in " + cat + "."
                    : (finVal < initVal
                            ? "Diminishing returns / duplicate suppression adjusted raw " + initVal + " -> applied " + finVal + "."
                            : "Primary indicator applied at 100% category weight.");
            md.append("| **").append(cat).append("** | `").append(initVal).append("` | **`").append(finVal)
                    .append("`** | ").append(sigSummary).append(" | ").append(escapeTable(catExp)).append(" |\n");
        }
        md.append("\n- **Multi-Category Correlation Bonus:** `+").append(ra.correlationBonus())
                .append("` | **Suppressed Duplicate Findings:** `").append(ra.suppressedDuplicateCount())
                .append("` | **Verdict Thresholds:** `LOW 0-24`, `MEDIUM 25-49`, `HIGH 50-74`, `CRITICAL 75-100`\n");

        if (!result.correlations().isEmpty()) {
            md.append("\n## 4. Correlated Findings\n\n");
            for (EvidenceCorrelation c : result.correlations()) {
                String grp = c.correlationGroup() != null ? (" · `" + c.correlationGroup() + "`") : "";
                md.append("- **[").append(c.severity()).append("] `").append(escapeInline(c.correlationId())).append("`")
                        .append(grp).append(" — ").append(escapeMd(c.patternName())).append("** (")
                        .append(c.independentSignalCount()).append(" categories: `")
                        .append(String.join(", ", c.categoriesInvolved())).append("`)\n");
                md.append("  - **Related Findings:** `").append(escapeInline(String.join(", ", c.findingIds()))).append("`\n");
                if (c.sharedIocs() != null && !c.sharedIocs().isEmpty()) {
                    md.append("  - **Shared / Correlated IOCs:** `").append(escapeInline(String.join("`, `", c.sharedIocs()))).append("`\n");
                }
                if (c.supportingEvidence() != null && !c.supportingEvidence().isEmpty()) {
                    md.append("  - **Supporting Evidence:** ").append(escapeMd(String.join(" ; ", c.supportingEvidence()))).append("\n");
                }
                md.append("  - **Explanation:** ").append(escapeMd(c.analystExplanation())).append(" _").append(escapeMd(c.confidenceNote())).append("_\n");
            }
        }

        if (ra.coverageChecks() != null && !ra.coverageChecks().isEmpty()) {
            md.append("\n## 5. Analysis Coverage Matrix\n\n");
            md.append("| Analysis Area | Status | Weight | Execution Detail |\n");
            md.append("| :--- | :---: | :---: | :--- |\n");
            for (CoverageCheckItem ci : ra.coverageChecks()) {
                String wt = ci.state().name().equals("NOT_APPLICABLE") ? "—" : String.valueOf(ci.weight());
                md.append("| **").append(escapeTable(ci.areaName())).append("** (`").append(escapeInline(ci.areaId())).append("`)")
                        .append(" | `").append(ci.state().name()).append("`")
                        .append(" | `").append(wt).append("`")
                        .append(" | ").append(escapeTable(ci.detail())).append(" |\n");
            }
        }

        if (!result.mitreTechniques().isEmpty()) {
            md.append("\n## MITRE ATT&CK® Mapping\n\n");
            for (MitreTechnique m : result.mitreTechniques()) {
                md.append("- **[`").append(m.id()).append("`] ").append(m.name()).append("** _(").append(m.tactic()).append(")_ — ").append(m.description()).append("\n");
            }
        }

        Map<String, ScoreContribution> contribById = new LinkedHashMap<>();
        for (ScoreContribution sc : ra.scoreBreakdown()) {
            contribById.put(sc.findingId(), sc);
        }

        md.append("\n## Standardized Findings (Analysis Findings)\n\n");
        if (result.findings().isEmpty()) {
            md.append("- No anomalous findings detected.\n");
        } else {
            md.append("| ID | Category | Severity | Score | Related / Dedup | Finding | Remediation |\n| :--- | :--- | :---: | :---: | :--- | :--- | :--- |\n");
            for (Finding f : result.findings()) {
                ScoreContribution sc = contribById.get(f.id());
                String scoreCell = f.duplicateSuppressed()
                        ? "0 (SUPPRESSED)"
                        : (sc != null && sc.appliedWeight() > 0 ? ("+" + sc.appliedWeight() + "/" + f.baseWeight()) : "0");
                String relCell = f.duplicateSuppressed()
                        ? ("Dup of `" + escapeInline(nonNull(f.duplicateOfFindingId())) + "`")
                        : ((f.relatedFindingIds() != null && !f.relatedFindingIds().isEmpty())
                                ? ("`" + escapeInline(String.join(", ", f.relatedFindingIds())) + "`")
                                : "—");
                md.append("| `").append(escapeInline(f.id())).append("` | `").append(f.category()).append("` | **").append(f.severity())
                        .append("** | `").append(scoreCell).append("` | ").append(relCell)
                        .append(" | ").append(escapeTable(f.title()))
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
            for (ForensicTimelineEvent evTl : result.timeline()) {
                md.append("| #").append(evTl.sequence())
                        .append(" | `").append(escapeInline(evTl.timeCategory())).append("`")
                        .append(" | `").append(escapeInline(nonNull(evTl.timestamp()))).append("`")
                        .append(" | `").append(escapeInline(nonNull(evTl.actor()))).append("`")
                        .append(" | ").append(escapeTable(evTl.summary())).append(" |\n");
            }
        }

        md.append("\n## Derived Forensic Artifacts — Extracted Links (Defanged) & Attachments\n\n");
        if (ev.evidenceId() != null && !ev.evidenceId().isBlank()) {
            md.append("_Parent Evidence ID: `").append(escapeInline(ev.evidenceId())).append("`_\n\n");
        }
        for (ExtractedLink l : result.extractedLinks()) {
            md.append("- **").append(l.deceptiveMismatch() ? "DECEPTIVE" : "URL").append(":** `").append(escapeInline(l.defangedUrl())).append("` — ").append(escapeTable(l.note())).append("\n");
        }
        for (AttachmentInfo a : result.attachments()) {
            md.append("- **ATTACHMENT (`").append(escapeInline(a.filename().replace("\u202E", "[U+202E]"))).append("`):** `SHA-256: ").append(a.sha256()).append("` _(decoded payload digest)_ — ").append(escapeTable(a.riskNote())).append("\n");
        }

        if (result.intelDisagreements() != null && !result.intelDisagreements().isEmpty()) {
            md.append("\n## Threat-Intelligence Provider Disagreements\n\n");
            for (ProviderDisagreement pd : result.intelDisagreements()) {
                md.append("- **[").append(escapeMd(pd.conflictType())).append("] ").append(escapeMd(pd.iocType()))
                        .append(" `").append(escapeInline(pd.iocValue())).append("`**\n");
                md.append("  - **Adverse Verdicts:** ").append(escapeMd(String.join(" ; ", pd.adverseProviderSummaries()))).append("\n");
                md.append("  - **Clean Verdicts:** ").append(escapeMd(String.join(" ; ", pd.cleanProviderSummaries()))).append("\n");
                if (!pd.unverifiedOrUnknownSummaries().isEmpty()) {
                    md.append("  - **Other / Unchecked:** ").append(escapeMd(String.join(" ; ", pd.unverifiedOrUnknownSummaries()))).append("\n");
                }
                md.append("  - **Guidance:** ").append(escapeMd(pd.analyticalGuidance())).append("\n");
            }
        }

        if (result.externalLookups() != null && !result.externalLookups().isEmpty()) {
            md.append("\n## External Lookup Provenance (Current DNS & Threat Intelligence)\n\n");
            md.append("| IOC | IOC Type | Provider | Lookup Time (UTC) | Verdict | State | Freshness / Cache | Result / Failure Detail |\n");
            md.append("| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :--- |\n");
            for (LookupProvenance lp : result.externalLookups()) {
                String freshStr;
                if (lp.stale()) {
                    freshStr = "STALE (age " + (lp.freshnessSeconds() != null ? lp.freshnessSeconds() + "s" : "expired") + ")";
                } else if (lp.cached()) {
                    freshStr = "CACHED (TTL " + (lp.ttlSeconds() != null ? lp.ttlSeconds() + "s" : "—") + ")";
                } else if (lp.ttlSeconds() != null) {
                    freshStr = "FRESH (TTL " + lp.ttlSeconds() + "s)";
                } else {
                    freshStr = "—";
                }
                String scorePrefix = lp.providerScore() != null ? ("[score=" + lp.providerScore() + "] ") : "";
                String detail = lp.failureDetail() != null && !lp.failureDetail().isBlank()
                        ? scorePrefix + nonNull(lp.returnedResult()) + " (" + lp.failureDetail() + ")"
                        : scorePrefix + nonNull(lp.returnedResult());
                md.append("| `").append(escapeInline(nonNull(lp.queriedValue()))).append("`")
                        .append(" | `").append(escapeInline(nonNull(lp.iocType()))).append("`")
                        .append(" | ").append(escapeTable(lp.dataSource()))
                        .append(" | `").append(escapeInline(nonNull(lp.lookupTimestamp()))).append("`")
                        .append(" | **`").append(lp.standardizedVerdict() != null ? lp.standardizedVerdict().name() : "UNKNOWN").append("`**")
                        .append(" | `").append(lp.resultState() != null ? lp.resultState().name() : "UNKNOWN").append("`")
                        .append(" | `").append(freshStr).append("`")
                        .append(" | ").append(escapeTable(detail)).append(" |\n");
            }
        }

        return md.toString();
    }

    /**
     * Generates a semantically valid STIX 2.1 JSON Bundle containing:
     * Identity, Cyber Observable Objects (ipv4-addr, domain-name, url, file),
     * Indicator SDOs, Relationship SROs (based-on), and a summarizing Report SDO
     * annotated with non-circular evidence integrity provenance.
     */
    public String generateStix21Bundle(AnalysisResult result) {
        return generateStix21Bundle(result, DateTimeFormatter.ISO_INSTANT.format(Instant.now()));
    }

    public String generateStix21Bundle(AnalysisResult result, String reportGeneratedAtUtc) {
        String now = (reportGeneratedAtUtc == null || reportGeneratedAtUtc.isBlank())
                ? DateTimeFormatter.ISO_INSTANT.format(Instant.now())
                : reportGeneratedAtUtc;
        EvidenceIntegritySummary ev = resolveEvidenceSummary(result);
        String identityId = "identity--" + UUID.randomUUID();
        List<Map<String, Object>> objects = new ArrayList<>();
        List<String> reportRefs = new ArrayList<>();

        Map<String, Object> identity = new LinkedHashMap<>();
        identity.put("type", "identity");
        identity.put("spec_version", "2.1");
        identity.put("id", identityId);
        identity.put("created", now);
        identity.put("modified", now);
        identity.put("name", "EML.FORENSICS v" + nonNull(ev.applicationVersion()));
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

        // Original EML & derived Attachment Files
        addFileStix(objects, reportRefs, identityId, now, result.sourceName(), result.sha256(),
                ev.originalSizeBytes(), result.riskScore() >= 50, result.mitreTechniques());
        for (AttachmentInfo att : result.attachments()) {
            addFileStix(objects, reportRefs, identityId, now, att.filename().replace("\u202E", "[U+202E]"),
                    att.sha256(), att.sizeBytes(), att.suspicious(), result.mitreTechniques());
        }

        Map<String, Object> integrityExt = new LinkedHashMap<>();
        integrityExt.put("evidence_id", ev.evidenceId());
        integrityExt.put("case_id", ev.caseId());
        integrityExt.put("original_filename", ev.originalFilename());
        integrityExt.put("original_size_bytes", ev.originalSizeBytes());
        integrityExt.put("original_sha256", ev.originalSha256());
        integrityExt.put("acquired_at_utc", ev.acquiredAtUtc());
        integrityExt.put("analyzed_at", ev.analyzedAtUtc());
        integrityExt.put("evidence_integrity_status", ev.evidenceIntegrityStatus().name());
        integrityExt.put("audit_chain_status", ev.auditChainStatus().name());
        integrityExt.put("custody_event_count", ev.custodyEventCount());
        if (ev.latestCustodyEventHash() != null) {
            integrityExt.put("latest_custody_event_hash", ev.latestCustodyEventHash());
        }
        integrityExt.put("application_version", ev.applicationVersion());
        integrityExt.put("report_generated_at_utc", now);

        RiskAssessment raStix = result.riskAssessment();
        Map<String, Object> analyticalExt = new LinkedHashMap<>();
        analyticalExt.put("risk_score", result.riskScore());
        analyticalExt.put("risk_level", result.riskLevel());
        if (raStix != null) {
            analyticalExt.put("confidence", raStix.confidence());
            analyticalExt.put("confidence_score", raStix.confidenceScore());
            analyticalExt.put("coverage", raStix.coverage());
            analyticalExt.put("coverage_score", raStix.coverageScore());
            analyticalExt.put("automated_verdict", raStix.automatedVerdict());
            analyticalExt.put("initial_category_scores", raStix.initialCategoryScores());
            analyticalExt.put("final_category_scores", raStix.categoryScores());
            analyticalExt.put("correlation_bonus", raStix.correlationBonus());
            analyticalExt.put("suppressed_duplicate_count", raStix.suppressedDuplicateCount());
        }
        analyticalExt.put("provider_disagreement_count", result.intelDisagreements() != null ? result.intelDisagreements().size() : 0);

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
        report.put("x_eml_forensics_evidence_integrity", integrityExt);
        report.put("x_eml_forensics_analytical_assessment", analyticalExt);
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
        return generateYaraRule(result, CustodyHashChain.nowUtc());
    }

    public String generateYaraRule(AnalysisResult result, String reportGeneratedAtUtc) {
        EvidenceIntegritySummary ev = resolveEvidenceSummary(result);
        String effectiveTs = (reportGeneratedAtUtc == null || reportGeneratedAtUtc.isBlank())
                ? CustodyHashChain.nowUtc()
                : reportGeneratedAtUtc;
        String ruleSuffix = result.sha256().substring(0, 8);
        StringBuilder yara = new StringBuilder();
        yara.append("/*\n");
        yara.append(" * GENERATED SUGGESTION — REQUIRES ANALYST REVIEW BEFORE PRODUCTION DEPLOYMENT\n");
        yara.append(" * Evidence ID: ").append(nonNull(ev.evidenceId())).append("\n");
        yara.append(" * Case ID: ").append(nonNull(ev.caseId())).append("\n");
        yara.append(" * Source Artifact: ").append(result.sourceName()).append(" (").append(ev.originalSizeBytes()).append(" bytes)\n");
        yara.append(" * Original Artifact SHA-256: ").append(result.sha256()).append("\n");
        yara.append(" * Evidence Integrity Status: ").append(ev.evidenceIntegrityStatus().name()).append("\n");
        yara.append(" * Audit-Chain Verification Status: ").append(ev.auditChainStatus().name()).append("\n");
        yara.append(" * Application Version: ").append(nonNull(ev.applicationVersion())).append("\n");
        yara.append(" * Report Generated (UTC): ").append(effectiveTs).append("\n");
        yara.append(" * Automated Assessment: ").append(result.riskAssessment().automatedVerdict())
                .append(" (Risk ").append(result.riskScore()).append("/100)\n");
        yara.append(" */\n\n");
        yara.append("rule EmailForensics_Suspicious_").append(ruleSuffix).append(" {\n");
        yara.append("    meta:\n");
        yara.append("        author = \"Email Forensics Workbench (Draft Suggestion)\"\n");
        yara.append("        date = \"").append(escapeYara(result.analyzedAt())).append("\"\n");
        if (ev.evidenceId() != null) {
            yara.append("        evidence_id = \"").append(escapeYara(ev.evidenceId())).append("\"\n");
        }
        yara.append("        sha256 = \"").append(result.sha256()).append("\"\n");
        yara.append("        evidence_integrity = \"").append(ev.evidenceIntegrityStatus().name()).append("\"\n");
        yara.append("        audit_chain_integrity = \"").append(ev.auditChainStatus().name()).append("\"\n");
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
     * Generates draft Postfix header_checks &amp; client CIDR blocking rules (strictly labeled as analyst suggestions).
     */
    public String generatePostfixRules(AnalysisResult result) {
        return generatePostfixRules(result, CustodyHashChain.nowUtc());
    }

    public String generatePostfixRules(AnalysisResult result, String reportGeneratedAtUtc) {
        EvidenceIntegritySummary ev = resolveEvidenceSummary(result);
        String effectiveTs = (reportGeneratedAtUtc == null || reportGeneratedAtUtc.isBlank())
                ? CustodyHashChain.nowUtc()
                : reportGeneratedAtUtc;
        StringBuilder pf = new StringBuilder();
        pf.append("# ============================================================================\n");
        pf.append("# POSTFIX BLOCKING RULE SUGGESTIONS — DO NOT AUTO-APPLY WITHOUT ANALYST REVIEW\n");
        pf.append("# Evidence ID: ").append(nonNull(ev.evidenceId())).append(" | Case: ").append(nonNull(ev.caseId())).append("\n");
        pf.append("# Original Artifact: ").append(result.sourceName()).append(" (").append(ev.originalSizeBytes()).append(" bytes)\n");
        pf.append("# Original SHA-256: ").append(result.sha256()).append("\n");
        pf.append("# Integrity: ").append(ev.evidenceIntegrityStatus().name())
                .append(" | Audit Chain: ").append(ev.auditChainStatus().name())
                .append(" | App Version: ").append(nonNull(ev.applicationVersion())).append("\n");
        pf.append("# Report Generated (UTC): ").append(effectiveTs).append("\n");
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

    /**
     * Generates an exportable forensic report together with its detached {@link ReportIntegrityManifest}.
     * Re-evaluates the report using the provided {@code latestSummary} so current verification statuses
     * are reflected accurately, and calculates {@code reportSha256} strictly over the final exported bytes.
     */
    public GeneratedReportArtifact buildExportArtifact(
            AnalysisResult baseResult,
            EvidenceIntegritySummary latestSummary,
            String format
    ) {
        if (baseResult == null) {
            throw new IllegalArgumentException("AnalysisResult is required to build report export.");
        }
        String normFormat = normalizeFormat(format);
        String generatedAtUtc = CustodyHashChain.nowUtc();
        EvidenceIntegritySummary effectiveSummary = latestSummary != null ? latestSummary : resolveEvidenceSummary(baseResult);

        AnalysisResult withSummary = withIntegritySummary(baseResult, effectiveSummary);
        String baseStem = stripEmlExtension(FilenameSanitizer.sanitizeDownloadName(
                withSummary.sourceName(), "artifact.eml")) + (withSummary.piiRedacted() ? "-redacted" : "");

        String filename;
        String mediaType;
        String content;

        switch (normFormat) {
            case "MARKDOWN" -> {
                filename = baseStem + "-report.md";
                mediaType = "text/markdown";
                content = generateMarkdown(withSummary, generatedAtUtc);
            }
            case "STIX_2_1" -> {
                filename = baseStem + "-stix21.json";
                mediaType = "application/json";
                content = generateStix21Bundle(withSummary, generatedAtUtc);
            }
            case "YARA" -> {
                filename = baseStem + ".yar";
                mediaType = "text/plain";
                content = generateYaraRule(withSummary, generatedAtUtc);
            }
            case "POSTFIX" -> {
                filename = baseStem + "-postfix.cf";
                mediaType = "text/plain";
                content = generatePostfixRules(withSummary, generatedAtUtc);
            }
            case "ANALYSIS_JSON" -> {
                filename = baseStem + "-analysis.json";
                mediaType = "application/json";
                String md = generateMarkdown(withSummary, generatedAtUtc);
                String stix = generateStix21Bundle(withSummary, generatedAtUtc);
                String yara = generateYaraRule(withSummary, generatedAtUtc);
                String postfix = generatePostfixRules(withSummary, generatedAtUtc);
                AnalysisResult refreshed = new AnalysisResult(
                        withSummary.caseId(), withSummary.sourceName(), withSummary.sha256(),
                        withSummary.analyzedAt(), withSummary.processingTimeMs(),
                        withSummary.airGapped(), withSummary.piiRedacted(),
                        withSummary.subject(), withSummary.to(), withSummary.date(),
                        withSummary.messageId(), withSummary.xMailer(),
                        withSummary.from(), withSummary.returnPath(), withSummary.replyTo(),
                        withSummary.hasDomainMismatch(), withSummary.domainWarnings(),
                        withSummary.riskAssessment(), withSummary.riskScore(), withSummary.riskLevel(),
                        withSummary.categoryScores(), withSummary.socVerdict(),
                        withSummary.mitreTechniques(), withSummary.findings(), withSummary.correlations(),
                        withSummary.timeline(), withSummary.iocGraph(), withSummary.receivedHops(),
                        withSummary.orderedIpAddresses(), withSummary.authenticationResults(),
                        withSummary.dkimVerifications(), withSummary.arcValidation(),
                        withSummary.liveDns(), withSummary.rdapChecks(), withSummary.extractedLinks(),
                        withSummary.trackingPixels(), withSummary.qrCodeFindings(),
                        withSummary.attachments(), withSummary.mimeTree(), withSummary.multipartMismatch(),
                        withSummary.multipartSimilarity(), withSummary.htmlFindings(), withSummary.htmlBodyPreview(),
                        withSummary.fakeReplyThread(), withSummary.vtEnabled(), withSummary.abuseIpDbEnabled(),
                        withSummary.allHeaders(), withSummary.rawHeaderLines(),
                        md, stix, yara, postfix, withSummary.externalLookups(),
                        withSummary.evidenceId(), effectiveSummary, withSummary.intelDisagreements()
                );
                try {
                    content = mapper.writeValueAsString(refreshed);
                } catch (Exception e) {
                    throw new IllegalStateException("Failed to serialize analysis JSON export.", e);
                }
            }
            default -> throw new IllegalArgumentException("Unsupported export format: " + format);
        }

        byte[] utf8Bytes = content.getBytes(StandardCharsets.UTF_8);
        String reportSha256 = EmailHeaderUtils.sha256Hex(utf8Bytes);

        ReportIntegrityManifest manifest = new ReportIntegrityManifest(
                UUID.randomUUID().toString().toLowerCase(Locale.ROOT),
                normFormat,
                filename,
                reportSha256,
                utf8Bytes.length,
                generatedAtUtc,
                effectiveSummary.applicationVersion() != null
                        ? effectiveSummary.applicationVersion()
                        : ApplicationVersion.current(),
                effectiveSummary.evidenceId(),
                effectiveSummary.caseId(),
                effectiveSummary.originalSha256(),
                effectiveSummary.evidenceIntegrityStatus(),
                effectiveSummary.auditChainStatus(),
                withSummary.piiRedacted()
        );

        return new GeneratedReportArtifact(normFormat, filename, mediaType, content, utf8Bytes, manifest);
    }

    public static String normalizeFormat(String rawFormat) {
        if (rawFormat == null || rawFormat.isBlank()) {
            throw new IllegalArgumentException("Report export format is required.");
        }
        String u = rawFormat.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        return switch (u) {
            case "MD", "MARKDOWN" -> "MARKDOWN";
            case "STIX", "STIX21", "STIX_2_1", "STIX_JSON" -> "STIX_2_1";
            case "YAR", "YARA" -> "YARA";
            case "CF", "POSTFIX" -> "POSTFIX";
            case "JSON", "ANALYSIS_JSON", "RAW_JSON" -> "ANALYSIS_JSON";
            default -> throw new IllegalArgumentException("Unsupported report export format: " + rawFormat);
        };
    }

    private static EvidenceIntegritySummary resolveEvidenceSummary(AnalysisResult result) {
        if (result.evidenceIntegrity() != null) {
            return result.evidenceIntegrity();
        }
        return new EvidenceIntegritySummary(
                result.evidenceId(),
                result.caseId(),
                result.sourceName(),
                0L,
                result.sha256(),
                null,
                null,
                null,
                null,
                result.analyzedAt(),
                EvidenceIntegrityStatus.NOT_VERIFIED,
                null,
                AuditChainStatus.NOT_VERIFIED,
                null,
                ApplicationVersion.current()
        );
    }

    private static AnalysisResult withIntegritySummary(AnalysisResult r, EvidenceIntegritySummary summary) {
        return new AnalysisResult(
                summary.caseId() != null ? summary.caseId() : r.caseId(),
                r.sourceName(), r.sha256(), r.analyzedAt(), r.processingTimeMs(), r.airGapped(), r.piiRedacted(),
                r.subject(), r.to(), r.date(), r.messageId(), r.xMailer(),
                r.from(), r.returnPath(), r.replyTo(), r.hasDomainMismatch(), r.domainWarnings(),
                r.riskAssessment(), r.riskScore(), r.riskLevel(),
                r.categoryScores(), r.socVerdict(),
                r.mitreTechniques(), r.findings(), r.correlations(),
                r.timeline(), r.iocGraph(), r.receivedHops(), r.orderedIpAddresses(),
                r.authenticationResults(), r.dkimVerifications(), r.arcValidation(),
                r.liveDns(), r.rdapChecks(), r.extractedLinks(), r.trackingPixels(), r.qrCodeFindings(),
                r.attachments(), r.mimeTree(), r.multipartMismatch(),
                r.multipartSimilarity(), r.htmlFindings(), r.htmlBodyPreview(),
                r.fakeReplyThread(), r.vtEnabled(), r.abuseIpDbEnabled(),
                r.allHeaders(), r.rawHeaderLines(),
                r.markdownReport(), r.stixBundleJson(), r.yaraRule(), r.postfixRules(),
                r.externalLookups(),
                summary.evidenceId() != null ? summary.evidenceId() : r.evidenceId(),
                summary,
                r.intelDisagreements()
        );
    }

    private static String stripEmlExtension(String name) {
        return name.toLowerCase(Locale.ROOT).endsWith(".eml")
                ? name.substring(0, name.length() - 4)
                : name;
    }

    private void addFileStix(
            List<Map<String, Object>> objects, List<String> refs, String identityId, String now,
            String filename, String sha256, long sizeBytes, boolean suspicious, List<MitreTechnique> mitre
    ) {
        String scoId = "file--" + UUID.randomUUID();
        Map<String, Object> fileSco = new LinkedHashMap<>();
        fileSco.put("type", "file");
        fileSco.put("spec_version", "2.1");
        fileSco.put("id", scoId);
        fileSco.put("name", filename);
        if (sizeBytes > 0) {
            fileSco.put("size", sizeBytes);
        }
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
