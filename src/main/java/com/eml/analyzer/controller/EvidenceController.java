package com.eml.analyzer.controller;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.AuditChainVerificationResult;
import com.eml.analyzer.model.ChainOfCustodyEvent;
import com.eml.analyzer.model.EvidenceIntegritySummary;
import com.eml.analyzer.model.EvidenceIntegrityVerificationResult;
import com.eml.analyzer.model.EvidenceRecord;
import com.eml.analyzer.model.EvidenceVerificationSummary;
import com.eml.analyzer.model.ReportIntegrityManifest;
import com.eml.analyzer.service.CaseManagementService;
import com.eml.analyzer.service.EvidenceCustodyService;
import com.eml.analyzer.service.EvidenceIntegrityService;
import com.eml.analyzer.service.EvidenceNotFoundException;
import com.eml.analyzer.service.PiiRedactionService;
import com.eml.analyzer.service.ReportExportService;
import com.eml.analyzer.service.ReportExportService.GeneratedReportArtifact;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * REST API for Evidence Management, Integrity Verification, Chain of Custody History,
 * Case Association, and Detached-Manifest Report Exports.
 *
 * <p>Security boundaries:
 * <ul>
 *   <li>All endpoints run behind {@code LocalApiSecurityFilter} (loopback/Host/Origin/CSRF or remote Bearer auth).</li>
 *   <li>All Evidence IDs and Case IDs are strictly validated against traversal and malformed syntax.</li>
 *   <li>Raw {@code .eml} evidence bytes and internal host filesystem paths are never exposed.</li>
 *   <li>Acquisition hashes and historical Chain of Custody events cannot be modified or deleted by clients.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/evidence")
public class EvidenceController {

    private final EvidenceCustodyService custodyService;
    private final EvidenceIntegrityService integrityService;
    private final CaseManagementService caseManagementService;
    private final ReportExportService reportExportService;
    private final PiiRedactionService piiRedactionService;

    public EvidenceController(
            EvidenceCustodyService custodyService,
            EvidenceIntegrityService integrityService,
            CaseManagementService caseManagementService,
            ReportExportService reportExportService,
            PiiRedactionService piiRedactionService
    ) {
        this.custodyService = custodyService;
        this.integrityService = integrityService;
        this.caseManagementService = caseManagementService;
        this.reportExportService = reportExportService;
        this.piiRedactionService = piiRedactionService;
    }

    public record AssociateCaseRequest(String caseId, String note) {}

    public record CorrectiveEventRequest(
            String referencedEventId,
            String description,
            Map<String, String> metadata
    ) {}

    public record ExportReportRequest(String format, Boolean redactPii) {}

    public record ExportReportResponse(
            String format,
            String filename,
            String mediaType,
            String content,
            ReportIntegrityManifest manifest,
            String recordedAuditEventId
    ) {}

    @GetMapping
    public List<EvidenceRecord> listEvidence() {
        return custodyService.listEvidence();
    }

    @GetMapping("/{evidenceId}")
    public EvidenceRecord getEvidence(@PathVariable String evidenceId) {
        return custodyService.requireEvidence(evidenceId);
    }

    @GetMapping("/{evidenceId}/custody")
    public List<ChainOfCustodyEvent> getCustodyHistory(@PathVariable String evidenceId) {
        return custodyService.getCustodyEvents(evidenceId);
    }

    @GetMapping("/{evidenceId}/verification")
    public EvidenceVerificationSummary getVerificationSummary(@PathVariable String evidenceId) {
        return integrityService.getVerificationSummary(evidenceId);
    }

    @PostMapping("/{evidenceId}/verify-integrity")
    public EvidenceIntegrityVerificationResult verifyOriginalEvidence(@PathVariable String evidenceId) {
        return integrityService.verifyOriginalEvidence(evidenceId);
    }

    @PostMapping("/{evidenceId}/verify-audit-chain")
    public AuditChainVerificationResult verifyAuditChain(@PathVariable String evidenceId) {
        return integrityService.verifyAuditChain(evidenceId);
    }

    @PostMapping(value = "/{evidenceId}/associate-case", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> associateWithCase(
            @PathVariable String evidenceId,
            @RequestBody AssociateCaseRequest req
    ) {
        if (req == null || req.caseId() == null || req.caseId().isBlank()) {
            throw new IllegalArgumentException("Target caseId is required.");
        }
        if (caseManagementService.getCase(req.caseId()).isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("error", "Case not found: " + req.caseId()));
        }
        EvidenceRecord updated = caseManagementService.associateEvidenceWithCase(
                req.caseId(), evidenceId, req.note());
        return ResponseEntity.ok(updated);
    }

    @PostMapping(value = "/{evidenceId}/corrective-event", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ChainOfCustodyEvent appendCorrectiveEvent(
            @PathVariable String evidenceId,
            @RequestBody CorrectiveEventRequest req
    ) {
        if (req == null || req.referencedEventId() == null || req.referencedEventId().isBlank()) {
            throw new IllegalArgumentException("referencedEventId is required for a corrective event.");
        }
        return custodyService.appendCorrectiveEvent(
                evidenceId,
                req.referencedEventId(),
                req.description(),
                req.metadata()
        );
    }

    @GetMapping("/{evidenceId}/analysis")
    public ResponseEntity<AnalysisResult> getEvidenceAnalysis(@PathVariable String evidenceId) {
        custodyService.requireEvidence(evidenceId);
        return caseManagementService.getEvidenceAnalysis(evidenceId, true)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> new EvidenceNotFoundException(
                        evidenceId + " (derived analysis snapshot unavailable)"));
    }

    @PostMapping(value = "/{evidenceId}/export", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> exportEvidenceReport(
            @PathVariable String evidenceId,
            @RequestBody ExportReportRequest req
    ) {
        if (req == null || req.format() == null || req.format().isBlank()) {
            throw new IllegalArgumentException("Export format is required.");
        }
        EvidenceRecord rec = custodyService.requireEvidence(evidenceId);
        AnalysisResult savedAnalysis = caseManagementService.getEvidenceAnalysis(rec.evidenceId(), false)
                .orElse(null);
        if (savedAnalysis == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", "No completed analysis snapshot available to export for evidence " + rec.evidenceId() + "."));
        }

        AnalysisResult targetAnalysis = Boolean.TRUE.equals(req.redactPii())
                ? piiRedactionService.redact(savedAnalysis)
                : savedAnalysis;

        String analyzedUtc = targetAnalysis.evidenceIntegrity() != null
                && targetAnalysis.evidenceIntegrity().analyzedAtUtc() != null
                ? targetAnalysis.evidenceIntegrity().analyzedAtUtc()
                : targetAnalysis.analyzedAt();
        EvidenceIntegritySummary freshSummary = custodyService.buildIntegritySummary(
                rec,
                rec.associatedCaseId() != null ? rec.associatedCaseId() : targetAnalysis.caseId(),
                analyzedUtc
        );

        GeneratedReportArtifact generated = reportExportService.buildExportArtifact(
                targetAnalysis,
                freshSummary,
                req.format()
        );
        ChainOfCustodyEvent auditEvent = custodyService.recordReportExported(generated.manifest());

        return ResponseEntity.ok(new ExportReportResponse(
                generated.format(),
                generated.filename(),
                generated.mediaType(),
                generated.content(),
                generated.manifest(),
                auditEvent.eventId()
        ));
    }

    @GetMapping("/{evidenceId}/manifests")
    public List<ReportIntegrityManifest> listEvidenceReportManifests(@PathVariable String evidenceId) {
        return custodyService.listManifestsForEvidence(evidenceId);
    }
}
