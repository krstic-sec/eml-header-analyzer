package com.eml.analyzer.controller;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.CaseRecord;
import com.eml.analyzer.model.ChainOfCustodyEvent;
import com.eml.analyzer.model.EvidenceRecord;
import com.eml.analyzer.service.CaseManagementService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * REST API for local forensic case management (analyst workflow).
 * Cases are created automatically by {@code EmlHeaderParserService} on every analysis;
 * this controller exposes listing, analyst verdicts, notes, per-finding triage and deletion.
 */
@RestController
@RequestMapping("/api/cases")
public class CaseController {

    private final CaseManagementService caseService;

    public CaseController(CaseManagementService caseService) {
        this.caseService = caseService;
    }

    public record VerdictRequest(String investigationStatus, String analystVerdict, String reasoning) {}

    public record NoteRequest(String author, String content) {}

    public record FindingReviewRequest(String classification) {}

    public record AssociateEvidenceRequest(String evidenceId, String note) {}

    @GetMapping
    public List<CaseRecord> listCases() {
        return caseService.listCases();
    }

    @GetMapping("/{caseId}")
    public ResponseEntity<CaseRecord> getCase(@PathVariable String caseId) {
        return caseService.getCase(caseId)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> new CaseNotFoundException(caseId));
    }

    @GetMapping("/{caseId}/analysis")
    public ResponseEntity<AnalysisResult> getCaseAnalysis(@PathVariable String caseId) {
        requireCase(caseId);
        return caseService.getCaseAnalysis(caseId)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> new CaseNotFoundException(caseId + " (full analysis snapshot unavailable)"));
    }

    @PutMapping(value = "/{caseId}/verdict", consumes = MediaType.APPLICATION_JSON_VALUE)
    public CaseRecord updateVerdict(@PathVariable String caseId, @RequestBody VerdictRequest req) {
        if (req == null) throw new IllegalArgumentException("Verdict payload is required.");
        requireCase(caseId);
        return caseService.updateAnalystVerdict(caseId, req.investigationStatus(), req.analystVerdict(), req.reasoning());
    }

    @PostMapping(value = "/{caseId}/notes", consumes = MediaType.APPLICATION_JSON_VALUE)
    public CaseRecord addNote(@PathVariable String caseId, @RequestBody NoteRequest req) {
        if (req == null) throw new IllegalArgumentException("Note payload is required.");
        requireCase(caseId);
        return caseService.addNote(caseId, req.author(), req.content());
    }

    @PutMapping(value = "/{caseId}/findings/{findingId}", consumes = MediaType.APPLICATION_JSON_VALUE)
    public CaseRecord reviewFinding(@PathVariable String caseId, @PathVariable String findingId,
                                    @RequestBody FindingReviewRequest req) {
        if (req == null) throw new IllegalArgumentException("Classification payload is required.");
        CaseRecord current = requireCase(caseId);
        boolean known = current.findings() != null && current.findings().stream().anyMatch(f -> f.id().equals(findingId));
        if (!known) throw new IllegalArgumentException("Finding " + findingId + " does not belong to case " + caseId);
        return caseService.reviewFinding(caseId, findingId, req.classification());
    }

    @GetMapping("/{caseId}/evidence")
    public List<EvidenceRecord> getCaseEvidence(@PathVariable String caseId) {
        requireCase(caseId);
        return caseService.getCaseEvidence(caseId);
    }

    @PostMapping(value = "/{caseId}/evidence", consumes = MediaType.APPLICATION_JSON_VALUE)
    public EvidenceRecord associateEvidenceWithCase(
            @PathVariable String caseId,
            @RequestBody AssociateEvidenceRequest req
    ) {
        if (req == null || req.evidenceId() == null || req.evidenceId().isBlank()) {
            throw new IllegalArgumentException("evidenceId is required.");
        }
        requireCase(caseId);
        return caseService.associateEvidenceWithCase(caseId, req.evidenceId(), req.note());
    }

    @GetMapping("/{caseId}/custody")
    public List<ChainOfCustodyEvent> getCaseCustodyHistory(@PathVariable String caseId) {
        requireCase(caseId);
        return caseService.getCaseCustodyEvents(caseId);
    }

    @GetMapping("/{caseId}/export")
    public ResponseEntity<CaseRecord> exportCase(@PathVariable String caseId) {
        CaseRecord rec = requireCase(caseId);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + rec.caseId() + ".json\"")
                .contentType(MediaType.APPLICATION_JSON)
                .body(rec);
    }

    @DeleteMapping("/{caseId}")
    public ResponseEntity<Void> deleteCase(@PathVariable String caseId) {
        requireCase(caseId);
        caseService.deleteCase(caseId);
        return ResponseEntity.noContent().build();
    }

    private CaseRecord requireCase(String caseId) {
        return caseService.getCase(caseId).orElseThrow(() -> new CaseNotFoundException(caseId));
    }

    static class CaseNotFoundException extends RuntimeException {
        CaseNotFoundException(String id) {
            super("Case not found: " + id);
        }
    }

    @ExceptionHandler(CaseNotFoundException.class)
    public ResponseEntity<Map<String, String>> handleNotFound(CaseNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", String.valueOf(ex.getMessage())));
    }
}
