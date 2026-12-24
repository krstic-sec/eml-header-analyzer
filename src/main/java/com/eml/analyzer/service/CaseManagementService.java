package com.eml.analyzer.service;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.CaseRecord;
import com.eml.analyzer.model.CaseRecord.AnalystNote;
import com.eml.analyzer.model.ChainOfCustodyEvent;
import com.eml.analyzer.model.EvidenceIntegritySummary;
import com.eml.analyzer.model.EvidenceRecord;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.security.FilenameSanitizer;
import com.eml.analyzer.util.CustodyHashChain;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * Persistent local forensic case management integrated with {@link EvidenceCustodyService}:
 * <ul>
 *   <li>{@code evidence/objects/<evidenceId>.eml} — Immutable write-once original artifact bytes.</li>
 *   <li>{@code evidence/records/<evidenceId>.json} &amp; {@code evidence/audit/<evidenceId>.jsonl} — Evidence acquisition metadata and hash-linked Chain of Custody.</li>
 *   <li>{@code cases/CASE-<SHA256_12>.json} — {@link CaseRecord} metadata, linked {@code evidenceIds}, and analyst triage workflow.</li>
 *   <li>{@code reports/CASE-<SHA256_12>-full.json} &amp; {@code reports/evidence-<evidenceId>-full.json} — Derived {@link AnalysisResult} snapshots.</li>
 * </ul>
 */
@Service
public class CaseManagementService {

    private static final Logger log = LoggerFactory.getLogger(CaseManagementService.class);

    private final Path casesDir;
    private final Path reportsDir;
    private final Path evidenceDir;
    private final ObjectMapper mapper;
    private final EvidenceCustodyService evidenceCustodyService;
    private final ConcurrentHashMap<String, ReentrantLock> caseLocks = new ConcurrentHashMap<>();

    @Autowired
    public CaseManagementService(
            @Value("${app.cases.dir:${user.home}/EML-Forensics-Data/cases}") String casesDirPath,
            @Value("${app.reports.dir:${user.home}/EML-Forensics-Data/reports}") String reportsDirPath,
            @Value("${app.evidence.dir:${user.home}/EML-Forensics-Data/evidence}") String evidenceDirPath,
            ObjectMapper objectMapper,
            EvidenceCustodyService evidenceCustodyService
    ) {
        this.casesDir = Path.of(casesDirPath).toAbsolutePath().normalize();
        this.reportsDir = Path.of(reportsDirPath).toAbsolutePath().normalize();
        this.evidenceDir = Path.of(evidenceDirPath).toAbsolutePath().normalize();
        this.mapper = objectMapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        this.evidenceCustodyService = Objects.requireNonNull(evidenceCustodyService, "evidenceCustodyService");
        try {
            Files.createDirectories(this.casesDir);
            Files.createDirectories(this.reportsDir);
            Files.createDirectories(this.evidenceDir);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize persistent storage directories.", e);
        }
    }

    public CaseManagementService(
            String casesDirPath,
            String reportsDirPath,
            String evidenceDirPath,
            ObjectMapper objectMapper
    ) {
        this(
                casesDirPath,
                reportsDirPath,
                evidenceDirPath,
                objectMapper,
                new EvidenceCustodyService(evidenceDirPath, reportsDirPath, objectMapper)
        );
    }

    public CaseManagementService(String casesDirPath, String reportsDirPath, ObjectMapper objectMapper) {
        this(
                casesDirPath,
                reportsDirPath,
                Path.of(casesDirPath).toAbsolutePath().normalize().resolveSibling("evidence").toString(),
                objectMapper
        );
    }

    public CaseManagementService(String casesDirPath, ObjectMapper objectMapper) {
        this(
                casesDirPath,
                Path.of(casesDirPath).toAbsolutePath().normalize().resolveSibling("reports").toString(),
                Path.of(casesDirPath).toAbsolutePath().normalize().resolveSibling("evidence").toString(),
                objectMapper
        );
    }

    public EvidenceCustodyService getEvidenceCustodyService() {
        return evidenceCustodyService;
    }

    public CaseRecord createOrUpdateFromAnalysis(AnalysisResult result) {
        return createOrUpdateFromAnalysis(result, null);
    }

    public CaseRecord createOrUpdateFromAnalysis(AnalysisResult result, OriginalArtifact originalArtifact) {
        String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        String rawCaseId = (result.caseId() != null && !result.caseId().isBlank())
                ? result.caseId()
                : "CASE-" + result.sha256().substring(0, 12).toUpperCase();
        String caseId = FilenameSanitizer.sanitizeCaseId(rawCaseId);

        String resolvedEvidenceId = (result.evidenceId() != null && !result.evidenceId().isBlank())
                ? FilenameSanitizer.sanitizeEvidenceId(result.evidenceId())
                : null;
        if (resolvedEvidenceId == null && originalArtifact != null) {
            resolvedEvidenceId = evidenceCustodyService.acquireEvidence(originalArtifact).record().evidenceId();
        }
        if (resolvedEvidenceId != null) {
            evidenceCustodyService.associateWithCase(
                    resolvedEvidenceId, caseId, "Automated analysis case association");
        }

        final String finalEvidenceId = resolvedEvidenceId;
        return withCaseLock(caseId, () -> {
            Optional<CaseRecord> existing = getCase(caseId);
            List<String> iocs = collectIocSummary(result);

            Set<String> mergedEvidenceIds = new LinkedHashSet<>();
            existing.ifPresent(prev -> mergedEvidenceIds.addAll(prev.evidenceIds()));
            if (finalEvidenceId != null) {
                mergedEvidenceIds.add(finalEvidenceId);
            }

            CaseRecord record;
            if (existing.isPresent()) {
                CaseRecord prev = existing.get();
                record = new CaseRecord(
                        prev.caseId(),
                        prev.createdAt(),
                        now,
                        result.sourceName(),
                        result.sha256(),
                        result.subject(),
                        result.from() != null ? result.from().email() : null,
                        result.riskScore(),
                        result.riskLevel(),
                        result.riskAssessment().automatedVerdict(),
                        prev.investigationStatus(),
                        prev.analystVerdict(),
                        prev.analystReasoning(),
                        prev.notes(),
                        prev.findingReviews(),
                        result.findings(),
                        iocs,
                        List.copyOf(mergedEvidenceIds)
                );
            } else {
                record = new CaseRecord(
                        caseId,
                        now,
                        now,
                        result.sourceName(),
                        result.sha256(),
                        result.subject(),
                        result.from() != null ? result.from().email() : null,
                        result.riskScore(),
                        result.riskLevel(),
                        result.riskAssessment().automatedVerdict(),
                        "OPEN",
                        "UNASSIGNED",
                        "",
                        List.of(),
                        Map.of(),
                        result.findings(),
                        iocs,
                        List.copyOf(mergedEvidenceIds)
                );
            }

            saveCase(record);
            saveFullAnalysis(caseId, result);
            if (finalEvidenceId != null) {
                saveEvidenceAnalysis(finalEvidenceId, result);
            }
            return record;
        });
    }

    /**
     * Associates or reassigns an existing preserved evidence item to an existing forensic case.
     * Records Chain of Custody events on the evidence item and adds an audit note on any prior case
     * so evidence never silently disappears from a case.
     */
    public EvidenceRecord associateEvidenceWithCase(String targetCaseId, String evidenceId, String note) {
        String safeTargetCaseId = FilenameSanitizer.sanitizeCaseId(targetCaseId);
        String safeEvidenceId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);

        if (getCase(safeTargetCaseId).isEmpty()) {
            throw new IllegalArgumentException("Case not found: " + safeTargetCaseId);
        }
        EvidenceRecord before = evidenceCustodyService.requireEvidence(safeEvidenceId);
        String previousCaseId = before.associatedCaseId();

        EvidenceRecord updatedEvidence = evidenceCustodyService.associateWithCase(
                safeEvidenceId, safeTargetCaseId, note);

        String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());

        withCaseLock(safeTargetCaseId, () -> {
            CaseRecord target = getCase(safeTargetCaseId)
                    .orElseThrow(() -> new IllegalArgumentException("Case not found: " + safeTargetCaseId));
            Set<String> evIds = new LinkedHashSet<>(target.evidenceIds());
            evIds.add(safeEvidenceId);
            CaseRecord updatedTarget = new CaseRecord(
                    target.caseId(), target.createdAt(), now, target.sourceFilename(), target.artifactSha256(),
                    target.subject(), target.fromAddress(), target.riskScore(), target.riskLevel(),
                    target.automatedVerdict(), target.investigationStatus(), target.analystVerdict(),
                    target.analystReasoning(), target.notes(), target.findingReviews(), target.findings(),
                    target.iocSummary(), List.copyOf(evIds)
            );
            saveCase(updatedTarget);
            return updatedTarget;
        });

        if (previousCaseId != null && !previousCaseId.equals(safeTargetCaseId)) {
            withCaseLock(previousCaseId, () -> {
                getCase(previousCaseId).ifPresent(prevCase -> {
                    List<String> remaining = prevCase.evidenceIds().stream()
                            .filter(id -> !id.equals(safeEvidenceId))
                            .toList();
                    List<AnalystNote> updatedNotes = new ArrayList<>(prevCase.notes());
                    updatedNotes.add(new AnalystNote(
                            "NOTE-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase(),
                            CustodyHashChain.nowUtc(),
                            "CUSTODY_AUDIT",
                            "Evidence " + safeEvidenceId + " (" + before.originalFilename()
                                    + ") reassigned to case " + safeTargetCaseId + "."
                    ));
                    CaseRecord updatedPrev = new CaseRecord(
                            prevCase.caseId(), prevCase.createdAt(), now, prevCase.sourceFilename(),
                            prevCase.artifactSha256(), prevCase.subject(), prevCase.fromAddress(),
                            prevCase.riskScore(), prevCase.riskLevel(), prevCase.automatedVerdict(),
                            prevCase.investigationStatus(), prevCase.analystVerdict(), prevCase.analystReasoning(),
                            updatedNotes, prevCase.findingReviews(), prevCase.findings(), prevCase.iocSummary(),
                            remaining
                    );
                    saveCase(updatedPrev);
                });
                return null;
            });
        }

        return updatedEvidence;
    }

    public List<EvidenceRecord> getCaseEvidence(String caseId) {
        String safeCaseId = FilenameSanitizer.sanitizeCaseId(caseId);
        CaseRecord rec = getCase(safeCaseId)
                .orElseThrow(() -> new IllegalArgumentException("Case not found: " + safeCaseId));

        Map<String, EvidenceRecord> unique = new LinkedHashMap<>();
        for (String evId : rec.evidenceIds()) {
            try {
                evidenceCustodyService.getEvidence(evId).ifPresent(ev -> unique.put(ev.evidenceId(), ev));
            } catch (IllegalArgumentException ignored) {
            }
        }
        for (EvidenceRecord ev : evidenceCustodyService.listEvidenceForCase(safeCaseId)) {
            unique.putIfAbsent(ev.evidenceId(), ev);
        }
        return new ArrayList<>(unique.values());
    }

    public List<ChainOfCustodyEvent> getCaseCustodyEvents(String caseId) {
        String safeCaseId = FilenameSanitizer.sanitizeCaseId(caseId);
        CaseRecord rec = getCase(safeCaseId)
                .orElseThrow(() -> new IllegalArgumentException("Case not found: " + safeCaseId));
        return evidenceCustodyService.getCustodyEventsForCase(safeCaseId, rec.evidenceIds());
    }

    /**
     * Write-once preservation compatibility helper delegating to {@link EvidenceCustodyService}.
     */
    public void preserveOriginalArtifact(String caseId, OriginalArtifact artifact) {
        if (artifact == null) return;
        String safeCaseId = FilenameSanitizer.sanitizeCaseId(caseId);
        EvidenceRecord ev = evidenceCustodyService.acquireEvidence(artifact).record();
        evidenceCustodyService.associateWithCase(ev.evidenceId(), safeCaseId, "Preserved original artifact");
    }

    /**
     * Retrieves a fresh copy of the preserved original artifact bytes for the given case,
     * verifying its SHA-256 against the recorded acquisition hash.
     */
    public Optional<byte[]> getOriginalArtifactBytes(String caseId) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Optional<CaseRecord> recOpt = getCase(safeId);
        if (recOpt.isEmpty()) {
            return Optional.empty();
        }
        CaseRecord rec = recOpt.get();

        // 1. Resolve via Phase 3 EvidenceCustodyService (matching primary SHA-256 first, then linked evidenceIds)
        if (rec.artifactSha256() != null) {
            Optional<EvidenceRecord> bySha = evidenceCustodyService.findBySha256(rec.artifactSha256());
            if (bySha.isPresent()) {
                return evidenceCustodyService.getVerifiedOriginalBytes(bySha.get().evidenceId(), true);
            }
        }
        for (String evId : rec.evidenceIds()) {
            Optional<byte[]> bytes = evidenceCustodyService.getVerifiedOriginalBytes(evId, true);
            if (bytes.isPresent()) {
                return bytes;
            }
        }

        // 2. Legacy pre-Phase-3 fallback (evidence/CASE-<ID>.eml)
        Path legacyTarget = FilenameSanitizer.resolveSafeChild(evidenceDir, safeId + ".eml");
        if (!Files.exists(legacyTarget)) {
            return Optional.empty();
        }
        try {
            byte[] bytes = Files.readAllBytes(legacyTarget);
            if (rec.artifactSha256() != null) {
                String diskSha = EmailHeaderUtils.sha256Hex(bytes);
                if (!diskSha.equalsIgnoreCase(rec.artifactSha256())) {
                    log.error("Forensic integrity alert: stored legacy evidence {} SHA-256 ({}) differs from case record ({})",
                            legacyTarget.getFileName(), diskSha, rec.artifactSha256());
                    throw new SecurityException("Stored evidence integrity check failed for case " + safeId);
                }
            }
            return Optional.of(bytes);
        } catch (IOException e) {
            log.warn("Failed to read preserved legacy evidence {}: {}", legacyTarget.getFileName(), e.toString());
            return Optional.empty();
        }
    }

    public void saveFullAnalysis(String caseId, AnalysisResult result) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path target = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json");
        Path tmp = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json.tmp." + System.nanoTime());
        writeJsonAtomically(tmp, target, result);
    }

    public void saveEvidenceAnalysis(String evidenceId, AnalysisResult result) {
        String safeEvidenceId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        Path target = FilenameSanitizer.resolveSafeChild(reportsDir, "evidence-" + safeEvidenceId + "-full.json");
        Path tmp = FilenameSanitizer.resolveSafeChild(
                reportsDir, "evidence-" + safeEvidenceId + "-full.json.tmp." + System.nanoTime());
        writeJsonAtomically(tmp, target, result);
    }

    public Optional<AnalysisResult> getCaseAnalysis(String caseId) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path file = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json");
        if (!Files.exists(file)) return Optional.empty();
        try {
            AnalysisResult saved = mapper.readValue(file.toFile(), AnalysisResult.class);
            return Optional.of(refreshAnalysisIntegritySummary(saved, "REOPEN_CASE_ANALYSIS"));
        } catch (IOException e) {
            log.warn("Failed to deserialize saved analysis report {}: {}", file.getFileName(), e.toString());
            return Optional.empty();
        }
    }

    public Optional<AnalysisResult> getEvidenceAnalysis(String evidenceId, boolean recordAccessEvent) {
        String safeEvidenceId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        EvidenceRecord ev = evidenceCustodyService.requireEvidence(safeEvidenceId);

        Path evReport = FilenameSanitizer.resolveSafeChild(reportsDir, "evidence-" + safeEvidenceId + "-full.json");
        if (Files.exists(evReport)) {
            try {
                AnalysisResult saved = mapper.readValue(evReport.toFile(), AnalysisResult.class);
                return Optional.of(refreshAnalysisIntegritySummary(
                        saved, recordAccessEvent ? "REOPEN_EVIDENCE_ANALYSIS" : null));
            } catch (IOException e) {
                log.warn("Failed to deserialize saved evidence analysis {}: {}", evReport.getFileName(), e.toString());
            }
        }

        if (ev.associatedCaseId() != null) {
            String safeCaseId = FilenameSanitizer.sanitizeCaseId(ev.associatedCaseId());
            Path caseReport = FilenameSanitizer.resolveSafeChild(reportsDir, safeCaseId + "-full.json");
            if (Files.exists(caseReport)) {
                try {
                    AnalysisResult saved = mapper.readValue(caseReport.toFile(), AnalysisResult.class);
                    if (ev.originalSha256().equalsIgnoreCase(saved.sha256())) {
                        return Optional.of(refreshAnalysisIntegritySummary(
                                saved, recordAccessEvent ? "REOPEN_EVIDENCE_ANALYSIS" : null));
                    }
                } catch (IOException e) {
                    log.warn("Failed to read fallback case analysis {}: {}", caseReport.getFileName(), e.toString());
                }
            }
        }
        return Optional.empty();
    }

    public List<CaseRecord> listCases() {
        List<CaseRecord> list = new ArrayList<>();
        try (Stream<Path> stream = Files.list(casesDir)) {
            stream.filter(p -> p.getFileName().toString().endsWith(".json")).forEach(p -> {
                try {
                    list.add(mapper.readValue(p.toFile(), CaseRecord.class));
                } catch (IOException e) {
                    log.warn("Skipping corrupted case file {}: {}", p.getFileName(), e.toString());
                }
            });
        } catch (IOException e) {
            log.warn("Failed to list cases directory: {}", e.toString());
        }
        list.sort(Comparator.comparing(CaseRecord::updatedAt).reversed());
        return list;
    }

    public Optional<CaseRecord> getCase(String caseId) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path file = FilenameSanitizer.resolveSafeChild(casesDir, safeId + ".json");
        if (!Files.exists(file)) return Optional.empty();
        try {
            return Optional.of(mapper.readValue(file.toFile(), CaseRecord.class));
        } catch (IOException e) {
            log.warn("Failed to deserialize case file {}: {}", file.getFileName(), e.toString());
            return Optional.empty();
        }
    }

    public CaseRecord updateAnalystVerdict(String caseId, String investigationStatus, String analystVerdict, String reasoning) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        return withCaseLock(safeId, () -> {
            CaseRecord current = getCase(safeId).orElseThrow(() -> new IllegalArgumentException("Case not found: " + safeId));
            String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
            String status = validateEnum(investigationStatus, Set.of("OPEN", "IN_REVIEW", "CLOSED"), current.investigationStatus());
            String verdict = validateEnum(analystVerdict, Set.of("UNASSIGNED", "BENIGN", "SUSPICIOUS", "MALICIOUS"), current.analystVerdict());

            CaseRecord updated = new CaseRecord(
                    current.caseId(), current.createdAt(), now, current.sourceFilename(), current.artifactSha256(),
                    current.subject(), current.fromAddress(), current.riskScore(), current.riskLevel(), current.automatedVerdict(),
                    status, verdict, reasoning != null ? reasoning.trim() : "",
                    current.notes(), current.findingReviews(), current.findings(), current.iocSummary(),
                    current.evidenceIds()
            );
            saveCase(updated);
            return updated;
        });
    }

    public CaseRecord addNote(String caseId, String author, String content) {
        if (content == null || content.isBlank()) {
            throw new IllegalArgumentException("Analyst note cannot be empty.");
        }
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        return withCaseLock(safeId, () -> {
            CaseRecord current = getCase(safeId).orElseThrow(() -> new IllegalArgumentException("Case not found: " + safeId));
            String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
            List<AnalystNote> notes = new ArrayList<>(current.notes());
            notes.add(new AnalystNote(
                    "NOTE-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase(),
                    now,
                    (author == null || author.isBlank()) ? "SOC Analyst" : author.trim(),
                    content.trim()
            ));
            CaseRecord updated = new CaseRecord(
                    current.caseId(), current.createdAt(), now, current.sourceFilename(), current.artifactSha256(),
                    current.subject(), current.fromAddress(), current.riskScore(), current.riskLevel(), current.automatedVerdict(),
                    current.investigationStatus(), current.analystVerdict(), current.analystReasoning(),
                    notes, current.findingReviews(), current.findings(), current.iocSummary(),
                    current.evidenceIds()
            );
            saveCase(updated);
            return updated;
        });
    }

    public CaseRecord reviewFinding(String caseId, String findingId, String classification) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        return withCaseLock(safeId, () -> {
            CaseRecord current = getCase(safeId).orElseThrow(() -> new IllegalArgumentException("Case not found: " + safeId));
            String validClass = validateEnum(classification, Set.of("UNREVIEWED", "BENIGN", "SUSPICIOUS", "MALICIOUS"), "UNREVIEWED");
            Map<String, String> reviews = new LinkedHashMap<>(current.findingReviews());
            reviews.put(findingId, validClass);

            String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
            CaseRecord updated = new CaseRecord(
                    current.caseId(), current.createdAt(), now, current.sourceFilename(), current.artifactSha256(),
                    current.subject(), current.fromAddress(), current.riskScore(), current.riskLevel(), current.automatedVerdict(),
                    "OPEN".equals(current.investigationStatus()) ? "IN_REVIEW" : current.investigationStatus(),
                    current.analystVerdict(), current.analystReasoning(),
                    current.notes(), reviews, current.findings(), current.iocSummary(),
                    current.evidenceIds()
            );
            saveCase(updated);
            return updated;
        });
    }

    public boolean deleteCase(String caseId) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        return withCaseLock(safeId, () -> {
            Optional<CaseRecord> existing = getCase(safeId);
            if (existing.isPresent()) {
                for (String evId : existing.get().evidenceIds()) {
                    try {
                        evidenceCustodyService.archiveOnCaseDeletion(evId, safeId);
                    } catch (RuntimeException e) {
                        log.warn("Unable to archive evidence {} during deletion of case {}: {}", evId, safeId, e.toString());
                    }
                }
            }
            for (EvidenceRecord linked : evidenceCustodyService.listEvidenceForCase(safeId)) {
                try {
                    evidenceCustodyService.archiveOnCaseDeletion(linked.evidenceId(), safeId);
                } catch (RuntimeException e) {
                    log.warn("Unable to archive linked evidence {} during deletion of case {}: {}",
                            linked.evidenceId(), safeId, e.toString());
                }
            }

            Path caseFile = FilenameSanitizer.resolveSafeChild(casesDir, safeId + ".json");
            Path reportFile = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json");
            Path legacyEvidenceFile = FilenameSanitizer.resolveSafeChild(evidenceDir, safeId + ".eml");
            try {
                Files.deleteIfExists(reportFile);
                Files.deleteIfExists(legacyEvidenceFile);
                return Files.deleteIfExists(caseFile);
            } catch (IOException e) {
                log.warn("Failed to delete case artifacts for {}: {}", safeId, e.toString());
                return false;
            }
        });
    }

    private AnalysisResult refreshAnalysisIntegritySummary(AnalysisResult saved, String accessOperationOrNull) {
        if (saved == null) {
            return null;
        }
        Optional<EvidenceRecord> evOpt = Optional.empty();
        if (saved.evidenceId() != null && !saved.evidenceId().isBlank()) {
            try {
                evOpt = evidenceCustodyService.getEvidence(saved.evidenceId());
            } catch (IllegalArgumentException ignored) {
            }
        }
        if (evOpt.isEmpty() && saved.sha256() != null) {
            evOpt = evidenceCustodyService.findBySha256(saved.sha256());
        }
        if (evOpt.isEmpty()) {
            return saved;
        }

        EvidenceRecord ev = evOpt.get();
        if (accessOperationOrNull != null) {
            Map<String, String> meta = new LinkedHashMap<>();
            if (saved.caseId() != null) meta.put("caseId", saved.caseId());
            ev = evidenceCustodyService.recordEvidenceAccessed(ev.evidenceId(), accessOperationOrNull, meta);
        }
        String analyzedUtc = saved.evidenceIntegrity() != null && saved.evidenceIntegrity().analyzedAtUtc() != null
                ? saved.evidenceIntegrity().analyzedAtUtc()
                : saved.analyzedAt();
        EvidenceIntegritySummary refreshed = evidenceCustodyService.buildIntegritySummary(
                ev,
                ev.associatedCaseId() != null ? ev.associatedCaseId() : saved.caseId(),
                analyzedUtc
        );

        return new AnalysisResult(
                refreshed.caseId() != null ? refreshed.caseId() : saved.caseId(),
                saved.sourceName(), saved.sha256(), saved.analyzedAt(), saved.processingTimeMs(),
                saved.airGapped(), saved.piiRedacted(),
                saved.subject(), saved.to(), saved.date(), saved.messageId(), saved.xMailer(),
                saved.from(), saved.returnPath(), saved.replyTo(), saved.hasDomainMismatch(), saved.domainWarnings(),
                saved.riskAssessment(), saved.riskScore(), saved.riskLevel(),
                saved.categoryScores(), saved.socVerdict(),
                saved.mitreTechniques(), saved.findings(), saved.correlations(),
                saved.timeline(), saved.iocGraph(), saved.receivedHops(), saved.orderedIpAddresses(),
                saved.authenticationResults(), saved.dkimVerifications(), saved.arcValidation(),
                saved.liveDns(), saved.rdapChecks(), saved.extractedLinks(), saved.trackingPixels(), saved.qrCodeFindings(),
                saved.attachments(), saved.mimeTree(), saved.multipartMismatch(),
                saved.multipartSimilarity(), saved.htmlFindings(), saved.htmlBodyPreview(),
                saved.fakeReplyThread(), saved.vtEnabled(), saved.abuseIpDbEnabled(),
                saved.allHeaders(), saved.rawHeaderLines(),
                saved.markdownReport(), saved.stixBundleJson(), saved.yaraRule(), saved.postfixRules(),
                saved.externalLookups(),
                ev.evidenceId(),
                refreshed,
                saved.intelDisagreements()
        );
    }

    private <T> T withCaseLock(String safeCaseId, Supplier<T> action) {
        ReentrantLock lock = caseLocks.computeIfAbsent(safeCaseId, k -> new ReentrantLock());
        lock.lock();
        try {
            return action.get();
        } finally {
            lock.unlock();
        }
    }

    private void saveCase(CaseRecord record) {
        String safeId = FilenameSanitizer.sanitizeCaseId(record.caseId());
        Path target = FilenameSanitizer.resolveSafeChild(casesDir, safeId + ".json");
        Path tmp = FilenameSanitizer.resolveSafeChild(casesDir, safeId + ".json.tmp." + System.nanoTime());
        writeJsonAtomically(tmp, target, record);
    }

    private void writeJsonAtomically(Path tmp, Path target, Object payload) {
        try {
            mapper.writeValue(tmp.toFile(), payload);
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicEx) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to persist " + target.getFileName(), ex);
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException cleanupEx) {
                log.debug("Failed to clean temporary file {}: {}", tmp.getFileName(), cleanupEx.toString());
            }
        }
    }

    private List<String> collectIocSummary(AnalysisResult r) {
        Set<String> iocs = new LinkedHashSet<>();
        for (IpEntry ip : r.orderedIpAddresses()) if (!ip.internal()) iocs.add("IP:" + ip.ip());
        if (r.returnPath() != null && r.returnPath().domain() != null) iocs.add("DOM:" + r.returnPath().domain());
        if (r.replyTo() != null && r.replyTo().domain() != null) iocs.add("DOM:" + r.replyTo().domain());
        for (ExtractedLink l : r.extractedLinks()) iocs.add("URL:" + l.defangedUrl());
        for (AttachmentInfo a : r.attachments()) iocs.add("SHA256:" + a.sha256());
        return new ArrayList<>(iocs);
    }

    private String validateEnum(String input, Set<String> allowed, String fallback) {
        if (input == null || input.isBlank()) return fallback;
        String upper = input.trim().toUpperCase();
        return allowed.contains(upper) ? upper : fallback;
    }
}
