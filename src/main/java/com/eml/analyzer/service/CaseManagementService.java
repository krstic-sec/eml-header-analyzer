package com.eml.analyzer.service;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.CaseRecord;
import com.eml.analyzer.model.CaseRecord.AnalystNote;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.security.FilenameSanitizer;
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
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * Persistent local forensic storage under ${user.home}/EML-Forensics-Data/{cases,reports,evidence}/:
 * - {@code evidence/CASE-<SHA256_12>.eml}: immutable write-once copy of the original uploaded artifact bytes,
 *   stored separately from all parsed, normalized, sanitized, or PII-redacted representations.
 * - {@code cases/CASE-<SHA256_12>.json}: lightweight {@link CaseRecord} metadata and analyst triage workflow.
 * - {@code reports/CASE-<SHA256_12>-full.json}: derived {@link AnalysisResult} snapshot for workspace reopening.
 */
@Service
public class CaseManagementService {

    private static final Logger log = LoggerFactory.getLogger(CaseManagementService.class);

    private final Path casesDir;
    private final Path reportsDir;
    private final Path evidenceDir;
    private final ObjectMapper mapper;

    @Autowired
    public CaseManagementService(
            @Value("${app.cases.dir:${user.home}/EML-Forensics-Data/cases}") String casesDirPath,
            @Value("${app.reports.dir:${user.home}/EML-Forensics-Data/reports}") String reportsDirPath,
            @Value("${app.evidence.dir:${user.home}/EML-Forensics-Data/evidence}") String evidenceDirPath,
            ObjectMapper objectMapper
    ) {
        this.casesDir = Path.of(casesDirPath).toAbsolutePath().normalize();
        this.reportsDir = Path.of(reportsDirPath).toAbsolutePath().normalize();
        this.evidenceDir = Path.of(evidenceDirPath).toAbsolutePath().normalize();
        this.mapper = objectMapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        try {
            Files.createDirectories(this.casesDir);
            Files.createDirectories(this.reportsDir);
            Files.createDirectories(this.evidenceDir);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize persistent storage directories: " + this.casesDir, e);
        }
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

    public CaseRecord createOrUpdateFromAnalysis(AnalysisResult result) {
        return createOrUpdateFromAnalysis(result, null);
    }

    public CaseRecord createOrUpdateFromAnalysis(AnalysisResult result, OriginalArtifact originalArtifact) {
        String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        String caseId = (result.caseId() != null && !result.caseId().isBlank())
                ? result.caseId()
                : "CASE-" + result.sha256().substring(0, 12).toUpperCase();

        Optional<CaseRecord> existing = getCase(caseId);
        List<String> iocs = collectIocSummary(result);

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
                    iocs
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
                    iocs
            );
        }

        if (originalArtifact != null) {
            preserveOriginalArtifact(caseId, originalArtifact);
        }
        saveCase(record);
        saveFullAnalysis(caseId, result);
        return record;
    }

    /**
     * Write-once preservation of the untouched original evidence bytes in {@code evidence/CASE-<ID>.eml}.
     * Never overwrites existing verified evidence and is never modified by PII redaction or analyst triage.
     */
    public void preserveOriginalArtifact(String caseId, OriginalArtifact artifact) {
        if (artifact == null) return;
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path target = FilenameSanitizer.resolveSafeChild(evidenceDir, safeId + ".eml");
        if (Files.exists(target)) {
            try {
                byte[] existingBytes = Files.readAllBytes(target);
                if (EmailHeaderUtils.sha256Hex(existingBytes).equalsIgnoreCase(artifact.sha256())) {
                    return; // Already preserved bit-identically; enforce write-once immutability
                }
                log.warn("Evidence hash mismatch detected on existing artifact {}; refusing to overwrite original evidence", target.getFileName());
                return;
            } catch (IOException e) {
                log.warn("Unable to verify existing evidence file {}: {}", target.getFileName(), e.toString());
                return;
            }
        }
        Path tmp = FilenameSanitizer.resolveSafeChild(evidenceDir, safeId + ".eml.tmp");
        try {
            Files.write(tmp, artifact.rawBytes());
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicEx) {
                if (!Files.exists(target)) {
                    Files.move(tmp, target);
                }
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to preserve original evidence " + target.getFileName(), ex);
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException cleanupEx) {
                log.debug("Failed to clean temporary evidence file {}: {}", tmp.getFileName(), cleanupEx.toString());
            }
        }
    }

    /**
     * Retrieves a fresh copy of the preserved original artifact bytes from the isolated evidence store,
     * verifying its SHA-256 against the recorded case artifact hash when available.
     */
    public Optional<byte[]> getOriginalArtifactBytes(String caseId) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path target = FilenameSanitizer.resolveSafeChild(evidenceDir, safeId + ".eml");
        if (!Files.exists(target)) {
            return Optional.empty();
        }
        try {
            byte[] bytes = Files.readAllBytes(target);
            Optional<CaseRecord> rec = getCase(safeId);
            if (rec.isPresent() && rec.get().artifactSha256() != null) {
                String diskSha = EmailHeaderUtils.sha256Hex(bytes);
                if (!diskSha.equalsIgnoreCase(rec.get().artifactSha256())) {
                    log.error("Forensic integrity alert: stored evidence {} SHA-256 ({}) differs from case record ({})",
                            target.getFileName(), diskSha, rec.get().artifactSha256());
                    throw new SecurityException("Stored evidence integrity check failed for case " + safeId);
                }
            }
            return Optional.of(bytes);
        } catch (IOException e) {
            log.warn("Failed to read preserved evidence {}: {}", target.getFileName(), e.toString());
            return Optional.empty();
        }
    }

    public void saveFullAnalysis(String caseId, AnalysisResult result) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path target = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json");
        Path tmp = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json.tmp");
        writeJsonAtomically(tmp, target, result);
    }

    public Optional<AnalysisResult> getCaseAnalysis(String caseId) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path file = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json");
        if (!Files.exists(file)) return Optional.empty();
        try {
            return Optional.of(mapper.readValue(file.toFile(), AnalysisResult.class));
        } catch (IOException e) {
            log.warn("Failed to deserialize saved analysis report {}: {}", file.getFileName(), e.toString());
            return Optional.empty();
        }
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
            log.warn("Failed to list cases directory {}: {}", casesDir, e.toString());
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
        CaseRecord current = getCase(caseId).orElseThrow(() -> new IllegalArgumentException("Case not found: " + caseId));
        String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        String status = validateEnum(investigationStatus, Set.of("OPEN", "IN_REVIEW", "CLOSED"), current.investigationStatus());
        String verdict = validateEnum(analystVerdict, Set.of("UNASSIGNED", "BENIGN", "SUSPICIOUS", "MALICIOUS"), current.analystVerdict());

        CaseRecord updated = new CaseRecord(
                current.caseId(), current.createdAt(), now, current.sourceFilename(), current.artifactSha256(),
                current.subject(), current.fromAddress(), current.riskScore(), current.riskLevel(), current.automatedVerdict(),
                status, verdict, reasoning != null ? reasoning.trim() : "",
                current.notes(), current.findingReviews(), current.findings(), current.iocSummary()
        );
        saveCase(updated);
        return updated;
    }

    public CaseRecord addNote(String caseId, String author, String content) {
        if (content == null || content.isBlank()) {
            throw new IllegalArgumentException("Analyst note cannot be empty.");
        }
        CaseRecord current = getCase(caseId).orElseThrow(() -> new IllegalArgumentException("Case not found: " + caseId));
        String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        List<AnalystNote> notes = new ArrayList<>(current.notes() != null ? current.notes() : List.of());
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
                notes, current.findingReviews(), current.findings(), current.iocSummary()
        );
        saveCase(updated);
        return updated;
    }

    public CaseRecord reviewFinding(String caseId, String findingId, String classification) {
        CaseRecord current = getCase(caseId).orElseThrow(() -> new IllegalArgumentException("Case not found: " + caseId));
        String validClass = validateEnum(classification, Set.of("UNREVIEWED", "BENIGN", "SUSPICIOUS", "MALICIOUS"), "UNREVIEWED");
        Map<String, String> reviews = new LinkedHashMap<>(current.findingReviews() != null ? current.findingReviews() : Map.of());
        reviews.put(findingId, validClass);

        String now = DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        CaseRecord updated = new CaseRecord(
                current.caseId(), current.createdAt(), now, current.sourceFilename(), current.artifactSha256(),
                current.subject(), current.fromAddress(), current.riskScore(), current.riskLevel(), current.automatedVerdict(),
                "OPEN".equals(current.investigationStatus()) ? "IN_REVIEW" : current.investigationStatus(),
                current.analystVerdict(), current.analystReasoning(),
                current.notes(), reviews, current.findings(), current.iocSummary()
        );
        saveCase(updated);
        return updated;
    }

    public boolean deleteCase(String caseId) {
        String safeId = FilenameSanitizer.sanitizeCaseId(caseId);
        Path caseFile = FilenameSanitizer.resolveSafeChild(casesDir, safeId + ".json");
        Path reportFile = FilenameSanitizer.resolveSafeChild(reportsDir, safeId + "-full.json");
        Path evidenceFile = FilenameSanitizer.resolveSafeChild(evidenceDir, safeId + ".eml");
        try {
            Files.deleteIfExists(reportFile);
            Files.deleteIfExists(evidenceFile);
            return Files.deleteIfExists(caseFile);
        } catch (IOException e) {
            log.warn("Failed to delete case artifacts for {}: {}", safeId, e.toString());
            return false;
        }
    }

    private void saveCase(CaseRecord record) {
        String safeId = FilenameSanitizer.sanitizeCaseId(record.caseId());
        Path target = FilenameSanitizer.resolveSafeChild(casesDir, safeId + ".json");
        Path tmp = FilenameSanitizer.resolveSafeChild(casesDir, safeId + ".json.tmp");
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
