package com.eml.analyzer.service;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.CaseRecord;
import com.eml.analyzer.model.CaseRecord.AnalystNote;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.IpEntry;
import com.eml.analyzer.security.FilenameSanitizer;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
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
 * Persistent local forensic case & full-report storage under ${user.home}/EML-Forensics-Data/{cases,reports}/.
 * Stores lightweight CaseRecord metadata in cases/CASE-<SHA256>.json and complete AnalysisResult snapshots
 * in reports/CASE-<SHA256>-full.json so previously analyzed artifacts can be reopened across .exe restarts.
 */
@Service
public class CaseManagementService {

    private final Path casesDir;
    private final Path reportsDir;
    private final ObjectMapper mapper;

    @Autowired
    public CaseManagementService(
            @Value("${app.cases.dir:${user.home}/EML-Forensics-Data/cases}") String casesDirPath,
            @Value("${app.reports.dir:${user.home}/EML-Forensics-Data/reports}") String reportsDirPath,
            ObjectMapper objectMapper
    ) {
        this.casesDir = Path.of(casesDirPath).toAbsolutePath().normalize();
        this.reportsDir = Path.of(reportsDirPath).toAbsolutePath().normalize();
        this.mapper = objectMapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        try {
            Files.createDirectories(this.casesDir);
            Files.createDirectories(this.reportsDir);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize persistent storage directories: " + this.casesDir, e);
        }
    }

    public CaseManagementService(String casesDirPath, ObjectMapper objectMapper) {
        this(
                casesDirPath,
                Path.of(casesDirPath).toAbsolutePath().normalize().resolveSibling("reports").toString(),
                objectMapper
        );
    }

    public CaseRecord createOrUpdateFromAnalysis(AnalysisResult result) {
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

        saveCase(record);
        saveFullAnalysis(caseId, result);
        return record;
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
            return Optional.empty();
        }
    }

    public List<CaseRecord> listCases() {
        List<CaseRecord> list = new ArrayList<>();
        try (Stream<Path> stream = Files.list(casesDir)) {
            stream.filter(p -> p.getFileName().toString().endsWith(".json")).forEach(p -> {
                try {
                    list.add(mapper.readValue(p.toFile(), CaseRecord.class));
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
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
        try {
            Files.deleteIfExists(reportFile);
            return Files.deleteIfExists(caseFile);
        } catch (IOException e) {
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
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException ex) {
                throw new IllegalStateException("Failed to persist " + target.getFileName(), ex);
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
