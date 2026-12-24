package com.eml.analyzer.service;

import com.eml.analyzer.model.AuditChainStatus;
import com.eml.analyzer.model.ChainOfCustodyEvent;
import com.eml.analyzer.model.CustodyEventType;
import com.eml.analyzer.model.EvidenceIntegrityStatus;
import com.eml.analyzer.model.EvidenceIntegritySummary;
import com.eml.analyzer.model.EvidenceProcessingStatus;
import com.eml.analyzer.model.EvidenceRecord;
import com.eml.analyzer.model.EvidenceRecord.CaseAssociationEntry;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.ReportIntegrityManifest;
import com.eml.analyzer.security.FilenameSanitizer;
import com.eml.analyzer.util.ApplicationVersion;
import com.eml.analyzer.util.CustodyHashChain;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * Local persistent Evidence Management &amp; Chain of Custody repository.
 *
 * <h2>Storage Layout</h2>
 * <ul>
 *   <li>{@code ${app.evidence.dir}/objects/<evidenceId>.eml} — Immutable write-once original evidence bytes.</li>
 *   <li>{@code ${app.evidence.dir}/records/<evidenceId>.json} — Atomic {@link EvidenceRecord} acquisition &amp; status metadata.</li>
 *   <li>{@code ${app.evidence.dir}/audit/<evidenceId>.jsonl} — Append-only UTF-8 JSON-Lines SHA-256 hash-linked Chain of Custody log.</li>
 *   <li>{@code ${app.evidence.dir}/.tmp/} — Isolated staging directory for atomic writes (cleaned on startup &amp; finally blocks).</li>
 *   <li>{@code ${app.reports.dir}/manifests/<manifestId>.json} — Detached {@link ReportIntegrityManifest} records for exported reports.</li>
 * </ul>
 */
@Service
public class EvidenceCustodyService {

    private static final Logger log = LoggerFactory.getLogger(EvidenceCustodyService.class);

    private final Path evidenceRootDir;
    private final Path objectsDir;
    private final Path recordsDir;
    private final Path auditDir;
    private final Path stagingDir;
    private final Path manifestsDir;

    private final ObjectMapper prettyMapper;
    private final ObjectMapper lineMapper;

    private final ReentrantLock acquisitionLock = new ReentrantLock();
    private final ConcurrentHashMap<String, ReentrantLock> evidenceLocks = new ConcurrentHashMap<>();

    public record AcquisitionOutcome(EvidenceRecord record, boolean deduplicatedExisting) {}

    public record AuditLogReadResult(
            boolean fileExists,
            boolean ioError,
            String ioErrorDetail,
            List<ChainOfCustodyEvent> parsedEvents,
            Long corruptedLineNumber,
            String corruptionDetail
    ) {}

    @Autowired
    public EvidenceCustodyService(
            @Value("${app.evidence.dir:${user.home}/EML-Forensics-Data/evidence}") String evidenceDirPath,
            @Value("${app.reports.dir:${user.home}/EML-Forensics-Data/reports}") String reportsDirPath,
            ObjectMapper objectMapper
    ) {
        Objects.requireNonNull(objectMapper, "objectMapper");
        this.evidenceRootDir = Path.of(evidenceDirPath).toAbsolutePath().normalize();
        this.objectsDir = this.evidenceRootDir.resolve("objects");
        this.recordsDir = this.evidenceRootDir.resolve("records");
        this.auditDir = this.evidenceRootDir.resolve("audit");
        this.stagingDir = this.evidenceRootDir.resolve(".tmp");
        this.manifestsDir = Path.of(reportsDirPath).toAbsolutePath().normalize().resolve("manifests");

        this.prettyMapper = objectMapper.copy()
                .enable(SerializationFeature.INDENT_OUTPUT)
                .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
        this.lineMapper = objectMapper.copy()
                .disable(SerializationFeature.INDENT_OUTPUT)
                .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);

        try {
            Files.createDirectories(this.objectsDir);
            Files.createDirectories(this.recordsDir);
            Files.createDirectories(this.auditDir);
            Files.createDirectories(this.stagingDir);
            Files.createDirectories(this.manifestsDir);
            cleanStagingDirectory();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize persistent evidence custody storage directories.", e);
        }
    }

    public EvidenceCustodyService(String evidenceDirPath, ObjectMapper objectMapper) {
        this(
                evidenceDirPath,
                Path.of(evidenceDirPath).toAbsolutePath().normalize().resolveSibling("reports").toString(),
                objectMapper
        );
    }

    /**
     * Acquires and preserves an {@link OriginalArtifact} with atomic 3-step persistence:
     * (1) write-once raw byte object, (2) genesis {@code EVIDENCE_ACQUIRED} + {@code HASH_CALCULATED} audit chain,
     * and (3) committed {@link EvidenceRecord}.
     *
     * <p>If an evidence item with the identical original SHA-256 already exists in custody, its original
     * Evidence ID, preserved bytes, and original acquisition metadata are retained without overwriting,
     * and an {@code EVIDENCE_ACCESSED} deduplication audit event is appended.
     */
    public AcquisitionOutcome acquireEvidence(OriginalArtifact artifact) {
        if (artifact == null) {
            throw new IllegalArgumentException("OriginalArtifact is required for evidence acquisition.");
        }
        byte[] rawBytes = artifact.rawBytes();
        if (rawBytes.length == 0) {
            throw new IllegalArgumentException("Original evidence bytes cannot be empty.");
        }

        acquisitionLock.lock();
        try {
            String sha256 = artifact.sha256();
            Optional<EvidenceRecord> existingOpt = findBySha256Internal(sha256);
            if (existingOpt.isPresent()) {
                EvidenceRecord existing = existingOpt.get();
                EvidenceRecord updated = withEvidenceLock(existing.evidenceId(), () -> {
                    EvidenceRecord latest = getEvidence(existing.evidenceId()).orElse(existing);
                    Map<String, String> meta = new LinkedHashMap<>();
                    meta.put("accessReason", "DUPLICATE_SUBMISSION_DEDUPLICATED");
                    meta.put("originalSha256", latest.originalSha256());
                    meta.put("submittedAcquisitionMethod", artifact.acquisitionMethod().name());
                    meta.put("submittedFilename", artifact.sourceName());
                    return appendEventAndUpdateRecordLocked(
                            latest,
                            CustodyEventType.EVIDENCE_ACCESSED,
                            latest.associatedCaseId(),
                            "Duplicate evidence submission matched existing preserved artifact by SHA-256; retained original evidence record without overwriting.",
                            meta,
                            latest.processingStatus(),
                            false
                    ).record();
                });
                return new AcquisitionOutcome(updated, true);
            }

            String evidenceId = UUID.randomUUID().toString().toLowerCase(Locale.ROOT);
            Instant now = Instant.now();
            String acquiredAtUtc = CustodyHashChain.formatUtc(now);
            String appVersion = ApplicationVersion.current();

            Path objectTarget = resolveObjectPath(evidenceId);
            Path auditTarget = resolveAuditLogPath(evidenceId);
            Path recordTarget = resolveRecordPath(evidenceId);

            Path objectStaging = FilenameSanitizer.resolveSafeChild(stagingDir, evidenceId + ".eml.part");
            Path auditStaging = FilenameSanitizer.resolveSafeChild(stagingDir, evidenceId + ".jsonl.part");

            boolean committed = false;
            try {
                // Step 1: Write untouched original bytes to isolated staging file, fsync, and move write-once
                writeBytesFsync(objectStaging, rawBytes);
                if (Files.size(objectStaging) != rawBytes.length) {
                    throw new IOException("Incomplete staging write for original evidence bytes.");
                }
                moveWriteOnce(objectStaging, objectTarget);

                // Step 2: Build deterministic genesis Chain of Custody events (#1 EVIDENCE_ACQUIRED, #2 HASH_CALCULATED)
                Map<String, String> acqMeta = new LinkedHashMap<>();
                acqMeta.put("acquisitionMethod", artifact.acquisitionMethod().name());
                acqMeta.put("byteRepresentation", artifact.byteRepresentation());
                if (artifact.originalContentType() != null) {
                    acqMeta.put("originalContentType", artifact.originalContentType());
                }
                acqMeta.put("originalFilename", artifact.sourceName());
                acqMeta.put("originalSizeBytes", Long.toString(rawBytes.length));

                ChainOfCustodyEvent ev1 = CustodyHashChain.createEvent(
                        1L,
                        CustodyHashChain.GENESIS_HASH,
                        evidenceId,
                        null,
                        CustodyEventType.EVIDENCE_ACQUIRED,
                        now,
                        "Original email evidence acquired via " + artifact.acquisitionMethod().name()
                                + " and preserved write-once prior to parsing or normalization.",
                        acqMeta,
                        appVersion
                );

                Map<String, String> hashMeta = new LinkedHashMap<>();
                hashMeta.put("algorithm", "SHA-256");
                hashMeta.put("byteRepresentation", artifact.byteRepresentation());
                hashMeta.put("originalSizeBytes", Long.toString(rawBytes.length));
                hashMeta.put("sha256", sha256);

                ChainOfCustodyEvent ev2 = CustodyHashChain.createEvent(
                        2L,
                        ev1.eventHash(),
                        evidenceId,
                        null,
                        CustodyEventType.HASH_CALCULATED,
                        now,
                        "Calculated acquisition SHA-256 over exact original byte representation (" + artifact.byteRepresentation() + ").",
                        hashMeta,
                        appVersion
                );

                String initialJsonl = serializeEventLine(ev1) + "\n" + serializeEventLine(ev2) + "\n";
                writeBytesFsync(auditStaging, initialJsonl.getBytes(StandardCharsets.UTF_8));
                moveWriteOnce(auditStaging, auditTarget);

                // Step 3: Commit EvidenceRecord metadata atomically (serves as visibility commit point)
                EvidenceRecord record = new EvidenceRecord(
                        evidenceId,
                        null,
                        List.of(),
                        artifact.sourceName(),
                        rawBytes.length,
                        sha256,
                        artifact.byteRepresentation(),
                        acquiredAtUtc,
                        artifact.acquisitionMethod(),
                        artifact.originalContentType(),
                        EvidenceProcessingStatus.ACQUIRED,
                        appVersion,
                        null,
                        EvidenceIntegrityStatus.NOT_VERIFIED,
                        null,
                        AuditChainStatus.NOT_VERIFIED,
                        null,
                        2L,
                        ev2.eventHash()
                );
                saveRecordAtomically(record);
                committed = true;
                return new AcquisitionOutcome(record, false);
            } catch (IOException e) {
                throw new IllegalStateException("Evidence acquisition failed due to local storage I/O error.", e);
            } finally {
                deleteQuietly(objectStaging);
                deleteQuietly(auditStaging);
                if (!committed) {
                    deleteQuietly(recordTarget);
                    deleteQuietly(auditTarget);
                    deleteQuietly(objectTarget);
                }
            }
        } finally {
            acquisitionLock.unlock();
        }
    }

    public List<EvidenceRecord> listEvidence() {
        List<EvidenceRecord> list = new ArrayList<>();
        if (!Files.isDirectory(recordsDir)) {
            return list;
        }
        try (Stream<Path> stream = Files.list(recordsDir)) {
            stream.filter(p -> p.getFileName().toString().endsWith(".json")).forEach(p -> {
                try {
                    list.add(prettyMapper.readValue(p.toFile(), EvidenceRecord.class));
                } catch (IOException e) {
                    log.warn("Skipping unreadable evidence metadata file {}: {}", p.getFileName(), e.toString());
                }
            });
        } catch (IOException e) {
            log.warn("Failed to list evidence records directory: {}", e.toString());
        }
        list.sort(Comparator.comparing(EvidenceRecord::acquiredAtUtc, Comparator.nullsLast(Comparator.reverseOrder()))
                .thenComparing(EvidenceRecord::evidenceId));
        return list;
    }

    public Optional<EvidenceRecord> getEvidence(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        Path recordFile = resolveRecordPath(safeId);
        if (!Files.isRegularFile(recordFile)) {
            return Optional.empty();
        }
        try {
            return Optional.of(prettyMapper.readValue(recordFile.toFile(), EvidenceRecord.class));
        } catch (IOException e) {
            log.warn("Failed to read evidence metadata {}: {}", recordFile.getFileName(), e.toString());
            return Optional.empty();
        }
    }

    public EvidenceRecord requireEvidence(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return getEvidence(safeId).orElseThrow(() -> new EvidenceNotFoundException(safeId));
    }

    public List<EvidenceRecord> listEvidenceForCase(String caseId) {
        String safeCaseId = FilenameSanitizer.sanitizeCaseId(caseId);
        List<EvidenceRecord> matching = new ArrayList<>();
        for (EvidenceRecord rec : listEvidence()) {
            if (safeCaseId.equals(rec.associatedCaseId())) {
                matching.add(rec);
            }
        }
        return matching;
    }

    public Optional<EvidenceRecord> findBySha256(String sha256) {
        if (sha256 == null || !CustodyHashChain.isValidSha256Hex(sha256)) {
            return Optional.empty();
        }
        return findBySha256Internal(sha256);
    }

    /**
     * Retrieves a fresh copy of the preserved original evidence bytes, verifying that the stored
     * SHA-256 matches {@link EvidenceRecord#originalSha256()}.
     */
    public Optional<byte[]> getVerifiedOriginalBytes(String evidenceId, boolean recordAccessEvent) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return withEvidenceLock(safeId, () -> {
            Optional<EvidenceRecord> recOpt = getEvidence(safeId);
            if (recOpt.isEmpty()) {
                return Optional.empty();
            }
            EvidenceRecord rec = recOpt.get();
            Path objectPath = resolveObjectPath(safeId);
            if (!Files.isRegularFile(objectPath)) {
                return Optional.empty();
            }
            try {
                byte[] bytes = Files.readAllBytes(objectPath);
                String diskSha = EmailHeaderUtils.sha256Hex(bytes);
                if (!diskSha.equalsIgnoreCase(rec.originalSha256())) {
                    log.error("Forensic integrity violation: preserved evidence {} SHA-256 ({}) differs from acquisition hash ({})",
                            safeId, diskSha, rec.originalSha256());
                    throw new SecurityException("Stored evidence integrity check failed for evidence " + safeId);
                }
                if (recordAccessEvent) {
                    appendEventAndUpdateRecordLocked(
                            rec,
                            CustodyEventType.EVIDENCE_ACCESSED,
                            rec.associatedCaseId(),
                            "Preserved original evidence bytes read and hash-checked against acquisition SHA-256.",
                            Map.of("accessOperation", "READ_ORIGINAL_BYTES", "verifiedSha256", diskSha),
                            rec.processingStatus(),
                            false
                    );
                }
                return Optional.of(bytes);
            } catch (IOException e) {
                log.warn("Failed to read preserved evidence object {}: {}", safeId, e.toString());
                return Optional.empty();
            }
        });
    }

    public List<ChainOfCustodyEvent> getCustodyEvents(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        requireEvidence(safeId);
        return withEvidenceLock(safeId, () -> {
            AuditLogReadResult res = readAuditLogInternal(safeId);
            return List.copyOf(res.parsedEvents());
        });
    }

    /**
     * Returns all Chain of Custody events relevant to a specific Case ID (including events recorded while
     * evidence was associated with that case or reassigned to/from that case), ordered chronologically.
     */
    public List<ChainOfCustodyEvent> getCustodyEventsForCase(String caseId, List<String> currentCaseEvidenceIds) {
        String safeCaseId = FilenameSanitizer.sanitizeCaseId(caseId);
        List<ChainOfCustodyEvent> all = new ArrayList<>();
        for (EvidenceRecord rec : listEvidence()) {
            boolean currentlyLinked = safeCaseId.equals(rec.associatedCaseId())
                    || (currentCaseEvidenceIds != null && currentCaseEvidenceIds.contains(rec.evidenceId()));
            boolean historicallyLinked = rec.caseAssociationHistory().stream()
                    .anyMatch(h -> safeCaseId.equals(h.caseId()));
            if (!currentlyLinked && !historicallyLinked) {
                continue;
            }
            AuditLogReadResult read = withEvidenceLock(rec.evidenceId(), () -> readAuditLogInternal(rec.evidenceId()));
            for (ChainOfCustodyEvent ev : read.parsedEvents()) {
                if (currentlyLinked
                        || safeCaseId.equals(ev.caseId())
                        || safeCaseId.equals(ev.metadata().get("targetCaseId"))
                        || safeCaseId.equals(ev.metadata().get("previousCaseId"))) {
                    all.add(ev);
                }
            }
        }
        all.sort(Comparator.comparing(ChainOfCustodyEvent::timestampUtc, Comparator.nullsLast(Comparator.naturalOrder()))
                .thenComparingLong(ChainOfCustodyEvent::sequenceNumber));
        return all;
    }

    public EvidenceRecord recordAnalysisStarted(String evidenceId, boolean airGapped) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return withEvidenceLock(safeId, () -> {
            EvidenceRecord cur = requireEvidence(safeId);
            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("airGapped", Boolean.toString(airGapped));
            meta.put("sourceFilename", cur.originalFilename());
            return appendEventAndUpdateRecordLocked(
                    cur,
                    CustodyEventType.ANALYSIS_STARTED,
                    cur.associatedCaseId(),
                    "Started forensic email analysis on derived copy (airGapped=" + airGapped + ").",
                    meta,
                    EvidenceProcessingStatus.ANALYZING,
                    false
            ).record();
        });
    }

    public EvidenceRecord recordAnalysisCompleted(
            String evidenceId,
            String caseId,
            int riskScore,
            String riskLevel,
            String automatedVerdict,
            int findingCount,
            long processingTimeMs
    ) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return withEvidenceLock(safeId, () -> {
            EvidenceRecord cur = requireEvidence(safeId);
            String effectiveCase = caseId != null ? caseId : cur.associatedCaseId();
            Map<String, String> meta = new LinkedHashMap<>();
            if (effectiveCase != null) meta.put("caseId", effectiveCase);
            meta.put("automatedVerdict", automatedVerdict != null ? automatedVerdict : "UNKNOWN");
            meta.put("findingCount", Integer.toString(findingCount));
            meta.put("processingTimeMs", Long.toString(processingTimeMs));
            meta.put("riskLevel", riskLevel != null ? riskLevel : "LOW");
            meta.put("riskScore", Integer.toString(riskScore));
            return appendEventAndUpdateRecordLocked(
                    cur,
                    CustodyEventType.ANALYSIS_COMPLETED,
                    effectiveCase,
                    "Completed forensic analysis (verdict=" + automatedVerdict + ", risk=" + riskScore + "/100, findings=" + findingCount + ").",
                    meta,
                    EvidenceProcessingStatus.ANALYZED,
                    false
            ).record();
        });
    }

    public EvidenceRecord recordAnalysisFailed(String evidenceId, String errorType, String reason) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return withEvidenceLock(safeId, () -> {
            Optional<EvidenceRecord> curOpt = getEvidence(safeId);
            if (curOpt.isEmpty()) {
                throw new EvidenceNotFoundException(safeId);
            }
            EvidenceRecord cur = curOpt.get();
            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("errorType", errorType != null ? errorType : "RuntimeException");
            meta.put("reason", sanitizeReason(reason));
            return appendEventAndUpdateRecordLocked(
                    cur,
                    CustodyEventType.ANALYSIS_FAILED,
                    cur.associatedCaseId(),
                    "Forensic analysis failed or was interrupted; preserved original evidence remains intact.",
                    meta,
                    EvidenceProcessingStatus.ANALYSIS_FAILED,
                    false
            ).record();
        });
    }

    public EvidenceRecord recordEvidenceAccessed(String evidenceId, String accessOperation, Map<String, String> extraMetadata) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return withEvidenceLock(safeId, () -> {
            EvidenceRecord cur = requireEvidence(safeId);
            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("accessOperation", accessOperation != null ? accessOperation : "INSPECT");
            if (extraMetadata != null) {
                extraMetadata.forEach((k, v) -> {
                    if (k != null && v != null) meta.put(k, v);
                });
            }
            return appendEventAndUpdateRecordLocked(
                    cur,
                    CustodyEventType.EVIDENCE_ACCESSED,
                    cur.associatedCaseId(),
                    "Forensic evidence accessed (" + meta.get("accessOperation") + ").",
                    meta,
                    cur.processingStatus(),
                    false
            ).record();
        });
    }

    /**
     * Associates or reassigns an evidence item to a forensic case, preserving full historical case associations
     * and recording audit events without silently dropping prior case links.
     */
    public EvidenceRecord associateWithCase(String evidenceId, String targetCaseId, String associationNote) {
        String safeEvidenceId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        String safeCaseId = FilenameSanitizer.sanitizeCaseId(targetCaseId);
        return withEvidenceLock(safeEvidenceId, () -> {
            EvidenceRecord cur = requireEvidence(safeEvidenceId);
            if (safeCaseId.equals(cur.associatedCaseId())) {
                return cur;
            }

            String nowUtc = CustodyHashChain.nowUtc();
            String prevCaseId = cur.associatedCaseId();

            List<CaseAssociationEntry> updatedHistory = new ArrayList<>();
            for (CaseAssociationEntry entry : cur.caseAssociationHistory()) {
                if (entry.disassociatedAtUtc() == null && Objects.equals(entry.caseId(), prevCaseId)) {
                    updatedHistory.add(new CaseAssociationEntry(
                            entry.caseId(),
                            entry.associatedAtUtc(),
                            nowUtc,
                            "Reassigned to " + safeCaseId
                    ));
                } else {
                    updatedHistory.add(entry);
                }
            }
            String effectiveNote = (associationNote == null || associationNote.isBlank())
                    ? (prevCaseId == null ? "Associated with case" : "Reassigned from " + prevCaseId)
                    : associationNote.trim();
            updatedHistory.add(new CaseAssociationEntry(safeCaseId, nowUtc, null, effectiveNote));

            EvidenceProcessingStatus nextStatus = cur.processingStatus() == EvidenceProcessingStatus.ARCHIVED
                    ? EvidenceProcessingStatus.ANALYZED
                    : cur.processingStatus();

            EvidenceRecord working = new EvidenceRecord(
                    cur.evidenceId(),
                    safeCaseId,
                    updatedHistory,
                    cur.originalFilename(),
                    cur.originalSizeBytes(),
                    cur.originalSha256(),
                    cur.byteRepresentation(),
                    cur.acquiredAtUtc(),
                    cur.acquisitionMethod(),
                    cur.originalContentType(),
                    nextStatus,
                    cur.applicationVersion(),
                    cur.operatorId(),
                    cur.lastIntegrityStatus(),
                    cur.lastIntegrityVerifiedAtUtc(),
                    cur.lastAuditChainStatus(),
                    cur.lastAuditVerifiedAtUtc(),
                    cur.custodyEventCount(),
                    cur.latestCustodyEventHash()
            );

            if (prevCaseId != null && !prevCaseId.equals(safeCaseId)) {
                Map<String, String> disMeta = new LinkedHashMap<>();
                disMeta.put("previousCaseId", prevCaseId);
                disMeta.put("targetCaseId", safeCaseId);
                working = appendEventAndUpdateRecordLocked(
                        working,
                        CustodyEventType.EVIDENCE_DISASSOCIATED_FROM_CASE,
                        prevCaseId,
                        "Evidence reassigned from case " + prevCaseId + " to case " + safeCaseId + ".",
                        disMeta,
                        nextStatus,
                        false
                ).record();
            }

            Map<String, String> assocMeta = new LinkedHashMap<>();
            assocMeta.put("note", effectiveNote);
            assocMeta.put("operation", prevCaseId == null ? "ASSOCIATED" : "REASSIGNED");
            if (prevCaseId != null) {
                assocMeta.put("previousCaseId", prevCaseId);
            }
            assocMeta.put("targetCaseId", safeCaseId);

            return appendEventAndUpdateRecordLocked(
                    working,
                    CustodyEventType.EVIDENCE_ASSOCIATED_WITH_CASE,
                    safeCaseId,
                    prevCaseId == null
                            ? "Associated evidence with case " + safeCaseId + "."
                            : "Reassigned evidence from case " + prevCaseId + " to case " + safeCaseId + ".",
                    assocMeta,
                    nextStatus,
                    false
            ).record();
        });
    }

    /**
     * Archives an evidence item when its currently associated case is deleted, preserving the original evidence
     * bytes, acquisition metadata, case association history, and tamper-evident Chain of Custody log.
     */
    public EvidenceRecord archiveOnCaseDeletion(String evidenceId, String deletedCaseId) {
        String safeEvidenceId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        String safeCaseId = FilenameSanitizer.sanitizeCaseId(deletedCaseId);
        return withEvidenceLock(safeEvidenceId, () -> {
            Optional<EvidenceRecord> curOpt = getEvidence(safeEvidenceId);
            if (curOpt.isEmpty()) {
                return null;
            }
            EvidenceRecord cur = curOpt.get();
            if (!safeCaseId.equals(cur.associatedCaseId())) {
                return cur;
            }
            String nowUtc = CustodyHashChain.nowUtc();
            List<CaseAssociationEntry> updatedHistory = new ArrayList<>();
            for (CaseAssociationEntry entry : cur.caseAssociationHistory()) {
                if (entry.disassociatedAtUtc() == null && safeCaseId.equals(entry.caseId())) {
                    updatedHistory.add(new CaseAssociationEntry(
                            entry.caseId(), entry.associatedAtUtc(), nowUtc, "Case " + safeCaseId + " deleted; evidence archived"
                    ));
                } else {
                    updatedHistory.add(entry);
                }
            }
            EvidenceRecord working = new EvidenceRecord(
                    cur.evidenceId(),
                    null,
                    updatedHistory,
                    cur.originalFilename(),
                    cur.originalSizeBytes(),
                    cur.originalSha256(),
                    cur.byteRepresentation(),
                    cur.acquiredAtUtc(),
                    cur.acquisitionMethod(),
                    cur.originalContentType(),
                    EvidenceProcessingStatus.ARCHIVED,
                    cur.applicationVersion(),
                    cur.operatorId(),
                    cur.lastIntegrityStatus(),
                    cur.lastIntegrityVerifiedAtUtc(),
                    cur.lastAuditChainStatus(),
                    cur.lastAuditVerifiedAtUtc(),
                    cur.custodyEventCount(),
                    cur.latestCustodyEventHash()
            );

            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("archivedReason", "CASE_DELETED");
            meta.put("previousCaseId", safeCaseId);
            return appendEventAndUpdateRecordLocked(
                    working,
                    CustodyEventType.EVIDENCE_ARCHIVED,
                    safeCaseId,
                    "Case " + safeCaseId + " deleted; evidence item archived in custody without deleting original artifact or audit history.",
                    meta,
                    EvidenceProcessingStatus.ARCHIVED,
                    false
            ).record();
        });
    }

    public EvidenceRecord recordReportGenerated(
            String evidenceId,
            String caseId,
            Map<String, String> formatSha256Hashes,
            boolean piiRedacted
    ) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return withEvidenceLock(safeId, () -> {
            EvidenceRecord cur = requireEvidence(safeId);
            String effectiveCase = caseId != null ? caseId : cur.associatedCaseId();
            Map<String, String> meta = new LinkedHashMap<>();
            if (effectiveCase != null) meta.put("caseId", effectiveCase);
            meta.put("piiRedacted", Boolean.toString(piiRedacted));
            if (formatSha256Hashes != null) {
                formatSha256Hashes.forEach((fmt, hash) -> {
                    if (fmt != null && hash != null) {
                        meta.put("sha256_" + fmt.toLowerCase(Locale.ROOT), hash);
                    }
                });
            }
            return appendEventAndUpdateRecordLocked(
                    cur,
                    CustodyEventType.REPORT_GENERATED,
                    effectiveCase,
                    "Generated forensic report artifacts with independent SHA-256 digests (piiRedacted=" + piiRedacted + ").",
                    meta,
                    cur.processingStatus(),
                    false
            ).record();
        });
    }

    public ChainOfCustodyEvent recordReportExported(ReportIntegrityManifest manifest) {
        Objects.requireNonNull(manifest, "manifest");
        String safeEvidenceId = FilenameSanitizer.sanitizeEvidenceId(manifest.evidenceId());
        String safeManifestId = FilenameSanitizer.sanitizeEvidenceId(manifest.manifestId());

        return withEvidenceLock(safeEvidenceId, () -> {
            EvidenceRecord cur = requireEvidence(safeEvidenceId);
            Path manifestTarget = FilenameSanitizer.resolveSafeChild(manifestsDir, safeManifestId + ".json");
            Path manifestTmp = FilenameSanitizer.resolveSafeChild(
                    stagingDir, safeManifestId + ".manifest.part." + System.nanoTime());
            writeJsonAtomically(manifestTmp, manifestTarget, manifest);

            Map<String, String> meta = new LinkedHashMap<>();
            if (manifest.caseId() != null) meta.put("caseId", manifest.caseId());
            meta.put("manifestId", manifest.manifestId());
            meta.put("piiRedacted", Boolean.toString(manifest.piiRedacted()));
            meta.put("reportFilename", manifest.reportFilename());
            meta.put("reportFormat", manifest.reportFormat());
            meta.put("reportSha256", manifest.reportSha256());
            meta.put("reportSizeBytes", Long.toString(manifest.reportSizeBytes()));

            return appendEventAndUpdateRecordLocked(
                    cur,
                    CustodyEventType.REPORT_EXPORTED,
                    manifest.caseId() != null ? manifest.caseId() : cur.associatedCaseId(),
                    "Exported " + manifest.reportFormat() + " report (" + manifest.reportFilename()
                            + ", SHA-256=" + manifest.reportSha256() + ") with detached manifest " + manifest.manifestId() + ".",
                    meta,
                    cur.processingStatus(),
                    false
            ).event();
        });
    }

    public List<ReportIntegrityManifest> listManifestsForEvidence(String evidenceId) {
        String safeEvidenceId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        requireEvidence(safeEvidenceId);
        List<ReportIntegrityManifest> out = new ArrayList<>();
        if (!Files.isDirectory(manifestsDir)) {
            return out;
        }
        try (Stream<Path> stream = Files.list(manifestsDir)) {
            stream.filter(p -> p.getFileName().toString().endsWith(".json")).forEach(p -> {
                try {
                    ReportIntegrityManifest m = prettyMapper.readValue(p.toFile(), ReportIntegrityManifest.class);
                    if (safeEvidenceId.equals(m.evidenceId())) {
                        out.add(m);
                    }
                } catch (IOException e) {
                    log.warn("Skipping unreadable report manifest {}: {}", p.getFileName(), e.toString());
                }
            });
        } catch (IOException e) {
            log.warn("Failed to list report manifests directory: {}", e.toString());
        }
        out.sort(Comparator.comparing(ReportIntegrityManifest::generatedAtUtc, Comparator.nullsLast(Comparator.reverseOrder())));
        return out;
    }

    /**
     * Appends an immutable {@link CustodyEventType#CORRECTIVE_EVENT} referencing a prior event in the chain
     * without modifying or deleting any historical event.
     */
    public ChainOfCustodyEvent appendCorrectiveEvent(
            String evidenceId,
            String referencedEventId,
            String correctionDescription,
            Map<String, String> correctionDetails
    ) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        String safeRefEventId = FilenameSanitizer.sanitizeEvidenceId(referencedEventId);
        if (correctionDescription == null || correctionDescription.isBlank()) {
            throw new IllegalArgumentException("Correction description is required.");
        }

        return withEvidenceLock(safeId, () -> {
            EvidenceRecord cur = requireEvidence(safeId);
            AuditLogReadResult logRead = readAuditLogInternal(safeId);
            boolean exists = logRead.parsedEvents().stream().anyMatch(e -> safeRefEventId.equalsIgnoreCase(e.eventId()));
            if (!exists) {
                throw new IllegalArgumentException(
                        "Referenced event " + safeRefEventId + " does not exist in custody chain for evidence " + safeId + ".");
            }

            Map<String, String> meta = new LinkedHashMap<>();
            if (correctionDetails != null) {
                correctionDetails.forEach((k, v) -> {
                    if (k != null && v != null) meta.put(k, v);
                });
            }
            meta.put("referencedEventId", safeRefEventId);

            return appendEventAndUpdateRecordLocked(
                    cur,
                    CustodyEventType.CORRECTIVE_EVENT,
                    cur.associatedCaseId(),
                    "Corrective addendum referencing event " + safeRefEventId + ": " + correctionDescription.trim(),
                    meta,
                    cur.processingStatus(),
                    false
            ).event();
        });
    }

    public EvidenceIntegritySummary buildIntegritySummary(EvidenceRecord rec, String caseIdOverride, String analyzedAtUtc) {
        Objects.requireNonNull(rec, "rec");
        return new EvidenceIntegritySummary(
                rec.evidenceId(),
                caseIdOverride != null ? caseIdOverride : rec.associatedCaseId(),
                rec.originalFilename(),
                rec.originalSizeBytes(),
                rec.originalSha256(),
                rec.acquisitionMethod(),
                rec.byteRepresentation(),
                rec.originalContentType(),
                rec.acquiredAtUtc(),
                analyzedAtUtc,
                rec.lastIntegrityStatus(),
                rec.lastIntegrityVerifiedAtUtc(),
                rec.lastAuditChainStatus(),
                rec.lastAuditVerifiedAtUtc(),
                rec.applicationVersion(),
                rec.custodyEventCount(),
                rec.latestCustodyEventHash()
        );
    }

    // =========================================================================
    // PACKAGE-INTERNAL HOOKS FOR EvidenceIntegrityService & ISOLATED TESTS
    // =========================================================================

    record AppendOutcome(EvidenceRecord record, ChainOfCustodyEvent event) {}

    <T> T withEvidenceLock(String safeEvidenceId, Supplier<T> action) {
        ReentrantLock lock = evidenceLocks.computeIfAbsent(safeEvidenceId, k -> new ReentrantLock());
        lock.lock();
        try {
            return action.get();
        } finally {
            lock.unlock();
        }
    }

    public Path resolveObjectPath(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return FilenameSanitizer.resolveSafeChild(objectsDir, safeId + ".eml");
    }

    public Path resolveAuditLogPath(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return FilenameSanitizer.resolveSafeChild(auditDir, safeId + ".jsonl");
    }

    public Path resolveRecordPath(String evidenceId) {
        String safeId = FilenameSanitizer.sanitizeEvidenceId(evidenceId);
        return FilenameSanitizer.resolveSafeChild(recordsDir, safeId + ".json");
    }

    boolean isObjectsStorageAccessible() {
        return Files.isDirectory(objectsDir) && Files.isReadable(objectsDir);
    }

    AuditLogReadResult readAuditLogInternal(String safeEvidenceId) {
        if (!Files.isDirectory(auditDir) || !Files.isReadable(auditDir)) {
            return new AuditLogReadResult(false, true, "Audit storage directory is unavailable.", List.of(), null, null);
        }
        Path logPath = resolveAuditLogPath(safeEvidenceId);
        if (!Files.exists(logPath)) {
            return new AuditLogReadResult(false, false, null, List.of(), null, null);
        }
        if (!Files.isRegularFile(logPath) || !Files.isReadable(logPath)) {
            return new AuditLogReadResult(true, true, "Audit chain log is not a readable regular file.", List.of(), null, null);
        }

        List<String> lines;
        try {
            lines = Files.readAllLines(logPath, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return new AuditLogReadResult(true, true, "Unable to read audit chain log due to I/O error.", List.of(), null, null);
        }

        List<ChainOfCustodyEvent> parsed = new ArrayList<>(lines.size());
        for (int i = 0; i < lines.size(); i++) {
            String rawLine = lines.get(i);
            long lineNo = i + 1L;
            if (rawLine == null || rawLine.isBlank()) {
                return new AuditLogReadResult(
                        true, false, null, parsed, lineNo,
                        "Blank or truncated audit event entry at line " + lineNo + "."
                );
            }
            try {
                ChainOfCustodyEvent ev = lineMapper.readValue(rawLine, ChainOfCustodyEvent.class);
                parsed.add(ev);
            } catch (JsonProcessingException e) {
                return new AuditLogReadResult(
                        true, false, null, parsed, lineNo,
                        "Invalid audit event JSON or metadata serialization at line " + lineNo + "."
                );
            }
        }
        return new AuditLogReadResult(true, false, null, parsed, null, null);
    }

    AppendOutcome recordIntegrityVerificationOutcomeLocked(
            EvidenceRecord current,
            EvidenceIntegrityStatus newIntegrityStatus,
            String verifiedAtUtc,
            CustodyEventType eventType,
            String description,
            Map<String, String> metadata
    ) {
        EvidenceRecord withStatus = new EvidenceRecord(
                current.evidenceId(),
                current.associatedCaseId(),
                current.caseAssociationHistory(),
                current.originalFilename(),
                current.originalSizeBytes(),
                current.originalSha256(),
                current.byteRepresentation(),
                current.acquiredAtUtc(),
                current.acquisitionMethod(),
                current.originalContentType(),
                current.processingStatus(),
                current.applicationVersion(),
                current.operatorId(),
                newIntegrityStatus,
                verifiedAtUtc,
                current.lastAuditChainStatus(),
                current.lastAuditVerifiedAtUtc(),
                current.custodyEventCount(),
                current.latestCustodyEventHash()
        );
        return appendEventAndUpdateRecordLocked(
                withStatus,
                eventType,
                withStatus.associatedCaseId(),
                description,
                metadata,
                withStatus.processingStatus(),
                false
        );
    }

    EvidenceRecord updateAuditUnavailableStatusLocked(EvidenceRecord current, String verifiedAtUtc) {
        EvidenceRecord updated = new EvidenceRecord(
                current.evidenceId(),
                current.associatedCaseId(),
                current.caseAssociationHistory(),
                current.originalFilename(),
                current.originalSizeBytes(),
                current.originalSha256(),
                current.byteRepresentation(),
                current.acquiredAtUtc(),
                current.acquisitionMethod(),
                current.originalContentType(),
                current.processingStatus(),
                current.applicationVersion(),
                current.operatorId(),
                current.lastIntegrityStatus(),
                current.lastIntegrityVerifiedAtUtc(),
                AuditChainStatus.AUDIT_CHAIN_UNAVAILABLE,
                verifiedAtUtc,
                current.custodyEventCount(),
                current.latestCustodyEventHash()
        );
        saveRecordAtomically(updated);
        return updated;
    }

    AppendOutcome recordAuditVerificationOutcomeLocked(
            EvidenceRecord current,
            AuditChainStatus newAuditStatus,
            String verifiedAtUtc,
            CustodyEventType eventType,
            String description,
            Map<String, String> metadata,
            boolean preserveAnomalyGap
    ) {
        EvidenceRecord withStatus = new EvidenceRecord(
                current.evidenceId(),
                current.associatedCaseId(),
                current.caseAssociationHistory(),
                current.originalFilename(),
                current.originalSizeBytes(),
                current.originalSha256(),
                current.byteRepresentation(),
                current.acquiredAtUtc(),
                current.acquisitionMethod(),
                current.originalContentType(),
                current.processingStatus(),
                current.applicationVersion(),
                current.operatorId(),
                current.lastIntegrityStatus(),
                current.lastIntegrityVerifiedAtUtc(),
                newAuditStatus,
                verifiedAtUtc,
                current.custodyEventCount(),
                current.latestCustodyEventHash()
        );
        return appendEventAndUpdateRecordLocked(
                withStatus,
                eventType,
                withStatus.associatedCaseId(),
                description,
                metadata,
                withStatus.processingStatus(),
                preserveAnomalyGap
        );
    }

    private AppendOutcome appendEventAndUpdateRecordLocked(
            EvidenceRecord current,
            CustodyEventType eventType,
            String eventCaseId,
            String description,
            Map<String, String> metadata,
            EvidenceProcessingStatus nextProcessingStatus,
            boolean preserveAnomalyGap
    ) {
        Path auditPath = resolveAuditLogPath(current.evidenceId());
        AuditLogReadResult existing = readAuditLogInternal(current.evidenceId());

        long lastParsedSeq = 0L;
        String prevHash = CustodyHashChain.GENESIS_HASH;
        if (!existing.parsedEvents().isEmpty()) {
            ChainOfCustodyEvent tail = existing.parsedEvents().get(existing.parsedEvents().size() - 1);
            lastParsedSeq = Math.max(0L, tail.sequenceNumber());
            if (CustodyHashChain.isValidSha256Hex(tail.eventHash())) {
                prevHash = tail.eventHash().toLowerCase(Locale.ROOT);
            }
        }

        long nextSeq = preserveAnomalyGap
                ? Math.max(lastParsedSeq + 1L, current.custodyEventCount() + 1L)
                : (lastParsedSeq > 0L ? lastParsedSeq + 1L : current.custodyEventCount() + 1L);

        // Never overwrite a non-empty chain with sequence 1 if lines existed but failed parsing
        if (nextSeq == 1L && existing.corruptedLineNumber() != null) {
            nextSeq = Math.max(2L, current.custodyEventCount() + 1L);
        }

        ChainOfCustodyEvent event = CustodyHashChain.createEvent(
                nextSeq,
                prevHash,
                current.evidenceId(),
                eventCaseId,
                eventType,
                Instant.now(),
                description,
                metadata,
                ApplicationVersion.current()
        );

        String serializedLine = serializeEventLine(event);
        appendLineFsync(auditPath, serializedLine);

        EvidenceRecord updatedRecord = new EvidenceRecord(
                current.evidenceId(),
                current.associatedCaseId(),
                current.caseAssociationHistory(),
                current.originalFilename(),
                current.originalSizeBytes(),
                current.originalSha256(),
                current.byteRepresentation(),
                current.acquiredAtUtc(),
                current.acquisitionMethod(),
                current.originalContentType(),
                nextProcessingStatus != null ? nextProcessingStatus : current.processingStatus(),
                current.applicationVersion(),
                current.operatorId(),
                current.lastIntegrityStatus(),
                current.lastIntegrityVerifiedAtUtc(),
                current.lastAuditChainStatus(),
                current.lastAuditVerifiedAtUtc(),
                nextSeq,
                event.eventHash()
        );
        saveRecordAtomically(updatedRecord);
        return new AppendOutcome(updatedRecord, event);
    }

    private Optional<EvidenceRecord> findBySha256Internal(String sha256) {
        for (EvidenceRecord rec : listEvidence()) {
            if (sha256.equalsIgnoreCase(rec.originalSha256())) {
                return Optional.of(rec);
            }
        }
        return Optional.empty();
    }

    private String serializeEventLine(ChainOfCustodyEvent event) {
        try {
            return lineMapper.writeValueAsString(event);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize Chain of Custody event.", e);
        }
    }

    private void appendLineFsync(Path auditPath, String singleJsonLine) {
        try {
            Files.createDirectories(auditDir);
            boolean needsLeadingNewline = false;
            if (Files.exists(auditPath)) {
                long len = Files.size(auditPath);
                if (len > 0) {
                    try (FileChannel readCh = FileChannel.open(auditPath, StandardOpenOption.READ)) {
                        ByteBuffer lastByte = ByteBuffer.allocate(1);
                        readCh.read(lastByte, len - 1L);
                        lastByte.flip();
                        if (lastByte.hasRemaining() && lastByte.get() != (byte) '\n') {
                            needsLeadingNewline = true;
                        }
                    }
                }
            }
            String payload = (needsLeadingNewline ? "\n" : "") + singleJsonLine + "\n";
            byte[] utf8 = payload.getBytes(StandardCharsets.UTF_8);
            try (FileChannel ch = FileChannel.open(
                    auditPath,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND
            )) {
                ByteBuffer buf = ByteBuffer.wrap(utf8);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to append Chain of Custody event to local audit log.", e);
        }
    }

    private void saveRecordAtomically(EvidenceRecord record) {
        Path target = resolveRecordPath(record.evidenceId());
        Path tmp = FilenameSanitizer.resolveSafeChild(
                stagingDir, record.evidenceId() + ".record.part." + System.nanoTime());
        writeJsonAtomically(tmp, target, record);
    }

    private void writeJsonAtomically(Path tmp, Path target, Object payload) {
        try {
            Files.createDirectories(stagingDir);
            byte[] bytes = prettyMapper.writeValueAsBytes(payload);
            writeBytesFsync(tmp, bytes);
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicEx) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to persist forensic metadata record.", e);
        } finally {
            deleteQuietly(tmp);
        }
    }

    private static void writeBytesFsync(Path target, byte[] bytes) throws IOException {
        try (FileChannel ch = FileChannel.open(
                target,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE
        )) {
            ByteBuffer buf = ByteBuffer.wrap(bytes);
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
            ch.force(true);
        }
    }

    private static void moveWriteOnce(Path staging, Path target) throws IOException {
        if (Files.exists(target)) {
            throw new IOException("Refusing to overwrite existing write-once forensic artifact.");
        }
        try {
            Files.move(staging, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException atomicEx) {
            if (Files.exists(target)) {
                throw new IOException("Refusing to overwrite existing write-once forensic artifact.", atomicEx);
            }
            Files.move(staging, target);
        }
    }

    private void cleanStagingDirectory() {
        if (!Files.isDirectory(stagingDir)) {
            return;
        }
        try (Stream<Path> stream = Files.list(stagingDir)) {
            stream.filter(Files::isRegularFile).forEach(this::deleteQuietly);
        } catch (IOException e) {
            log.debug("Unable to sweep staging directory: {}", e.toString());
        }
    }

    private void deleteQuietly(Path path) {
        if (path == null) return;
        try {
            Files.deleteIfExists(path);
        } catch (IOException e) {
            log.debug("Cleanup skipped for {}: {}", path.getFileName(), e.toString());
        }
    }

    private static String sanitizeReason(String reason) {
        if (reason == null || reason.isBlank()) {
            return "Unspecified failure";
        }
        // Strip potential absolute filesystem paths (Windows drive letters or Unix root paths)
        String scrubbed = reason
                .replaceAll("[A-Za-z]:\\\\[^\\s\"']+", "[LOCAL_STORAGE_PATH]")
                .replaceAll("(?<=\\s|^)/(?:home|Users|var|tmp|opt|etc)/[^\\s\"']+", "[LOCAL_STORAGE_PATH]")
                .trim();
        return scrubbed.length() > 300 ? scrubbed.substring(0, 300) : scrubbed;
    }
}
