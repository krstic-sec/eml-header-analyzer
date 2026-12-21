package com.eml.analyzer.controller;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.BatchCorrelationResult;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.RawHeaderRequest;
import com.eml.analyzer.model.RedirectTraceResult;
import com.eml.analyzer.security.AnalysisResourceCoordinator;
import com.eml.analyzer.security.FilenameSanitizer;
import com.eml.analyzer.security.SsrfSafeUrlChecker;
import com.eml.analyzer.security.UploadSecurityValidator;
import com.eml.analyzer.security.UploadSecurityValidator.ValidatedUpload;
import com.eml.analyzer.service.BatchCorrelationService;
import com.eml.analyzer.service.EmlHeaderParserService;
import com.eml.analyzer.service.EvidenceCustodyService;
import com.eml.analyzer.service.PiiRedactionService;
import com.eml.analyzer.service.ReportExportService;
import com.eml.analyzer.service.ReportExportService.GeneratedReportArtifact;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class AnalysisController {

    private final EmlHeaderParserService parserService;
    private final BatchCorrelationService batchService;
    private final SsrfSafeUrlChecker urlChecker;
    private final PiiRedactionService piiRedactionService;
    private final UploadSecurityValidator uploadValidator;
    private final AnalysisResourceCoordinator resourceCoordinator;
    private final ReportExportService reportExportService;
    private final EvidenceCustodyService evidenceCustodyService;

    @Autowired
    public AnalysisController(
            EmlHeaderParserService parserService,
            BatchCorrelationService batchService,
            SsrfSafeUrlChecker urlChecker,
            PiiRedactionService piiRedactionService,
            UploadSecurityValidator uploadValidator,
            AnalysisResourceCoordinator resourceCoordinator,
            ReportExportService reportExportService,
            EvidenceCustodyService evidenceCustodyService
    ) {
        this.parserService = parserService;
        this.batchService = batchService;
        this.urlChecker = urlChecker;
        this.piiRedactionService = piiRedactionService;
        this.uploadValidator = uploadValidator;
        this.resourceCoordinator = resourceCoordinator;
        this.reportExportService = reportExportService;
        this.evidenceCustodyService = evidenceCustodyService;
    }

    public AnalysisController(
            EmlHeaderParserService parserService,
            BatchCorrelationService batchService,
            SsrfSafeUrlChecker urlChecker,
            PiiRedactionService piiRedactionService,
            UploadSecurityValidator uploadValidator,
            AnalysisResourceCoordinator resourceCoordinator
    ) {
        this(
                parserService,
                batchService,
                urlChecker,
                piiRedactionService,
                uploadValidator,
                resourceCoordinator,
                null,
                null
        );
    }

    public record RedirectCheckRequest(String url, Boolean airGapped) {}

    @PostMapping(value = "/analyze/file", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<AnalysisResult> analyzeFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "airGapped", defaultValue = "false") boolean airGapped,
            @RequestParam(value = "redactPii", defaultValue = "false") boolean redactPii
    ) throws IOException {
        ValidatedUpload up = uploadValidator.validateAndReadFile(file, "uploaded.eml");
        AnalysisResult res = parserService.analyze(up.originalArtifact(), airGapped);
        return ResponseEntity.ok(redactPii ? piiRedactionService.redact(res) : res);
    }

    @PostMapping(value = "/analyze/batch", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<BatchCorrelationResult> analyzeBatch(
            @RequestParam("files") MultipartFile[] files,
            @RequestParam(value = "airGapped", defaultValue = "false") boolean airGapped,
            @RequestParam(value = "redactPii", defaultValue = "false") boolean redactPii
    ) {
        if (files == null || files.length == 0) {
            throw new IllegalArgumentException("No files provided for batch analysis.");
        }
        if (files.length > UploadSecurityValidator.MAX_BATCH_FILES) {
            throw new IllegalArgumentException(
                    "Batch upload exceeds maximum of " + UploadSecurityValidator.MAX_BATCH_FILES + " files.");
        }
        return resourceCoordinator.executeBatchBounded(() -> {
            long batchDeadline = resourceCoordinator.newBatchDeadlineNanos();
            long totalBytes = 0L;
            List<AnalysisResult> results = new ArrayList<>();
            for (int idx = 0; idx < files.length; idx++) {
                MultipartFile file = files[idx];
                if (file == null || file.isEmpty()) continue;
                resourceCoordinator.checkBatchBudget(batchDeadline, results.size(), files.length);
                ValidatedUpload up = uploadValidator.validateAndReadFile(file, "batch-item.eml");
                totalBytes += up.sizeBytes();
                if (totalBytes > UploadSecurityValidator.MAX_BATCH_TOTAL_BYTES) {
                    throw new IllegalArgumentException("Cumulative batch upload size exceeds the 75 MB maximum limit.");
                }
                AnalysisResult res = parserService.analyze(up.originalArtifact(), airGapped);
                results.add(redactPii ? piiRedactionService.redact(res) : res);
            }
            if (results.isEmpty()) {
                throw new IllegalArgumentException("All uploaded files are empty.");
            }
            return ResponseEntity.ok(batchService.correlate(results));
        });
    }

    @PostMapping(value = "/analyze/raw", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<AnalysisResult> analyzeRaw(@RequestBody RawHeaderRequest request) {
        if (request == null || request.rawHeaders() == null || request.rawHeaders().isBlank()) {
            throw new IllegalArgumentException("Raw headers or .eml text cannot be empty.");
        }
        String validatedContent = uploadValidator.validateRawText(request.rawHeaders());
        String safeName = FilenameSanitizer.sanitizeDownloadName(request.sourceName(), "raw-headers.eml");
        AnalysisResult res = parserService.analyze(
                OriginalArtifact.fromRawText(validatedContent, safeName),
                Boolean.TRUE.equals(request.airGapped())
        );
        return ResponseEntity.ok(Boolean.TRUE.equals(request.redactPii()) ? piiRedactionService.redact(res) : res);
    }

    @PostMapping(value = "/redact", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<AnalysisResult> redactAnalysis(@RequestBody AnalysisResult result) {
        if (result == null) {
            throw new IllegalArgumentException("AnalysisResult payload is required.");
        }
        return ResponseEntity.ok(piiRedactionService.redact(result));
    }

    @PostMapping(value = "/url/trace", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<RedirectTraceResult> traceRedirects(@RequestBody RedirectCheckRequest req) {
        if (req == null || req.url() == null || req.url().isBlank()) {
            throw new IllegalArgumentException("Target URL is required.");
        }
        if (req.url().length() > 4096) {
            throw new IllegalArgumentException("Target URL exceeds maximum permitted length (4096 characters).");
        }
        return resourceCoordinator.executeAnalysisBounded(() ->
                ResponseEntity.ok(urlChecker.traceRedirects(req.url(), Boolean.TRUE.equals(req.airGapped()))));
    }

    @PostMapping(value = "/export/markdown", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportMarkdown(@RequestBody RawHeaderRequest request) {
        return buildDirectExportResponse(request, "MARKDOWN", new MediaType("text", "markdown", StandardCharsets.UTF_8));
    }

    @PostMapping(value = "/export/stix", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportStix(@RequestBody RawHeaderRequest request) {
        return buildDirectExportResponse(request, "STIX_2_1", MediaType.APPLICATION_JSON);
    }

    @PostMapping(value = "/export/yara", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportYara(@RequestBody RawHeaderRequest request) {
        return buildDirectExportResponse(request, "YARA", MediaType.TEXT_PLAIN);
    }

    @PostMapping(value = "/export/postfix", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportPostfix(@RequestBody RawHeaderRequest request) {
        return buildDirectExportResponse(request, "POSTFIX", MediaType.TEXT_PLAIN);
    }

    private ResponseEntity<byte[]> buildDirectExportResponse(
            RawHeaderRequest request,
            String format,
            MediaType contentType
    ) {
        AnalysisResult res = runForExport(request);
        if (reportExportService != null) {
            GeneratedReportArtifact artifact = reportExportService.buildExportArtifact(
                    res, res.evidenceIntegrity(), format);
            if (evidenceCustodyService != null && artifact.manifest().evidenceId() != null) {
                evidenceCustodyService.recordReportExported(artifact.manifest());
            }
            ResponseEntity.BodyBuilder builder = ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + artifact.filename() + "\"")
                    .header("X-Report-SHA256", artifact.manifest().reportSha256())
                    .header("X-Report-Manifest-ID", artifact.manifest().manifestId())
                    .contentType(contentType);
            if (artifact.manifest().evidenceId() != null) {
                builder.header("X-Evidence-ID", artifact.manifest().evidenceId());
            }
            return builder.body(artifact.utf8Bytes());
        }

        String base = stripEml(res.sourceName());
        String fallbackPayload = switch (format) {
            case "MARKDOWN" -> res.markdownReport();
            case "STIX_2_1" -> res.stixBundleJson();
            case "YARA" -> res.yaraRule();
            default -> res.postfixRules();
        };
        String suffix = switch (format) {
            case "MARKDOWN" -> "-report.md";
            case "STIX_2_1" -> "-stix21.json";
            case "YARA" -> ".yar";
            default -> "-postfix.cf";
        };
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + base + suffix + "\"")
                .contentType(contentType)
                .body(fallbackPayload.getBytes(StandardCharsets.UTF_8));
    }

    private AnalysisResult runForExport(RawHeaderRequest request) {
        if (request == null || request.rawHeaders() == null || request.rawHeaders().isBlank()) {
            throw new IllegalArgumentException("No email content provided for export.");
        }
        String validatedContent = uploadValidator.validateRawText(request.rawHeaders());
        String safeName = FilenameSanitizer.sanitizeDownloadName(request.sourceName(), "email-report.eml");
        AnalysisResult res = parserService.analyze(
                OriginalArtifact.fromRawText(validatedContent, safeName),
                Boolean.TRUE.equals(request.airGapped())
        );
        return Boolean.TRUE.equals(request.redactPii()) ? piiRedactionService.redact(res) : res;
    }

    private String stripEml(String name) {
        return name.endsWith(".eml") ? name.substring(0, name.length() - 4) : name;
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(SecurityException.class)
    public ResponseEntity<Map<String, String>> handleSecurity(SecurityException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", ex.getMessage()));
    }
}
