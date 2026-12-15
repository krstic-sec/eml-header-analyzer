package com.eml.analyzer.controller;

import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.BatchCorrelationResult;
import com.eml.analyzer.model.RawHeaderRequest;
import com.eml.analyzer.model.RedirectTraceResult;
import com.eml.analyzer.security.FilenameSanitizer;
import com.eml.analyzer.security.SsrfSafeUrlChecker;
import com.eml.analyzer.service.BatchCorrelationService;
import com.eml.analyzer.service.EmlHeaderParserService;
import com.eml.analyzer.service.PiiRedactionService;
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

    public AnalysisController(
            EmlHeaderParserService parserService,
            BatchCorrelationService batchService,
            SsrfSafeUrlChecker urlChecker,
            PiiRedactionService piiRedactionService
    ) {
        this.parserService = parserService;
        this.batchService = batchService;
        this.urlChecker = urlChecker;
        this.piiRedactionService = piiRedactionService;
    }

    public record RedirectCheckRequest(String url, Boolean airGapped) {}

    @PostMapping(value = "/analyze/file", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<AnalysisResult> analyzeFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "airGapped", defaultValue = "false") boolean airGapped,
            @RequestParam(value = "redactPii", defaultValue = "false") boolean redactPii
    ) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("Uploaded .eml file is empty.");
        }
        String content = new String(file.getBytes(), StandardCharsets.UTF_8);
        String safeName = FilenameSanitizer.sanitizeDownloadName(file.getOriginalFilename(), "uploaded.eml");
        AnalysisResult res = parserService.analyze(content, safeName, airGapped);
        return ResponseEntity.ok(redactPii ? piiRedactionService.redact(res) : res);
    }

    @PostMapping(value = "/analyze/batch", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<BatchCorrelationResult> analyzeBatch(
            @RequestParam("files") MultipartFile[] files,
            @RequestParam(value = "airGapped", defaultValue = "false") boolean airGapped,
            @RequestParam(value = "redactPii", defaultValue = "false") boolean redactPii
    ) throws IOException {
        if (files == null || files.length == 0) {
            throw new IllegalArgumentException("No files provided for batch analysis.");
        }
        List<AnalysisResult> results = new ArrayList<>();
        for (MultipartFile file : files) {
            if (file == null || file.isEmpty()) continue;
            String content = new String(file.getBytes(), StandardCharsets.UTF_8);
            String safeName = FilenameSanitizer.sanitizeDownloadName(file.getOriginalFilename(), "batch-item.eml");
            AnalysisResult res = parserService.analyze(content, safeName, airGapped);
            results.add(redactPii ? piiRedactionService.redact(res) : res);
        }
        if (results.isEmpty()) {
            throw new IllegalArgumentException("All uploaded files are empty.");
        }
        return ResponseEntity.ok(batchService.correlate(results));
    }

    @PostMapping(value = "/analyze/raw", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<AnalysisResult> analyzeRaw(@RequestBody RawHeaderRequest request) {
        if (request == null || request.rawHeaders() == null || request.rawHeaders().isBlank()) {
            throw new IllegalArgumentException("Raw headers or .eml text cannot be empty.");
        }
        String safeName = FilenameSanitizer.sanitizeDownloadName(request.sourceName(), "raw-headers.eml");
        AnalysisResult res = parserService.analyze(request.rawHeaders(), safeName, Boolean.TRUE.equals(request.airGapped()));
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
        return ResponseEntity.ok(urlChecker.traceRedirects(req.url(), Boolean.TRUE.equals(req.airGapped())));
    }

    @PostMapping(value = "/export/markdown", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportMarkdown(@RequestBody RawHeaderRequest request) {
        AnalysisResult res = runForExport(request);
        String base = stripEml(res.sourceName());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + base + "-report.md\"")
                .contentType(new MediaType("text", "markdown", StandardCharsets.UTF_8))
                .body(res.markdownReport().getBytes(StandardCharsets.UTF_8));
    }

    @PostMapping(value = "/export/stix", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportStix(@RequestBody RawHeaderRequest request) {
        AnalysisResult res = runForExport(request);
        String base = stripEml(res.sourceName());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + base + "-stix21.json\"")
                .contentType(MediaType.APPLICATION_JSON)
                .body(res.stixBundleJson().getBytes(StandardCharsets.UTF_8));
    }

    @PostMapping(value = "/export/yara", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportYara(@RequestBody RawHeaderRequest request) {
        AnalysisResult res = runForExport(request);
        String base = stripEml(res.sourceName());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + base + ".yar\"")
                .contentType(MediaType.TEXT_PLAIN)
                .body(res.yaraRule().getBytes(StandardCharsets.UTF_8));
    }

    @PostMapping(value = "/export/postfix", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<byte[]> exportPostfix(@RequestBody RawHeaderRequest request) {
        AnalysisResult res = runForExport(request);
        String base = stripEml(res.sourceName());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + base + "-postfix.cf\"")
                .contentType(MediaType.TEXT_PLAIN)
                .body(res.postfixRules().getBytes(StandardCharsets.UTF_8));
    }

    private AnalysisResult runForExport(RawHeaderRequest request) {
        if (request == null || request.rawHeaders() == null || request.rawHeaders().isBlank()) {
            throw new IllegalArgumentException("No email content provided for export.");
        }
        String safeName = FilenameSanitizer.sanitizeDownloadName(request.sourceName(), "email-report.eml");
        AnalysisResult res = parserService.analyze(request.rawHeaders(), safeName, Boolean.TRUE.equals(request.airGapped()));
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
