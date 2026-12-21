package com.eml.analyzer.controller;

import com.eml.analyzer.security.ResourceLimitExceededException;
import com.eml.analyzer.service.EvidenceNotFoundException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;

import java.util.Map;

@RestControllerAdvice
public class GlobalApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalApiExceptionHandler.class);

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, String>> handleMaxUploadSize(MaxUploadSizeExceededException ex) {
        log.warn("Rejected oversized multipart upload: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
                .body(Map.of("error", "Upload exceeds maximum permitted file size (25 MB per file / 75 MB per batch)."));
    }

    @ExceptionHandler(MultipartException.class)
    public ResponseEntity<Map<String, String>> handleMultipartError(MultipartException ex) {
        log.warn("Malformed multipart upload rejected: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", "Malformed multipart upload request."));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> handleUnreadableJson(HttpMessageNotReadableException ex) {
        log.debug("Malformed JSON request payload: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", "Malformed JSON request body."));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleBadRequest(IllegalArgumentException ex) {
        String msg = (ex.getMessage() == null || ex.getMessage().isBlank()) ? "Invalid request." : ex.getMessage();
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", msg));
    }

    @ExceptionHandler(ResourceLimitExceededException.class)
    public ResponseEntity<Map<String, String>> handleResourceLimitExceeded(ResourceLimitExceededException ex) {
        log.warn("Resource limit enforced: {}", ex.getMessage());
        String msg = (ex.getMessage() == null || ex.getMessage().isBlank())
                ? "Server resource limit reached. Please retry shortly."
                : ex.getMessage();
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(Map.of("error", msg));
    }

    @ExceptionHandler(EvidenceNotFoundException.class)
    public ResponseEntity<Map<String, String>> handleEvidenceNotFound(EvidenceNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of("error", ex.getMessage() != null ? ex.getMessage() : "Evidence record not found."));
    }

    @ExceptionHandler(SecurityException.class)
    public ResponseEntity<Map<String, String>> handleSecurityException(SecurityException ex) {
        log.warn("Security policy violation blocked request: {}", ex.getMessage());
        String msg = (ex.getMessage() == null || ex.getMessage().isBlank()) ? "Request blocked by security policy." : ex.getMessage();
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", msg));
    }
}
