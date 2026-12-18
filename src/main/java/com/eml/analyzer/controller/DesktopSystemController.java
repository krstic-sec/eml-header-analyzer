package com.eml.analyzer.controller;

import com.eml.analyzer.security.CsrfTokenService;
import com.eml.analyzer.service.LocalConfigService;
import com.eml.analyzer.service.LocalConfigService.SettingsStatus;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Set;

/**
 * Local desktop controls:
 * - Dynamic API key management (/api/settings) persisted to ${user.home}/EML-Forensics-Data/config.json
 * - Loopback-only clean server termination (/api/shutdown)
 */
@RestController
@RequestMapping("/api")
public class DesktopSystemController {

    private static final Set<String> LOOPBACK_ADDRS = Set.of(
            "127.0.0.1", "0:0:0:0:0:0:0:1", "::1"
    );

    private final LocalConfigService configService;
    private final CsrfTokenService csrfTokenService;
    private final ConfigurableApplicationContext appContext;
    private final boolean suppressJvmExit;

    public DesktopSystemController(
            LocalConfigService configService,
            CsrfTokenService csrfTokenService,
            ConfigurableApplicationContext appContext,
            @Value("${app.desktop.suppress-jvm-exit:false}") boolean suppressJvmExit
    ) {
        this.configService = configService;
        this.csrfTokenService = csrfTokenService;
        this.appContext = appContext;
        this.suppressJvmExit = suppressJvmExit;
    }

    public record UpdateSettingsRequest(
            String vtApiKey,
            String abuseIpDbApiKey,
            Boolean clearVt,
            Boolean clearAbuseIpDb
    ) {}

    @GetMapping("/security/csrf")
    public Map<String, String> getCsrfToken() {
        return Map.of("csrfToken", csrfTokenService.getToken());
    }

    @GetMapping("/settings")
    public SettingsStatus getSettings() {
        return configService.getStatus();
    }

    @PutMapping(value = "/settings", consumes = MediaType.APPLICATION_JSON_VALUE)
    public SettingsStatus updateSettings(@RequestBody UpdateSettingsRequest req) {
        if (req == null) {
            return configService.getStatus();
        }
        return configService.updateSettings(
                req.vtApiKey(),
                req.abuseIpDbApiKey(),
                Boolean.TRUE.equals(req.clearVt()),
                Boolean.TRUE.equals(req.clearAbuseIpDb())
        );
    }

    @PostMapping("/shutdown")
    public ResponseEntity<Map<String, String>> shutdown(HttpServletRequest request) {
        String remoteAddr = request != null && request.getRemoteAddr() != null
                ? request.getRemoteAddr().trim()
                : "";
        if (!LOOPBACK_ADDRS.contains(remoteAddr)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Shutdown endpoint is restricted strictly to localhost."));
        }

        if (!suppressJvmExit) {
            Thread exitThread = new Thread(() -> {
                try {
                    Thread.sleep(300L);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                int code = SpringApplication.exit(appContext, () -> 0);
                System.exit(code);
            }, "eml-forensics-shutdown");
            exitThread.setDaemon(false);
            exitThread.start();
        }

        return ResponseEntity.ok(Map.of("status", "SHUTTING_DOWN"));
    }
}
