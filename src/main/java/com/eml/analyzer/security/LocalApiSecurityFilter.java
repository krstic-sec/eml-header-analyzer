package com.eml.analyzer.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Defense-in-depth HTTP security filter protecting the local desktop REST API and optional remote profile:
 * 1. Loopback client IP enforcement in default desktop mode (127.0.0.1 / ::1).
 * 2. Strict Host header allowlist in local mode to prevent DNS-rebinding attacks against localhost.
 * 3. Strict Origin, Referer, and Sec-Fetch-Site validation + zero permissive CORS.
 * 4. Per-boot cryptographic X-CSRF-Token verification on all state-changing /api/** requests.
 * 5. Mandatory Bearer API token authentication when the isolated 'remote' profile is enabled,
 *    while permanently blocking remote access to /api/shutdown and /api/settings mutation.
 * 6. Standard browser hardening headers (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class LocalApiSecurityFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(LocalApiSecurityFilter.class);

    private static final Set<String> LOOPBACK_IPS = Set.of(
            "127.0.0.1", "0:0:0:0:0:0:0:1", "::1"
    );
    private static final Set<String> LOCAL_HOSTS = Set.of(
            "localhost", "127.0.0.1", "[::1]", "::1", "0:0:0:0:0:0:0:1"
    );
    private static final Set<String> STATE_CHANGING_METHODS = Set.of(
            "POST", "PUT", "DELETE", "PATCH"
    );

    private final CsrfTokenService csrfTokenService;
    private final ObjectMapper objectMapper;
    private final boolean remoteEnabled;
    private final String remoteApiToken;
    private final Set<String> remoteAllowedOrigins;
    private final int configuredServerPort;

    @Autowired
    public LocalApiSecurityFilter(
            CsrfTokenService csrfTokenService,
            ObjectMapper objectMapper,
            @Value("${app.remote.enabled:false}") boolean remoteEnabled,
            @Value("${app.remote.api-token:}") String remoteApiToken,
            @Value("${app.remote.allowed-origins:}") String remoteAllowedOriginsRaw,
            @Value("${server.port:8080}") int configuredServerPort
    ) {
        this.csrfTokenService = csrfTokenService;
        this.objectMapper = objectMapper;
        this.remoteEnabled = remoteEnabled;
        this.remoteApiToken = remoteApiToken != null ? remoteApiToken.trim() : "";
        this.remoteAllowedOrigins = parseOrigins(remoteAllowedOriginsRaw);
        this.configuredServerPort = configuredServerPort;
    }

    public LocalApiSecurityFilter(
            CsrfTokenService csrfTokenService,
            ObjectMapper objectMapper,
            boolean remoteEnabled,
            String remoteApiToken,
            String remoteAllowedOriginsRaw
    ) {
        this(csrfTokenService, objectMapper, remoteEnabled, remoteApiToken, remoteAllowedOriginsRaw, 8080);
    }

    @PostConstruct
    public void validateConfiguration() {
        if (remoteEnabled && remoteApiToken.length() < 24) {
            throw new IllegalStateException(
                    "Security configuration error: 'remote' profile requires EML_REMOTE_API_TOKEN of at least 24 characters.");
        }
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        applySecurityHeaders(request, response);

        String path = getNormalizedPath(request);
        String method = request.getMethod() != null ? request.getMethod().toUpperCase(Locale.ROOT) : "GET";
        String remoteAddr = request.getRemoteAddr() != null ? request.getRemoteAddr().trim() : "";
        boolean isLoopbackClient = LOOPBACK_IPS.contains(remoteAddr);

        // 1. Default Desktop Mode: strictly loopback clients & local Host headers only (defeats LAN exposure & DNS rebinding)
        if (!remoteEnabled) {
            if (!isLoopbackClient) {
                log.warn("Blocked non-loopback request from {} to {}", remoteAddr, path);
                denyJson(response, HttpStatus.FORBIDDEN, "Access restricted strictly to localhost (127.0.0.1 / ::1).");
                return;
            }
            if (!isValidLocalHostHeader(request)) {
                log.warn("Blocked suspicious Host header '{}' on request to {} (DNS rebinding protection)", request.getHeader("Host"), path);
                denyJson(response, HttpStatus.FORBIDDEN, "Invalid Host header for local desktop service.");
                return;
            }
        }

        boolean isApiPath = path.equals("/api") || path.startsWith("/api/");

        // Issue SameSite=Strict CSRF cookie on UI entry points
        if (!isApiPath && ("GET".equals(method) || "HEAD".equals(method))) {
            setSameSiteCsrfCookie(response);
            filterChain.doFilter(request, response);
            return;
        }

        if (!isApiPath) {
            filterChain.doFilter(request, response);
            return;
        }

        String rawUri = request.getRequestURI();
        if (rawUri != null && rawUri.indexOf(';') >= 0) {
            log.warn("Blocked matrix-parameterized API URI '{}' on {} from {}", rawUri, method, remoteAddr);
            denyJson(response, HttpStatus.FORBIDDEN, "Matrix parameters are forbidden on API endpoints.");
            return;
        }

        // 2. Reject CORS preflight or cross-site Fetch Metadata on /api/**
        String secFetchSite = request.getHeader("Sec-Fetch-Site");
        if (secFetchSite != null && !secFetchSite.isBlank()) {
            String sfs = secFetchSite.trim().toLowerCase(Locale.ROOT);
            if (!"same-origin".equals(sfs) && !"none".equals(sfs)) {
                log.warn("Blocked cross-site request (Sec-Fetch-Site={}) to {} {}", sfs, method, path);
                denyJson(response, HttpStatus.FORBIDDEN, "Cross-site requests to local forensic API are forbidden.");
                return;
            }
        }

        // 3. Origin & Referer validation on /api/**
        String origin = request.getHeader("Origin");
        if (origin != null && !origin.isBlank()) {
            if (!isAllowedOrigin(origin.trim(), request)) {
                log.warn("Blocked disallowed Origin '{}' on {} {}", origin, method, path);
                denyJson(response, HttpStatus.FORBIDDEN, "Cross-origin access is forbidden.");
                return;
            }
        } else {
            String referer = request.getHeader("Referer");
            if (referer != null && !referer.isBlank() && !isAllowedReferer(referer.trim(), request)) {
                log.warn("Blocked disallowed Referer '{}' on {} {}", referer, method, path);
                denyJson(response, HttpStatus.FORBIDDEN, "Cross-origin referer is forbidden.");
                return;
            }
        }

        if ("OPTIONS".equals(method)) {
            // No cross-origin CORS preflights permitted
            denyJson(response, HttpStatus.FORBIDDEN, "CORS preflight is not enabled.");
            return;
        }

        // 4. Remote profile authentication & authorization boundaries
        boolean bearerAuthenticated = false;
        if (remoteEnabled) {
            boolean isAdminEndpoint = path.equals("/api/shutdown")
                    || path.startsWith("/api/shutdown/")
                    || path.equals("/api/settings")
                    || path.startsWith("/api/settings/");
            if (isAdminEndpoint && !isLoopbackClient) {
                denyJson(response, HttpStatus.FORBIDDEN, "Administrative host operations are disabled for remote clients.");
                return;
            }
            if (!verifyBearerToken(request.getHeader("Authorization"))) {
                response.setHeader("WWW-Authenticate", "Bearer realm=\"EML.FORENSICS\"");
                denyJson(response, HttpStatus.UNAUTHORIZED, "Valid Bearer token required in remote deployment profile.");
                return;
            }
            bearerAuthenticated = true;
        }

        // 5. CSRF token enforcement on all state-changing /api/** endpoints (unless authenticated via explicit Bearer API token)
        if (STATE_CHANGING_METHODS.contains(method) && !bearerAuthenticated) {
            String providedCsrf = request.getHeader(CsrfTokenService.CSRF_HEADER_NAME);
            if (!csrfTokenService.isValid(providedCsrf)) {
                log.warn("Blocked {} {} due to missing or invalid {}", method, path, CsrfTokenService.CSRF_HEADER_NAME);
                denyJson(response, HttpStatus.FORBIDDEN, "Missing or invalid X-CSRF-Token header.");
                return;
            }
        }

        if (path.equals("/api/security/csrf")) {
            setSameSiteCsrfCookie(response);
        }

        filterChain.doFilter(request, response);
    }

    private void applySecurityHeaders(HttpServletRequest request, HttpServletResponse response) {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=(), usb=()");

        String path = getNormalizedPath(request);
        if (path.equals("/api") || path.startsWith("/api/")) {
            response.setHeader("Cache-Control", "no-store, max-age=0");
        } else if (path.equals("/") || path.endsWith(".html")) {
            response.setHeader("Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                            + "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
                            + "base-uri 'none'; frame-ancestors 'none'");
        }
    }

    private void setSameSiteCsrfCookie(HttpServletResponse response) {
        String cookie = CsrfTokenService.CSRF_COOKIE_NAME + "=" + csrfTokenService.getToken()
                + "; Path=/; SameSite=Strict";
        response.addHeader("Set-Cookie", cookie);
    }

    private boolean isValidLocalHostHeader(HttpServletRequest request) {
        String rawHost = request.getHeader("Host");
        String hostToCheck = (rawHost == null || rawHost.isBlank()) ? request.getServerName() : rawHost.trim();
        if (hostToCheck == null || hostToCheck.isBlank()) {
            return false;
        }
        String extractedHost = stripPort(hostToCheck).toLowerCase(Locale.ROOT);
        return LOCAL_HOSTS.contains(extractedHost);
    }

    private boolean isAllowedOrigin(String origin, HttpServletRequest request) {
        if ("null".equalsIgnoreCase(origin)) {
            return false;
        }
        try {
            URI uri = URI.create(origin);
            String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "";
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                return false;
            }
            if (uri.getUserInfo() != null
                    || uri.getRawQuery() != null
                    || uri.getFragment() != null
                    || (uri.getRawPath() != null && !uri.getRawPath().isEmpty())) {
                return false;
            }
            String host = uri.getHost();
            if (host == null) return false;
            String cleanHost = host.toLowerCase(Locale.ROOT);
            int originPort = effectivePort(scheme, uri.getPort());
            if (originPort <= 0) {
                return false;
            }

            if (remoteEnabled) {
                if (remoteAllowedOrigins.contains(origin.toLowerCase(Locale.ROOT))) {
                    return true;
                }
                String rawHostHeader = request != null ? request.getHeader("Host") : null;
                if (rawHostHeader != null && !rawHostHeader.isBlank()) {
                    String reqScheme = (request.getScheme() != null && !request.getScheme().isBlank())
                            ? request.getScheme().toLowerCase(Locale.ROOT)
                            : "http";
                    String reqHost = stripPort(rawHostHeader.trim()).toLowerCase(Locale.ROOT);
                    int reqPort = extractPortFromHostHeader(rawHostHeader.trim(), reqScheme);
                    return reqPort > 0
                            && scheme.equals(reqScheme)
                            && cleanHost.equals(reqHost)
                            && originPort == reqPort;
                }
                return false;
            }

            if (!LOCAL_HOSTS.contains(cleanHost)) {
                return false;
            }

            String rawHostHeader = request != null ? request.getHeader("Host") : null;
            if (rawHostHeader != null && !rawHostHeader.isBlank()) {
                String reqScheme = (request.getScheme() != null && !request.getScheme().isBlank())
                        ? request.getScheme().toLowerCase(Locale.ROOT)
                        : "http";
                int expectedPort = extractPortFromHostHeader(rawHostHeader.trim(), reqScheme);
                return expectedPort > 0 && originPort == expectedPort;
            }

            int reqPort = request != null ? request.getServerPort() : -1;
            String reqScheme = (request != null && request.getScheme() != null && !request.getScheme().isBlank())
                    ? request.getScheme().toLowerCase(Locale.ROOT)
                    : "http";
            int defaultSchemePort = "https".equals(reqScheme) ? 443 : 80;
            if (reqPort > 0 && reqPort != defaultSchemePort) {
                return originPort == reqPort;
            }
            int expectedPort = configuredServerPort > 0 ? configuredServerPort : defaultSchemePort;
            return originPort == expectedPort;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private boolean isAllowedReferer(String referer, HttpServletRequest request) {
        try {
            URI uri = URI.create(referer);
            if (uri.getScheme() == null || uri.getHost() == null || uri.getUserInfo() != null) return false;
            String originPart = uri.getScheme().toLowerCase(Locale.ROOT) + "://" + uri.getHost().toLowerCase(Locale.ROOT)
                    + (uri.getPort() != -1 ? ":" + uri.getPort() : "");
            return isAllowedOrigin(originPart, request);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static int effectivePort(String scheme, int port) {
        if (port == -1) {
            return "https".equalsIgnoreCase(scheme) ? 443 : 80;
        }
        return (port >= 1 && port <= 65535) ? port : -1;
    }

    private static int extractPortFromHostHeader(String hostHeader, String scheme) {
        int defaultPort = "https".equalsIgnoreCase(scheme) ? 443 : 80;
        if (hostHeader == null || hostHeader.isBlank()) {
            return defaultPort;
        }
        String trimmed = hostHeader.trim();
        String portPart = null;
        if (trimmed.startsWith("[")) {
            int close = trimmed.indexOf(']');
            if (close < 0) return -1;
            if (close + 1 < trimmed.length()) {
                if (trimmed.charAt(close + 1) != ':') return -1;
                portPart = trimmed.substring(close + 2);
            }
        } else {
            int firstColon = trimmed.indexOf(':');
            int lastColon = trimmed.lastIndexOf(':');
            if (firstColon > 0 && firstColon == lastColon) {
                portPart = trimmed.substring(firstColon + 1);
            } else if (firstColon != lastColon) {
                return -1;
            }
        }
        if (portPart == null || portPart.isEmpty()) {
            return defaultPort;
        }
        try {
            int p = Integer.parseInt(portPart);
            return (p >= 1 && p <= 65535) ? p : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private boolean verifyBearerToken(String authHeader) {
        if (authHeader == null || !authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return false;
        }
        String candidate = authHeader.substring(7).trim();
        if (candidate.isEmpty()) return false;
        return MessageDigest.isEqual(
                remoteApiToken.getBytes(StandardCharsets.UTF_8),
                candidate.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static String stripPort(String hostHeader) {
        if (hostHeader.startsWith("[")) {
            int closeBracket = hostHeader.indexOf(']');
            return closeBracket > 0 ? hostHeader.substring(0, closeBracket + 1) : hostHeader;
        }
        int firstColon = hostHeader.indexOf(':');
        int lastColon = hostHeader.lastIndexOf(':');
        if (firstColon > 0 && firstColon == lastColon) {
            return hostHeader.substring(0, firstColon);
        }
        return hostHeader;
    }

    static String getNormalizedPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null || uri.isEmpty()) {
            return "/";
        }
        String ctx = request.getContextPath();
        String path = (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx))
                ? uri.substring(ctx.length())
                : uri;
        String strippedMatrix = path.replaceAll(";[^/]*", "");
        String collapsed = strippedMatrix.replaceAll("/{2,}", "/");
        if (collapsed.length() > 1 && collapsed.endsWith("/")) {
            collapsed = collapsed.substring(0, collapsed.length() - 1);
        }
        return collapsed.isEmpty() ? "/" : collapsed;
    }

    private static Set<String> parseOrigins(String raw) {
        if (raw == null || raw.isBlank()) return Set.of();
        return Arrays.stream(raw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    private void denyJson(HttpServletResponse response, HttpStatus status, String message) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        objectMapper.writeValue(response.getWriter(), Map.of("error", message));
    }
}
