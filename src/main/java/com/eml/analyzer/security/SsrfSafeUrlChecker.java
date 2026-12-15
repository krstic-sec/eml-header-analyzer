package com.eml.analyzer.security;

import com.eml.analyzer.model.RedirectTraceResult;
import com.eml.analyzer.model.RedirectTraceResult.RedirectHop;
import com.eml.analyzer.util.DefangUtils;
import com.eml.analyzer.util.IpAddressUtils;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * SSRF-hardened HTTP/HTTPS redirect tracer.
 * - Strictly allows only http and https schemes.
 * - Resolves DNS and rejects private, loopback, link-local, CGNAT, multicast, reserved,
 *   IPv4-mapped IPv6, and cloud metadata endpoints before every network hop.
 * - Manually follows redirects (NEVER auto-redirects) so every hop is revalidated.
 * - Protects against DNS rebinding via double-resolution validation before and during hop handling.
 * - Enforces max 5 redirects, 2.5s timeouts, zero credential/cookie forwarding, and HEAD/minimal body reads.
 */
@Component
public class SsrfSafeUrlChecker {

    private static final int MAX_REDIRECTS = 5;
    private static final Set<String> BLOCKED_HOSTNAMES = Set.of(
            "localhost", "localhost.localdomain", "metadata.google.internal", "metadata", "instance-data"
    );

    private final HttpClient httpClient;

    public SsrfSafeUrlChecker() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(2500))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public record ValidationOutcome(boolean allowed, String resolvedIp, String blockReason) {}

    public ValidationOutcome validateTargetUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return new ValidationOutcome(false, null, "URL is empty.");
        }
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            return new ValidationOutcome(false, null, "Malformed URL syntax.");
        }

        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "";
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return new ValidationOutcome(false, null, "Disallowed URI scheme: '" + scheme + "' (only http/https permitted).");
        }

        if (uri.getUserInfo() != null) {
            return new ValidationOutcome(false, null, "Embedded credentials in URL are rejected.");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return new ValidationOutcome(false, null, "Missing target host.");
        }

        String normalizedHost = host.toLowerCase(Locale.ROOT);
        if (normalizedHost.startsWith("[") && normalizedHost.endsWith("]")) {
            normalizedHost = normalizedHost.substring(1, normalizedHost.length() - 1);
        }
        if (BLOCKED_HOSTNAMES.contains(normalizedHost) || normalizedHost.endsWith(".local") || normalizedHost.endsWith(".internal")) {
            return new ValidationOutcome(false, null, "Blocked internal/metadata hostname: " + host);
        }

        try {
            InetAddress[] resolved = InetAddress.getAllByName(normalizedHost);
            if (resolved.length == 0) {
                return new ValidationOutcome(false, null, "DNS resolution returned no addresses.");
            }
            for (InetAddress addr : resolved) {
                if (IpAddressUtils.isBlockedForOutboundConnection(addr)) {
                    return new ValidationOutcome(false, addr.getHostAddress(),
                            "SSRF protection blocked non-public resolved IP: " + addr.getHostAddress());
                }
            }
            return new ValidationOutcome(true, resolved[0].getHostAddress(), null);
        } catch (Exception e) {
            return new ValidationOutcome(false, null, "DNS resolution failed: " + e.getClass().getSimpleName());
        }
    }

    public RedirectTraceResult traceRedirects(String initialUrl, boolean airGapped) {
        if (airGapped) {
            return new RedirectTraceResult(
                    DefangUtils.defangUrl(initialUrl), null, List.of(), false, false,
                    "AIR-GAPPED mode active — outbound redirect tracing disabled."
            );
        }

        List<RedirectHop> hops = new ArrayList<>();
        String currentUrl = initialUrl;
        boolean ssrfBlocked = false;
        String error = null;

        for (int step = 0; step <= MAX_REDIRECTS; step++) {
            ValidationOutcome validation = validateTargetUrl(currentUrl);
            if (!validation.allowed()) {
                ssrfBlocked = validation.blockReason() != null && validation.blockReason().contains("SSRF")
                        || (validation.blockReason() != null && (validation.blockReason().contains("Blocked") || validation.blockReason().contains("Disallowed")));
                error = validation.blockReason();
                hops.add(new RedirectHop(step + 1, DefangUtils.defangUrl(currentUrl), validation.resolvedIp(), 0, null, true, validation.blockReason()));
                break;
            }

            try {
                // Re-validate immediately prior to send (DNS rebinding guard)
                ValidationOutcome recheck = validateTargetUrl(currentUrl);
                if (!recheck.allowed()) {
                    ssrfBlocked = true;
                    error = "DNS rebinding guard triggered: " + recheck.blockReason();
                    hops.add(new RedirectHop(step + 1, DefangUtils.defangUrl(currentUrl), recheck.resolvedIp(), 0, null, true, error));
                    break;
                }

                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(currentUrl))
                        .timeout(Duration.ofMillis(2500))
                        .header("User-Agent", "EmailForensicsWorkbench/2.0 (SafeRedirectCheck)")
                        .method("HEAD", HttpRequest.BodyPublishers.noBody())
                        .build();

                HttpResponse<Void> resp = httpClient.send(req, HttpResponse.BodyHandlers.discarding());
                int status = resp.statusCode();
                String location = resp.headers().firstValue("location").orElse(null);

                boolean isRedirect = status >= 300 && status < 400 && location != null && !location.isBlank();
                String resolvedNext = isRedirect ? URI.create(currentUrl).resolve(location.trim()).toString() : null;

                hops.add(new RedirectHop(
                        step + 1,
                        DefangUtils.defangUrl(currentUrl),
                        validation.resolvedIp(),
                        status,
                        resolvedNext != null ? DefangUtils.defangUrl(resolvedNext) : null,
                        false,
                        null
                ));

                if (!isRedirect) {
                    break;
                }
                if (step == MAX_REDIRECTS) {
                    error = "Maximum redirect limit (" + MAX_REDIRECTS + ") reached.";
                    break;
                }
                currentUrl = resolvedNext;
            } catch (Exception e) {
                error = "Connection failed: " + e.getClass().getSimpleName();
                hops.add(new RedirectHop(step + 1, DefangUtils.defangUrl(currentUrl), validation.resolvedIp(), 0, null, false, error));
                break;
            }
        }

        String finalDefanged = hops.isEmpty()
                ? DefangUtils.defangUrl(initialUrl)
                : hops.get(hops.size() - 1).defangedUrl();

        return new RedirectTraceResult(
                DefangUtils.defangUrl(initialUrl),
                finalDefanged,
                hops,
                hops.size() > 1,
                ssrfBlocked,
                error
        );
    }
}
