package com.eml.analyzer.security;

import com.eml.analyzer.model.RedirectTraceResult;
import com.eml.analyzer.model.RedirectTraceResult.RedirectHop;
import com.eml.analyzer.util.DefangUtils;
import com.eml.analyzer.util.IpAddressUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.IDN;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SSRF-hardened, DNS-rebinding-proof HTTP/HTTPS transport & redirect tracer.
 *
 * Security guarantees:
 * 1. Permits strictly http and https schemes; rejects embedded credentials, control chars, and invalid ports.
 * 2. Resolves DNS once per hop and validates EVERY returned IPv4/IPv6 record against
 *    loopback, RFC1918, link-local, CGNAT, multicast, reserved, ULA, NAT64, 6to4, Teredo, and cloud metadata ranges.
 * 3. Eliminates DNS rebinding (TOCTOU): opens the TCP socket directly to the pinned, validated InetAddress bytes
 *    (new InetSocketAddress(pinnedIp, port)) so no independent second DNS resolution ever occurs.
 * 4. Preserves full TLS security on HTTPS: wraps the pinned TCP socket in SSLSocket with explicit SNIHostName
 *    and RFC 6125 HTTPS endpoint identification (certificate SAN/CN verification against the original hostname),
 *    and sends the canonical RFC 9110 HTTP Host header.
 * 5. Manually follows redirects (max 5 hops), revalidating scheme, hostname, and DNS/IP on every hop.
 * 6. Enforces strict connect/read timeouts and hard byte caps on headers and response bodies.
 */
@Component
public class SsrfSafeUrlChecker {

    private static final Logger log = LoggerFactory.getLogger(SsrfSafeUrlChecker.class);

    public static final int MAX_REDIRECTS = 5;
    public static final int CONNECT_TIMEOUT_MS = 2_500;
    public static final int READ_TIMEOUT_MS = 3_500;
    public static final int MAX_HEADER_BYTES = 32 * 1024;
    public static final int MAX_HEADER_COUNT = 128;
    public static final int DEFAULT_MAX_BODY_BYTES = 256 * 1024;

    private static final Pattern STATUS_LINE_PATTERN = Pattern.compile("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})(?:\\s+(.*))?$");

    private static final Set<String> BLOCKED_HOSTNAMES = Set.of(
            "localhost",
            "localhost.localdomain",
            "ip6-localhost",
            "ip6-loopback",
            "metadata.google.internal",
            "metadata.goog",
            "metadata",
            "instance-data"
    );

    @FunctionalInterface
    public interface DnsResolver {
        InetAddress[] resolveAll(String host) throws UnknownHostException;
    }

    @FunctionalInterface
    public interface SocketConnector {
        Socket connect(InetAddress pinnedAddress, int port, int connectTimeoutMs) throws IOException;
    }

    public record ValidationOutcome(boolean allowed, String resolvedIp, String blockReason) {}

    public record PinnedHttpResponse(
            int statusCode,
            Map<String, List<String>> headers,
            String body,
            String connectedIp,
            String finalUrl
    ) {
        public String firstHeader(String name) {
            if (name == null || headers == null) return null;
            List<String> vals = headers.get(name.toLowerCase(Locale.ROOT));
            return (vals == null || vals.isEmpty()) ? null : vals.get(0);
        }
    }

    private record ValidatedTarget(
            URI uri,
            String scheme,
            String asciiHost,
            int port,
            List<InetAddress> validatedAddresses
    ) {}

    private final DnsResolver dnsResolver;
    private final SocketConnector socketConnector;
    private final SSLSocketFactory sslSocketFactory;

    @Autowired
    public SsrfSafeUrlChecker() {
        this(
                InetAddress::getAllByName,
                (pinnedAddr, port, timeoutMs) -> {
                    Socket socket = new Socket();
                    socket.connect(new InetSocketAddress(pinnedAddr, port), timeoutMs);
                    return socket;
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
    }

    public SsrfSafeUrlChecker(
            DnsResolver dnsResolver,
            SocketConnector socketConnector,
            SSLSocketFactory sslSocketFactory
    ) {
        this.dnsResolver = Objects.requireNonNull(dnsResolver, "dnsResolver");
        this.socketConnector = Objects.requireNonNull(socketConnector, "socketConnector");
        this.sslSocketFactory = Objects.requireNonNull(sslSocketFactory, "sslSocketFactory");
    }

    public ValidationOutcome validateTargetUrl(String rawUrl) {
        Either outcome = resolveAndValidate(rawUrl);
        if (outcome.target != null) {
            String primaryIp = outcome.target.validatedAddresses().get(0).getHostAddress();
            return new ValidationOutcome(true, primaryIp, null);
        }
        return outcome.failure;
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
            Either check = resolveAndValidate(currentUrl);
            if (check.target == null) {
                ValidationOutcome fail = check.failure;
                ssrfBlocked = isSecurityBlockReason(fail.blockReason());
                error = fail.blockReason();
                hops.add(new RedirectHop(
                        step + 1, DefangUtils.defangUrl(currentUrl), fail.resolvedIp(),
                        0, null, true, fail.blockReason()
                ));
                break;
            }

            ValidatedTarget target = check.target;
            String pinnedIpStr = target.validatedAddresses().get(0).getHostAddress();
            try {
                PinnedHttpResponse resp = sendPinned(target, "HEAD", Map.of(), false, 0);
                int status = resp.statusCode();
                String location = resp.firstHeader("location");

                boolean isRedirect = isRedirectStatus(status) && location != null && !location.isBlank();
                String resolvedNext = null;
                if (isRedirect) {
                    resolvedNext = resolveRedirectUri(target.uri(), location.trim());
                }

                hops.add(new RedirectHop(
                        step + 1,
                        DefangUtils.defangUrl(currentUrl),
                        resp.connectedIp(),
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
            } catch (SecurityException se) {
                ssrfBlocked = true;
                error = se.getMessage();
                hops.add(new RedirectHop(step + 1, DefangUtils.defangUrl(currentUrl), pinnedIpStr, 0, null, true, error));
                break;
            } catch (Exception e) {
                log.debug("Redirect trace connection failed for {}: {}", DefangUtils.defangUrl(currentUrl), e.toString());
                error = "Connection failed: " + e.getClass().getSimpleName();
                hops.add(new RedirectHop(step + 1, DefangUtils.defangUrl(currentUrl), pinnedIpStr, 0, null, false, error));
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

    /**
     * Executes an SSRF-validated, DNS-pinned HTTP/HTTPS GET request with manual redirect revalidation
     * and a strict response body byte ceiling.
     */
    public PinnedHttpResponse fetchGetSafely(
            String initialUrl,
            Map<String, String> extraHeaders,
            int maxBodyBytes
    ) throws IOException {
        int effectiveCap = maxBodyBytes > 0 ? maxBodyBytes : DEFAULT_MAX_BODY_BYTES;
        String currentUrl = initialUrl;

        for (int step = 0; step <= MAX_REDIRECTS; step++) {
            Either check = resolveAndValidate(currentUrl);
            if (check.target == null) {
                throw new SecurityException("Blocked outbound request: " + check.failure.blockReason());
            }

            ValidatedTarget target = check.target;
            PinnedHttpResponse resp = sendPinned(target, "GET", extraHeaders, true, effectiveCap);
            String location = resp.firstHeader("location");
            if (isRedirectStatus(resp.statusCode()) && location != null && !location.isBlank()) {
                if (step == MAX_REDIRECTS) {
                    throw new IOException("Maximum redirect limit (" + MAX_REDIRECTS + ") exceeded.");
                }
                currentUrl = resolveRedirectUri(target.uri(), location.trim());
                continue;
            }
            return new PinnedHttpResponse(resp.statusCode(), resp.headers(), resp.body(), resp.connectedIp(), currentUrl);
        }
        throw new IOException("Redirect resolution terminated unexpectedly.");
    }

    private record Either(ValidatedTarget target, ValidationOutcome failure) {}

    private Either resolveAndValidate(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return new Either(null, new ValidationOutcome(false, null, "URL is empty."));
        }
        String trimmed = rawUrl.trim();
        if (containsControlChars(trimmed)) {
            return new Either(null, new ValidationOutcome(false, null, "Disallowed control characters in URL."));
        }

        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            return new Either(null, new ValidationOutcome(false, null, "Malformed URL syntax."));
        }

        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "";
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return new Either(null, new ValidationOutcome(false, null,
                    "Disallowed URI scheme: '" + scheme + "' (only http/https permitted)."));
        }

        if (uri.getRawUserInfo() != null || (uri.getRawAuthority() != null && uri.getRawAuthority().contains("@"))) {
            return new Either(null, new ValidationOutcome(false, null, "Embedded credentials in URL are rejected."));
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return new Either(null, new ValidationOutcome(false, null, "Missing target host."));
        }

        int port = uri.getPort();
        if (port == -1) {
            port = "https".equals(scheme) ? 443 : 80;
        } else if (port < 1 || port > 65535) {
            return new Either(null, new ValidationOutcome(false, null, "Invalid TCP port: " + port));
        }

        String cleanHost = host.trim();
        if (cleanHost.startsWith("[") && cleanHost.endsWith("]")) {
            cleanHost = cleanHost.substring(1, cleanHost.length() - 1);
        }
        if (cleanHost.endsWith(".")) {
            cleanHost = cleanHost.substring(0, cleanHost.length() - 1);
        }
        if (cleanHost.isBlank() || cleanHost.contains("%")) {
            // Reject IPv6 zone indices (%eth0) and empty hosts
            return new Either(null, new ValidationOutcome(false, null, "Disallowed host format."));
        }

        String asciiHost;
        try {
            asciiHost = IpAddressUtils.isIpLiteral(cleanHost)
                    ? cleanHost.toLowerCase(Locale.ROOT)
                    : IDN.toASCII(cleanHost, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return new Either(null, new ValidationOutcome(false, null, "Invalid internationalized domain name."));
        }

        if (isBlockedHostname(asciiHost)) {
            return new Either(null, new ValidationOutcome(false, null, "Blocked internal/metadata hostname: " + host));
        }

        try {
            InetAddress[] resolved = dnsResolver.resolveAll(asciiHost);
            if (resolved == null || resolved.length == 0) {
                return new Either(null, new ValidationOutcome(false, null, "DNS resolution returned no addresses."));
            }
            List<InetAddress> pinnedList = new ArrayList<>(resolved.length);
            for (InetAddress addr : resolved) {
                if (IpAddressUtils.isBlockedForOutboundConnection(addr)) {
                    return new Either(null, new ValidationOutcome(false, addr != null ? addr.getHostAddress() : null,
                            "SSRF protection blocked non-public resolved IP: " + (addr != null ? addr.getHostAddress() : "null")));
                }
                // Bind original hostname + exact validated raw IP bytes so InetAddress never triggers reverse/forward DNS
                pinnedList.add(InetAddress.getByAddress(asciiHost, addr.getAddress()));
            }
            return new Either(new ValidatedTarget(uri, scheme, asciiHost, port, List.copyOf(pinnedList)), null);
        } catch (Exception e) {
            log.debug("DNS resolution failed for {}: {}", asciiHost, e.toString());
            return new Either(null, new ValidationOutcome(false, null, "DNS resolution failed: " + e.getClass().getSimpleName()));
        }
    }

    private PinnedHttpResponse sendPinned(
            ValidatedTarget target,
            String method,
            Map<String, String> extraHeaders,
            boolean readBody,
            int maxBodyBytes
    ) throws IOException {
        InetAddress pinnedIp = target.validatedAddresses().get(0);
        if (IpAddressUtils.isBlockedForOutboundConnection(pinnedIp)) {
            throw new SecurityException("SSRF guard blocked non-public pinned IP: " + pinnedIp.getHostAddress());
        }

        Socket rawSocket = null;
        Socket activeSocket = null;
        try {
            rawSocket = socketConnector.connect(pinnedIp, target.port(), CONNECT_TIMEOUT_MS);
            rawSocket.setSoTimeout(READ_TIMEOUT_MS);

            // Post-connect peer verification: confirm connected remote socket address if provided by OS socket
            InetAddress actualPeer = rawSocket.getInetAddress();
            if (actualPeer != null) {
                if (IpAddressUtils.isBlockedForOutboundConnection(actualPeer)) {
                    throw new SecurityException("Post-connect SSRF guard blocked non-public peer IP: " + actualPeer.getHostAddress());
                }
                if (!java.util.Arrays.equals(actualPeer.getAddress(), pinnedIp.getAddress())) {
                    throw new SecurityException("Connected peer IP diverged from validated pinned IP.");
                }
            }

            if ("https".equals(target.scheme())) {
                SSLSocket sslSocket = (SSLSocket) sslSocketFactory.createSocket(
                        rawSocket, target.asciiHost(), target.port(), true);
                SSLParameters sslParams = sslSocket.getSSLParameters();
                sslParams.setEndpointIdentificationAlgorithm("HTTPS");
                if (!IpAddressUtils.isIpLiteral(target.asciiHost())) {
                    sslParams.setServerNames(List.of(new SNIHostName(target.asciiHost())));
                }
                sslSocket.setSSLParameters(sslParams);
                sslSocket.setSoTimeout(READ_TIMEOUT_MS);
                sslSocket.startHandshake();
                activeSocket = sslSocket;
            } else {
                activeSocket = rawSocket;
            }

            String requestTarget = buildRequestPath(target.uri());
            String hostHeader = buildHostHeader(target.asciiHost(), target.scheme(), target.port());

            StringBuilder reqBuilder = new StringBuilder(256);
            reqBuilder.append(method).append(' ').append(requestTarget).append(" HTTP/1.1\r\n");
            reqBuilder.append("Host: ").append(hostHeader).append("\r\n");
            reqBuilder.append("User-Agent: EmailForensicsWorkbench/2.0\r\n");
            reqBuilder.append("Accept-Encoding: identity\r\n");
            reqBuilder.append("Connection: close\r\n");
            if (extraHeaders != null) {
                for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                    String k = entry.getKey();
                    String v = entry.getValue();
                    if (k == null || v == null || containsControlChars(k) || containsControlChars(v)) {
                        throw new IllegalArgumentException("Invalid HTTP header character.");
                    }
                    if (!"host".equalsIgnoreCase(k) && !"connection".equalsIgnoreCase(k)) {
                        reqBuilder.append(k).append(": ").append(v).append("\r\n");
                    }
                }
            }
            reqBuilder.append("\r\n");

            OutputStream out = activeSocket.getOutputStream();
            out.write(reqBuilder.toString().getBytes(StandardCharsets.ISO_8859_1));
            out.flush();

            BufferedInputStream in = new BufferedInputStream(activeSocket.getInputStream(), 8192);
            return readHttpResponse(in, readBody, maxBodyBytes, pinnedIp.getHostAddress(), target.uri().toString());
        } finally {
            closeQuietly(activeSocket);
            if (rawSocket != activeSocket) {
                closeQuietly(rawSocket);
            }
        }
    }

    private PinnedHttpResponse readHttpResponse(
            InputStream in,
            boolean readBody,
            int maxBodyBytes,
            String connectedIp,
            String url
    ) throws IOException {
        int[] headerBytesCounter = new int[]{0};
        String statusLine = readHeaderLine(in, headerBytesCounter);
        if (statusLine == null) {
            throw new EOFException("Empty HTTP response from server.");
        }
        Matcher statusMatcher = STATUS_LINE_PATTERN.matcher(statusLine);
        if (!statusMatcher.matches()) {
            throw new IOException("Malformed HTTP status line.");
        }
        int statusCode = Integer.parseInt(statusMatcher.group(1));

        Map<String, List<String>> headers = new LinkedHashMap<>();
        int headerCount = 0;
        while (true) {
            String line = readHeaderLine(in, headerBytesCounter);
            if (line == null || line.isEmpty()) {
                break;
            }
            headerCount++;
            if (headerCount > MAX_HEADER_COUNT) {
                throw new IOException("HTTP response exceeded maximum header count (" + MAX_HEADER_COUNT + ").");
            }
            int colon = line.indexOf(':');
            if (colon > 0) {
                String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                String value = line.substring(colon + 1).trim();
                headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }
        }

        if (!readBody || statusCode == 204 || statusCode == 304 || (statusCode >= 100 && statusCode < 200)) {
            return new PinnedHttpResponse(statusCode, headers, "", connectedIp, url);
        }

        List<String> teVals = headers.getOrDefault("transfer-encoding", List.of());
        boolean chunked = teVals.stream().anyMatch(v -> v.toLowerCase(Locale.ROOT).contains("chunked"));
        String body;
        if (chunked) {
            body = readChunkedBody(in, maxBodyBytes);
        } else {
            List<String> clVals = headers.get("content-length");
            if (clVals != null && !clVals.isEmpty()) {
                long contentLength;
                try {
                    contentLength = Long.parseLong(clVals.get(0).trim());
                } catch (NumberFormatException e) {
                    throw new IOException("Invalid Content-Length header.");
                }
                if (contentLength < 0 || contentLength > maxBodyBytes) {
                    throw new IOException("HTTP response Content-Length (" + contentLength + ") exceeds limit of " + maxBodyBytes + " bytes.");
                }
                body = readFixedBytes(in, (int) contentLength);
            } else {
                body = readBoundedToEof(in, maxBodyBytes);
            }
        }
        return new PinnedHttpResponse(statusCode, headers, body, connectedIp, url);
    }

    private static String readHeaderLine(InputStream in, int[] totalBytes) throws IOException {
        ByteArrayOutputStream lineBuf = new ByteArrayOutputStream(128);
        int b;
        boolean sawByte = false;
        while ((b = in.read()) != -1) {
            sawByte = true;
            totalBytes[0]++;
            if (totalBytes[0] > MAX_HEADER_BYTES) {
                throw new IOException("HTTP response headers exceeded " + MAX_HEADER_BYTES + " bytes limit.");
            }
            if (b == '\n') {
                break;
            }
            if (b != '\r') {
                lineBuf.write(b);
            }
        }
        if (!sawByte && lineBuf.size() == 0) {
            return null;
        }
        return lineBuf.toString(StandardCharsets.ISO_8859_1);
    }

    private static String readFixedBytes(InputStream in, int length) throws IOException {
        if (length <= 0) {
            return "";
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(length, 4096));
        byte[] buf = new byte[Math.min(length, 4096)];
        int remaining = length;
        while (remaining > 0) {
            int n = in.read(buf, 0, Math.min(buf.length, remaining));
            if (n == -1) {
                break;
            }
            out.write(buf, 0, n);
            remaining -= n;
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String readBoundedToEof(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(Math.max(maxBytes, 0), 8192));
        byte[] buf = new byte[4096];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            if (n > maxBytes - total) {
                throw new IOException("HTTP response body exceeded safety limit of " + maxBytes + " bytes.");
            }
            total += n;
            out.write(buf, 0, n);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String readChunkedBody(InputStream in, int maxBytes) throws IOException {
        if (maxBytes < 0) {
            throw new IOException("Invalid negative maxBytes limit.");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(Math.max(maxBytes, 64), 4096));
        byte[] scratch = new byte[Math.min(Math.max(maxBytes, 64), 4096)];
        int[] lineCounter = new int[]{0};
        int total = 0;
        while (true) {
            String sizeLine = readHeaderLine(in, lineCounter);
            if (sizeLine == null) {
                break;
            }
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            if (hex.isEmpty()) continue;
            int chunkSize;
            try {
                chunkSize = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                throw new IOException("Malformed chunked encoding size.");
            }
            if (chunkSize < 0) {
                throw new IOException("Negative chunk size.");
            }
            if (chunkSize == 0) {
                break;
            }
            if (chunkSize > maxBytes - total) {
                throw new IOException("Chunked HTTP response exceeded safety limit of " + maxBytes + " bytes.");
            }
            int remaining = chunkSize;
            while (remaining > 0) {
                int r = in.read(scratch, 0, Math.min(scratch.length, remaining));
                if (r == -1) {
                    throw new EOFException("Unexpected EOF inside HTTP chunk.");
                }
                out.write(scratch, 0, r);
                remaining -= r;
            }
            total += chunkSize;
            // Consume trailing CRLF after chunk payload
            readHeaderLine(in, lineCounter);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String resolveRedirectUri(URI baseUri, String locationHeader) {
        if (containsControlChars(locationHeader)) {
            throw new SecurityException("Control characters in redirect Location header.");
        }
        URI next;
        try {
            next = baseUri.resolve(locationHeader);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("Malformed redirect Location URI.");
        }
        String scheme = next.getScheme() != null ? next.getScheme().toLowerCase(Locale.ROOT) : "";
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new SecurityException("Blocked unsafe redirect scheme: '" + scheme + "'.");
        }
        return next.toString();
    }

    private static String buildRequestPath(URI uri) {
        String rawPath = uri.getRawPath();
        String path = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
        String rawQuery = uri.getRawQuery();
        String combined = (rawQuery != null && !rawQuery.isEmpty()) ? (path + "?" + rawQuery) : path;
        if (containsControlChars(combined)) {
            throw new IllegalArgumentException("Control characters in request path.");
        }
        return combined;
    }

    private static String buildHostHeader(String asciiHost, String scheme, int port) {
        String formattedHost = asciiHost.contains(":") ? ("[" + asciiHost + "]") : asciiHost;
        boolean defaultPort = ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
        return defaultPort ? formattedHost : (formattedHost + ":" + port);
    }

    private static boolean isRedirectStatus(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    private static boolean isBlockedHostname(String lowerHost) {
        return BLOCKED_HOSTNAMES.contains(lowerHost)
                || lowerHost.endsWith(".localhost")
                || lowerHost.endsWith(".local")
                || lowerHost.endsWith(".internal")
                || lowerHost.endsWith(".home.arpa");
    }

    private static boolean isSecurityBlockReason(String reason) {
        if (reason == null) return false;
        return reason.contains("SSRF")
                || reason.contains("Blocked")
                || reason.contains("Disallowed")
                || reason.contains("Embedded credentials");
    }

    private static boolean containsControlChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x1F || c == 0x7F) return true;
        }
        return false;
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }
}
