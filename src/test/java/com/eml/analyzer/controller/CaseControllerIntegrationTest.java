package com.eml.analyzer.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "app.data.dir=target/test-data",
        "app.cases.dir=target/test-cases",
        "app.reports.dir=target/test-reports",
        "app.evidence.dir=target/test-evidence",
        "app.config.file=target/test-data/config.json",
        "app.desktop.open-browser=false",
        "app.desktop.suppress-jvm-exit=true",
        "app.enrichment.live-enabled=false"
})
@AutoConfigureMockMvc
class CaseControllerIntegrationTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper mapper;

    private String fetchCsrfToken() throws Exception {
        String json = mvc.perform(get("/api/security/csrf"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csrfToken").isNotEmpty())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        return mapper.readTree(json).path("csrfToken").asText();
    }

    private byte[] loadSampleFixture(String filename) throws Exception {
        Path repoSample = Path.of("test-samples", filename);
        if (Files.exists(repoSample)) {
            return Files.readAllBytes(repoSample);
        }
        return new ClassPathResource("samples/" + filename).getContentAsByteArray();
    }

    @Test
    void fullAnalystWorkflowOverRestApi() throws Exception {
        String csrf = fetchCsrfToken();
        assertThat(Path.of("test-samples/phishing-example.eml")).exists();
        assertThat(Path.of("test-samples/phishing-campaign-2.eml")).exists();
        byte[] eml = loadSampleFixture("phishing-example.eml");
        MockMultipartFile file = new MockMultipartFile("file", "phishing-example.eml", "message/rfc822", eml);

        String body = mvc.perform(multipart("/api/analyze/file").file(file).param("airGapped", "true")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.caseId").exists())
                .andExpect(jsonPath("$.riskAssessment.riskScore").exists())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        JsonNode analysis = mapper.readTree(body);
        String caseId = analysis.path("caseId").asText();

        mvc.perform(get("/api/cases"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.caseId == '" + caseId + "')]").exists());

        mvc.perform(get("/api/cases/" + caseId + "/analysis"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.caseId").value(caseId))
                .andExpect(jsonPath("$.sourceName").value("phishing-example.eml"))
                .andExpect(jsonPath("$.riskScore").value(100));

        mvc.perform(put("/api/cases/" + caseId + "/verdict")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"investigationStatus\":\"IN_REVIEW\",\"analystVerdict\":\"MALICIOUS\",\"reasoning\":\"Spoofed sender\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analystVerdict").value("MALICIOUS"))
                .andExpect(jsonPath("$.investigationStatus").value("IN_REVIEW"));

        mvc.perform(post("/api/cases/" + caseId + "/notes")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"author\":\"tester\",\"content\":\"Escalated to IR\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.notes[-1].content").value("Escalated to IR"));

        JsonNode findings = analysis.path("findings");
        if (findings.isArray() && !findings.isEmpty()) {
            String fid = findings.get(0).path("id").asText();
            mvc.perform(put("/api/cases/" + caseId + "/findings/" + fid)
                            .header("X-CSRF-Token", csrf)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"classification\":\"SUSPICIOUS\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.findingReviews['" + fid + "']").value("SUSPICIOUS"));
        }

        mvc.perform(put("/api/cases/" + caseId + "/findings/NOPE-1")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"classification\":\"BENIGN\"}"))
                .andExpect(status().isBadRequest());

        mvc.perform(get("/api/cases/../../etc")).andExpect(result ->
                assertThat(result.getResponse().getStatus()).isGreaterThanOrEqualTo(400));
        mvc.perform(get("/api/cases/bad!id")).andExpect(status().isBadRequest());

        mvc.perform(delete("/api/cases/" + caseId).header("X-CSRF-Token", csrf)).andExpect(status().isNoContent());
        mvc.perform(get("/api/cases/" + caseId)).andExpect(status().isNotFound());
    }

    @Test
    void piiRedactionMasksRecipientInternalIpAndLocalMailServersAcrossAllOutputs() throws Exception {
        String csrf = fetchCsrfToken();
        byte[] eml = loadSampleFixture("phishing-example.eml");
        MockMultipartFile file = new MockMultipartFile("file", "phishing-example.eml", "message/rfc822", eml);

        String unredactedJson = mvc.perform(multipart("/api/analyze/file").file(file).param("airGapped", "true")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.piiRedacted").value(false))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);

        assertThat(unredactedJson).contains("zaposleni@kompanija.rs", "10.10.2.15", "gw-inbound.kompanija.rs", "mailstore01.kompanija.rs");

        // Test live POST /api/redact transformation on existing AnalysisResult
        String redactedJson = mvc.perform(post("/api/redact")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(unredactedJson))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.piiRedacted").value(true))
                .andExpect(jsonPath("$.to").value("[REDACTED_RECIPIENT@domain.tld]"))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);

        assertThat(redactedJson)
                .doesNotContain("zaposleni@kompanija.rs")
                .doesNotContain("10.10.2.15")
                .doesNotContain("gw-inbound.kompanija.rs")
                .doesNotContain("mailstore01.kompanija.rs")
                .contains("[REDACTED_RECIPIENT@domain.tld]")
                .contains("[INTERNAL_IP]")
                .contains("[INTERNAL_HOST]")
                // Attacker IOCs remain untouched
                .contains("185.220.101.47")
                .contains("security-alert@microsoft.com")
                .contains("bounce-9942@mail-secure-verify.xyz")
                .contains("support-desk@account-recovery-help.top")
                .contains("login-verify-ms.xyz");

        JsonNode redactedNode = mapper.readTree(redactedJson);
        String md = redactedNode.path("markdownReport").asText();
        assertThat(md)
                .doesNotContain("zaposleni@kompanija.rs")
                .doesNotContain("10.10.2.15")
                .doesNotContain("gw-inbound.kompanija.rs")
                .doesNotContain("mailstore01.kompanija.rs")
                .contains("[REDACTED_RECIPIENT@domain.tld]")
                .contains("[INTERNAL_IP]")
                .contains("[INTERNAL_HOST]");

        String caseId = redactedNode.path("caseId").asText();
        mvc.perform(delete("/api/cases/" + caseId).header("X-CSRF-Token", csrf)).andExpect(status().isNoContent());
    }

    @Test
    void localSettingsAndLoopbackShutdownEndpointsBehaveSecurely() throws Exception {
        String csrf = fetchCsrfToken();
        mvc.perform(get("/api/settings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dataDirectory").exists());

        mvc.perform(put("/api/settings")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"vtApiKey\":\"vt_test_secret_1234\",\"abuseIpDbApiKey\":\"ab_test_secret_5678\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.vtConfigured").value(true))
                .andExpect(jsonPath("$.vtSource").value("LOCAL_CONFIG"))
                .andExpect(jsonPath("$.vtMasked").value("••••••••1234"))
                .andExpect(jsonPath("$.abuseIpDbConfigured").value(true))
                .andExpect(jsonPath("$.abuseIpDbSource").value("LOCAL_CONFIG"))
                .andExpect(jsonPath("$.abuseIpDbMasked").value("••••••••5678"));

        mvc.perform(put("/api/settings")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"clearVt\":true,\"clearAbuseIpDb\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.vtConfigured").value(false))
                .andExpect(jsonPath("$.abuseIpDbConfigured").value(false));

        // Non-loopback remote IP must be rejected with 403 Forbidden
        mvc.perform(post("/api/shutdown")
                        .header("X-CSRF-Token", csrf)
                        .with(req -> {
                            req.setRemoteAddr("192.168.1.99");
                            return req;
                        }))
                .andExpect(status().isForbidden());

        // Loopback 127.0.0.1 with valid CSRF token is permitted
        mvc.perform(post("/api/shutdown")
                        .header("X-CSRF-Token", csrf)
                        .with(req -> {
                            req.setRemoteAddr("127.0.0.1");
                            return req;
                        }))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("SHUTTING_DOWN"));
    }
}
