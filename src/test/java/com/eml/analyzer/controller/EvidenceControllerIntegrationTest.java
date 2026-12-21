package com.eml.analyzer.controller;

import com.eml.analyzer.service.EvidenceCustodyService;
import com.eml.analyzer.util.EmailHeaderUtils;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end REST API &amp; security integration tests for {@link EvidenceController},
 * {@link CaseController} custody extensions, and {@link AnalysisController} detached report hashing.
 */
@SpringBootTest(properties = {
        "app.desktop.open-browser=false",
        "app.desktop.suppress-jvm-exit=true",
        "app.enrichment.live-enabled=false"
})
@AutoConfigureMockMvc
class EvidenceControllerIntegrationTest {

    @TempDir
    static Path tempRoot;

    @DynamicPropertySource
    static void registerTempStorageProperties(DynamicPropertyRegistry registry) {
        registry.add("app.data.dir", () -> tempRoot.resolve("data").toString());
        registry.add("app.cases.dir", () -> tempRoot.resolve("cases").toString());
        registry.add("app.reports.dir", () -> tempRoot.resolve("reports").toString());
        registry.add("app.evidence.dir", () -> tempRoot.resolve("evidence").toString());
        registry.add("app.config.file", () -> tempRoot.resolve("data/config.json").toString());
    }

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper mapper;

    @Autowired
    private EvidenceCustodyService custodyService;

    private String fetchCsrfToken() throws Exception {
        String json = mvc.perform(get("/api/security/csrf"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        return mapper.readTree(json).path("csrfToken").asText();
    }

    private static byte[] syntheticEmlBytes(String tag) {
        String eml = "Return-Path: <sender-" + tag + "@domain.example>\r\n"
                + "Received: from relay.domain.example ([93.184.216.34])\r\n"
                + "\tby mx.local.example with ESMTPS id " + tag + ";\r\n"
                + "\tMon, 21 Dec 2026 12:00:00 +0000\r\n"
                + "From: sender-" + tag + "@domain.example\r\n"
                + "To: analyst@local.example\r\n"
                + "Subject: Forensic API Test " + tag + "\r\n"
                + "Date: Mon, 21 Dec 2026 11:59:50 +0000\r\n"
                + "Message-ID: <" + tag + "@domain.example>\r\n"
                + "MIME-Version: 1.0\r\n"
                + "Content-Type: text/plain; charset=\"UTF-8\"\r\n\r\n"
                + "Unique secret evidence body marker: SECRET_RAW_BODY_" + tag + "\r\n";
        return eml.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void fullEvidenceCustodyVerificationCaseAssociationCorrectiveEventsAndExportRestWorkflow() throws Exception {
        String csrf = fetchCsrfToken();
        String runTag = UUID.randomUUID().toString().substring(0, 8);

        byte[] emlA = syntheticEmlBytes("ALPHA-" + runTag);
        byte[] emlB = syntheticEmlBytes("BETA-" + runTag);

        // 1. Acquire & analyze Evidence A via multipart upload
        String resA = mvc.perform(multipart("/api/analyze/file")
                        .file(new MockMultipartFile("file", "alpha.eml", "message/rfc822", emlA))
                        .param("airGapped", "true")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evidenceId").isNotEmpty())
                .andExpect(jsonPath("$.evidenceIntegrity.evidenceIntegrityStatus").value("NOT_VERIFIED"))
                .andExpect(jsonPath("$.evidenceIntegrity.auditChainStatus").value("NOT_VERIFIED"))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        JsonNode nodeA = mapper.readTree(resA);
        String evidenceIdA = nodeA.path("evidenceId").asText();
        String caseIdA = nodeA.path("caseId").asText();
        String shaA = nodeA.path("sha256").asText();

        // Duplicate submission under a different filename preserves stable Evidence ID
        mvc.perform(multipart("/api/analyze/file")
                        .file(new MockMultipartFile("file", "alpha-copy.eml", "message/rfc822", emlA))
                        .param("airGapped", "true")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evidenceId").value(evidenceIdA));

        // 2. Acquire & analyze Evidence B
        String resB = mvc.perform(multipart("/api/analyze/file")
                        .file(new MockMultipartFile("file", "beta.eml", "message/rfc822", emlB))
                        .param("airGapped", "true")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        String evidenceIdB = mapper.readTree(resB).path("evidenceId").asText();

        // 3. List & retrieve metadata without leaking raw body bytes or internal filesystem paths
        mvc.perform(get("/api/evidence"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.evidenceId == '" + evidenceIdA + "')]").exists());

        String metaJsonA = mvc.perform(get("/api/evidence/" + evidenceIdA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evidenceId").value(evidenceIdA))
                .andExpect(jsonPath("$.originalFilename").value("alpha.eml"))
                .andExpect(jsonPath("$.originalSha256").value(shaA))
                .andExpect(jsonPath("$.originalSizeBytes").value(emlA.length))
                .andExpect(jsonPath("$.acquisitionMethod").value("FILE_UPLOAD"))
                .andExpect(jsonPath("$.lastIntegrityStatus").value("NOT_VERIFIED"))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(metaJsonA)
                .doesNotContain("SECRET_RAW_BODY_ALPHA")
                .doesNotContain(tempRoot.toString());

        // 4. Read-only verification endpoint stays NOT_VERIFIED until verification executes
        mvc.perform(get("/api/evidence/" + evidenceIdA + "/verification"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evidenceIntegrityStatus").value("NOT_VERIFIED"))
                .andExpect(jsonPath("$.auditChainStatus").value("NOT_VERIFIED"));

        // 5. State-changing verification endpoints enforce CSRF protection
        mvc.perform(post("/api/evidence/" + evidenceIdA + "/verify-integrity"))
                .andExpect(status().isForbidden());

        // 6. Append a corrective event referencing genesis event #1, then run independent verifications
        String custodyJsonBefore = mvc.perform(get("/api/evidence/" + evidenceIdA + "/custody"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        String genesisEventId = mapper.readTree(custodyJsonBefore).get(0).path("eventId").asText();

        mvc.perform(post("/api/evidence/" + evidenceIdA + "/corrective-event")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"referencedEventId\":\"" + genesisEventId + "\",\"description\":\"Added ticket tag\",\"metadata\":{\"ticket\":\"SOC-901\"}}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.eventType").value("CORRECTIVE_EVENT"))
                .andExpect(jsonPath("$.metadata.referencedEventId").value(genesisEventId));

        mvc.perform(post("/api/evidence/" + evidenceIdA + "/verify-integrity")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("INTEGRITY_VERIFIED"))
                .andExpect(jsonPath("$.calculatedSha256").value(shaA));

        mvc.perform(post("/api/evidence/" + evidenceIdA + "/verify-audit-chain")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("AUDIT_CHAIN_VALID"));

        // 7. Associate Evidence B with Case A via CaseController endpoint and verify multi-evidence case view
        mvc.perform(post("/api/cases/" + caseIdA + "/evidence")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"evidenceId\":\"" + evidenceIdB + "\",\"note\":\"Related campaign sample\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.associatedCaseId").value(caseIdA));

        String caseEvJson = mvc.perform(get("/api/cases/" + caseIdA + "/evidence"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(caseEvJson).contains(evidenceIdA, evidenceIdB);

        mvc.perform(get("/api/cases/" + caseIdA + "/custody"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].eventType").isNotEmpty());

        // Reopen per-evidence derived analysis snapshot
        mvc.perform(get("/api/evidence/" + evidenceIdB + "/analysis"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evidenceId").value(evidenceIdB))
                .andExpect(jsonPath("$.caseId").value(caseIdA));

        // 8. Export report for verified Evidence A -> reflects INTEGRITY_VERIFIED & AUDIT_CHAIN_VALID + detached manifest
        String exportResp = mvc.perform(post("/api/evidence/" + evidenceIdA + "/export")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"format\":\"MARKDOWN\",\"redactPii\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.manifest.evidenceId").value(evidenceIdA))
                .andExpect(jsonPath("$.manifest.evidenceIntegrityStatus").value("INTEGRITY_VERIFIED"))
                .andExpect(jsonPath("$.manifest.auditChainStatus").value("AUDIT_CHAIN_VALID"))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        JsonNode exportNode = mapper.readTree(exportResp);
        String exportedContent = exportNode.path("content").asText();
        String manifestReportSha = exportNode.path("manifest").path("reportSha256").asText();
        String manifestId = exportNode.path("manifest").path("manifestId").asText();
        assertThat(EmailHeaderUtils.sha256Hex(exportedContent.getBytes(StandardCharsets.UTF_8)))
                .isEqualTo(manifestReportSha);
        assertThat(exportedContent)
                .contains("INTEGRITY_VERIFIED")
                .contains("AUDIT_CHAIN_VALID")
                .doesNotContain(manifestReportSha);

        mvc.perform(get("/api/evidence/" + evidenceIdA + "/manifests"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.manifestId == '" + manifestId + "')]").exists());

        // 9. Direct /api/export/markdown also emits X-Report-SHA256 matching exact response body bytes
        MvcResult directExport = mvc.perform(post("/api/export/markdown")
                        .header("X-CSRF-Token", csrf)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"rawHeaders\":\"From: x@example.com\\r\\nTo: y@example.com\\r\\nSubject: Export " + runTag + "\\r\\n\\r\\nBody\",\"sourceName\":\"direct.eml\",\"airGapped\":true}"))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Report-SHA256"))
                .andExpect(header().exists("X-Report-Manifest-ID"))
                .andExpect(header().exists("X-Evidence-ID"))
                .andReturn();
        byte[] directBytes = directExport.getResponse().getContentAsByteArray();
        assertThat(directExport.getResponse().getHeader("X-Report-SHA256"))
                .isEqualTo(EmailHeaderUtils.sha256Hex(directBytes));

        // 10. Simulate on-disk modification of Evidence B and confirm REST API reports INTEGRITY_MISMATCH while AUDIT_CHAIN_VALID holds
        Files.writeString(custodyService.resolveObjectPath(evidenceIdB), "CORRUPT", StandardOpenOption.APPEND);
        mvc.perform(post("/api/evidence/" + evidenceIdB + "/verify-integrity")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("INTEGRITY_MISMATCH"));
        mvc.perform(post("/api/evidence/" + evidenceIdB + "/verify-audit-chain")
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("AUDIT_CHAIN_VALID"));

        // 11. Identifier validation & not-found handling
        mvc.perform(get("/api/evidence/" + UUID.randomUUID()))
                .andExpect(status().isNotFound());
        mvc.perform(get("/api/evidence/not-a-valid-uuid"))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/evidence/..%5C..%5Csecret"))
                .andExpect(r -> assertThat(r.getResponse().getStatus()).isGreaterThanOrEqualTo(400));
    }
}
