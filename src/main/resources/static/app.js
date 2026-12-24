"use strict";

(() => {
    const state = {
        airGapped: false,
        redactPii: false,
        leftPaneCollapsed: false,
        unredactedRawInput: "",
        unredactedAnalysis: null,
        redactedAnalysis: null,
        currentAnalysis: null,
        batchResult: null,
        activeTab: "overview",
        highlightPreviewLinks: false,
        cases: [],
        selectedCaseId: null,
        selectedCase: null,
        selectedCaseEvidence: [],
        selectedCaseCustody: [],
        evidenceList: [],
        selectedEvidenceId: null,
        selectedEvidence: null,
        selectedEvidenceCustody: [],
        selectedEvidenceManifests: [],
        lastEvidenceVerifyResult: null,
        lastAuditVerifyResult: null,
        activeExportContent: "",
        activeExportIndex: -1,
        csrfToken: null,
        remoteMode: false,
        remoteBearerToken: null
    };

    const $ = (id) => document.getElementById(id);

    const dom = {
        workspaceGrid: $("workspaceGrid"),
        leftPane: $("leftPane"),
        toggleLeftPaneBtn: $("toggleLeftPaneBtn"),
        topArtifactName: $("topArtifactName"),
        topEvidenceId: $("topEvidenceId"),
        topCaseId: $("topCaseId"),
        topSha256: $("topSha256"),
        airGapToggleBtn: $("airGapToggleBtn"),
        redactPiiToggleBtn: $("redactPiiToggleBtn"),
        topEvidenceIntegrityBadge: $("topEvidenceIntegrityBadge"),
        topAuditChainBadge: $("topAuditChainBadge"),
        topRiskBadge: $("topRiskBadge"),
        topConfBadge: $("topConfBadge"),
        topHopCount: $("topHopCount"),
        topProcTime: $("topProcTime"),
        remoteAuthBtn: $("remoteAuthBtn"),
        jumpEvidenceBtn: $("jumpEvidenceBtn"),
        jumpCasesBtn: $("jumpCasesBtn"),
        jumpExportBtn: $("jumpExportBtn"),
        resetViewBtn: $("resetViewBtn"),
        openSettingsBtn: $("openSettingsBtn"),
        exitAppBtn: $("exitAppBtn"),

        modeEditorBtn: $("modeEditorBtn"),
        modeHighlightBtn: $("modeHighlightBtn"),
        clearInputBtn: $("clearInputBtn"),
        analyzeRawBtn: $("analyzeRawBtn"),
        dropzone: $("dropzone"),
        fileInput: $("fileInput"),
        selectedFileLabel: $("selectedFileLabel"),
        errorBanner: $("errorBanner"),
        rawHeadersInput: $("rawHeadersInput"),
        rawViewer: $("rawViewer"),
        leftStatusText: $("leftStatusText"),
        leftLineCount: $("leftLineCount"),

        emptyState: $("emptyState"),
        resultsSection: $("resultsSection"),
        tabBtnCampaign: $("tabBtnCampaign"),

        tabCountOverview: $("tabCountOverview"),
        tabCountRouting: $("tabCountRouting"),
        tabCountDns: $("tabCountDns"),
        tabCountMime: $("tabCountMime"),
        tabCountLinks: $("tabCountLinks"),
        tabCountTimeline: $("tabCountTimeline"),
        tabCountGraph: $("tabCountGraph"),
        tabCountEvidence: $("tabCountEvidence"),
        tabCountCases: $("tabCountCases"),
        tabCountCampaign: $("tabCountCampaign"),

        intelStatusMeta: $("intelStatusMeta"),
        riskBigNum: $("riskBigNum"),
        riskScaleText: $("riskScaleText"),
        riskBarFill: $("riskBarFill"),
        riskMetricDef: $("riskMetricDef"),
        confBigNum: $("confBigNum"),
        confScaleText: $("confScaleText"),
        confBarFill: $("confBarFill"),
        confMetricDef: $("confMetricDef"),
        covBigNum: $("covBigNum"),
        covScaleText: $("covScaleText"),
        covBarFill: $("covBarFill"),
        covMetricDef: $("covMetricDef"),
        confidenceLine: $("confidenceLine"),
        verdictBadgesRow: $("verdictBadgesRow"),
        socVerdictText: $("socVerdictText"),
        confidenceRationaleText: $("confidenceRationaleText"),
        primaryDriversList: $("primaryDriversList"),
        improvementHintsList: $("improvementHintsList"),
        mitreContainer: $("mitreContainer"),
        categoryTotalMeta: $("categoryTotalMeta"),
        categoryBarsContainer: $("categoryBarsContainer"),
        correlationsContainer: $("correlationsContainer"),
        correlationCountMeta: $("correlationCountMeta"),
        findingsContainer: $("findingsContainer"),
        findingsCountMeta: $("findingsCountMeta"),
        scoreBreakdownBody: $("scoreBreakdownBody"),
        breakdownCountMeta: $("breakdownCountMeta"),
        envelopeTimestamp: $("envelopeTimestamp"),
        envelopeTableBody: $("envelopeTableBody"),
        coverageMatrixMeta: $("coverageMatrixMeta"),
        coverageMatrixBody: $("coverageMatrixBody"),
        tiProvenanceMeta: $("tiProvenanceMeta"),
        intelDisagreementsContainer: $("intelDisagreementsContainer"),
        tiProvenanceBody: $("tiProvenanceBody"),

        routingChainMeta: $("routingChainMeta"),
        hopChainContainer: $("hopChainContainer"),
        routingIpCount: $("routingIpCount"),
        ipChainStrip: $("ipChainStrip"),
        routingHopCount: $("routingHopCount"),
        receivedTableBody: $("receivedTableBody"),

        authHeaderGrid: $("authHeaderGrid"),
        dkimCryptoMeta: $("dkimCryptoMeta"),
        dkimCryptoContainer: $("dkimCryptoContainer"),
        arcStatusMeta: $("arcStatusMeta"),
        arcContainer: $("arcContainer"),
        rdapContainer: $("rdapContainer"),
        dnsTargetDomain: $("dnsTargetDomain"),
        liveDnsContainer: $("liveDnsContainer"),

        multipartStatusMeta: $("multipartStatusMeta"),
        mimeTreeContainer: $("mimeTreeContainer"),
        htmlFindingsCount: $("htmlFindingsCount"),
        htmlFindingsContainer: $("htmlFindingsContainer"),
        pixelCountMeta: $("pixelCountMeta"),
        pixelsContainer: $("pixelsContainer"),
        toggleHighlightLinksBtn: $("toggleHighlightLinksBtn"),
        previewFrameWrap: $("previewFrameWrap"),
        sandboxedPreviewFrame: $("sandboxedPreviewFrame"),
        noHtmlPreviewMsg: $("noHtmlPreviewMsg"),

        linksCountMeta: $("linksCountMeta"),
        linksContainer: $("linksContainer"),
        qrCountMeta: $("qrCountMeta"),
        qrContainer: $("qrContainer"),
        attachmentsCountMeta: $("attachmentsCountMeta"),
        attachmentsContainer: $("attachmentsContainer"),

        timelineCountMeta: $("timelineCountMeta"),
        timelineContainer: $("timelineContainer"),

        iocGraphMeta: $("iocGraphMeta"),
        iocGraphWrap: $("iocGraphWrap"),
        iocGraphSvg: $("iocGraphSvg"),
        iocGraphTip: $("iocGraphTip"),
        resetGraphZoomBtn: $("resetGraphZoomBtn"),

        refreshEvidenceBtn: $("refreshEvidenceBtn"),
        evidenceListContainer: $("evidenceListContainer"),
        evidenceDetailTitle: $("evidenceDetailTitle"),
        openEvidenceAnalysisBtn: $("openEvidenceAnalysisBtn"),
        verifyEvidenceBytesBtn: $("verifyEvidenceBytesBtn"),
        verifyAuditChainBtn: $("verifyAuditChainBtn"),
        evidenceDetailBody: $("evidenceDetailBody"),

        refreshCasesBtn: $("refreshCasesBtn"),
        casesListContainer: $("casesListContainer"),
        caseDetailTitle: $("caseDetailTitle"),
        openCaseAnalysisBtn: $("openCaseAnalysisBtn"),
        exportCaseJsonBtn: $("exportCaseJsonBtn"),
        deleteCaseBtn: $("deleteCaseBtn"),
        caseDetailBody: $("caseDetailBody"),

        exportCaseMeta: $("exportCaseMeta"),
        exportCardsGrid: $("exportCardsGrid"),
        exportPreviewSection: $("exportPreviewSection"),
        exportPreviewTitle: $("exportPreviewTitle"),
        copyExportPreviewBtn: $("copyExportPreviewBtn"),
        exportPreviewCode: $("exportPreviewCode"),

        batchSummaryMeta: $("batchSummaryMeta"),
        batchFilesContainer: $("batchFilesContainer"),
        campaignStatusBadge: $("campaignStatusBadge"),
        campaignCorrelationContainer: $("campaignCorrelationContainer"),

        settingsModal: $("settingsModal"),
        closeSettingsTopBtn: $("closeSettingsTopBtn"),
        closeSettingsBtn: $("closeSettingsBtn"),
        saveSettingsBtn: $("saveSettingsBtn"),
        settingsDataDir: $("settingsDataDir"),
        vtMaskedInfo: $("vtMaskedInfo"),
        vtStatusBadge: $("vtStatusBadge"),
        vtApiKeyInput: $("vtApiKeyInput"),
        clearVtKeyBtn: $("clearVtKeyBtn"),
        abuseMaskedInfo: $("abuseMaskedInfo"),
        abuseStatusBadge: $("abuseStatusBadge"),
        abuseApiKeyInput: $("abuseApiKeyInput"),
        clearAbuseKeyBtn: $("clearAbuseKeyBtn"),
        settingsNoteLine: $("settingsNoteLine"),

        remoteAuthModal: $("remoteAuthModal"),
        closeRemoteAuthTopBtn: $("closeRemoteAuthTopBtn"),
        remoteAuthStatusBadge: $("remoteAuthStatusBadge"),
        remoteBearerInput: $("remoteBearerInput"),
        remoteAuthError: $("remoteAuthError"),
        clearRemoteTokenBtn: $("clearRemoteTokenBtn"),
        cancelRemoteAuthBtn: $("cancelRemoteAuthBtn"),
        submitRemoteAuthBtn: $("submitRemoteAuthBtn"),

        shutdownModal: $("shutdownModal"),
        cancelShutdownBtn: $("cancelShutdownBtn"),
        confirmShutdownBtn: $("confirmShutdownBtn"),

        toast: $("toast")
    };

    // ---------- Helpers ----------
    function readCsrfCookie() {
        const match = document.cookie.match(/(?:^|;\s*)EML-CSRF-TOKEN=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : null;
    }

    function syncRemoteAuthUi() {
        if (!dom.remoteAuthBtn) return;
        const hasToken = Boolean(state.remoteBearerToken);
        dom.remoteAuthBtn.hidden = !state.remoteMode;
        if (state.remoteMode) {
            dom.remoteAuthBtn.textContent = hasToken ? "AUTH: ACTIVE" : "AUTH: LOCKED";
            dom.remoteAuthBtn.className = hasToken ? "btn" : "btn btn-danger";
            if (dom.exitAppBtn) dom.exitAppBtn.hidden = true;
        }
        if (dom.remoteAuthStatusBadge) {
            dom.remoteAuthStatusBadge.textContent = hasToken
                ? "AUTHENTICATED (IN-MEMORY)"
                : "LOCKED (TOKEN REQUIRED)";
            dom.remoteAuthStatusBadge.className = "badge " + (hasToken ? "st-ok" : "st-bad");
        }
        if (dom.clearRemoteTokenBtn) {
            dom.clearRemoteTokenBtn.disabled = !hasToken;
        }
    }

    function openRemoteAuthModal(errorMessage) {
        if (!dom.remoteAuthModal) return;
        syncRemoteAuthUi();
        if (dom.remoteBearerInput) dom.remoteBearerInput.value = "";
        if (dom.remoteAuthError) {
            if (errorMessage) {
                dom.remoteAuthError.textContent = errorMessage;
                dom.remoteAuthError.hidden = false;
            } else {
                dom.remoteAuthError.textContent = "";
                dom.remoteAuthError.hidden = true;
            }
        }
        dom.remoteAuthModal.hidden = false;
        if (dom.remoteBearerInput) {
            setTimeout(() => dom.remoteBearerInput.focus(), 0);
        }
    }

    function closeRemoteAuthModal() {
        if (!dom.remoteAuthModal) return;
        if (dom.remoteBearerInput) dom.remoteBearerInput.value = "";
        if (dom.remoteAuthError) {
            dom.remoteAuthError.textContent = "";
            dom.remoteAuthError.hidden = true;
        }
        dom.remoteAuthModal.hidden = true;
    }

    function handleRemoteAuthRequired(reason) {
        const hadToken = Boolean(state.remoteBearerToken);
        state.remoteBearerToken = null;
        state.remoteMode = true;
        syncRemoteAuthUi();
        openRemoteAuthModal(reason || (hadToken
            ? "Bearer token rejected by server (401 Unauthorized). Enter a valid EML_REMOTE_API_TOKEN."
            : ""));
    }

    async function submitRemoteBearerToken() {
        const candidate = (dom.remoteBearerInput ? dom.remoteBearerInput.value : "").trim();
        if (!candidate) {
            if (dom.remoteAuthError) {
                dom.remoteAuthError.textContent = "Enter the server EML_REMOTE_API_TOKEN to authenticate.";
                dom.remoteAuthError.hidden = false;
            }
            return;
        }
        if (dom.submitRemoteAuthBtn) {
            dom.submitRemoteAuthBtn.disabled = true;
            dom.submitRemoteAuthBtn.textContent = "VERIFYING...";
        }
        try {
            const probeHeaders = new Headers({ "Authorization": "Bearer " + candidate });
            const res = await fetch("/api/cases", { credentials: "same-origin", headers: probeHeaders });
            if (res.status === 401 || !res.ok) {
                state.remoteBearerToken = null;
                syncRemoteAuthUi();
                const errPayload = await res.json().catch(() => ({}));
                if (dom.remoteAuthError) {
                    dom.remoteAuthError.textContent = errPayload.error
                        || ("Authentication failed (HTTP " + res.status + "). Verify EML_REMOTE_API_TOKEN.");
                    dom.remoteAuthError.hidden = false;
                }
                return;
            }
            // Keep token strictly inside volatile JS closure state (never localStorage/sessionStorage/cookies)
            state.remoteBearerToken = candidate;
            state.remoteMode = true;
            if (dom.remoteBearerInput) dom.remoteBearerInput.value = "";
            syncRemoteAuthUi();
            closeRemoteAuthModal();
            hideError();
            showToast("AUTHENTICATED (IN-MEMORY SESSION)");
            await Promise.all([loadCases(), loadEvidenceList()]);
            apiFetch("/api/settings").then((r) => r.ok ? r.json() : null).then(renderSettingsStatus).catch(() => {});
        } catch (err) {
            if (dom.remoteAuthError) {
                dom.remoteAuthError.textContent = "Network error verifying Bearer token: " + err.message;
                dom.remoteAuthError.hidden = false;
            }
        } finally {
            if (dom.submitRemoteAuthBtn) {
                dom.submitRemoteAuthBtn.disabled = false;
                dom.submitRemoteAuthBtn.textContent = "AUTHENTICATE";
            }
        }
    }

    function clearRemoteBearerToken() {
        state.remoteBearerToken = null;
        if (dom.remoteBearerInput) dom.remoteBearerInput.value = "";
        syncRemoteAuthUi();
        showToast("BEARER TOKEN CLEARED FROM MEMORY");
    }

    async function ensureCsrfToken(forceRefresh) {
        if (state.remoteBearerToken) return null;
        if (!forceRefresh && state.csrfToken) return state.csrfToken;
        if (!forceRefresh) {
            const fromCookie = readCsrfCookie();
            if (fromCookie) {
                state.csrfToken = fromCookie;
                return fromCookie;
            }
        }
        const res = await fetch("/api/security/csrf", { credentials: "same-origin" });
        if (res.status === 401) {
            handleRemoteAuthRequired("");
            return null;
        }
        if (res.ok) {
            const payload = await res.json();
            if (payload && payload.csrfToken) {
                state.csrfToken = payload.csrfToken;
                return state.csrfToken;
            }
        }
        return state.csrfToken;
    }

    async function apiFetch(url, options = {}) {
        const method = String(options.method || "GET").toUpperCase();
        const needsCsrf = method === "POST" || method === "PUT" || method === "DELETE" || method === "PATCH";
        const headers = new Headers(options.headers || {});
        if (state.remoteBearerToken) {
            headers.set("Authorization", "Bearer " + state.remoteBearerToken);
        } else if (needsCsrf) {
            const token = await ensureCsrfToken(false);
            if (token) headers.set("X-CSRF-Token", token);
        }
        let res = await fetch(url, { ...options, credentials: "same-origin", headers });
        if (res.status === 401) {
            if (!options.suppressAuthPrompt) {
                handleRemoteAuthRequired("");
            }
            return res;
        }
        if (needsCsrf && res.status === 403 && !state.remoteBearerToken) {
            const prevToken = state.csrfToken;
            const refreshed = await ensureCsrfToken(true).catch(() => null);
            if (refreshed && refreshed !== prevToken) {
                headers.set("X-CSRF-Token", refreshed);
                res = await fetch(url, { ...options, credentials: "same-origin", headers });
            }
        }
        return res;
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function clearNode(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function sevClass(sev) {
        const s = String(sev || "INFO").toUpperCase();
        if (s === "CRITICAL" || s === "MALICIOUS" || s === "LIKELY_MALICIOUS") return "sev-CRITICAL";
        if (s === "HIGH" || s === "HIGHLY_SUSPICIOUS") return "sev-HIGH";
        if (s === "MEDIUM" || s === "SUSPICIOUS" || s === "UNVERIFIED_LOW_RISK") return "sev-MEDIUM";
        if (s === "LOW" || s === "BENIGN" || s === "BENIGN_LOW_RISK") return "sev-LOW";
        return "sev-INFO";
    }

    function statusClass(st) {
        const s = String(st || "").toUpperCase();
        if (["PASS", "CLEAN", "VALID", "VERIFIED", "COMPLETED", "CRYPTO_VERIFIED", "KEY_PRESENT", "POLICY_REJECT", "POLICY_QUARANTINE",
             "INTEGRITY_VERIFIED", "AUDIT_CHAIN_VALID", "ANALYZED", "EVIDENCE_ACQUIRED", "HASH_CALCULATED",
             "ANALYSIS_COMPLETED", "REPORT_GENERATED", "REPORT_EXPORTED"].includes(s)) return "st-ok";
        if (["FAIL", "FAILED", "ERROR", "MALICIOUS", "MALICIOUS_VS_CLEAN", "INVALID", "SIGNATURE_FAILED", "SIGNATURE_INVALID", "BODY_HASH_MISMATCH",
             "MALFORMED_SIGNATURE", "KEY_REVOKED", "INVALID_PUBLIC_KEY", "INVALID_POLICY", "INVALID_CHAIN",
             "INCOMPLETE_CHAIN", "CRYPTO_FAIL", "STRUCTURAL_FAILURE", "PERMERROR",
             "INTEGRITY_MISMATCH", "EVIDENCE_MISSING", "VERIFICATION_ERROR", "AUDIT_CHAIN_INVALID",
             "ANALYSIS_FAILED", "INTEGRITY_VERIFICATION_FAILED", "AUDIT_CHAIN_VERIFICATION_FAILED"].includes(s)) return "st-bad";
        if (["WARN", "SUSPICIOUS", "SUSPICIOUS_VS_CLEAN", "STALE", "SKIPPED", "SOFTFAIL", "NEUTRAL", "TEMPERROR", "TIMEOUT", "LOOKUP_FAILED", "RATE_LIMITED", "KEY_NOT_FOUND",
             "VERIFICATION_INCOMPLETE", "UNSUPPORTED_ALGORITHM", "REPORTED_PASS_UNVERIFIED", "PARSED_ONLY_UNVERIFIED",
             "POLICY_NONE", "NOT_PUBLISHED", "NO_POLICY", "INDETERMINATE", "INCOMPLETE", "POLICY_ONLY",
             "UNAVAILABLE", "NOT_EVALUATED", "AUDIT_CHAIN_UNAVAILABLE", "ARCHIVED", "ANALYZING",
             "EVIDENCE_ARCHIVED", "EVIDENCE_DISASSOCIATED_FROM_CASE", "CORRECTIVE_EVENT",
             "EVIDENCE_ASSOCIATED_WITH_CASE", "EVIDENCE_ACCESSED", "ANALYSIS_STARTED"].includes(s)) return "st-warn";
        return "st-na";
    }

    function riskColor(score) {
        if (score >= 75) return "var(--crit)";
        if (score >= 50) return "var(--high)";
        if (score >= 25) return "var(--med)";
        return "var(--low)";
    }

    function confidenceColor(score) {
        if (score >= 75) return "var(--low)";
        if (score >= 50) return "var(--med)";
        return "var(--high)";
    }

    function coverageColor(score) {
        if (score >= 85) return "var(--low)";
        if (score >= 65) return "var(--accent)";
        if (score >= 40) return "var(--med)";
        return "var(--text-2)";
    }

    function safeHttpsLink(url, className, label) {
        if (typeof url === "string" && (url.startsWith("https://") || url.startsWith("http://"))) {
            const text = (label !== undefined && label !== null) ? label : url;
            const a = el("a", className || "", text);
            a.href = url;
            a.target = "_blank";
            a.rel = "noopener noreferrer";
            return a;
        }
        return el("span", className || "", label || "");
    }

    function showToast(msg) {
        dom.toast.textContent = msg;
        dom.toast.hidden = false;
        clearTimeout(showToast._timer);
        showToast._timer = setTimeout(() => { dom.toast.hidden = true; }, 2000);
    }

    function copyText(value, label) {
        if (!value) return;
        const done = () => showToast("COPIED: " + (label || value));
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(value).then(done).catch(() => fallbackCopy(value, done));
        } else {
            fallbackCopy(value, done);
        }
    }

    function fallbackCopy(val, cb) {
        const ta = document.createElement("textarea");
        ta.value = val;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand("copy"); } catch (_) {}
        document.body.removeChild(ta);
        if (cb) cb();
    }

    function copyableSpan(text, copyValue, extraClass) {
        const span = el("span", "copyable" + (extraClass ? " " + extraClass : ""), text);
        span.title = "Click to copy";
        span.addEventListener("click", (e) => {
            e.stopPropagation();
            copyText(copyValue !== undefined ? copyValue : text, text);
            span.classList.add("copied");
            setTimeout(() => span.classList.remove("copied"), 800);
        });
        return span;
    }

    function formatBytes(bytes) {
        if (!bytes || bytes < 1024) return (bytes || 0) + " B";
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
        return (bytes / (1024 * 1024)).toFixed(2) + " MB";
    }

    function showError(msg) {
        dom.errorBanner.textContent = "ERROR: " + msg;
        dom.errorBanner.hidden = false;
    }

    function hideError() {
        dom.errorBanner.hidden = true;
        dom.errorBanner.textContent = "";
    }

    function setBusy(busy, label) {
        dom.analyzeRawBtn.disabled = busy;
        dom.leftStatusText.classList.toggle("busy", busy);
        if (busy) {
            dom.leftStatusText.textContent = label || "ANALYZING ARTIFACT...";
        } else {
            const modeStr = state.airGapped
                ? "ENGINE READY · AIR-GAPPED (ZERO EGRESS)"
                : "ENGINE READY · ONLINE THREAT INTEL";
            dom.leftStatusText.textContent = modeStr + (state.redactPii ? " · PII REDACTED" : "");
        }
    }

    function toggleLeftPane(forceCollapsed) {
        state.leftPaneCollapsed = typeof forceCollapsed === "boolean" ? forceCollapsed : !state.leftPaneCollapsed;
        dom.workspaceGrid.classList.toggle("left-collapsed", state.leftPaneCollapsed);
        dom.toggleLeftPaneBtn.classList.toggle("collapsed", state.leftPaneCollapsed);
        dom.toggleLeftPaneBtn.setAttribute("aria-expanded", String(!state.leftPaneCollapsed));
        dom.toggleLeftPaneBtn.textContent = state.leftPaneCollapsed ? "[ \u25B6 SHOW HEADERS ]" : "[ \u25C0 HIDE HEADERS ]";
    }

    function isPrivateIpv4Client(ip) {
        const parts = ip.split(".").map(Number);
        if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
        const [a, b] = parts;
        return a === 10 || a === 127 || a === 0
            || (a === 172 && b >= 16 && b <= 31)
            || (a === 192 && b === 168)
            || (a === 169 && b === 254);
    }

    function redactRawTextClient(rawText, analysisHint) {
        if (!rawText) return rawText;
        const recipientEmails = new Set();
        const recipientDomains = new Set();
        const internalHosts = new Set();
        const publicTransit = [
            "google.com", "gmail.com", "googlemail.com", "outlook.com", "office365.com",
            "microsoft.com", "yahoodns.net", "yahoo.com", "icloud.com", "protonmail.ch",
            "proton.me", "outbound-relay.org", "cloudflare.com", "amazonses.com", "sendgrid.net", "mailgun.org"
        ];
        const isPub = (h) => publicTransit.some((p) => h === p || h.endsWith("." + p));

        const addEmail = (em) => {
            const clean = em.trim().toLowerCase();
            const at = clean.indexOf("@");
            if (at > 0) {
                recipientEmails.add(clean);
                recipientDomains.add(clean.slice(at + 1));
            }
        };

        if (analysisHint) {
            if (analysisHint.to) {
                (analysisHint.to.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).forEach(addEmail);
            }
            const hops = analysisHint.receivedHops || [];
            hops.forEach((hop, idx) => {
                const hasInt = (hop.ipAddresses || []).some((ip) => ip.internal);
                const collectHost = (str, subOnly) => {
                    if (!str) return;
                    const cleaned = str.replace(/\[[^\]]*\]/g, " ").replace(/<[^>]*>/g, " ");
                    const matches = cleaned.match(/\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\b/g) || [];
                    matches.forEach((m) => {
                        const h = m.toLowerCase();
                        if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(h) || isPub(h)) return;
                        if (subOnly) {
                            for (const rd of recipientDomains) {
                                if (!isPub(rd) && h.endsWith("." + rd)) internalHosts.add(h);
                            }
                        } else if (!recipientDomains.has(h)) {
                            internalHosts.add(h);
                        }
                    });
                };
                if (hasInt) { collectHost(hop.fromHost, false); collectHost(hop.byHost, false); }
                if (idx === hops.length - 1) collectHost(hop.byHost, false);
                collectHost(hop.fromHost, true);
                collectHost(hop.byHost, true);
            });
        }

        // Also scan raw text headers directly (works even before ANALYZE is clicked)
        const lines = rawText.split(/\r?\n/);
        let curHdr = "";
        for (const ln of lines) {
            if (!ln.trim()) break;
            if (/^[ \t]/.test(ln)) {
                if (["delivered-to", "to", "cc", "bcc", "x-original-to", "envelope-to"].includes(curHdr)) {
                    (ln.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).forEach(addEmail);
                } else if (curHdr === "received") {
                    const fm = ln.match(/\bfor\s+<?([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})>?/i);
                    if (fm) addEmail(fm[1]);
                }
            } else {
                const m = ln.match(/^([A-Za-z0-9-]+):(.*)$/);
                if (m) {
                    curHdr = m[1].toLowerCase();
                    if (["delivered-to", "to", "cc", "bcc", "x-original-to", "envelope-to"].includes(curHdr)) {
                        (m[2].match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).forEach(addEmail);
                    } else if (curHdr === "received") {
                        const fm = m[2].match(/\bfor\s+<?([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})>?/i);
                        if (fm) addEmail(fm[1]);
                    } else if (curHdr === "authentication-results") {
                        const semi = m[2].indexOf(";");
                        const serv = (semi > 0 ? m[2].slice(0, semi) : m[2]).trim().toLowerCase();
                        if (serv && serv.includes(".") && !isPub(serv) && !recipientDomains.has(serv)) internalHosts.add(serv);
                    }
                } else {
                    curHdr = "";
                }
            }
        }
        // Any subdomain of recipientDomains appearing in headers
        for (const rd of recipientDomains) {
            if (isPub(rd)) continue;
            const esc = rd.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
            const subRe = new RegExp("\\b([A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\." + esc + ")\\b", "gi");
            let sm;
            while ((sm = subRe.exec(rawText)) !== null) internalHosts.add(sm[1].toLowerCase());
        }

        const replaceCore = (s) => {
            if (!s) return s;
            let o = s
                .replace(/(\bfor\s*<)\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*(>)/gi, "$1[REDACTED_RECIPIENT@domain.tld]$2")
                .replace(/(\bfor\s+)[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/gi, "$1[REDACTED_RECIPIENT@domain.tld]");
            Array.from(recipientEmails).sort((a, b) => b.length - a.length).forEach((em) => {
                const esc = em.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                o = o.replace(new RegExp("(?<![A-Za-z0-9._%+-])" + esc + "(?![A-Za-z0-9._%+-])", "gi"), "[REDACTED_RECIPIENT@domain.tld]");
            });
            o = o.replace(/(?<![0-9A-Za-z._/-])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![0-9A-Za-z._-])/g,
                (m) => isPrivateIpv4Client(m) ? "[INTERNAL_IP]" : m);
            Array.from(internalHosts).sort((a, b) => b.length - a.length).forEach((h) => {
                const esc = h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                o = o.replace(new RegExp("(?<![A-Za-z0-9_@-])" + esc + "(?![A-Za-z0-9_-])", "gi"), "[INTERNAL_HOST]");
            });
            o = o.replace(/(?<![A-Za-z0-9_@-])(?:[A-Za-z0-9-]+\.)+(?:local|internal|lan|corp|intranet)(?![A-Za-z0-9_-])/gi, "[INTERNAL_HOST]");
            return o;
        };

        // Line-aware pass for header block so Delivered-To/To/Cc emails are always masked
        let inHeaders = true;
        let hdrName = "";
        return lines.map((ln) => {
            if (inHeaders && ln === "") { inHeaders = false; return ln; }
            if (!inHeaders) return replaceCore(ln);
            if (/^[ \t]/.test(ln)) {
                if (["delivered-to", "to", "cc", "bcc", "x-original-to", "envelope-to"].includes(hdrName)) {
                    return replaceCore(ln.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[REDACTED_RECIPIENT@domain.tld]"));
                }
                return replaceCore(ln);
            }
            const hm = ln.match(/^([A-Za-z0-9-]+):(.*)$/);
            if (hm) {
                hdrName = hm[1].toLowerCase();
                if (["delivered-to", "to", "cc", "bcc", "x-original-to", "envelope-to"].includes(hdrName)) {
                    return hm[1] + ":" + replaceCore(hm[2].replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[REDACTED_RECIPIENT@domain.tld]"));
                }
                return hm[1] + ":" + replaceCore(hm[2]);
            }
            return replaceCore(ln);
        }).join("\n");
    }

    async function fetchRedactedFromBackend(unredacted) {
        const res = await apiFetch("/api/redact", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(unredacted)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
        return data;
    }

    async function syncPiiState() {
        dom.redactPiiToggleBtn.textContent = state.redactPii ? "[ REDACT PII: ON ]" : "[ REDACT PII: OFF ]";
        dom.redactPiiToggleBtn.className = "pii-toggle " + (state.redactPii ? "on" : "off");
        setBusy(false);

        if (state.redactPii) {
            dom.rawHeadersInput.readOnly = true;
            dom.rawHeadersInput.value = redactRawTextClient(state.unredactedRawInput, state.unredactedAnalysis);
        } else {
            dom.rawHeadersInput.readOnly = false;
            dom.rawHeadersInput.value = state.unredactedRawInput;
        }
        updateInputLineCount();

        if (state.unredactedAnalysis) {
            const savedExportIdx = state.activeExportIndex;
            const exportWasOpen = !dom.exportPreviewSection.hidden;
            if (state.redactPii) {
                if (!state.redactedAnalysis || state.redactedAnalysis.sha256 !== state.unredactedAnalysis.sha256) {
                    state.redactedAnalysis = await fetchRedactedFromBackend(state.unredactedAnalysis);
                }
                renderAnalysis(state.redactedAnalysis);
            } else {
                renderAnalysis(state.unredactedAnalysis);
            }
            if (exportWasOpen && savedExportIdx >= 0) {
                const btns = dom.exportCardsGrid.querySelectorAll(".export-card .actions button:first-child");
                if (btns[savedExportIdx]) btns[savedExportIdx].click();
            }
        }

        if (state.selectedCase) {
            renderCaseDetail(state.selectedCase);
        }
        showToast(state.redactPii ? "PII REDACTION: ON" : "PII REDACTION: OFF");
    }

    function updateInputLineCount() {
        const text = dom.rawHeadersInput.value || "";
        const lines = text ? text.split(/\r?\n/).length : 0;
        dom.leftLineCount.textContent = lines + " LINES";
    }

    function setLeftMode(mode) {
        if (mode === "highlight" && state.currentAnalysis) {
            dom.rawHeadersInput.hidden = true;
            dom.rawViewer.hidden = false;
            dom.modeEditorBtn.classList.remove("active");
            dom.modeHighlightBtn.classList.add("active");
        } else {
            dom.rawHeadersInput.hidden = false;
            dom.rawViewer.hidden = true;
            dom.modeEditorBtn.classList.add("active");
            dom.modeHighlightBtn.classList.remove("active");
        }
    }

    function highlightRawLines(lineNums, hlClass) {
        clearRawHighlights();
        if (state.leftPaneCollapsed || !Array.isArray(lineNums) || !lineNums.length) return;
        setLeftMode("highlight");
        let first = null;
        lineNums.forEach((n) => {
            const row = dom.rawViewer.querySelector('[data-line="' + n + '"]');
            if (row) {
                row.classList.add(hlClass || "hl");
                if (!first) first = row;
            }
        });
        if (first) first.scrollIntoView({ block: "nearest" });
    }

    function clearRawHighlights() {
        dom.rawViewer.querySelectorAll(".hl, .hl-crit").forEach((n) => n.classList.remove("hl", "hl-crit"));
    }

    // ---------- Tab switching ----------
    function activateTab(tabName) {
        state.activeTab = tabName;
        document.querySelectorAll(".tab-btn").forEach((btn) => {
            const active = btn.dataset.tab === tabName;
            btn.classList.toggle("active", active);
            btn.setAttribute("aria-selected", active ? "true" : "false");
        });

        const isPersistentTab = tabName === "cases" || tabName === "evidence";
        const hasAnalysis = Boolean(state.currentAnalysis);
        dom.emptyState.hidden = isPersistentTab || hasAnalysis;
        dom.resultsSection.hidden = isPersistentTab || !hasAnalysis;

        document.querySelectorAll(".tab-panel").forEach((panel) => {
            panel.hidden = panel.id !== ("panel-" + tabName);
        });

        if (tabName === "cases") {
            loadCases();
        } else if (tabName === "evidence") {
            loadEvidenceList();
        }
    }

    // ---------- Raw Header Viewer ----------
    function renderRawHeaderViewer(lines) {
        clearNode(dom.rawViewer);
        const list = Array.isArray(lines) ? lines : [];
        list.forEach((line, idx) => {
            const row = el("div", "raw-line");
            row.dataset.line = String(idx + 1);
            row.appendChild(el("span", "ln", String(idx + 1)));
            const code = el("span", "lc");
            appendHighlightedTokens(code, line);
            row.appendChild(code);
            dom.rawViewer.appendChild(row);
        });
        dom.leftLineCount.textContent = list.length + " LINES";
    }

    function appendHighlightedTokens(container, line) {
        const colonIdx = line.indexOf(":");
        let rest = line;
        if (colonIdx > 0 && !/^\s/.test(line)) {
            const name = line.slice(0, colonIdx + 1);
            if (/^[A-Za-z0-9-]+:$/.test(name)) {
                container.appendChild(el("span", "tok-name", name));
                rest = line.slice(colonIdx + 1);
            }
        }
        const tokenRe = /(\[(?:REDACTED_RECIPIENT@domain\.tld|INTERNAL_IP|INTERNAL_HOST)\]|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:spf|dkim|dmarc)=(?:fail|softfail|temperror|permerror|pass)\b|@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/gi;
        let lastIndex = 0;
        let m;
        while ((m = tokenRe.exec(rest)) !== null) {
            if (m.index > lastIndex) {
                container.appendChild(document.createTextNode(rest.slice(lastIndex, m.index)));
            }
            const tok = m[0];
            if (tok.startsWith("[")) {
                container.appendChild(el("span", "tok-dom", tok));
            } else if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(tok)) {
                container.appendChild(el("span", "tok-ip", tok));
            } else if (tok.startsWith("@")) {
                container.appendChild(el("span", "tok-dom", tok));
            } else if (/=pass$/i.test(tok)) {
                container.appendChild(el("span", "tok-pass", tok));
            } else {
                container.appendChild(el("span", "tok-fail", tok));
            }
            lastIndex = tokenRe.lastIndex;
        }
        if (lastIndex < rest.length) {
            container.appendChild(document.createTextNode(rest.slice(lastIndex)));
        }
    }

    // ---------- API Calls ----------
    async function uploadSingleFile(file) {
        hideError();
        setBusy(true, "ANALYZING " + file.name + "...");
        dom.selectedFileLabel.textContent = file.name;
        try {
            const fd = new FormData();
            fd.append("file", file);
            fd.append("airGapped", String(state.airGapped));
            const res = await apiFetch("/api/analyze/file", { method: "POST", body: fd });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            state.batchResult = null;
            state.unredactedAnalysis = data;
            state.redactedAnalysis = null;
            dom.tabBtnCampaign.hidden = true;
            if (state.redactPii) {
                state.redactedAnalysis = await fetchRedactedFromBackend(data);
                dom.rawHeadersInput.value = redactRawTextClient(state.unredactedRawInput, data);
                renderAnalysis(state.redactedAnalysis);
            } else {
                renderAnalysis(data);
            }
            await loadCases(data.caseId);
            await loadEvidenceList(data.evidenceId);
        } catch (err) {
            showError(err.message);
        } finally {
            setBusy(false);
        }
    }

    async function uploadBatchFiles(fileList) {
        hideError();
        setBusy(true, "CORRELATING " + fileList.length + " ARTIFACTS...");
        dom.selectedFileLabel.textContent = fileList.length + " files selected";
        try {
            const fd = new FormData();
            for (const f of fileList) fd.append("files", f);
            fd.append("airGapped", String(state.airGapped));
            fd.append("redactPii", String(state.redactPii));
            const res = await apiFetch("/api/analyze/batch", { method: "POST", body: fd });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            state.batchResult = data;
            dom.tabBtnCampaign.hidden = false;
            dom.tabCountCampaign.textContent = String(data.totalFiles);
            renderCampaignTab(data);
            if (data.results && data.results.length) {
                state.unredactedAnalysis = state.redactPii ? null : data.results[0];
                state.redactedAnalysis = state.redactPii ? data.results[0] : null;
                renderAnalysis(data.results[0]);
                await loadCases(data.results[0].caseId);
                await loadEvidenceList(data.results[0].evidenceId);
            }
            activateTab("campaign");
        } catch (err) {
            showError(err.message);
        } finally {
            setBusy(false);
        }
    }

    async function analyzeRawHeaders(rawHeaders, sourceName) {
        hideError();
        const effectiveRaw = state.redactPii ? state.unredactedRawInput : rawHeaders;
        if (!effectiveRaw || !effectiveRaw.trim()) {
            showError("Paste raw email headers or .eml content first.");
            return;
        }
        state.unredactedRawInput = effectiveRaw;
        setBusy(true, "ANALYZING RAW INPUT...");
        try {
            const res = await apiFetch("/api/analyze/raw", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    rawHeaders: effectiveRaw,
                    sourceName: sourceName || "raw-headers.eml",
                    airGapped: state.airGapped
                })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            state.batchResult = null;
            state.unredactedAnalysis = data;
            state.redactedAnalysis = null;
            dom.tabBtnCampaign.hidden = true;
            if (state.redactPii) {
                state.redactedAnalysis = await fetchRedactedFromBackend(data);
                dom.rawHeadersInput.value = redactRawTextClient(state.unredactedRawInput, data);
                renderAnalysis(state.redactedAnalysis);
            } else {
                renderAnalysis(data);
            }
            await loadCases(data.caseId);
            await loadEvidenceList(data.evidenceId);
        } catch (err) {
            showError(err.message);
        } finally {
            setBusy(false);
        }
    }

    function updateTopIntegrityBadges(evSummaryOrRecord) {
        const evStatus = evSummaryOrRecord?.evidenceIntegrityStatus
            || evSummaryOrRecord?.lastIntegrityStatus
            || "NOT_VERIFIED";
        const auditStatus = evSummaryOrRecord?.auditChainStatus
            || evSummaryOrRecord?.lastAuditChainStatus
            || "NOT_VERIFIED";

        dom.topEvidenceIntegrityBadge.textContent = evStatus;
        dom.topEvidenceIntegrityBadge.className = "badge " + statusClass(evStatus);

        dom.topAuditChainBadge.textContent = auditStatus;
        dom.topAuditChainBadge.className = "badge " + statusClass(auditStatus);
    }

    // ---------- Render Master Analysis ----------
    function renderAnalysis(r) {
        state.currentAnalysis = r;
        const ra = r.riskAssessment || {};

        dom.topArtifactName.textContent = r.sourceName || "artifact.eml";
        if (r.evidenceId) {
            dom.topEvidenceId.textContent = "EVID:" + r.evidenceId.slice(0, 8) + "...";
            dom.topEvidenceId.dataset.copy = r.evidenceId;
            dom.topEvidenceId.hidden = false;
        } else {
            dom.topEvidenceId.textContent = "";
            dom.topEvidenceId.dataset.copy = "";
            dom.topEvidenceId.hidden = true;
        }

        dom.topCaseId.textContent = r.caseId || "";
        dom.topCaseId.dataset.copy = r.caseId || "";
        dom.topCaseId.hidden = !r.caseId;

        const shortSha = r.sha256 ? r.sha256.slice(0, 12) + "..." : "";
        dom.topSha256.textContent = "SHA256:" + shortSha;
        dom.topSha256.dataset.copy = r.sha256 || "";
        dom.topSha256.hidden = !r.sha256;

        updateTopIntegrityBadges(r.evidenceIntegrity);

        dom.topRiskBadge.textContent = r.riskScore + "/100 " + (r.riskLevel || "");
        dom.topRiskBadge.className = "badge " + sevClass(r.riskLevel);
        const covPct = ra.coverageScore !== undefined && ra.coverageScore !== null ? (" · COV " + ra.coverageScore + "%") : "";
        dom.topConfBadge.textContent = (ra.confidence || "--") + " " + (ra.confidenceScore ?? "") + "%" + covPct;
        dom.topConfBadge.className = "badge sev-INFO";
        dom.topHopCount.textContent = String((r.receivedHops || []).length);
        dom.topProcTime.textContent = (r.processingTimeMs || 0) + " ms";

        dom.jumpExportBtn.disabled = false;
        dom.resetViewBtn.disabled = false;
        dom.modeHighlightBtn.disabled = false;

        renderRawHeaderViewer(r.rawHeaderLines || []);
        setLeftMode("highlight");

        const findingsCount = (r.findings || []).length;
        dom.tabCountOverview.textContent = String(findingsCount);
        dom.tabCountOverview.classList.toggle("alert", r.riskScore >= 50);
        dom.tabCountRouting.textContent = String((r.receivedHops || []).length);
        dom.tabCountDns.textContent = r.airGapped ? "AIR" : (r.authenticationResults?.dmarc?.status || "--").toUpperCase();
        dom.tabCountMime.textContent = String((r.htmlFindings || []).length + (r.trackingPixels || []).length);
        dom.tabCountLinks.textContent = String((r.extractedLinks || []).length + (r.attachments || []).length + (r.qrCodeFindings || []).length);
        dom.tabCountTimeline.textContent = String((r.timeline || []).length);
        dom.tabCountGraph.textContent = String((r.iocGraph?.nodes || []).length);

        renderOverviewTab(r);
        renderRoutingTab(r);
        renderDnsAuthTab(r);
        renderMimeHtmlTab(r);
        renderLinksAttachmentsTab(r);
        renderTimelineTab(r);
        renderIocGraph(r);
        renderExportTab(r);

        if (state.activeTab === "cases" || state.activeTab === "evidence") {
            dom.emptyState.hidden = true;
            dom.resultsSection.hidden = true;
        } else {
            dom.emptyState.hidden = true;
            dom.resultsSection.hidden = false;
            activateTab(state.activeTab);
        }
    }

    // ---------- TAB 1: OVERVIEW ----------
    function renderOverviewTab(r) {
        const ra = r.riskAssessment || {};
        dom.intelStatusMeta.textContent = (r.airGapped ? "AIR-GAPPED" : "ONLINE")
            + " · VT:" + (r.vtEnabled ? "ON" : "OFF")
            + " · ABUSEIPDB:" + (r.abuseIpDbEnabled ? "ON" : "OFF");

        const riskVal = Math.min(100, Math.max(0, Number(r.riskScore ?? 0)));
        const confVal = Math.min(100, Math.max(0, Number(ra.confidenceScore ?? 0)));
        const covVal = Math.min(100, Math.max(0, Number(ra.coverageScore ?? 0)));
        const defs = ra.metricDefinitions || {};

        dom.riskBigNum.textContent = String(riskVal);
        dom.riskBigNum.style.color = riskColor(riskVal);
        dom.riskScaleText.textContent = riskVal + " / 100 · " + (r.riskLevel || "LOW");
        dom.riskBarFill.style.width = riskVal + "%";
        dom.riskBarFill.style.background = riskColor(riskVal);
        if (dom.riskMetricDef) dom.riskMetricDef.textContent = defs.RISK || "Severity & combination of observed suspicious indicators (0-100).";

        if (dom.confBigNum) {
            dom.confBigNum.textContent = confVal + "%";
            dom.confBigNum.style.color = confidenceColor(confVal);
            dom.confScaleText.textContent = (ra.confidence || "LOW") + " · " + confVal + "%";
            dom.confBarFill.style.width = confVal + "%";
            dom.confBarFill.style.background = confidenceColor(confVal);
            dom.confMetricDef.textContent = defs.CONFIDENCE || "Strength, specificity & independent verification of evidence.";
        }
        if (dom.covBigNum) {
            dom.covBigNum.textContent = covVal + "%";
            dom.covBigNum.style.color = coverageColor(covVal);
            dom.covScaleText.textContent = (ra.coverage || "PARTIAL") + " · " + (ra.completedChecks ?? 0) + "/" + (ra.totalIntendedChecks ?? 0) + " AREAS";
            dom.covBarFill.style.width = covVal + "%";
            dom.covBarFill.style.background = coverageColor(covVal);
            dom.covMetricDef.textContent = defs.COVERAGE || "Applicable forensic checks completed (non-applicable excluded).";
        }
        dom.confidenceLine.textContent = "VERDICT THRESHOLDS: LOW 0-24 · MEDIUM 25-49 · HIGH 50-74 · CRITICAL 75-100";

        clearNode(dom.verdictBadgesRow);
        dom.verdictBadgesRow.appendChild(el("span", "badge " + sevClass(ra.automatedVerdict), "FINAL VERDICT: " + (ra.automatedVerdict || "N/A")));
        const auth = r.authenticationResults || {};
        const indAuth = auth.layerSummary?.independentVerification || null;
        if (indAuth) {
            ["spf", "dkim", "dmarc"].forEach((k) => {
                const st = indAuth[k] || "NOT_EVALUATED";
                dom.verdictBadgesRow.appendChild(el("span", "badge " + statusClass(st), "VERIFIED-" + k.toUpperCase() + ":" + st));
            });
        } else {
            ["spf", "dkim", "dmarc"].forEach((k) => {
                const p = auth[k];
                const st = p?.standardizedState || p?.status || "NOT_EVALUATED";
                if (p) dom.verdictBadgesRow.appendChild(el("span", "badge " + statusClass(st), "MTA-" + k.toUpperCase() + ":" + String(st).toUpperCase()));
            });
        }
        if (r.hasDomainMismatch) dom.verdictBadgesRow.appendChild(el("span", "badge sev-HIGH", "DOMAIN MISMATCH"));
        if (r.fakeReplyThread) dom.verdictBadgesRow.appendChild(el("span", "badge sev-HIGH", "FAKE REPLY THREAD"));
        if (r.multipartMismatch) dom.verdictBadgesRow.appendChild(el("span", "badge sev-HIGH", "MULTIPART MISMATCH"));
        if ((r.intelDisagreements || []).length) {
            dom.verdictBadgesRow.appendChild(el("span", "badge st-warn", r.intelDisagreements.length + " TI PROVIDER CONFLICT(S)"));
        }
        if (r.piiRedacted) dom.verdictBadgesRow.appendChild(el("span", "badge st-ok", "PII REDACTED"));

        dom.socVerdictText.textContent = ra.executiveSummary || r.socVerdict || "";
        const confNote = ra.confidenceRationale ? ("Confidence basis: " + ra.confidenceRationale) : "";
        const covNote = ra.coverageRationale ? (" | Coverage: " + ra.coverageRationale) : "";
        dom.confidenceRationaleText.textContent = confNote + covNote;

        if (dom.primaryDriversList) {
            clearNode(dom.primaryDriversList);
            const drivers = Array.isArray(ra.primaryScoreDrivers) && ra.primaryScoreDrivers.length
                ? ra.primaryScoreDrivers
                : ["No suspicious or malicious threat indicators observed (0 risk points)."];
            drivers.forEach((d) => dom.primaryDriversList.appendChild(el("li", "", d)));
        }
        if (dom.improvementHintsList) {
            clearNode(dom.improvementHintsList);
            const hints = Array.isArray(ra.assessmentImprovementHints) && ra.assessmentImprovementHints.length
                ? ra.assessmentImprovementHints
                : ["All applicable static, protocol, and threat-intelligence checks completed."];
            hints.forEach((h) => dom.improvementHintsList.appendChild(el("li", "", h)));
        }

        clearNode(dom.mitreContainer);
        (r.mitreTechniques || []).forEach((mt) => {
            const chip = safeHttpsLink(mt.url, "mitre-chip", "");
            chip.title = mt.tactic + " — " + mt.description;
            chip.appendChild(el("span", "mono", "[" + mt.id + "]"));
            chip.appendChild(el("span", "", mt.name));
            dom.mitreContainer.appendChild(chip);
        });

        // 6-Category bars (Final Applied vs Initial Raw)
        clearNode(dom.categoryBarsContainer);
        const catScores = ra.categoryScores || r.categoryScores || {};
        const initCatScores = ra.initialCategoryScores || catScores;
        const corrBonus = Number(ra.correlationBonus || 0);
        const supCount = Number(ra.suppressedDuplicateCount || 0);
        if (dom.categoryTotalMeta) {
            dom.categoryTotalMeta.textContent = "6 CATEGORIES"
                + (corrBonus > 0 ? (" · CORR +" + corrBonus) : "")
                + (supCount > 0 ? (" · DEDUP " + supCount) : "");
        }
        Object.entries(catScores).forEach(([cat, val]) => {
            const row = el("div", "cat-row");
            row.appendChild(el("div", "cat-name", cat.toUpperCase()));
            const track = el("div", "cat-track");
            const fill = el("div", "cat-fill");
            const num = Math.min(100, Math.max(0, Number(val) || 0));
            const rawNum = Math.min(100, Math.max(0, Number(initCatScores[cat] ?? num) || 0));
            fill.style.width = num + "%";
            fill.style.background = riskColor(num);
            track.appendChild(fill);
            row.appendChild(track);
            const label = rawNum !== num ? (num + " (raw " + rawNum + ")") : String(num);
            row.appendChild(el("div", "cat-val", label));
            dom.categoryBarsContainer.appendChild(row);
        });

        // Correlations
        const corrs = r.correlations || [];
        dom.correlationCountMeta.textContent = corrs.length + " CLUSTERS";
        clearNode(dom.correlationsContainer);
        if (!corrs.length) {
            dom.correlationsContainer.appendChild(el("div", "empty", "No multi-category correlation clusters triggered."));
        } else {
            corrs.forEach((c) => {
                const box = el("div", "corr");
                const head = el("div", "corr-title");
                head.appendChild(el("span", "badge " + sevClass(c.severity), c.severity));
                head.appendChild(el("span", "mono", c.correlationId));
                if (c.correlationGroup) {
                    head.appendChild(el("span", "badge sev-INFO", c.correlationGroup));
                }
                head.appendChild(el("span", "", c.patternName));
                box.appendChild(head);
                box.appendChild(el("div", "muted", c.analystExplanation));
                box.appendChild(el("div", "note-line mono", "Related Findings: " + (c.findingIds || []).join(", ")));
                if (Array.isArray(c.sharedIocs) && c.sharedIocs.length) {
                    const iocRow = el("div", "note-line mono");
                    iocRow.appendChild(el("span", "dim", "Shared/Correlated IOCs: "));
                    c.sharedIocs.forEach((ioc, idx) => {
                        if (idx > 0) iocRow.appendChild(el("span", "dim", ", "));
                        iocRow.appendChild(copyableSpan(ioc));
                    });
                    box.appendChild(iocRow);
                }
                if (c.confidenceNote) {
                    box.appendChild(el("div", "note-line mono dim", c.confidenceNote));
                }
                dom.correlationsContainer.appendChild(box);
            });
        }

        const bd = ra.scoreBreakdown || [];
        const contribById = new Map();
        bd.forEach((b) => contribById.set(b.findingId, b));

        // Standardized Findings
        const findings = r.findings || [];
        dom.findingsCountMeta.textContent = findings.length + " FINDINGS"
            + (supCount > 0 ? (" · " + supCount + " SUPPRESSED DUP") : "");
        clearNode(dom.findingsContainer);
        if (!findings.length) {
            dom.findingsContainer.appendChild(el("div", "empty", "No forensic anomalies detected."));
        } else {
            findings.forEach((f, idx) => {
                const sc = contribById.get(f.id);
                const applied = sc ? sc.appliedWeight : f.baseWeight;
                const factorPct = sc && sc.diminishingFactor ? Math.round(sc.diminishingFactor * 100) : 100;
                const wrap = el("div", "finding" + (f.duplicateSuppressed ? " suppressed" : "") + (idx < 3 ? " open" : ""));
                const head = el("div", "finding-head");
                head.appendChild(el("span", "badge " + sevClass(f.severity), f.severity));
                head.appendChild(el("span", "finding-id", f.id));
                head.appendChild(el("span", "finding-title", f.title));

                const rightMeta = el("span", "mono dim");
                if (f.duplicateSuppressed) {
                    rightMeta.appendChild(el("span", "badge st-na", "DUP SUPPRESSED · 0 PTS"));
                } else if (f.baseWeight <= 0) {
                    rightMeta.textContent = f.category + " · 0 PTS (INFO)";
                } else if (applied < f.baseWeight) {
                    rightMeta.textContent = f.category + " · +" + applied + " pts (" + factorPct + "% of " + f.baseWeight + ")";
                } else {
                    rightMeta.textContent = f.category + " · +" + applied + " pts";
                }
                head.appendChild(rightMeta);

                head.addEventListener("click", () => wrap.classList.toggle("open"));
                if (Array.isArray(f.matchedLines) && f.matchedLines.length) {
                    const hlCls = f.severity === "CRITICAL" ? "hl-crit" : "hl";
                    head.addEventListener("mouseenter", () => highlightRawLines(f.matchedLines, hlCls));
                    head.addEventListener("mouseleave", clearRawHighlights);
                }
                wrap.appendChild(head);

                const body = el("div", "finding-body");
                body.appendChild(el("div", "", f.description));
                if (f.duplicateSuppressed) {
                    body.appendChild(el("div", "reco", "DEDUPLICATION: Suppressed duplicate of "
                        + (f.duplicateOfFindingId || "primary finding") + " — "
                        + (f.deduplicationReason || "Identical underlying indicator preserved without duplicate scoring.")));
                }
                if (f.evidence && Object.keys(f.evidence).length) {
                    const dl = el("dl");
                    Object.entries(f.evidence).forEach(([k, v]) => {
                        dl.appendChild(el("dt", "", k));
                        const dd = el("dd");
                        dd.appendChild(copyableSpan(String(v)));
                        dl.appendChild(dd);
                    });
                    body.appendChild(dl);
                }
                if (Array.isArray(f.relatedFindingIds) && f.relatedFindingIds.length) {
                    body.appendChild(el("div", "note-line mono", "Related Findings: " + f.relatedFindingIds.join(", ")
                        + (Array.isArray(f.correlationIds) && f.correlationIds.length ? (" · Correlations: " + f.correlationIds.join(", ")) : "")));
                }
                if (f.recommendation) {
                    body.appendChild(el("div", "reco", "ACTION: " + f.recommendation));
                }
                body.appendChild(el("div", "note-line mono", "Source: " + (f.source || "Engine") + " · Finding Confidence: " + (f.confidence || "MEDIUM")));
                wrap.appendChild(body);
                dom.findingsContainer.appendChild(wrap);
            });
        }

        // Score breakdown table
        dom.breakdownCountMeta.textContent = bd.length + " ENTRIES";
        clearNode(dom.scoreBreakdownBody);
        if (!bd.length) {
            const tr = el("tr");
            const td = el("td", "empty", "No positive risk contributions.");
            td.colSpan = 6;
            tr.appendChild(td);
            dom.scoreBreakdownBody.appendChild(tr);
        } else {
            bd.forEach((b) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", b.findingId));
                tr.appendChild(el("td", "mono", b.category));
                const sigTd = el("td");
                sigTd.textContent = b.title + " ";
                if (b.duplicateSuppressed) {
                    sigTd.appendChild(el("span", "badge st-na", "DUP OF " + (b.duplicateOfFindingId || "?")));
                }
                tr.appendChild(sigTd);
                tr.appendChild(el("td", "mono", String(b.rawWeight)));
                tr.appendChild(el("td", "mono", b.appliedWeight > 0 ? ("+" + b.appliedWeight) : "0"));
                tr.appendChild(el("td", "dim", b.adjustmentNote));
                dom.scoreBreakdownBody.appendChild(tr);
            });
        }

        // Message envelope
        dom.envelopeTimestamp.textContent = r.analyzedAt || "";
        clearNode(dom.envelopeTableBody);
        const rows = [
            ["EVIDENCE ID", r.evidenceId || "—", true],
            ["CASE ID", r.caseId, true],
            ["SUBJECT", r.subject || "—", false],
            ["FROM", formatAddress(r.from), true],
            ["RETURN-PATH", formatAddress(r.returnPath), true],
            ["REPLY-TO", formatAddress(r.replyTo), true],
            ["TO", r.to || "—", false],
            ["DATE", r.date || "—", false],
            ["MESSAGE-ID", r.messageId || "—", true],
            ["X-MAILER", r.xMailer || "—", false],
            ["SHA-256", r.sha256 || "—", true]
        ];
        rows.forEach(([k, v, mono]) => {
            const tr = el("tr");
            tr.appendChild(el("th", "", k));
            const td = el("td", mono ? "mono" : "");
            if (mono && v && v !== "—") td.appendChild(copyableSpan(v));
            else td.textContent = v;
            tr.appendChild(td);
            dom.envelopeTableBody.appendChild(tr);
        });
        if (r.domainWarnings && r.domainWarnings.length) {
            const tr = el("tr");
            tr.appendChild(el("th", "", "MISMATCHES"));
            const td = el("td");
            r.domainWarnings.forEach((w) => {
                const line = el("div", "verdict-row");
                line.style.marginBottom = "4px";
                line.appendChild(el("span", "badge " + sevClass(w.severity), w.severity));
                line.appendChild(el("span", "mono", w.comparedFields + ": " + w.message));
                td.appendChild(line);
            });
            tr.appendChild(td);
            dom.envelopeTableBody.appendChild(tr);
        }

        // Analysis Coverage Matrix
        if (dom.coverageMatrixBody) {
            const covChecks = Array.isArray(ra.coverageChecks) ? ra.coverageChecks : [];
            if (dom.coverageMatrixMeta) {
                dom.coverageMatrixMeta.textContent = (ra.completedChecks ?? 0) + " / " + (ra.totalIntendedChecks ?? 0)
                    + " APPLICABLE (" + covVal + "%)";
            }
            clearNode(dom.coverageMatrixBody);
            if (!covChecks.length) {
                const tr = el("tr");
                const td = el("td", "empty", "No coverage telemetry available.");
                td.colSpan = 4;
                tr.appendChild(td);
                dom.coverageMatrixBody.appendChild(tr);
            } else {
                covChecks.forEach((ci) => {
                    const tr = el("tr");
                    const areaTd = el("td");
                    areaTd.appendChild(el("div", "mono", ci.areaName || ci.areaId));
                    areaTd.appendChild(el("div", "mono dim", ci.areaId || ""));
                    tr.appendChild(areaTd);
                    tr.appendChild(el("td")).appendChild(el("span", "badge " + statusClass(ci.state), ci.state));
                    tr.appendChild(el("td", "mono", ci.state === "NOT_APPLICABLE" ? "—" : String(ci.weight)));
                    tr.appendChild(el("td", "dim", ci.detail || ""));
                    dom.coverageMatrixBody.appendChild(tr);
                });
            }
        }

        // Threat Intelligence Provenance & Disagreements
        if (dom.tiProvenanceBody) {
            const lookups = Array.isArray(r.externalLookups) ? r.externalLookups : [];
            const conflicts = Array.isArray(r.intelDisagreements) ? r.intelDisagreements : [];
            if (dom.tiProvenanceMeta) {
                dom.tiProvenanceMeta.textContent = lookups.length + " LOOKUPS"
                    + (conflicts.length ? (" · " + conflicts.length + " CONFLICT(S)") : "");
            }
            if (dom.intelDisagreementsContainer) {
                clearNode(dom.intelDisagreementsContainer);
                dom.intelDisagreementsContainer.hidden = !conflicts.length;
                conflicts.forEach((pd) => {
                    const box = el("div", "conflict-box");
                    const head = el("div", "verdict-row");
                    head.appendChild(el("span", "badge " + statusClass(pd.conflictType), pd.conflictType));
                    head.appendChild(el("span", "mono", pd.iocType + ": "));
                    head.appendChild(copyableSpan(pd.iocValue));
                    box.appendChild(head);
                    box.appendChild(el("div", "mono", "Adverse: " + (pd.adverseProviderSummaries || []).join(" ; ")));
                    box.appendChild(el("div", "mono", "Clean: " + (pd.cleanProviderSummaries || []).join(" ; ")));
                    if (pd.analyticalGuidance) {
                        box.appendChild(el("div", "dim", pd.analyticalGuidance));
                    }
                    dom.intelDisagreementsContainer.appendChild(box);
                });
            }
            clearNode(dom.tiProvenanceBody);
            if (!lookups.length) {
                const tr = el("tr");
                const td = el("td", "empty", "No external DNS or Threat-Intelligence queries recorded.");
                td.colSpan = 5;
                tr.appendChild(td);
                dom.tiProvenanceBody.appendChild(tr);
            } else {
                lookups.forEach((lp) => {
                    const tr = el("tr");
                    const iocTd = el("td", "mono wrap");
                    iocTd.appendChild(copyableSpan(lp.queriedValue || "—"));
                    iocTd.appendChild(el("div", "dim", lp.iocType || lp.lookupType || ""));
                    tr.appendChild(iocTd);

                    tr.appendChild(el("td", "", lp.dataSource || "—"));

                    const vTd = el("td");
                    const verdict = lp.standardizedVerdict || lp.resultState || "UNKNOWN";
                    vTd.appendChild(el("span", "badge " + statusClass(verdict), verdict));
                    if (lp.providerScore !== null && lp.providerScore !== undefined) {
                        vTd.appendChild(el("div", "mono dim", "score=" + lp.providerScore));
                    }
                    tr.appendChild(vTd);

                    let freshLabel = "LIVE";
                    if (lp.stale) {
                        freshLabel = "STALE" + (lp.freshnessSeconds != null ? (" (" + lp.freshnessSeconds + "s)") : "");
                    } else if (lp.cached) {
                        freshLabel = "CACHED" + (lp.ttlSeconds != null ? (" (TTL " + lp.ttlSeconds + "s)") : "");
                    } else if (lp.ttlSeconds != null) {
                        freshLabel = "FRESH (TTL " + lp.ttlSeconds + "s)";
                    } else {
                        freshLabel = lp.resultState || "—";
                    }
                    tr.appendChild(el("td", "mono", freshLabel));

                    const detTd = el("td");
                    detTd.appendChild(el("div", "mono dim", lp.lookupTimestamp || "—"));
                    const msg = lp.failureDetail
                        ? ((lp.returnedResult ? lp.returnedResult + " — " : "") + lp.failureDetail)
                        : (lp.returnedResult || "—");
                    detTd.appendChild(el("div", "wrap", msg));
                    tr.appendChild(detTd);

                    dom.tiProvenanceBody.appendChild(tr);
                });
            }
        }
    }

    function formatAddress(addr) {
        if (!addr || !addr.present) return "—";
        const dn = addr.displayName ? '"' + addr.displayName + '" ' : "";
        return dn + "<" + (addr.email || "unknown") + "> [" + (addr.domain || "?") + "]";
    }

    // ---------- TAB 2: ROUTING & IP GEO ----------
    function renderRoutingTab(r) {
        const hops = r.receivedHops || [];
        dom.routingChainMeta.textContent = hops.length + " HOPS";
        dom.routingHopCount.textContent = hops.length + " HOPS";

        clearNode(dom.hopChainContainer);
        if (!hops.length) {
            dom.hopChainContainer.appendChild(el("div", "empty", "No Received headers extracted."));
        } else {
            hops.forEach((hop, idx) => {
                const ips = hop.enrichedIps || [];
                const bad = hop.clockSkewDetected || ips.some((ip) =>
                    ip.spamhaus?.listed || (ip.virusTotal?.malicious > 0) || (ip.abuseIpDb?.abuseConfidenceScore >= 50)
                );
                const internalOnly = ips.length > 0 && ips.every((ip) => ip.internal);
                const node = el("div", "hop-node" + (bad ? " bad" : (internalOnly ? " internal" : "")));
                node.appendChild(el("div", "hn-idx", "HOP #" + hop.hopNumber + (internalOnly ? " · INTERNAL" : "")));
                node.appendChild(el("div", "hn-host", hop.byHost || hop.fromHost || "unknown relay"));
                if (ips.length) {
                    const ipRow = el("div", "hn-ip");
                    ipRow.appendChild(copyableSpan(ips[0].ip));
                    node.appendChild(ipRow);
                    if (ips[0].country && ips[0].country !== "N/A") {
                        node.appendChild(el("div", "mono dim", ips[0].countryCode + " · " + (ips[0].asn || "")));
                    }
                } else {
                    node.appendChild(el("div", "mono dim", "NO IP"));
                }
                dom.hopChainContainer.appendChild(node);

                if (idx < hops.length - 1) {
                    const nextHop = hops[idx + 1];
                    const arrow = el("div", "hop-arrow" + (nextHop.clockSkewDetected ? " skew" : ""));
                    const d = nextHop.delaySeconds;
                    arrow.appendChild(el("span", "", d !== null && d !== undefined ? ((d >= 0 ? "+" : "") + d + "s") : "→"));
                    arrow.appendChild(el("div", "line"));
                    if (nextHop.clockSkewDetected) arrow.appendChild(el("span", "", "SKEW"));
                    dom.hopChainContainer.appendChild(arrow);
                }
            });
        }

        // Ordered IPs
        const orderedIps = r.orderedIpAddresses || [];
        dom.routingIpCount.textContent = orderedIps.length + " IPS";
        clearNode(dom.ipChainStrip);
        if (!orderedIps.length) {
            dom.ipChainStrip.textContent = "No IP addresses extracted from Received headers.";
        } else {
            orderedIps.forEach((ip, idx) => {
                if (idx > 0) dom.ipChainStrip.appendChild(el("span", "dim", "  →  "));
                const badge = el("span", "badge " + (ip.internal ? "st-na" : "sev-INFO"));
                badge.appendChild(copyableSpan(ip.ip));
                badge.appendChild(el("span", "dim", ip.internal ? " INT" : " EXT"));
                dom.ipChainStrip.appendChild(badge);
            });
        }

        // Received Hops table
        clearNode(dom.receivedTableBody);
        if (!hops.length) {
            const tr = el("tr");
            const td = el("td", "empty", "No Received routing hops found.");
            td.colSpan = 8;
            tr.appendChild(td);
            dom.receivedTableBody.appendChild(tr);
            return;
        }
        hops.forEach((hop) => {
            const tr = el("tr");
            if (hop.startLine > 0) {
                tr.addEventListener("mouseenter", () => {
                    const lines = [];
                    for (let l = hop.startLine; l <= hop.endLine; l++) lines.push(l);
                    highlightRawLines(lines, hop.clockSkewDetected ? "hl-crit" : "hl");
                });
                tr.addEventListener("mouseleave", clearRawHighlights);
            }

            tr.appendChild(el("td", "mono", "#" + hop.hopNumber));

            const ips = hop.enrichedIps || [];
            const primary = ips[0];

            const ipTd = el("td", "mono");
            if (!ips.length) ipTd.textContent = "—";
            else ips.forEach((ip) => {
                const div = el("div");
                div.appendChild(copyableSpan(ip.ip));
                if (ip.internal) div.appendChild(el("span", "dim", " (INT)"));
                ipTd.appendChild(div);
            });
            tr.appendChild(ipTd);

            const intelTd = el("td");
            if (!primary) {
                intelTd.textContent = "—";
            } else {
                appendIntelBadges(intelTd, primary);
            }
            tr.appendChild(intelTd);

            tr.appendChild(el("td", "mono wrap", primary ? (primary.ptrRecord || "—") : "—"));
            tr.appendChild(el("td", "mono", primary ? [primary.countryCode, primary.country, primary.city].filter((x) => x && x !== "N/A" && x !== "--").join(" · ") || primary.country : "—"));
            tr.appendChild(el("td", "mono wrap", primary ? [primary.asn, primary.isp].filter((x) => x && x !== "N/A").join(" ") || "N/A" : "—"));

            const srvTd = el("td");
            srvTd.appendChild(el("div", "mono", (hop.fromHost || "—") + " → " + (hop.byHost || "—")));
            srvTd.appendChild(el("div", "raw-snippet", hop.rawHeader));
            tr.appendChild(srvTd);

            const tsTd = el("td", "mono");
            tsTd.appendChild(el("div", "", hop.timestamp || "—"));
            if (hop.delaySeconds !== null && hop.delaySeconds !== undefined) {
                const cls = hop.clockSkewDetected ? "badge sev-CRITICAL" : "badge st-na";
                const lbl = (hop.delaySeconds >= 0 ? "+" : "") + hop.delaySeconds + "s" + (hop.clockSkewDetected ? " SKEW" : "");
                tsTd.appendChild(el("span", cls, lbl));
            }
            tr.appendChild(tsTd);

            dom.receivedTableBody.appendChild(tr);
        });
    }

    function appendIntelBadges(td, ip) {
        if (ip.internal) {
            td.appendChild(el("span", "badge st-na", "PRIVATE / INTERNAL"));
            return;
        }
        const sh = ip.spamhaus;
        if (sh) {
            const st = sh.lookupStatus || (sh.listed ? "MALICIOUS" : "NOT_APPLICABLE");
            const b = el("span", "badge " + statusClass(st), "ZEN:" + st);
            b.title = sh.description || "";
            td.appendChild(b);
            td.appendChild(document.createTextNode(" "));
        }
        const vt = ip.virusTotal;
        if (vt) {
            const st = vt.lookupStatus || "DISABLED";
            const txt = vt.queried && vt.found ? ("VT:" + vt.malicious + "/" + vt.totalEngines) : ("VT:" + st);
            const b = vt.reportUrl ? safeHttpsLink(vt.reportUrl, "badge " + statusClass(st), txt) : el("span", "badge " + statusClass(st), txt);
            b.title = vt.error || "";
            td.appendChild(b);
            td.appendChild(document.createTextNode(" "));
        }
        const ab = ip.abuseIpDb;
        if (ab) {
            const st = ab.lookupStatus || "DISABLED";
            const txt = ab.queried ? ("ABUSE:" + ab.abuseConfidenceScore + "%" + (ab.isTor ? " TOR" : "")) : ("ABUSE:" + st);
            const b = ab.reportUrl ? safeHttpsLink(ab.reportUrl, "badge " + statusClass(st), txt) : el("span", "badge " + statusClass(st), txt);
            b.title = ab.error || "";
            td.appendChild(b);
        }
    }

    // ---------- TAB 3: DNS & AUTH ----------
    function renderDnsAuthTab(r) {
        const auth = r.authenticationResults || {};
        clearNode(dom.authHeaderGrid);
        ["spf", "dkim", "dmarc"].forEach((k) => {
            const p = auth[k] || { protocol: k.toUpperCase(), status: "NOT_EVALUATED", details: "Not reported in message headers" };
            const dispState = (p.standardizedState || p.status || "NOT_EVALUATED").toUpperCase();
            const card = el("div", "auth-card");
            const head = el("div", "auth-card-head");
            head.appendChild(el("span", "auth-proto", "MTA " + (p.protocol || k.toUpperCase())));
            head.appendChild(el("span", "badge " + statusClass(dispState), dispState));
            card.appendChild(head);
            card.appendChild(el("div", "muted", p.details || "No detail"));
            card.appendChild(el("div", "record", (p.sourceHeader ? ("Historical header: " + p.sourceHeader) : "Not reported in message headers (never treated as independent proof)")));
            dom.authHeaderGrid.appendChild(card);
        });

        // Cryptographic DKIM
        const dkimList = r.dkimVerifications || [];
        dom.dkimCryptoMeta.textContent = dkimList.length + " SIGNATURES";
        clearNode(dom.dkimCryptoContainer);
        if (!dkimList.length) {
            dom.dkimCryptoContainer.appendChild(el("div", "empty", "No DKIM-Signature header present."));
        } else {
            const tbl = el("table", "soc");
            tbl.innerHTML = "<thead><tr><th>DOMAIN / SELECTOR</th><th>STATUS</th><th>BODY HASH</th><th>CRYPTO SIG</th><th>DETAIL</th></tr></thead>";
            const tb = el("tbody");
            dkimList.forEach((d) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", (d.domain || "?") + " / " + (d.selector || "?") + (d.algorithm ? " (" + d.algorithm + ")" : "")));
                tr.appendChild(el("td", "", "")).appendChild(el("span", "badge " + statusClass(d.status), d.status || "UNKNOWN"));
                tr.appendChild(el("td", "mono", d.bodyHashVerified ? "VERIFIED" : "FAIL"));
                const sigLabel = d.signatureVerified
                    ? "VERIFIED"
                    : (d.status === "KEY_REVOKED" ? "KEY REVOKED"
                        : (d.status === "KEY_NOT_FOUND" ? "KEY MISSING"
                            : (d.status === "INVALID_PUBLIC_KEY" ? "INVALID KEY"
                                : (d.status === "VERIFICATION_INCOMPLETE" ? "INCOMPLETE"
                                    : (d.dnsKeyFound ? "SIG FAILED" : "UNVERIFIED")))));
                tr.appendChild(el("td", "mono", sigLabel));
                const det = el("td");
                det.appendChild(el("div", "", d.detail || ""));
                if (d.limitationNote) det.appendChild(el("div", "dim", d.limitationNote));
                tr.appendChild(det);
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            dom.dkimCryptoContainer.appendChild(tbl);
        }

        // ARC
        const arc = r.arcValidation || {};
        dom.arcStatusMeta.textContent = arc.present ? (arc.chainValidationStatus || "PRESENT") : "NOT PRESENT";
        clearNode(dom.arcContainer);
        const arcRow = el("div", "verdict-row");
        arcRow.style.marginBottom = "6px";
        arcRow.appendChild(el("span", "mono", "Present: " + (arc.present ? "YES (" + arc.instanceCount + " set(s))" : "NO")));
        if (arc.present) {
            arcRow.appendChild(el("span", "badge " + statusClass(arc.chainValidationStatus), arc.chainValidationStatus || "N/A"));
            const vLvl = arc.cryptographicallyVerified
                ? "CRYPTOGRAPHICALLY VERIFIED"
                : (arc.verificationLevel === "STRUCTURAL_FAILURE" ? "STRUCTURAL FAILURE" : "PARSED ONLY · NOT CRYPTO VERIFIED");
            arcRow.appendChild(el("span", "badge " + (arc.cryptographicallyVerified ? "st-ok" : "st-warn"), vLvl));
        }
        dom.arcContainer.appendChild(arcRow);
        if (arc.note) dom.arcContainer.appendChild(el("div", "muted", arc.note));
        if (arc.sealStatuses && arc.sealStatuses.length) {
            dom.arcContainer.appendChild(el("div", "record", arc.sealStatuses.join("\n")));
        }

        // RDAP
        const rdapList = r.rdapChecks || [];
        clearNode(dom.rdapContainer);
        if (!rdapList.length) {
            dom.rdapContainer.appendChild(el("div", "empty", "No domains queried for RDAP."));
        } else {
            const tbl = el("table", "soc");
            tbl.innerHTML = "<thead><tr><th>FIELD</th><th>DOMAIN</th><th>STATUS</th><th>CREATED</th><th>AGE (DAYS)</th><th>REGISTRAR</th></tr></thead>";
            const tb = el("tbody");
            rdapList.forEach((rd) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", rd.sourceField));
                const domTd = el("td", "mono");
                domTd.appendChild(copyableSpan(rd.domain || "—"));
                tr.appendChild(domTd);
                const stTd = el("td");
                stTd.appendChild(el("span", "badge " + statusClass(rd.lookupStatus), rd.lookupStatus || "UNKNOWN"));
                tr.appendChild(stTd);
                tr.appendChild(el("td", "mono", rd.registrationDate || "—"));
                const ageTd = el("td", "mono");
                if (rd.ageDays !== null && rd.ageDays !== undefined) {
                    ageTd.appendChild(el("span", "badge " + (rd.newlyRegistered ? "sev-CRITICAL" : "st-ok"), rd.ageDays + "d" + (rd.newlyRegistered ? " (<30d)" : "")));
                } else {
                    ageTd.textContent = rd.error || "—";
                }
                tr.appendChild(ageTd);
                tr.appendChild(el("td", "", rd.registrar || "—"));
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            dom.rdapContainer.appendChild(tbl);
        }

        // Live DNS & Independent DMARC/SPF Evaluation
        const dns = r.liveDns || {};
        const dmarcEval = auth.dmarcEvaluation || null;
        dom.dnsTargetDomain.textContent = "DOMAIN: " + (dns.targetDomain || "--");
        clearNode(dom.liveDnsContainer);

        if (dmarcEval) {
            const box = el("div", "auth-card");
            box.style.marginBottom = "8px";
            const h = el("div", "auth-card-head");
            h.appendChild(el("span", "sec-title", "INDEPENDENT DMARC ALIGNMENT & MESSAGE EVALUATION (RFC 7489)"));
            h.appendChild(el("span", "badge " + statusClass(dmarcEval.evaluationResult), "DMARC EVAL: " + (dmarcEval.evaluationResult || "INDETERMINATE")));
            box.appendChild(h);
            const summaryLine = "Policy Discovery: " + (dmarcEval.policyDiscoveryStatus || "--")
                + (dmarcEval.effectivePolicy ? (" (effective p=" + dmarcEval.effectivePolicy + ")") : "")
                + " | SPF[auth=" + (dmarcEval.spfAuthStatus || "NONE")
                + ", aligned(" + (dmarcEval.aspfMode || "r") + ")=" + Boolean(dmarcEval.spfAligned)
                + " -> " + (dmarcEval.spfDmarcPass ? "PASS" : "FAIL") + "]"
                + " | DKIM[auth=" + Boolean(dmarcEval.dkimAuthenticated)
                + ", aligned(" + (dmarcEval.adkimMode || "r") + ")=" + Boolean(dmarcEval.dkimAligned)
                + " -> " + (dmarcEval.dkimDmarcPass ? "PASS" : "FAIL") + "]";
            box.appendChild(el("div", "record", summaryLine + "\n" + (dmarcEval.explanation || "")));
            dom.liveDnsContainer.appendChild(box);
        }

        if (dns.airGapped) {
            dom.liveDnsContainer.appendChild(el("div", "empty", "AIR-GAPPED MODE: Live DNS TXT / MX / BIMI / DKIM queries skipped."));
            return;
        }
        const spfEvalSummary = dns.spf
            ? ((dns.spf.record || dns.spf.error || "Not found")
                + (dns.spf.evaluationResult ? ("\nRFC 7208 Evaluation: " + dns.spf.evaluationResult
                    + (dns.spf.evaluatedClientIp ? (" | Client IP: " + dns.spf.evaluatedClientIp) : "")
                    + " | DNS Lookups: " + (dns.spf.dnsLookupCount ?? 0) + "/10"
                    + (dns.spf.matchedMechanism ? (" | Matched: " + dns.spf.matchedMechanism) : "")
                    + (dns.spf.unsupportedMechanisms && dns.spf.unsupportedMechanisms.length ? (" | Unsupported: " + dns.spf.unsupportedMechanisms.join(", ")) : "")
                    + (dns.spf.evaluationNote ? (" | " + dns.spf.evaluationNote) : "")) : ""))
            : "Not found";
        const dmarcPolicySummary = dns.dmarc
            ? ((dns.dmarc.record || dns.dmarc.error || "Not found")
                + (dns.dmarc.found ? ("\nPublished Policy Only (not message pass/fail): p=" + dns.dmarc.policy
                    + (dns.dmarc.subdomainPolicy ? (", sp=" + dns.dmarc.subdomainPolicy) : "")
                    + ", adkim=" + (dns.dmarc.adkim || "r") + ", aspf=" + (dns.dmarc.aspf || "r")) : ""))
            : "Not found";

        const blocks = [
            ["SPF RECORD & RFC 7208 EVALUATION", dns.spf?.evaluationResult || dns.spf?.status, spfEvalSummary],
            ["DMARC DNS POLICY DISCOVERY (PUBLISHED RECORD ONLY)", dns.dmarc?.status, dmarcPolicySummary],
            ["MX RECORDS", dns.mxFound ? "PASS" : "WARN", (dns.mxRecords && dns.mxRecords.length) ? dns.mxRecords.join(" | ") : "No MX records found"],
            ["BIMI", dns.bimiFound ? "PASS" : "INFO", dns.bimiRecord || ("No BIMI record at " + (dns.bimiQueryHost || "--"))]
        ];
        blocks.forEach(([title, st, rec]) => {
            const box = el("div", "auth-card");
            box.style.marginBottom = "8px";
            const h = el("div", "auth-card-head");
            h.appendChild(el("span", "sec-title", title));
            h.appendChild(el("span", "badge " + statusClass(st), st || "INFO"));
            box.appendChild(h);
            box.appendChild(el("div", "record", rec));
            dom.liveDnsContainer.appendChild(box);
        });
        (dns.dkimKeys || []).forEach((dk) => {
            const box = el("div", "auth-card");
            box.style.marginBottom = "8px";
            const h = el("div", "auth-card-head");
            h.appendChild(el("span", "sec-title", "DKIM DNS KEY: " + dk.queryHost));
            h.appendChild(el("span", "badge " + statusClass(dk.status), dk.status || "INFO"));
            box.appendChild(h);
            box.appendChild(el("div", "record", dk.record || dk.error || "Key not published"));
            dom.liveDnsContainer.appendChild(box);
        });

        // External Lookup Provenance Audit Table
        const prov = r.externalLookups || [];
        if (prov.length) {
            const pBox = el("div", "auth-card");
            pBox.style.marginTop = "10px";
            const ph = el("div", "auth-card-head");
            ph.appendChild(el("span", "sec-title", "EXTERNAL LOOKUP PROVENANCE (CURRENT DNS & THREAT INTELLIGENCE)"));
            ph.appendChild(el("span", "sec-meta mono", prov.length + " LOOKUPS"));
            pBox.appendChild(ph);
            const tbl = el("table", "soc");
            tbl.innerHTML = "<thead><tr><th>TYPE</th><th>TARGET</th><th>SOURCE</th><th>STATE</th><th>CACHE / TTL</th><th>RESULT / FAILURE</th></tr></thead>";
            const tb = el("tbody");
            prov.forEach((lp) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", lp.lookupType || "—"));
                tr.appendChild(el("td", "mono wrap", lp.queriedValue || "—"));
                tr.appendChild(el("td", "mono", lp.dataSource || "—"));
                const stTd = el("td");
                stTd.appendChild(el("span", "badge " + statusClass(lp.resultState), lp.resultState || "UNKNOWN"));
                tr.appendChild(stTd);
                const ttlInfo = (lp.cached ? "CACHED" : "LIVE")
                    + (lp.ttlSeconds !== null && lp.ttlSeconds !== undefined ? (" · " + lp.ttlSeconds + "s") : "");
                tr.appendChild(el("td", "mono dim", ttlInfo));
                const detail = lp.failureDetail ? ((lp.returnedResult || "") + " (" + lp.failureDetail + ")") : (lp.returnedResult || "—");
                tr.appendChild(el("td", "mono wrap", detail));
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            pBox.appendChild(tbl);
            dom.liveDnsContainer.appendChild(pBox);
        }
    }

    // ---------- TAB 4: MIME & HTML ----------
    function renderMimeHtmlTab(r) {
        const sim = r.multipartSimilarity !== null && r.multipartSimilarity !== undefined
            ? (r.multipartSimilarity * 100).toFixed(0) + "%"
            : "N/A";
        dom.multipartStatusMeta.textContent = "SIMILARITY: " + sim + (r.multipartMismatch ? " · MISMATCH ALERT" : "");
        clearNode(dom.mimeTreeContainer);
        if (!r.mimeTree) {
            dom.mimeTreeContainer.textContent = "Single-part message (no MIME hierarchy).";
        } else {
            renderMimeNodeRecursive(dom.mimeTreeContainer, r.mimeTree, "", true);
        }

        const hf = r.htmlFindings || [];
        dom.htmlFindingsCount.textContent = hf.length + " FINDINGS";
        clearNode(dom.htmlFindingsContainer);
        if (!hf.length) {
            dom.htmlFindingsContainer.appendChild(el("div", "empty", "No HTML obfuscation or form harvesting tags detected."));
        } else {
            hf.forEach((f) => {
                const row = el("div", "finding open");
                const head = el("div", "finding-head");
                head.appendChild(el("span", "badge " + sevClass(f.severity), f.severity));
                head.appendChild(el("span", "finding-id", f.code));
                head.appendChild(el("span", "finding-title", f.title));
                row.appendChild(head);
                const body = el("div", "finding-body");
                body.appendChild(el("div", "", f.detail));
                if (f.snippet) body.appendChild(el("div", "snippet", f.snippet));
                row.appendChild(body);
                dom.htmlFindingsContainer.appendChild(row);
            });
        }

        const px = r.trackingPixels || [];
        dom.pixelCountMeta.textContent = px.length + " PIXELS";
        clearNode(dom.pixelsContainer);
        if (!px.length) {
            dom.pixelsContainer.appendChild(el("div", "empty", "No hidden 1x1 tracking pixels detected."));
        } else {
            const tbl = el("table", "soc");
            tbl.innerHTML = "<thead><tr><th>HOST</th><th>REASON</th><th>DEFANGED URL</th><th>SNIPPET</th></tr></thead>";
            const tb = el("tbody");
            px.forEach((p) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", p.targetHost));
                tr.appendChild(el("td", "", p.reason));
                tr.appendChild(el("td", "mono wrap", p.defangedUrl));
                tr.appendChild(el("td", "mono wrap", p.rawTagSnippet));
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            dom.pixelsContainer.appendChild(tbl);
        }

        renderVisualPreview(r);
    }

    function renderMimeNodeRecursive(container, node, prefix, isLast) {
        const line = el("div");
        line.appendChild(el("span", "branch", prefix + (isLast ? "└── " : "├── ")));
        line.appendChild(el("span", "ct", "[" + node.partId + "] " + node.contentType));
        if (node.filename) line.appendChild(el("span", "att", " file=" + node.filename));
        line.appendChild(el("span", "dim", " (" + formatBytes(node.sizeBytes) + (node.disposition ? ", " + node.disposition : "") + ")"));
        container.appendChild(line);

        const kids = node.children || [];
        kids.forEach((c, i) => renderMimeNodeRecursive(container, c, prefix + (isLast ? "    " : "│   "), i === kids.length - 1));
    }

    function renderVisualPreview(r) {
        const html = r.htmlBodyPreview;
        if (!html || !html.trim()) {
            dom.previewFrameWrap.hidden = true;
            dom.noHtmlPreviewMsg.hidden = false;
            dom.sandboxedPreviewFrame.srcdoc = "";
            return;
        }
        dom.previewFrameWrap.hidden = false;
        dom.noHtmlPreviewMsg.hidden = true;
        const extraCss = state.highlightPreviewLinks
            ? "<style>a{outline:2px solid #ff4d5e !important;background:#fff0f0 !important;}form,input{outline:2px dashed #ff8a3d !important;}img{outline:2px dotted #4c8dff !important;}</style>"
            : "";
        const csp = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; form-action \'none\'; base-uri \'none\';">';
        dom.sandboxedPreviewFrame.srcdoc = csp + extraCss + html;
    }

    // ---------- TAB 5: LINKS & ATTACHMENTS ----------
    function renderLinksAttachmentsTab(r) {
        const links = r.extractedLinks || [];
        dom.linksCountMeta.textContent = links.length + " LINKS";
        clearNode(dom.linksContainer);
        if (!links.length) {
            dom.linksContainer.appendChild(el("div", "empty", "No URLs extracted from message body."));
        } else {
            const tbl = el("table", "soc");
            tbl.innerHTML = "<thead><tr><th>DEFANGED URL</th><th>ANCHOR / TARGET</th><th>URLHAUS</th><th>NOTES &amp; REDIRECT TRACE</th></tr></thead>";
            const tb = el("tbody");
            links.forEach((lk) => {
                const tr = el("tr");
                const uTd = el("td", "mono wrap");
                uTd.appendChild(copyableSpan(lk.defangedUrl));
                tr.appendChild(uTd);

                const tgtTd = el("td", "mono");
                tgtTd.appendChild(el("div", "", "Actual Target: " + (lk.targetHost || "—")));
                if (lk.visibleUrl) tgtTd.appendChild(el("div", "dim", "Visible URL: " + lk.visibleUrl));
                else if (lk.displayHost) tgtTd.appendChild(el("div", "dim", "Shown Host: " + lk.displayHost));
                if (lk.deceptiveMismatch) tgtTd.appendChild(el("span", "badge sev-CRITICAL", "DECEPTIVE MISMATCH"));
                if (lk.embeddedCredentials) tgtTd.appendChild(el("span", "badge sev-HIGH", "CREDENTIAL '@' SPOOF"));
                if (lk.punycodeHost) tgtTd.appendChild(el("span", "badge sev-HIGH", "IDN: " + (lk.decodedHost || "")));
                if (lk.entityDecoded) tgtTd.appendChild(el("span", "badge st-warn", "ENTITY DECODED"));
                tr.appendChild(tgtTd);

                const uhTd = el("td");
                const uh = lk.urlHaus;
                const st = uh?.lookupStatus || "NOT_APPLICABLE";
                uhTd.appendChild(el("span", "badge " + statusClass(st), "URLHAUS:" + st));
                if (uh?.threat) uhTd.appendChild(el("div", "mono dim", uh.threat));
                tr.appendChild(uhTd);

                const nTd = el("td");
                if (lk.note) nTd.appendChild(el("div", "muted", lk.note));
                const traceBtn = el("button", "btn-mini", "TRACE REDIRECTS");
                traceBtn.type = "button";
                const traceOut = el("div", "trace-out");
                traceBtn.addEventListener("click", () => runRedirectTrace(lk.rawUrl, traceBtn, traceOut));
                nTd.appendChild(traceBtn);
                nTd.appendChild(traceOut);
                tr.appendChild(nTd);
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            dom.linksContainer.appendChild(tbl);
        }

        // QR Codes
        const qrs = r.qrCodeFindings || [];
        dom.qrCountMeta.textContent = qrs.length + " QR CODES";
        clearNode(dom.qrContainer);
        if (!qrs.length) {
            dom.qrContainer.appendChild(el("div", "empty", "No QR codes decoded in attached/inline images."));
        } else {
            const tbl = el("table", "soc");
            tbl.innerHTML = "<thead><tr><th>IMAGE SOURCE</th><th>URL?</th><th>HOST</th><th>DEFANGED PAYLOAD</th></tr></thead>";
            const tb = el("tbody");
            qrs.forEach((q) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", q.sourceName));
                tr.appendChild(el("td", "", "")).appendChild(el("span", "badge " + (q.containsUrl ? "sev-HIGH" : "sev-MEDIUM"), q.containsUrl ? "URL" : "TEXT"));
                tr.appendChild(el("td", "mono", q.extractedHost || "—"));
                const pTd = el("td", "mono wrap");
                pTd.appendChild(copyableSpan(q.defangedPayload));
                tr.appendChild(pTd);
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            dom.qrContainer.appendChild(tbl);
        }

        // Attachments
        const atts = r.attachments || [];
        dom.attachmentsCountMeta.textContent = atts.length + " ATTACHMENTS";
        clearNode(dom.attachmentsContainer);
        if (!atts.length) {
            dom.attachmentsContainer.appendChild(el("div", "empty", "No MIME attachments found."));
        } else {
            const tbl = el("table", "soc");
            tbl.innerHTML = "<thead><tr><th>FILENAME / TYPE</th><th>SIZE</th><th>SHA-256</th><th>FLAGS &amp; THREAT INTEL</th></tr></thead>";
            const tb = el("tbody");
            atts.forEach((a) => {
                const tr = el("tr");
                const fTd = el("td");
                fTd.appendChild(el("div", "mono", a.filename.replace(/\u202E/g, "[U+202E]")));
                fTd.appendChild(el("div", "mono dim", a.contentType));
                tr.appendChild(fTd);
                tr.appendChild(el("td", "mono", formatBytes(a.sizeBytes)));
                const sTd = el("td", "mono wrap");
                sTd.appendChild(copyableSpan(a.sha256));
                tr.appendChild(sTd);

                const flTd = el("td");
                if (a.rtloDetected) flTd.appendChild(el("span", "badge sev-CRITICAL", "RTLO U+202E"));
                if (a.zipBombDetected) flTd.appendChild(el("span", "badge sev-CRITICAL", "ZIP BOMB"));
                if (a.encryptedZip) flTd.appendChild(el("span", "badge sev-HIGH", "ENCRYPTED ZIP"));
                if (a.doubleExtension) flTd.appendChild(el("span", "badge sev-CRITICAL", "DOUBLE EXT"));
                if (a.contentTypeMismatch) flTd.appendChild(el("span", "badge sev-CRITICAL", "MAGIC MISMATCH: " + (a.detectedMimeType || "?")));
                if (a.duplicateFilename) flTd.appendChild(el("span", "badge sev-MEDIUM", "DUPLICATE NAME"));
                if (a.emptyPayload) flTd.appendChild(el("span", "badge st-warn", "0-BYTE EMPTY"));
                if (a.malformedEncoding) flTd.appendChild(el("span", "badge st-warn", "MALFORMED ENCODING"));
                if (a.suspicious && !a.rtloDetected && !a.doubleExtension && !a.contentTypeMismatch) flTd.appendChild(el("span", "badge sev-HIGH", "SUSPICIOUS"));
                if (a.virusTotal) {
                    const st = a.virusTotal.lookupStatus || "DISABLED";
                    const txt = a.virusTotal.queried && a.virusTotal.found
                        ? ("VT:" + a.virusTotal.malicious + "/" + a.virusTotal.totalEngines)
                        : ("VT:" + st);
                    flTd.appendChild(document.createTextNode(" "));
                    flTd.appendChild(el("span", "badge " + statusClass(st), txt));
                }
                if (a.urlHaus) {
                    const st = a.urlHaus.lookupStatus || "NOT_APPLICABLE";
                    flTd.appendChild(document.createTextNode(" "));
                    flTd.appendChild(el("span", "badge " + statusClass(st), "URLHAUS:" + st));
                }
                if (a.riskNote) flTd.appendChild(el("div", "muted", a.riskNote));
                tr.appendChild(flTd);
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            dom.attachmentsContainer.appendChild(tbl);
        }
    }

    async function runRedirectTrace(rawUrl, btn, outEl) {
        if (!rawUrl) return;
        btn.disabled = true;
        btn.textContent = "TRACING...";
        clearNode(outEl);
        try {
            const res = await apiFetch("/api/url/trace", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: rawUrl, airGapped: state.airGapped })
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            if (data.ssrfBlocked) {
                outEl.appendChild(el("div", "badge sev-CRITICAL", "SSRF BLOCKED: " + (data.error || "Private/internal IP")));
            } else if (data.error) {
                outEl.appendChild(el("div", "badge st-warn", data.error));
            }
            (data.hops || []).forEach((h) => {
                outEl.appendChild(el("div", "trace-hop", "#" + h.step + " [" + h.statusCode + "] " + h.defangedUrl + (h.resolvedIp ? " (" + h.resolvedIp + ")" : "") + (h.note ? " — " + h.note : "")));
            });
        } catch (err) {
            outEl.appendChild(el("div", "badge st-bad", err.message));
        } finally {
            btn.disabled = false;
            btn.textContent = "TRACE REDIRECTS";
        }
    }

    // ---------- TAB 6: TIMELINE ----------
    function renderTimelineTab(r) {
        const events = r.timeline || [];
        dom.timelineCountMeta.textContent = events.length + " EVENTS";
        clearNode(dom.timelineContainer);
        if (!events.length) {
            dom.timelineContainer.appendChild(el("div", "empty", "No forensic timeline events generated."));
            return;
        }
        events.forEach((ev) => {
            const row = el("div", "tl-row" + (ev.anomaly ? " anomaly" : ""));
            row.appendChild(el("div", "tl-seq", "#" + ev.sequence));
            const cat = el("div");
            const catCls = ev.anomaly ? "sev-CRITICAL" : (ev.timeCategory === "EXTERNAL_LOOKUP" ? "st-warn" : "sev-INFO");
            cat.appendChild(el("span", "badge " + catCls, ev.timeCategory));
            row.appendChild(cat);

            const ts = el("div", "tl-ts");
            ts.textContent = ev.timestamp || "—";
            if (ev.deltaSeconds !== null && ev.deltaSeconds !== undefined) {
                ts.appendChild(el("div", "tl-delta", "Δ " + (ev.deltaSeconds >= 0 ? "+" : "") + ev.deltaSeconds + "s"));
            }
            row.appendChild(ts);

            const desc = el("div");
            desc.appendChild(el("div", "", ev.summary || ""));
            desc.appendChild(el("div", "mono dim", "Actor: " + (ev.actor || "—") + (ev.note ? " · " + ev.note : "")));
            row.appendChild(desc);
            dom.timelineContainer.appendChild(row);
        });
    }

    // ---------- TAB 7: NATIVE INTERACTIVE SVG IOC GRAPH ----------
    const graphTransform = { tx: 0, ty: 0, scale: 1 };

    function renderIocGraph(r) {
        const g = r.iocGraph || { nodes: [], edges: [] };
        const nodes = g.nodes || [];
        const edges = g.edges || [];
        dom.iocGraphMeta.textContent = nodes.length + " NODES · " + edges.length + " EDGES";
        const svg = dom.iocGraphSvg;
        clearNode(svg);

        if (!nodes.length) {
            const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
            txt.setAttribute("x", "500");
            txt.setAttribute("y", "280");
            txt.setAttribute("text-anchor", "middle");
            txt.setAttribute("fill", "#6E7887");
            txt.setAttribute("font-family", "monospace");
            txt.textContent = "NO IOC GRAPH NODES";
            svg.appendChild(txt);
            return;
        }

        const typeColors = {
            EMAIL: "#4C8DFF",
            DOMAIN: "#B59CFF",
            IP: "#E8C547",
            ASN: "#7FB4FF",
            URL: "#FF8A3D",
            ATTACHMENT: "#4FC38A",
            HASH: "#A9B1BE"
        };

        const cx = 500, cy = 280;
        const pos = new Map();
        const center = nodes.find((n) => n.type === "EMAIL") || nodes[0];
        pos.set(center.id, { x: cx, y: cy });

        const ring1Types = new Set(["DOMAIN", "IP", "URL", "ATTACHMENT"]);
        const ring1 = nodes.filter((n) => n.id !== center.id && ring1Types.has(n.type));
        const ring2 = nodes.filter((n) => n.id !== center.id && !ring1Types.has(n.type));

        ring1.forEach((n, i) => {
            const angle = (2 * Math.PI * i) / Math.max(1, ring1.length) - Math.PI / 2;
            pos.set(n.id, { x: cx + 185 * Math.cos(angle), y: cy + 150 * Math.sin(angle) });
        });
        ring2.forEach((n, i) => {
            const angle = (2 * Math.PI * i) / Math.max(1, ring2.length) - Math.PI / 3;
            pos.set(n.id, { x: cx + 350 * Math.cos(angle), y: cy + 230 * Math.sin(angle) });
        });

        const ns = "http://www.w3.org/2000/svg";
        const root = document.createElementNS(ns, "g");
        graphTransform.tx = 0;
        graphTransform.ty = 0;
        graphTransform.scale = 1;
        const applyTf = () => root.setAttribute("transform", `translate(${graphTransform.tx},${graphTransform.ty}) scale(${graphTransform.scale})`);
        applyTf();

        edges.forEach((e) => {
            const a = pos.get(e.from);
            const b = pos.get(e.to);
            if (!a || !b) return;
            const line = document.createElementNS(ns, "line");
            line.setAttribute("x1", a.x);
            line.setAttribute("y1", a.y);
            line.setAttribute("x2", b.x);
            line.setAttribute("y2", b.y);
            line.setAttribute("stroke", "#2E3644");
            line.setAttribute("stroke-width", "1");
            root.appendChild(line);

            const lbl = document.createElementNS(ns, "text");
            lbl.setAttribute("x", String((a.x + b.x) / 2));
            lbl.setAttribute("y", String((a.y + b.y) / 2 - 3));
            lbl.setAttribute("fill", "#6E7887");
            lbl.setAttribute("font-size", "8.5");
            lbl.setAttribute("font-family", "monospace");
            lbl.setAttribute("text-anchor", "middle");
            lbl.textContent = e.relation;
            root.appendChild(lbl);
        });

        nodes.forEach((n) => {
            const p = pos.get(n.id);
            if (!p) return;
            const grp = document.createElementNS(ns, "g");
            grp.style.cursor = "pointer";

            const isCrit = n.severity === "CRITICAL" || n.severity === "HIGH";
            const stroke = isCrit ? "#FF4D5E" : (typeColors[n.type] || "#4C8DFF");
            const rect = document.createElementNS(ns, "rect");
            const lblStr = n.label.length > 26 ? n.label.slice(0, 24) + ".." : n.label;
            const w = Math.max(84, lblStr.length * 6.6 + 18);
            const h = 32;
            rect.setAttribute("x", String(p.x - w / 2));
            rect.setAttribute("y", String(p.y - h / 2));
            rect.setAttribute("width", String(w));
            rect.setAttribute("height", String(h));
            rect.setAttribute("rx", "2");
            rect.setAttribute("fill", "#12151B");
            rect.setAttribute("stroke", stroke);
            rect.setAttribute("stroke-width", isCrit ? "1.5" : "1");
            grp.appendChild(rect);

            const tType = document.createElementNS(ns, "text");
            tType.setAttribute("x", String(p.x));
            tType.setAttribute("y", String(p.y - 3));
            tType.setAttribute("fill", stroke);
            tType.setAttribute("font-size", "8.5");
            tType.setAttribute("font-weight", "700");
            tType.setAttribute("font-family", "monospace");
            tType.setAttribute("text-anchor", "middle");
            tType.textContent = n.type;
            grp.appendChild(tType);

            const tLbl = document.createElementNS(ns, "text");
            tLbl.setAttribute("x", String(p.x));
            tLbl.setAttribute("y", String(p.y + 10));
            tLbl.setAttribute("fill", "#E3E7ED");
            tLbl.setAttribute("font-size", "10");
            tLbl.setAttribute("font-family", "monospace");
            tLbl.setAttribute("text-anchor", "middle");
            tLbl.textContent = lblStr;
            grp.appendChild(tLbl);

            grp.addEventListener("mouseenter", (evt) => {
                dom.iocGraphTip.textContent = `[${n.type} · ${n.severity}] ${n.label}`;
                dom.iocGraphTip.hidden = false;
                const box = dom.iocGraphWrap.getBoundingClientRect();
                dom.iocGraphTip.style.left = Math.min(box.width - 200, evt.clientX - box.left + 12) + "px";
                dom.iocGraphTip.style.top = Math.max(8, evt.clientY - box.top - 10) + "px";
            });
            grp.addEventListener("mouseleave", () => { dom.iocGraphTip.hidden = true; });
            grp.addEventListener("click", (evt) => {
                evt.stopPropagation();
                copyText(n.label, n.type + ": " + n.label);
            });
            root.appendChild(grp);
        });

        svg.appendChild(root);

        // Pan & Zoom handlers
        svg._applyTf = applyTf;
        if (!svg._boundEvents) {
            svg._boundEvents = true;
            let dragging = false, sx = 0, sy = 0;
            svg.addEventListener("mousedown", (e) => {
                dragging = true;
                sx = e.clientX;
                sy = e.clientY;
                svg.classList.add("dragging");
            });
            window.addEventListener("mousemove", (e) => {
                if (!dragging) return;
                graphTransform.tx += (e.clientX - sx);
                graphTransform.ty += (e.clientY - sy);
                sx = e.clientX;
                sy = e.clientY;
                if (svg._applyTf) svg._applyTf();
            });
            window.addEventListener("mouseup", () => {
                dragging = false;
                svg.classList.remove("dragging");
            });
            svg.addEventListener("wheel", (e) => {
                e.preventDefault();
                const delta = e.deltaY < 0 ? 1.12 : 0.89;
                graphTransform.scale = Math.min(3.5, Math.max(0.4, graphTransform.scale * delta));
                if (svg._applyTf) svg._applyTf();
            }, { passive: false });
            dom.resetGraphZoomBtn.addEventListener("click", () => {
                graphTransform.tx = 0;
                graphTransform.ty = 0;
                graphTransform.scale = 1;
                if (svg._applyTf) svg._applyTf();
            });
        }
    }

    // ---------- EVIDENCE & CHAIN OF CUSTODY ----------
    const GENESIS_HASH_CONST = "0000000000000000000000000000000000000000000000000000000000000000";

    function buildCustodyTimelineElement(events, emptyMessage) {
        if (!Array.isArray(events) || !events.length) {
            return el("div", "empty", emptyMessage || "No Chain of Custody events recorded.");
        }
        const wrap = el("div", "coc-list");
        events.forEach((ev) => {
            const item = el("div", "coc-event");
            const head = el("div", "coc-event-head");
            head.title = "Click to inspect event hashes and structured custody metadata";

            head.appendChild(el("span", "coc-seq", "#" + ev.sequenceNumber));
            head.appendChild(el("span", "badge " + statusClass(ev.eventType), ev.eventType));
            head.appendChild(el("span", "coc-event-ts", (ev.timestampUtc || "").replace("T", " ")));
            head.appendChild(el("span", "coc-event-desc", ev.description || ""));

            const shortHash = ev.eventHash ? ("SHA256:" + ev.eventHash.slice(0, 10) + "...") : "—";
            head.appendChild(el("span", "coc-event-hash-short", shortHash));

            const body = el("div", "coc-event-body");
            const dl = el("dl", "coc-dl");
            const addRow = (k, nodeOrText) => {
                dl.appendChild(el("dt", "", k));
                const dd = el("dd");
                if (typeof nodeOrText === "string") dd.textContent = nodeOrText;
                else dd.appendChild(nodeOrText);
                dl.appendChild(dd);
            };

            addRow("EVENT ID", ev.eventId ? copyableSpan(ev.eventId) : "—");
            addRow("EVIDENCE ID", ev.evidenceId ? copyableSpan(ev.evidenceId) : "—");
            addRow("TIMESTAMP (UTC)", ev.timestampUtc || "—");
            addRow("CASE ID", ev.caseId || "—");
            addRow("APP VERSION", ev.applicationVersion || "—");

            const prevWrap = el("span");
            if (ev.previousEventHash) {
                prevWrap.appendChild(copyableSpan(ev.previousEventHash));
                if (ev.previousEventHash === GENESIS_HASH_CONST) {
                    prevWrap.appendChild(el("span", "dim", "  [GENESIS ANCHOR]"));
                }
            } else {
                prevWrap.textContent = "—";
            }
            addRow("PREVIOUS EVENT HASH", prevWrap);
            addRow("CURRENT EVENT HASH", ev.eventHash ? copyableSpan(ev.eventHash) : "—");

            const metaEntries = ev.metadata ? Object.entries(ev.metadata) : [];
            if (metaEntries.length) {
                metaEntries.forEach(([mk, mv]) => {
                    const displayVal = state.redactPii ? redactRawTextClient(String(mv ?? ""), state.unredactedAnalysis) : String(mv ?? "");
                    addRow("META." + mk.toUpperCase(), displayVal);
                });
            }

            body.appendChild(dl);
            head.addEventListener("click", () => item.classList.toggle("open"));
            item.appendChild(head);
            item.appendChild(body);
            wrap.appendChild(item);
        });
        return wrap;
    }

    async function loadEvidenceList(selectId) {
        try {
            const res = await apiFetch("/api/evidence");
            if (!res.ok) return;
            const list = await res.json();
            state.evidenceList = Array.isArray(list) ? list : [];
            dom.tabCountEvidence.textContent = String(state.evidenceList.length);
            renderEvidenceList();

            const targetId = selectId || state.selectedEvidenceId;
            if (targetId && state.evidenceList.some((e) => e.evidenceId === targetId)) {
                await openEvidenceDetail(targetId);
            } else if (!state.selectedEvidenceId && state.evidenceList.length) {
                await openEvidenceDetail(state.evidenceList[0].evidenceId);
            }
        } catch (err) {
            showError("Failed to load preserved evidence repository: " + err.message);
        }
    }

    function renderEvidenceList() {
        clearNode(dom.evidenceListContainer);
        if (!state.evidenceList.length) {
            dom.evidenceListContainer.appendChild(el("div", "empty", "No preserved evidence items yet. Upload an .eml file or analyze raw RFC 5322 input to acquire evidence."));
            return;
        }
        const tbl = el("table", "soc");
        tbl.innerHTML = "<thead><tr><th>EVIDENCE ID</th><th>SOURCE</th><th>SIZE</th><th>CASE</th><th>EVIDENCE</th><th>AUDIT</th><th>ACQUIRED (UTC)</th></tr></thead>";
        const tb = el("tbody");
        state.evidenceList.forEach((ev) => {
            const tr = el("tr", "clickable" + (ev.evidenceId === state.selectedEvidenceId ? " selected" : ""));
            tr.title = "Click to inspect Chain of Custody · Double-click to reopen derived analysis";
            tr.appendChild(el("td", "mono", ev.evidenceId.slice(0, 8) + "..."));
            tr.appendChild(el("td", "mono wrap", ev.originalFilename || "—"));
            tr.appendChild(el("td", "mono", formatBytes(ev.originalSizeBytes)));
            tr.appendChild(el("td", "mono", ev.associatedCaseId || "UNASSIGNED"));
            const intSt = ev.lastIntegrityStatus || "NOT_VERIFIED";
            const audSt = ev.lastAuditChainStatus || "NOT_VERIFIED";
            tr.appendChild(el("td")).appendChild(el("span", "badge " + statusClass(intSt), intSt));
            tr.appendChild(el("td")).appendChild(el("span", "badge " + statusClass(audSt), audSt));
            tr.appendChild(el("td", "mono dim", (ev.acquiredAtUtc || "").replace("T", " ").slice(0, 19)));
            tr.addEventListener("click", () => openEvidenceDetail(ev.evidenceId));
            tr.addEventListener("dblclick", () => reopenEvidenceAnalysis(ev.evidenceId));
            tb.appendChild(tr);
        });
        tbl.appendChild(tb);
        dom.evidenceListContainer.appendChild(tbl);
    }

    async function openEvidenceDetail(evidenceId) {
        if (!evidenceId) return;
        try {
            const [evRes, cocRes, manRes, casesRes] = await Promise.all([
                apiFetch("/api/evidence/" + encodeURIComponent(evidenceId)),
                apiFetch("/api/evidence/" + encodeURIComponent(evidenceId) + "/custody"),
                apiFetch("/api/evidence/" + encodeURIComponent(evidenceId) + "/manifests"),
                apiFetch("/api/cases")
            ]);
            if (!evRes.ok) throw new Error("Evidence record not found");
            const ev = await evRes.json();
            const coc = cocRes.ok ? await cocRes.json() : [];
            const manifests = manRes.ok ? await manRes.json() : [];
            if (casesRes.ok) {
                const cList = await casesRes.json();
                if (Array.isArray(cList)) {
                    state.cases = cList;
                    dom.tabCountCases.textContent = String(cList.length);
                }
            }

            if (state.selectedEvidenceId !== ev.evidenceId) {
                state.lastEvidenceVerifyResult = null;
                state.lastAuditVerifyResult = null;
            }
            state.selectedEvidenceId = ev.evidenceId;
            state.selectedEvidence = ev;
            state.selectedEvidenceCustody = Array.isArray(coc) ? coc : [];
            state.selectedEvidenceManifests = Array.isArray(manifests) ? manifests : [];

            if (state.currentAnalysis && state.currentAnalysis.evidenceId === ev.evidenceId) {
                updateTopIntegrityBadges(ev);
            }
            renderEvidenceList();
            renderEvidenceDetail(ev);
        } catch (err) {
            showError("Failed to inspect evidence record: " + err.message);
        }
    }

    async function reopenEvidenceAnalysis(evidenceId) {
        if (!evidenceId) return;
        hideError();
        setBusy(true, "REOPENING EVIDENCE " + evidenceId.slice(0, 8) + "...");
        try {
            const res = await apiFetch("/api/evidence/" + encodeURIComponent(evidenceId) + "/analysis");
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            state.batchResult = null;
            dom.tabBtnCampaign.hidden = true;
            state.unredactedAnalysis = data;
            state.redactedAnalysis = null;
            state.unredactedRawInput = (data.rawHeaderLines || []).join("\n");
            dom.selectedFileLabel.textContent = data.sourceName || evidenceId;

            if (state.redactPii) {
                dom.rawHeadersInput.readOnly = true;
                dom.rawHeadersInput.value = redactRawTextClient(state.unredactedRawInput, data);
                state.redactedAnalysis = data.piiRedacted ? data : await fetchRedactedFromBackend(data);
                renderAnalysis(state.redactedAnalysis);
            } else {
                dom.rawHeadersInput.readOnly = false;
                dom.rawHeadersInput.value = state.unredactedRawInput;
                renderAnalysis(data);
            }
            updateInputLineCount();
            activateTab("overview");
            showToast("LOADED EVIDENCE " + evidenceId.slice(0, 8));
        } catch (err) {
            showError("Unable to open evidence analysis: " + err.message);
        } finally {
            setBusy(false);
        }
    }

    async function runVerifyEvidenceBytes(evidenceId) {
        if (!evidenceId) return;
        hideError();
        dom.verifyEvidenceBytesBtn.disabled = true;
        try {
            const res = await apiFetch("/api/evidence/" + encodeURIComponent(evidenceId) + "/verify-integrity", {
                method: "POST"
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            state.lastEvidenceVerifyResult = data;
            showToast("EVIDENCE: " + data.status);
            await loadEvidenceList(evidenceId);
        } catch (err) {
            showError("Evidence integrity verification failed: " + err.message);
        } finally {
            dom.verifyEvidenceBytesBtn.disabled = !state.selectedEvidenceId;
        }
    }

    async function runVerifyAuditChain(evidenceId) {
        if (!evidenceId) return;
        hideError();
        dom.verifyAuditChainBtn.disabled = true;
        try {
            const res = await apiFetch("/api/evidence/" + encodeURIComponent(evidenceId) + "/verify-audit-chain", {
                method: "POST"
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            state.lastAuditVerifyResult = data;
            showToast("AUDIT CHAIN: " + data.status);
            await loadEvidenceList(evidenceId);
        } catch (err) {
            showError("Audit chain verification failed: " + err.message);
        } finally {
            dom.verifyAuditChainBtn.disabled = !state.selectedEvidenceId;
        }
    }

    function renderEvidenceDetail(ev) {
        dom.evidenceDetailTitle.textContent = "EVIDENCE CUSTODY // " + ev.evidenceId;
        dom.openEvidenceAnalysisBtn.disabled = false;
        dom.verifyEvidenceBytesBtn.disabled = false;
        dom.verifyAuditChainBtn.disabled = false;
        clearNode(dom.evidenceDetailBody);

        // 1. Three Orthogonal Status Cards (Evidence Integrity vs Audit Chain Integrity vs Threat Assessment)
        const grid = el("div", "custody-status-grid");

        // Card 1: Original Evidence Integrity
        const intCard = el("div", "custody-card");
        const intHead = el("div", "custody-card-head");
        intHead.appendChild(el("span", "custody-card-lbl", "1. ORIGINAL EVIDENCE INTEGRITY"));
        const intStatus = ev.lastIntegrityStatus || "NOT_VERIFIED";
        intHead.appendChild(el("span", "badge " + statusClass(intStatus), intStatus));
        intCard.appendChild(intHead);
        intCard.appendChild(el("div", "custody-card-meta",
            "LAST VERIFIED: " + (ev.lastIntegrityVerifiedAtUtc || "NOT_VERIFIED")));
        if (state.lastEvidenceVerifyResult && state.lastEvidenceVerifyResult.evidenceId === ev.evidenceId) {
            intCard.appendChild(el("div", "custody-card-detail", state.lastEvidenceVerifyResult.detail || ""));
        } else {
            intCard.appendChild(el("div", "custody-card-detail",
                intStatus === "NOT_VERIFIED"
                    ? "Preserved original bytes have not been re-hashed yet."
                    : "Recalculated disk SHA-256 compared against sealed acquisition digest."));
        }
        const intBtn = el("button", "btn-mini btn-accent", "VERIFY ORIGINAL EVIDENCE");
        intBtn.type = "button";
        intBtn.addEventListener("click", () => runVerifyEvidenceBytes(ev.evidenceId));
        intCard.appendChild(intBtn);
        grid.appendChild(intCard);

        // Card 2: Audit Chain Integrity
        const audCard = el("div", "custody-card");
        const audHead = el("div", "custody-card-head");
        audHead.appendChild(el("span", "custody-card-lbl", "2. AUDIT CHAIN INTEGRITY"));
        const audStatus = ev.lastAuditChainStatus || "NOT_VERIFIED";
        audHead.appendChild(el("span", "badge " + statusClass(audStatus), audStatus));
        audCard.appendChild(audHead);
        audCard.appendChild(el("div", "custody-card-meta",
            "LAST VERIFIED: " + (ev.lastAuditVerifiedAtUtc || "NOT_VERIFIED")
            + " · EVENTS: " + (ev.custodyEventCount ?? state.selectedEvidenceCustody.length)));
        if (state.lastAuditVerifyResult && state.lastAuditVerifyResult.evidenceId === ev.evidenceId) {
            audCard.appendChild(el("div", "custody-card-detail", state.lastAuditVerifyResult.detail || ""));
        } else {
            audCard.appendChild(el("div", "custody-card-detail",
                "Tamper-evident SHA-256 hash chain from genesis anchor (0000...0000)."));
        }
        const audBtn = el("button", "btn-mini btn-accent", "VERIFY AUDIT CHAIN");
        audBtn.type = "button";
        audBtn.addEventListener("click", () => runVerifyAuditChain(ev.evidenceId));
        audCard.appendChild(audBtn);
        grid.appendChild(audCard);

        // Card 3: Derived Threat Assessment (kept strictly separate)
        const thrCard = el("div", "custody-card");
        const thrHead = el("div", "custody-card-head");
        thrHead.appendChild(el("span", "custody-card-lbl", "3. THREAT ASSESSMENT (DERIVED)"));
        const linkedCase = ev.associatedCaseId ? state.cases.find((c) => c.caseId === ev.associatedCaseId) : null;
        if (linkedCase) {
            thrHead.appendChild(el("span", "badge " + sevClass(linkedCase.riskLevel),
                linkedCase.riskScore + "/100 " + linkedCase.riskLevel));
            thrCard.appendChild(thrHead);
            thrCard.appendChild(el("div", "custody-card-meta",
                "CASE: " + linkedCase.caseId + " · AUTO: " + linkedCase.automatedVerdict));
            thrCard.appendChild(el("div", "custody-card-detail",
                "Derived threat scoring on parsed copies; never combined with byte or audit integrity."));
        } else {
            thrHead.appendChild(el("span", "badge " + statusClass(ev.processingStatus), ev.processingStatus || "ACQUIRED"));
            thrCard.appendChild(thrHead);
            thrCard.appendChild(el("div", "custody-card-meta",
                "CASE: " + (ev.associatedCaseId || "UNASSIGNED")));
            thrCard.appendChild(el("div", "custody-card-detail",
                "Derived threat scoring is evaluated separately from evidence preservation."));
        }
        grid.appendChild(thrCard);
        dom.evidenceDetailBody.appendChild(grid);

        // 2. Evidence Acquisition Metadata KV Table
        const metaHdr = el("div", "sec-title", "EVIDENCE ACQUISITION RECORD");
        metaHdr.style.margin = "6px 0";
        dom.evidenceDetailBody.appendChild(metaHdr);

        const kv = el("table", "kv");
        kv.style.marginBottom = "12px";
        const addKv = (label, valueNodeOrStr, isMono) => {
            const tr = el("tr");
            tr.appendChild(el("th", "", label));
            const td = el("td", isMono ? "mono" : "");
            if (typeof valueNodeOrStr === "string") td.textContent = valueNodeOrStr;
            else td.appendChild(valueNodeOrStr);
            tr.appendChild(td);
            kv.appendChild(tr);
        };

        const idRow = el("div", "toolbar-group");
        idRow.style.alignItems = "center";
        idRow.style.flexWrap = "wrap";
        idRow.appendChild(copyableSpan(ev.evidenceId));
        const copyIdBtn = el("button", "btn-mini", "COPY ID");
        copyIdBtn.type = "button";
        copyIdBtn.addEventListener("click", () => copyText(ev.evidenceId, "EVIDENCE ID"));
        idRow.appendChild(copyIdBtn);
        addKv("EVIDENCE ID", idRow, true);

        addKv("ORIGINAL FILENAME", ev.originalFilename || "—", true);

        const shaRow = el("div", "toolbar-group");
        shaRow.style.alignItems = "center";
        shaRow.style.flexWrap = "wrap";
        shaRow.appendChild(copyableSpan(ev.originalSha256));
        const copyShaBtn = el("button", "btn-mini", "COPY SHA-256");
        copyShaBtn.type = "button";
        copyShaBtn.addEventListener("click", () => copyText(ev.originalSha256, "ORIGINAL SHA-256"));
        shaRow.appendChild(copyShaBtn);
        addKv("ORIGINAL SHA-256", shaRow, true);

        addKv("ORIGINAL FILE SIZE", (ev.originalSizeBytes ?? 0) + " bytes (" + formatBytes(ev.originalSizeBytes) + ")", true);
        addKv("ACQUIRED (UTC)", ev.acquiredAtUtc || "—", true);
        addKv("ACQUISITION METHOD", (ev.acquisitionMethod || "—")
            + (ev.byteRepresentation ? (" · " + ev.byteRepresentation) : ""), true);
        addKv("CONTENT TYPE", ev.originalContentType || "—", true);
        addKv("PROCESSING STATUS", ev.processingStatus || "—", true);
        addKv("APP VERSION", ev.applicationVersion || "—", true);

        // Case association & reassignment control
        const caseCell = el("div");
        const curCaseLine = el("div", "toolbar-group");
        curCaseLine.style.alignItems = "center";
        if (ev.associatedCaseId) {
            curCaseLine.appendChild(copyableSpan(ev.associatedCaseId, ev.associatedCaseId, "mono"));
            const openCaseBtn = el("button", "btn-mini", "INSPECT CASE");
            openCaseBtn.type = "button";
            openCaseBtn.addEventListener("click", async () => {
                state.selectedCaseId = ev.associatedCaseId;
                activateTab("cases");
                await loadCases(ev.associatedCaseId);
            });
            curCaseLine.appendChild(openCaseBtn);
        } else {
            curCaseLine.appendChild(el("span", "mono dim", "UNASSIGNED"));
        }
        caseCell.appendChild(curCaseLine);

        if (state.cases.length) {
            const assocBar = el("div", "assoc-bar");
            const caseSel = el("select");
            state.cases.forEach((c) => {
                const opt = el("option", "", c.caseId + " (" + (c.sourceFilename || "case") + ")");
                opt.value = c.caseId;
                if (c.caseId === ev.associatedCaseId) opt.selected = true;
                caseSel.appendChild(opt);
            });
            const noteIn = el("input");
            noteIn.type = "text";
            noteIn.placeholder = "Association / reassignment reason...";
            noteIn.style.flex = "1";
            noteIn.style.minWidth = "160px";
            const assocBtn = el("button", "btn-mini btn-accent", "ASSOCIATE CASE");
            assocBtn.type = "button";
            assocBtn.addEventListener("click", async () => {
                const targetCaseId = caseSel.value;
                if (!targetCaseId) return;
                const res = await apiFetch("/api/evidence/" + encodeURIComponent(ev.evidenceId) + "/associate-case", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ caseId: targetCaseId, note: noteIn.value })
                });
                const payload = await res.json();
                if (!res.ok) {
                    showError(payload.error || "Case association failed");
                    return;
                }
                showToast("ASSOCIATED -> " + targetCaseId);
                await loadEvidenceList(ev.evidenceId);
            });
            assocBar.appendChild(caseSel);
            assocBar.appendChild(noteIn);
            assocBar.appendChild(assocBtn);
            caseCell.appendChild(assocBar);
        }

        if (Array.isArray(ev.caseAssociationHistory) && ev.caseAssociationHistory.length > 1) {
            const hist = el("div", "note-line mono");
            hist.textContent = "HISTORY: " + ev.caseAssociationHistory.map((h) =>
                h.caseId + (h.disassociatedAtUtc ? " [reassigned]" : " [active]")).join(" -> ");
            caseCell.appendChild(hist);
        }
        addKv("ASSOCIATED CASE", caseCell, false);
        dom.evidenceDetailBody.appendChild(kv);

        // 3. Chain of Custody Hash-Linked Event Timeline
        const cocHdr = el("div", "sec-title",
            "CHAIN OF CUSTODY TIMELINE (" + state.selectedEvidenceCustody.length + " HASH-LINKED EVENTS · CLICK ROW FOR HASH DETAILS)");
        cocHdr.style.margin = "10px 0 6px 0";
        dom.evidenceDetailBody.appendChild(cocHdr);
        dom.evidenceDetailBody.appendChild(
            buildCustodyTimelineElement(state.selectedEvidenceCustody, "No custody events recorded.")
        );

        // 4. Detached Report Export Manifests (if any)
        if (state.selectedEvidenceManifests.length) {
            const manHdr = el("div", "sec-title",
                "DETACHED REPORT INTEGRITY MANIFESTS (" + state.selectedEvidenceManifests.length + ")");
            manHdr.style.margin = "14px 0 6px 0";
            dom.evidenceDetailBody.appendChild(manHdr);
            const manTbl = el("table", "soc");
            manTbl.innerHTML = "<thead><tr><th>FORMAT</th><th>REPORT FILE</th><th>REPORT SHA-256</th><th>GENERATED (UTC)</th><th>MANIFEST</th></tr></thead>";
            const mtb = el("tbody");
            state.selectedEvidenceManifests.forEach((m) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", m.reportFormat));
                tr.appendChild(el("td", "mono", m.reportFilename));
                tr.appendChild(el("td", "mono")).appendChild(copyableSpan(m.reportSha256));
                tr.appendChild(el("td", "mono dim", (m.generatedAtUtc || "").replace("T", " ").slice(0, 19)));
                const dlManBtn = el("button", "btn-mini", "JSON");
                dlManBtn.type = "button";
                dlManBtn.addEventListener("click", () => {
                    downloadBlob(JSON.stringify(m, null, 2), m.reportFilename + ".manifest.json", "application/json");
                });
                tr.appendChild(el("td")).appendChild(dlManBtn);
                mtb.appendChild(tr);
            });
            manTbl.appendChild(mtb);
            dom.evidenceDetailBody.appendChild(manTbl);
        }
    }

    // ---------- TAB 8B: CASES ----------
    async function loadCases(selectId) {
        try {
            const res = await apiFetch("/api/cases");
            if (!res.ok) return;
            const list = await res.json();
            state.cases = Array.isArray(list) ? list : [];
            dom.tabCountCases.textContent = String(state.cases.length);
            renderCasesList();

            const targetId = selectId || state.selectedCaseId;
            if (targetId && state.cases.some((c) => c.caseId === targetId)) {
                await openCaseDetail(targetId);
            } else if (!state.selectedCaseId && state.cases.length) {
                await openCaseDetail(state.cases[0].caseId);
            }
        } catch (err) {
            showError("Failed to load cases: " + err.message);
        }
    }

    function renderCasesList() {
        clearNode(dom.casesListContainer);
        if (!state.cases.length) {
            dom.casesListContainer.appendChild(el("div", "empty", "No local cases persisted yet. Analyze an .eml file to create one."));
            return;
        }
        const tbl = el("table", "soc");
        tbl.innerHTML = "<thead><tr><th>CASE ID</th><th>SOURCE</th><th>RISK</th><th>STATUS</th><th>ANALYST VERDICT</th><th>UPDATED</th></tr></thead>";
        const tb = el("tbody");
        state.cases.forEach((c) => {
            const tr = el("tr", "clickable" + (c.caseId === state.selectedCaseId ? " selected" : ""));
            tr.title = "Click to inspect triage · Double-click to reopen full analysis in workspace";
            tr.appendChild(el("td", "mono", c.caseId));
            tr.appendChild(el("td", "mono wrap", c.sourceFilename || "—"));
            tr.appendChild(el("td", "", "")).appendChild(el("span", "badge " + sevClass(c.riskLevel), c.riskScore + " " + c.riskLevel));
            tr.appendChild(el("td", "mono", c.investigationStatus));
            tr.appendChild(el("td", "", "")).appendChild(el("span", "badge " + sevClass(c.analystVerdict), c.analystVerdict));
            tr.appendChild(el("td", "mono dim", (c.updatedAt || "").replace("T", " ").slice(0, 19)));
            tr.addEventListener("click", () => openCaseDetail(c.caseId));
            tr.addEventListener("dblclick", () => reopenCaseAnalysis(c.caseId));
            tb.appendChild(tr);
        });
        tbl.appendChild(tb);
        dom.casesListContainer.appendChild(tbl);
    }

    async function openCaseDetail(caseId) {
        try {
            const [res, evRes, cocRes, allEvRes] = await Promise.all([
                apiFetch("/api/cases/" + encodeURIComponent(caseId)),
                apiFetch("/api/cases/" + encodeURIComponent(caseId) + "/evidence"),
                apiFetch("/api/cases/" + encodeURIComponent(caseId) + "/custody"),
                apiFetch("/api/evidence")
            ]);
            if (!res.ok) throw new Error("Case not found");
            const rec = await res.json();
            state.selectedCaseId = rec.caseId;
            state.selectedCase = rec;
            state.selectedCaseEvidence = evRes.ok ? await evRes.json() : [];
            state.selectedCaseCustody = cocRes.ok ? await cocRes.json() : [];
            if (allEvRes.ok) {
                const allEv = await allEvRes.json();
                if (Array.isArray(allEv)) {
                    state.evidenceList = allEv;
                    dom.tabCountEvidence.textContent = String(allEv.length);
                }
            }
            renderCasesList();
            renderCaseDetail(rec);
        } catch (err) {
            showError(err.message);
        }
    }

    async function reopenCaseAnalysis(caseId) {
        if (!caseId) return;
        hideError();
        setBusy(true, "REOPENING " + caseId + "...");
        try {
            const res = await apiFetch("/api/cases/" + encodeURIComponent(caseId) + "/analysis");
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
            state.batchResult = null;
            dom.tabBtnCampaign.hidden = true;
            state.unredactedAnalysis = data;
            state.redactedAnalysis = null;
            state.unredactedRawInput = (data.rawHeaderLines || []).join("\n");
            dom.selectedFileLabel.textContent = data.sourceName || caseId;

            if (state.redactPii) {
                dom.rawHeadersInput.readOnly = true;
                dom.rawHeadersInput.value = redactRawTextClient(state.unredactedRawInput, data);
                state.redactedAnalysis = data.piiRedacted ? data : await fetchRedactedFromBackend(data);
                renderAnalysis(state.redactedAnalysis);
            } else {
                dom.rawHeadersInput.readOnly = false;
                dom.rawHeadersInput.value = state.unredactedRawInput;
                renderAnalysis(data);
            }
            updateInputLineCount();
            activateTab("overview");
            showToast("LOADED " + caseId);
        } catch (err) {
            showError("Unable to open saved analysis: " + err.message);
        } finally {
            setBusy(false);
        }
    }

    function renderCaseDetail(c) {
        dom.caseDetailTitle.textContent = "CASE TRIAGE // " + c.caseId;
        dom.openCaseAnalysisBtn.disabled = false;
        dom.exportCaseJsonBtn.disabled = false;
        dom.deleteCaseBtn.disabled = false;
        clearNode(dom.caseDetailBody);

        // Metadata
        const metaTbl = el("table", "kv");
        metaTbl.style.marginBottom = "12px";
        [
            ["ARTIFACT", c.sourceFilename],
            ["SHA-256", c.artifactSha256],
            ["SUBJECT", c.subject || "—"],
            ["FROM", c.fromAddress || "—"],
            ["AUTO VERDICT", c.automatedVerdict + " (" + c.riskScore + "/100 " + c.riskLevel + ")"]
        ].forEach(([k, v]) => {
            const tr = el("tr");
            tr.appendChild(el("th", "", k));
            tr.appendChild(el("td", "mono", v));
            metaTbl.appendChild(tr);
        });
        dom.caseDetailBody.appendChild(metaTbl);

        // Analyst Verdict Form
        const statusSel = el("select");
        ["OPEN", "IN_REVIEW", "CLOSED"].forEach((opt) => {
            const o = el("option", "", opt);
            o.value = opt;
            if (c.investigationStatus === opt) o.selected = true;
            statusSel.appendChild(o);
        });
        const verdictSel = el("select");
        ["UNASSIGNED", "BENIGN", "SUSPICIOUS", "MALICIOUS"].forEach((opt) => {
            const o = el("option", "", opt);
            o.value = opt;
            if (c.analystVerdict === opt) o.selected = true;
            verdictSel.appendChild(o);
        });
        const reasonInput = el("textarea", "field");
        reasonInput.placeholder = "Document analyst reasoning and evidence basis...";
        reasonInput.value = c.analystReasoning || "";

        const r1 = el("div", "form-row");
        r1.appendChild(el("label", "", "STATUS"));
        r1.appendChild(statusSel);
        const r2 = el("div", "form-row");
        r2.appendChild(el("label", "", "ANALYST VERDICT"));
        r2.appendChild(verdictSel);
        const r3 = el("div", "form-row");
        r3.appendChild(el("label", "", "REASONING"));
        r3.appendChild(reasonInput);
        dom.caseDetailBody.appendChild(r1);
        dom.caseDetailBody.appendChild(r2);
        dom.caseDetailBody.appendChild(r3);

        const saveBtn = el("button", "btn btn-accent", "SAVE VERDICT");
        saveBtn.type = "button";
        saveBtn.style.marginBottom = "14px";
        saveBtn.addEventListener("click", async () => {
            const res = await apiFetch("/api/cases/" + encodeURIComponent(c.caseId) + "/verdict", {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    investigationStatus: statusSel.value,
                    analystVerdict: verdictSel.value,
                    reasoning: reasonInput.value
                })
            });
            const updated = await res.json();
            if (!res.ok) { showError(updated.error || "Failed to save verdict"); return; }
            showToast("VERDICT SAVED");
            await loadCases(c.caseId);
        });
        dom.caseDetailBody.appendChild(saveBtn);

        // Findings triage
        if (c.findings && c.findings.length) {
            const hdr = el("div", "sec-title", "FINDING TRIAGE CLASSIFICATION");
            hdr.style.margin = "8px 0";
            dom.caseDetailBody.appendChild(hdr);
            const tbl = el("table", "soc");
            tbl.style.marginBottom = "14px";
            tbl.innerHTML = "<thead><tr><th>ID</th><th>SEV</th><th>TITLE</th><th>CLASSIFICATION</th></tr></thead>";
            const tb = el("tbody");
            c.findings.forEach((f) => {
                const tr = el("tr");
                const dispId = state.redactPii ? redactRawTextClient(f.id, state.unredactedAnalysis) : f.id;
                const dispTitle = state.redactPii ? redactRawTextClient(f.title, state.unredactedAnalysis) : f.title;
                tr.appendChild(el("td", "mono", dispId));
                tr.appendChild(el("td", "", "")).appendChild(el("span", "badge " + sevClass(f.severity), f.severity));
                tr.appendChild(el("td", "", dispTitle));
                const sel = el("select", "review-select");
                const currentRev = (c.findingReviews || {})[f.id] || "UNREVIEWED";
                ["UNREVIEWED", "BENIGN", "SUSPICIOUS", "MALICIOUS"].forEach((cls) => {
                    const o = el("option", "", cls);
                    o.value = cls;
                    if (currentRev === cls) o.selected = true;
                    sel.appendChild(o);
                });
                sel.addEventListener("change", async () => {
                    const res = await apiFetch("/api/cases/" + encodeURIComponent(c.caseId) + "/findings/" + encodeURIComponent(f.id), {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ classification: sel.value })
                    });
                    if (res.ok) {
                        showToast(f.id + " -> " + sel.value);
                        await loadCases(c.caseId);
                    }
                });
                tr.appendChild(el("td")).appendChild(sel);
                tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            dom.caseDetailBody.appendChild(tbl);
        }

        // Analyst Notes
        const nHdr = el("div", "sec-title", "ANALYST NOTES (" + (c.notes || []).length + ")");
        nHdr.style.margin = "8px 0";
        dom.caseDetailBody.appendChild(nHdr);

        (c.notes || []).forEach((n) => {
            const box = el("div", "note");
            box.appendChild(el("div", "note-meta", n.author + " · " + n.createdAt));
            box.appendChild(el("div", "", n.content));
            dom.caseDetailBody.appendChild(box);
        });

        const noteRow = el("div", "toolbar-group");
        noteRow.style.marginTop = "8px";
        const authorIn = el("input");
        authorIn.type = "text";
        authorIn.placeholder = "Analyst";
        authorIn.value = "SOC Analyst";
        authorIn.style.width = "130px";
        const contentIn = el("input");
        contentIn.type = "text";
        contentIn.placeholder = "Add forensic note...";
        contentIn.style.flex = "1";
        const addNoteBtn = el("button", "btn btn-accent", "ADD NOTE");
        addNoteBtn.type = "button";
        addNoteBtn.addEventListener("click", async () => {
            if (!contentIn.value.trim()) return;
            const res = await apiFetch("/api/cases/" + encodeURIComponent(c.caseId) + "/notes", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ author: authorIn.value, content: contentIn.value })
            });
            const updated = await res.json();
            if (!res.ok) { showError(updated.error || "Failed to add note"); return; }
            showToast("NOTE ADDED");
            await loadCases(c.caseId);
        });
        noteRow.appendChild(authorIn);
        noteRow.appendChild(contentIn);
        noteRow.appendChild(addNoteBtn);
        dom.caseDetailBody.appendChild(noteRow);

        // Associated Evidence Records
        const evHdr = el("div", "sec-title",
            "ASSOCIATED EVIDENCE ITEMS (" + (state.selectedCaseEvidence || []).length + ")");
        evHdr.style.margin = "16px 0 6px 0";
        dom.caseDetailBody.appendChild(evHdr);

        if (state.selectedCaseEvidence && state.selectedCaseEvidence.length) {
            const evTbl = el("table", "soc");
            evTbl.style.marginBottom = "8px";
            evTbl.innerHTML = "<thead><tr><th>EVIDENCE ID</th><th>SOURCE</th><th>ORIGINAL SHA-256</th><th>EVIDENCE</th><th>AUDIT</th><th>ACTION</th></tr></thead>";
            const evTb = el("tbody");
            state.selectedCaseEvidence.forEach((ev) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono")).appendChild(copyableSpan(ev.evidenceId.slice(0, 12) + "...", ev.evidenceId));
                tr.appendChild(el("td", "mono wrap", ev.originalFilename || "—"));
                tr.appendChild(el("td", "mono")).appendChild(copyableSpan(ev.originalSha256.slice(0, 12) + "...", ev.originalSha256));
                const iSt = ev.lastIntegrityStatus || "NOT_VERIFIED";
                const aSt = ev.lastAuditChainStatus || "NOT_VERIFIED";
                tr.appendChild(el("td")).appendChild(el("span", "badge " + statusClass(iSt), iSt));
                tr.appendChild(el("td")).appendChild(el("span", "badge " + statusClass(aSt), aSt));
                const custBtn = el("button", "btn-mini", "CUSTODY");
                custBtn.type = "button";
                custBtn.addEventListener("click", async () => {
                    state.selectedEvidenceId = ev.evidenceId;
                    activateTab("evidence");
                    await loadEvidenceList(ev.evidenceId);
                });
                tr.appendChild(el("td")).appendChild(custBtn);
                evTb.appendChild(tr);
            });
            evTbl.appendChild(evTb);
            dom.caseDetailBody.appendChild(evTbl);
        } else {
            dom.caseDetailBody.appendChild(el("div", "empty", "No preserved evidence items currently associated with this case."));
        }

        const attachableEvidence = (state.evidenceList || []).filter((e) => e.associatedCaseId !== c.caseId);
        if (attachableEvidence.length) {
            const attachBar = el("div", "assoc-bar");
            const evSel = el("select");
            attachableEvidence.forEach((e) => {
                const o = el("option", "", e.evidenceId.slice(0, 8) + "... · " + (e.originalFilename || "evidence")
                    + (e.associatedCaseId ? (" [" + e.associatedCaseId + "]") : " [UNASSIGNED]"));
                o.value = e.evidenceId;
                evSel.appendChild(o);
            });
            const attachBtn = el("button", "btn-mini btn-accent", "ASSOCIATE EVIDENCE");
            attachBtn.type = "button";
            attachBtn.addEventListener("click", async () => {
                if (!evSel.value) return;
                const res = await apiFetch("/api/cases/" + encodeURIComponent(c.caseId) + "/evidence", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ evidenceId: evSel.value, note: "Associated via Case Triage workflow" })
                });
                const payload = await res.json();
                if (!res.ok) { showError(payload.error || "Failed to associate evidence"); return; }
                showToast("EVIDENCE LINKED TO " + c.caseId);
                await loadCases(c.caseId);
            });
            attachBar.appendChild(evSel);
            attachBar.appendChild(attachBtn);
            dom.caseDetailBody.appendChild(attachBar);
        }

        // Case Chain of Custody History
        const caseCocHdr = el("div", "sec-title",
            "CASE CHAIN OF CUSTODY HISTORY (" + (state.selectedCaseCustody || []).length + " EVENTS)");
        caseCocHdr.style.margin = "14px 0 6px 0";
        dom.caseDetailBody.appendChild(caseCocHdr);
        dom.caseDetailBody.appendChild(
            buildCustodyTimelineElement(state.selectedCaseCustody, "No Chain of Custody events recorded for this case.")
        );
    }

    // ---------- TAB 9: EXPORT ----------
    async function requestTrackedEvidenceExport(evidenceId, format, redactPii) {
        const res = await apiFetch("/api/evidence/" + encodeURIComponent(evidenceId) + "/export", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ format, redactPii: Boolean(redactPii) })
        });
        const payload = await res.json();
        if (!res.ok) throw new Error(payload.error || ("HTTP " + res.status));
        return payload;
    }

    function renderExportTab(r) {
        dom.exportCaseMeta.textContent = (r.caseId || "")
            + (r.evidenceId ? (" · EVID:" + r.evidenceId.slice(0, 8)) : "")
            + " · " + (r.sourceName || "")
            + (r.piiRedacted ? " · [PII REDACTED]" : "");
        clearNode(dom.exportCardsGrid);
        dom.exportPreviewSection.hidden = true;
        state.activeExportIndex = -1;

        const base = (r.sourceName || "artifact").replace(/\.eml$/i, "") + (r.piiRedacted ? "-redacted" : "");
        const items = [
            { format: "MARKDOWN", title: "MARKDOWN REPORT (.MD)", desc: "Executive SOC incident report with Original Evidence Integrity section, MITRE ATT&CK, and routing.", ext: base + "-report.md", mime: "text/markdown", content: r.markdownReport || "" },
            { format: "STIX_2_1", title: "STIX 2.1 BUNDLE (.JSON)", desc: "Standardized Threat Intelligence bundle with non-circular evidence integrity metadata.", ext: base + "-stix21.json", mime: "application/json", content: r.stixBundleJson || "" },
            { format: "YARA", title: "YARA RULE (.YAR)", desc: "Draft YARA detection rule annotated with Evidence ID, SHA-256, and verification status.", ext: base + ".yar", mime: "text/plain", content: r.yaraRule || "" },
            { format: "POSTFIX", title: "POSTFIX FILTER (.CF)", desc: "Postfix header/sender reject suggestions annotated with Evidence ID and custody status.", ext: base + "-postfix.cf", mime: "text/plain", content: r.postfixRules || "" },
            { format: "ANALYSIS_JSON", title: "RAW ANALYSIS JSON", desc: "Complete structured AnalysisResult JSON payload.", ext: base + "-analysis.json", mime: "application/json", content: JSON.stringify(r, null, 2) }
        ];

        items.forEach((it, idx) => {
            const card = el("div", "export-card");
            card.appendChild(el("h4", "", it.title));
            card.appendChild(el("p", "", it.desc));
            const acts = el("div", "actions");
            acts.style.flexWrap = "wrap";
            const prevBtn = el("button", "btn-mini", "PREVIEW");
            prevBtn.type = "button";
            prevBtn.addEventListener("click", () => {
                state.activeExportIndex = idx;
                state.activeExportContent = it.content;
                dom.exportPreviewTitle.textContent = "PREVIEW // " + it.ext;
                dom.exportPreviewCode.textContent = it.content;
                dom.exportPreviewSection.hidden = false;
            });
            const copyBtn = el("button", "btn-mini", "COPY");
            copyBtn.type = "button";
            copyBtn.addEventListener("click", () => copyText(it.content, it.title));
            const dlBtn = el("button", "btn-mini btn-accent", "DOWNLOAD");
            dlBtn.type = "button";
            dlBtn.addEventListener("click", async () => {
                if (r.evidenceId) {
                    try {
                        const tracked = await requestTrackedEvidenceExport(r.evidenceId, it.format, r.piiRedacted);
                        it.content = tracked.content;
                        downloadBlob(tracked.content, tracked.filename, tracked.mediaType);
                        showToast("EXPORTED · SHA256:" + tracked.manifest.reportSha256.slice(0, 10) + "...");
                        return;
                    } catch (err) {
                        showError("Tracked report export failed: " + err.message);
                        return;
                    }
                }
                downloadBlob(it.content, it.ext, it.mime);
            });
            acts.appendChild(prevBtn);
            acts.appendChild(copyBtn);
            acts.appendChild(dlBtn);

            if (r.evidenceId) {
                const manBtn = el("button", "btn-mini", "MANIFEST");
                manBtn.type = "button";
                manBtn.title = "Export report & download detached SHA-256 integrity manifest (.manifest.json)";
                manBtn.addEventListener("click", async () => {
                    try {
                        const tracked = await requestTrackedEvidenceExport(r.evidenceId, it.format, r.piiRedacted);
                        it.content = tracked.content;
                        downloadBlob(tracked.content, tracked.filename, tracked.mediaType);
                        downloadBlob(
                            JSON.stringify(tracked.manifest, null, 2),
                            tracked.filename + ".manifest.json",
                            "application/json"
                        );
                        showToast("REPORT + MANIFEST EXPORTED");
                    } catch (err) {
                        showError("Manifest export failed: " + err.message);
                    }
                });
                acts.appendChild(manBtn);
            }

            card.appendChild(acts);
            dom.exportCardsGrid.appendChild(card);
        });
    }

    function downloadBlob(content, filename, mimeType) {
        const blob = new Blob([content], { type: mimeType + ";charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    // ---------- TAB 10: CAMPAIGN CORRELATION ----------
    function renderCampaignTab(batch) {
        dom.batchSummaryMeta.textContent = batch.totalFiles + " FILES · MAX RISK " + batch.highestRiskScore + "/100 · CRITICAL " + batch.criticalCount;
        dom.campaignStatusBadge.textContent = batch.campaignDetected ? "COORDINATED CAMPAIGN DETECTED" : "NO SHARED INFRASTRUCTURE";

        clearNode(dom.batchFilesContainer);
        const tbl = el("table", "soc");
        tbl.innerHTML = "<thead><tr><th>FILE</th><th>RISK</th><th>FROM</th><th>SUBJECT</th><th>HOPS</th></tr></thead>";
        const tb = el("tbody");
        (batch.results || []).forEach((res) => {
            const tr = el("tr", "clickable");
            tr.appendChild(el("td", "mono", res.sourceName));
            tr.appendChild(el("td", "", "")).appendChild(el("span", "badge " + sevClass(res.riskLevel), res.riskScore + " " + res.riskLevel));
            tr.appendChild(el("td", "mono", res.from?.email || "—"));
            tr.appendChild(el("td", "", res.subject || "—"));
            tr.appendChild(el("td", "mono", String((res.receivedHops || []).length)));
            tr.addEventListener("click", () => {
                renderAnalysis(res);
                activateTab("overview");
            });
            tb.appendChild(tr);
        });
        tbl.appendChild(tb);
        dom.batchFilesContainer.appendChild(tbl);

        clearNode(dom.campaignCorrelationContainer);
        const groups = [
            ["SHARED IPS", batch.sharedIps],
            ["SHARED ASNS", batch.sharedAsns],
            ["SHARED MAILERS", batch.sharedMailers],
            ["SHARED LINKS", batch.sharedLinks],
            ["SHARED DOMAINS", batch.sharedDomains]
        ];
        let any = false;
        groups.forEach(([title, list]) => {
            if (!list || !list.length) return;
            any = true;
            const sec = el("div", "corr");
            sec.appendChild(el("div", "corr-title mono", title + " (" + list.length + ")"));
            list.forEach((ind) => {
                const line = el("div", "mono");
                line.appendChild(copyableSpan(ind.value));
                line.appendChild(el("span", "dim", " — seen in " + ind.occurrences + " files: " + (ind.files || []).join(", ")));
                sec.appendChild(line);
            });
            dom.campaignCorrelationContainer.appendChild(sec);
        });
        if (!any) {
            dom.campaignCorrelationContainer.appendChild(el("div", "empty", "No shared IOCs detected across uploaded files."));
        }
    }

    // ---------- SETTINGS & SHUTDOWN ----------
    function setSettingsEditable(editable, noteText) {
        dom.vtApiKeyInput.disabled = !editable;
        dom.abuseApiKeyInput.disabled = !editable;
        dom.saveSettingsBtn.disabled = !editable;
        if (!editable) {
            dom.clearVtKeyBtn.disabled = true;
            dom.clearAbuseKeyBtn.disabled = true;
        }
        if (dom.settingsNoteLine && noteText) {
            dom.settingsNoteLine.textContent = noteText;
        }
    }

    function renderSettingsStatus(st) {
        if (!st) return;
        setSettingsEditable(true,
            "Keys are stored locally in config.json and take effect immediately on the next analysis without restarting the application.");
        dom.settingsDataDir.textContent = st.dataDirectory || "~/EML-Forensics-Data";

        dom.vtStatusBadge.textContent = st.vtConfigured ? "CONFIGURED" : "NOT SET";
        dom.vtStatusBadge.className = "badge " + (st.vtConfigured ? "st-ok" : "st-na");
        dom.vtMaskedInfo.textContent = st.vtConfigured ? (st.vtMasked + " (" + st.vtSource + ")") : "";
        dom.clearVtKeyBtn.disabled = !st.vtConfigured || st.vtSource === "ENV";

        dom.abuseStatusBadge.textContent = st.abuseIpDbConfigured ? "CONFIGURED" : "NOT SET";
        dom.abuseStatusBadge.className = "badge " + (st.abuseIpDbConfigured ? "st-ok" : "st-na");
        dom.abuseMaskedInfo.textContent = st.abuseIpDbConfigured ? (st.abuseIpDbMasked + " (" + st.abuseIpDbSource + ")") : "";
        dom.clearAbuseKeyBtn.disabled = !st.abuseIpDbConfigured || st.abuseIpDbSource === "ENV";

        if (state.currentAnalysis) {
            dom.intelStatusMeta.textContent = (state.currentAnalysis.airGapped ? "AIR-GAPPED" : "ONLINE")
                + " · VT:" + (st.vtConfigured ? "ON" : "OFF")
                + " · ABUSEIPDB:" + (st.abuseIpDbConfigured ? "ON" : "OFF");
        }
    }

    async function openSettingsModal() {
        dom.vtApiKeyInput.value = "";
        dom.abuseApiKeyInput.value = "";
        dom.settingsModal.hidden = false;
        try {
            const res = await apiFetch("/api/settings");
            if (res.ok) {
                renderSettingsStatus(await res.json());
            } else if (res.status === 403) {
                dom.settingsDataDir.textContent = "[REMOTE PROFILE — MANAGED ON HOST]";
                dom.vtStatusBadge.textContent = "HOST ENV";
                dom.vtStatusBadge.className = "badge st-na";
                dom.vtMaskedInfo.textContent = "";
                dom.abuseStatusBadge.textContent = "HOST ENV";
                dom.abuseStatusBadge.className = "badge st-na";
                dom.abuseMaskedInfo.textContent = "";
                setSettingsEditable(false,
                    "Administrative /api/settings access is disabled for remote clients. Configure VT_API_KEY and ABUSEIPDB_API_KEY via server environment variables.");
            }
        } catch (err) {
            showError("Failed to read local settings: " + err.message);
        }
    }

    function closeSettingsModal() {
        dom.settingsModal.hidden = true;
    }

    async function saveSettingsKeys(payload, toastMsg) {
        try {
            const res = await apiFetch("/api/settings", {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });
            const st = await res.json();
            if (!res.ok) throw new Error(st.error || ("HTTP " + res.status));
            renderSettingsStatus(st);
            dom.vtApiKeyInput.value = "";
            dom.abuseApiKeyInput.value = "";
            showToast(toastMsg || "SETTINGS SAVED");
            return st;
        } catch (err) {
            showError("Failed to save settings: " + err.message);
            return null;
        }
    }

    async function triggerServerShutdown() {
        dom.confirmShutdownBtn.disabled = true;
        dom.confirmShutdownBtn.textContent = "STOPPING...";
        try {
            const res = await apiFetch("/api/shutdown", { method: "POST" });
            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                throw new Error(err.error || ("HTTP " + res.status));
            }
            dom.shutdownModal.hidden = true;
            clearNode(document.body);
            const wrap = el("div", "shutdown-screen");
            const box = el("div", "standby-inner");
            box.appendChild(el("div", "standby-tag", "[ EML.FORENSICS ENGINE STOPPED // PORT 8080 RELEASED ]"));
            box.appendChild(el("div", "standby-hint", "Local Spring Boot server has exited cleanly. Persistent cases, full forensic reports, and API settings are saved in ~/EML-Forensics-Data. You may safely close this browser tab."));
            wrap.appendChild(box);
            document.body.appendChild(wrap);
        } catch (err) {
            dom.confirmShutdownBtn.disabled = false;
            dom.confirmShutdownBtn.textContent = "EXIT APP";
            dom.shutdownModal.hidden = true;
            showError("Shutdown failed: " + err.message);
        }
    }

    // ---------- Event Wiring ----------
    function handleSelectedFiles(fileList) {
        if (!fileList || !fileList.length) return;
        if (fileList.length === 1) {
            const f = fileList[0];
            const reader = new FileReader();
            reader.onload = () => {
                state.unredactedRawInput = typeof reader.result === "string" ? reader.result : "";
                dom.rawHeadersInput.value = state.redactPii
                    ? redactRawTextClient(state.unredactedRawInput, state.unredactedAnalysis)
                    : state.unredactedRawInput;
                updateInputLineCount();
            };
            reader.readAsText(f);
            uploadSingleFile(f);
        } else {
            uploadBatchFiles(fileList);
        }
    }

    function init() {
        document.querySelectorAll(".tab-btn").forEach((btn) => {
            btn.addEventListener("click", () => activateTab(btn.dataset.tab));
        });

        dom.airGapToggleBtn.addEventListener("click", () => {
            state.airGapped = !state.airGapped;
            dom.airGapToggleBtn.textContent = state.airGapped ? "MODE: AIR-GAPPED" : "MODE: ONLINE";
            dom.airGapToggleBtn.className = "mode-toggle " + (state.airGapped ? "airgap" : "online");
            setBusy(false);
        });

        dom.redactPiiToggleBtn.addEventListener("click", () => {
            if (!state.redactPii && !dom.rawHeadersInput.readOnly) {
                state.unredactedRawInput = dom.rawHeadersInput.value || "";
            }
            state.redactPii = !state.redactPii;
            syncPiiState().catch((err) => showError("PII Redaction error: " + err.message));
        });

        dom.toggleLeftPaneBtn.addEventListener("click", () => toggleLeftPane());
        window.addEventListener("keydown", (e) => {
            if ((e.ctrlKey || e.metaKey) && (e.key === "b" || e.key === "B")) {
                e.preventDefault();
                toggleLeftPane();
            } else if (e.key === "Escape") {
                if (!dom.settingsModal.hidden) closeSettingsModal();
                if (!dom.shutdownModal.hidden) dom.shutdownModal.hidden = true;
                if (dom.remoteAuthModal && !dom.remoteAuthModal.hidden) closeRemoteAuthModal();
            }
        });

        dom.modeEditorBtn.addEventListener("click", () => setLeftMode("editor"));
        dom.modeHighlightBtn.addEventListener("click", () => setLeftMode("highlight"));

        dom.analyzeRawBtn.addEventListener("click", () => analyzeRawHeaders(dom.rawHeadersInput.value, "pasted-headers.eml"));
        dom.clearInputBtn.addEventListener("click", () => {
            state.unredactedRawInput = "";
            dom.rawHeadersInput.value = "";
            updateInputLineCount();
            setLeftMode("editor");
            hideError();
        });
        dom.rawHeadersInput.addEventListener("input", () => {
            if (!state.redactPii) {
                state.unredactedRawInput = dom.rawHeadersInput.value || "";
            }
            updateInputLineCount();
        });

        dom.dropzone.addEventListener("click", () => dom.fileInput.click());
        dom.dropzone.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") { e.preventDefault(); dom.fileInput.click(); }
        });
        dom.fileInput.addEventListener("change", () => {
            handleSelectedFiles(dom.fileInput.files);
            dom.fileInput.value = "";
        });
        dom.dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dom.dropzone.classList.add("drag"); });
        dom.dropzone.addEventListener("dragleave", () => dom.dropzone.classList.remove("drag"));
        dom.dropzone.addEventListener("drop", (e) => {
            e.preventDefault();
            dom.dropzone.classList.remove("drag");
            if (e.dataTransfer && e.dataTransfer.files) handleSelectedFiles(e.dataTransfer.files);
        });

        dom.toggleHighlightLinksBtn.addEventListener("click", () => {
            state.highlightPreviewLinks = !state.highlightPreviewLinks;
            dom.toggleHighlightLinksBtn.textContent = "HIGHLIGHT LINKS & TRACKERS: " + (state.highlightPreviewLinks ? "ON" : "OFF");
            if (state.currentAnalysis) renderVisualPreview(state.currentAnalysis);
        });

        dom.topEvidenceId.addEventListener("click", () => copyText(dom.topEvidenceId.dataset.copy, "EVIDENCE ID"));
        dom.topCaseId.addEventListener("click", () => copyText(dom.topCaseId.dataset.copy, dom.topCaseId.dataset.copy));
        dom.topSha256.addEventListener("click", () => copyText(dom.topSha256.dataset.copy, "SHA-256"));

        dom.jumpEvidenceBtn.addEventListener("click", () => activateTab("evidence"));
        dom.jumpCasesBtn.addEventListener("click", () => activateTab("cases"));
        dom.jumpExportBtn.addEventListener("click", () => activateTab("export"));
        dom.resetViewBtn.addEventListener("click", () => {
            state.unredactedAnalysis = null;
            state.redactedAnalysis = null;
            state.currentAnalysis = null;
            state.batchResult = null;
            state.activeExportIndex = -1;
            dom.tabBtnCampaign.hidden = true;
            dom.topArtifactName.textContent = "NO ARTIFACT";
            dom.topEvidenceId.hidden = true;
            dom.topCaseId.hidden = true;
            dom.topSha256.hidden = true;
            updateTopIntegrityBadges(null);
            dom.topRiskBadge.textContent = "--/100";
            dom.topRiskBadge.className = "badge sev-INFO";
            dom.topConfBadge.textContent = "--";
            dom.topHopCount.textContent = "0";
            dom.topProcTime.textContent = "0 ms";
            dom.jumpExportBtn.disabled = true;
            dom.resetViewBtn.disabled = true;
            dom.modeHighlightBtn.disabled = true;
            dom.selectedFileLabel.textContent = "ready";
            setLeftMode("editor");
            activateTab("overview");
        });

        dom.refreshEvidenceBtn.addEventListener("click", () => loadEvidenceList());
        dom.openEvidenceAnalysisBtn.addEventListener("click", () => {
            if (state.selectedEvidenceId) reopenEvidenceAnalysis(state.selectedEvidenceId);
        });
        dom.verifyEvidenceBytesBtn.addEventListener("click", () => {
            if (state.selectedEvidenceId) runVerifyEvidenceBytes(state.selectedEvidenceId);
        });
        dom.verifyAuditChainBtn.addEventListener("click", () => {
            if (state.selectedEvidenceId) runVerifyAuditChain(state.selectedEvidenceId);
        });

        dom.refreshCasesBtn.addEventListener("click", () => loadCases());
        dom.openCaseAnalysisBtn.addEventListener("click", () => {
            if (state.selectedCaseId) reopenCaseAnalysis(state.selectedCaseId);
        });
        dom.exportCaseJsonBtn.addEventListener("click", () => {
            if (state.selectedCase) {
                const rawJson = JSON.stringify(state.selectedCase, null, 2);
                const outJson = state.redactPii ? redactRawTextClient(rawJson, state.unredactedAnalysis) : rawJson;
                const suffix = state.redactPii ? "-redacted.json" : ".json";
                downloadBlob(outJson, state.selectedCase.caseId + suffix, "application/json");
            }
        });
        dom.deleteCaseBtn.addEventListener("click", async () => {
            if (!state.selectedCaseId) return;
            const res = await apiFetch("/api/cases/" + encodeURIComponent(state.selectedCaseId), { method: "DELETE" });
            if (res.ok) {
                showToast("CASE DELETED");
                state.selectedCaseId = null;
                state.selectedCase = null;
                dom.openCaseAnalysisBtn.disabled = true;
                dom.exportCaseJsonBtn.disabled = true;
                dom.deleteCaseBtn.disabled = true;
                clearNode(dom.caseDetailBody);
                dom.caseDetailBody.appendChild(el("div", "empty", "Select a case on the left."));
                await loadCases();
                await loadEvidenceList();
            }
        });
        dom.copyExportPreviewBtn.addEventListener("click", () => copyText(state.activeExportContent, "EXPORT"));

        dom.openSettingsBtn.addEventListener("click", openSettingsModal);
        dom.closeSettingsTopBtn.addEventListener("click", closeSettingsModal);
        dom.closeSettingsBtn.addEventListener("click", closeSettingsModal);
        dom.settingsModal.addEventListener("click", (e) => {
            if (e.target === dom.settingsModal) closeSettingsModal();
        });
        dom.saveSettingsBtn.addEventListener("click", async () => {
            const st = await saveSettingsKeys({
                vtApiKey: dom.vtApiKeyInput.value,
                abuseIpDbApiKey: dom.abuseApiKeyInput.value
            }, "API KEYS UPDATED");
            if (st) closeSettingsModal();
        });
        dom.clearVtKeyBtn.addEventListener("click", () => saveSettingsKeys({ clearVt: true }, "VIRUSTOTAL KEY CLEARED"));
        dom.clearAbuseKeyBtn.addEventListener("click", () => saveSettingsKeys({ clearAbuseIpDb: true }, "ABUSEIPDB KEY CLEARED"));

        if (dom.remoteAuthBtn) {
            dom.remoteAuthBtn.addEventListener("click", () => openRemoteAuthModal(""));
        }
        if (dom.closeRemoteAuthTopBtn) {
            dom.closeRemoteAuthTopBtn.addEventListener("click", closeRemoteAuthModal);
        }
        if (dom.cancelRemoteAuthBtn) {
            dom.cancelRemoteAuthBtn.addEventListener("click", closeRemoteAuthModal);
        }
        if (dom.remoteAuthModal) {
            dom.remoteAuthModal.addEventListener("click", (e) => {
                if (e.target === dom.remoteAuthModal) closeRemoteAuthModal();
            });
        }
        if (dom.submitRemoteAuthBtn) {
            dom.submitRemoteAuthBtn.addEventListener("click", submitRemoteBearerToken);
        }
        if (dom.clearRemoteTokenBtn) {
            dom.clearRemoteTokenBtn.addEventListener("click", clearRemoteBearerToken);
        }
        if (dom.remoteBearerInput) {
            dom.remoteBearerInput.addEventListener("keydown", (e) => {
                if (e.key === "Enter") {
                    e.preventDefault();
                    submitRemoteBearerToken();
                }
            });
        }

        dom.exitAppBtn.addEventListener("click", () => { dom.shutdownModal.hidden = false; });
        dom.cancelShutdownBtn.addEventListener("click", () => { dom.shutdownModal.hidden = true; });
        dom.shutdownModal.addEventListener("click", (e) => {
            if (e.target === dom.shutdownModal) dom.shutdownModal.hidden = true;
        });
        dom.confirmShutdownBtn.addEventListener("click", triggerServerShutdown);

        updateInputLineCount();
        (async () => {
            const casesRes = await apiFetch("/api/cases");
            if (casesRes.status === 401) {
                // Remote mode detected — modal is already opened by apiFetch; wait for analyst token input
                return;
            }
            if (casesRes.ok) {
                const list = await casesRes.json().catch(() => []);
                state.cases = Array.isArray(list) ? list : [];
                dom.tabCountCases.textContent = String(state.cases.length);
                renderCasesList();
                if (!state.selectedCaseId && state.cases.length) {
                    openCaseDetail(state.cases[0].caseId);
                }
            }
            ensureCsrfToken(false).catch(() => {});
            loadEvidenceList();
            apiFetch("/api/settings").then((r) => r.ok ? r.json() : null).then(renderSettingsStatus).catch(() => {});
        })().catch(() => {});
    }

    init();
})();
