package com.eml.analyzer.analyzer;

import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.model.ForensicTimelineEvent;
import com.eml.analyzer.model.IocGraphData;
import com.eml.analyzer.model.IocGraphData.GraphEdge;
import com.eml.analyzer.model.IocGraphData.GraphNode;
import com.eml.analyzer.model.IpEnrichment;
import com.eml.analyzer.model.RdapDomainInfo;
import com.eml.analyzer.model.ReceivedHop;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Builds:
 * 1. A forensically sound timeline explicitly separating Reported Timestamp, MTA Event Time,
 *    External Lookup Time (non-historical), and Analysis Time.
 * 2. An evidence-driven IOC Relationship Graph (strictly separate from the Mail Routing Graph).
 */
@Component
public class RoutingTimelineAnalyzer {

    private static final Pattern TZ_COMMENT_STRIP = Pattern.compile("\\s*\\([^)]*\\)\\s*$");

    public ZonedDateTime parseRfc2822Timestamp(String rawTs) {
        if (rawTs == null || rawTs.isBlank() || "—".equals(rawTs)) return null;
        String cleaned = TZ_COMMENT_STRIP.matcher(rawTs.trim()).replaceAll("").trim().replaceAll("\\s+", " ");
        try {
            return ZonedDateTime.parse(cleaned, DateTimeFormatter.RFC_1123_DATE_TIME);
        } catch (Exception ignored) {
        }
        try {
            return ZonedDateTime.parse(cleaned, DateTimeFormatter.ofPattern("EEE, d MMM yyyy HH:mm:ss Z", Locale.ENGLISH));
        } catch (Exception ignored) {
        }
        try {
            return ZonedDateTime.parse(cleaned, DateTimeFormatter.ofPattern("d MMM yyyy HH:mm:ss Z", Locale.ENGLISH));
        } catch (Exception ignored) {
        }
        return null;
    }

    public List<ForensicTimelineEvent> buildTimeline(
            String dateHeader,
            List<ReceivedHop> hops,
            List<RdapDomainInfo> rdapChecks,
            String analyzedAt,
            boolean airGapped
    ) {
        List<ForensicTimelineEvent> events = new ArrayList<>();
        int seq = 1;

        ZonedDateTime claimedDate = parseRfc2822Timestamp(dateHeader);
        if (dateHeader != null && !dateHeader.isBlank()) {
            events.add(new ForensicTimelineEvent(
                    seq++,
                    "REPORTED_TIMESTAMP",
                    dateHeader,
                    "Sender MUA (Date Header)",
                    "Sender-claimed composition timestamp",
                    null,
                    false,
                    "Self-reported by sender client; trivially forgeable."
            ));
        }

        ZonedDateTime firstHopTime = null;
        for (ReceivedHop hop : hops) {
            ZonedDateTime hopTime = parseRfc2822Timestamp(hop.timestamp());
            if (firstHopTime == null && hopTime != null) {
                firstHopTime = hopTime;
                if (claimedDate != null) {
                    long headerSkew = Duration.between(claimedDate, firstHopTime).getSeconds();
                    if (Math.abs(headerSkew) > 3600) {
                        events.add(new ForensicTimelineEvent(
                                seq++,
                                "EVENT_TIME",
                                hop.timestamp(),
                                "Date vs First Hop",
                                "Significant discrepancy between Date header and first MTA hop (" + headerSkew + "s)",
                                headerSkew,
                                true,
                                "May indicate forged Date header or misconfigured sender clock."
                        ));
                    }
                }
            }

            String ipStr = hop.ipAddresses().isEmpty() ? hop.fromHost() : hop.ipAddresses().get(0).ip();
            events.add(new ForensicTimelineEvent(
                    seq++,
                    "EVENT_TIME",
                    hop.timestamp(),
                    "MTA Hop #" + hop.hopNumber() + " (" + ipStr + ")",
                    "Received from " + hop.fromHost() + " by " + hop.byHost(),
                    hop.delaySeconds(),
                    hop.clockSkewDetected(),
                    hop.clockSkewDetected()
                            ? "CLOCK_SKEW: negative delta (" + hop.delaySeconds() + "s) relative to prior hop."
                            : "Transit timestamp recorded by receiving MTA."
            ));
        }

        if (!airGapped) {
            for (RdapDomainInfo rdap : rdapChecks) {
                if (rdap.queried() && rdap.found()) {
                    events.add(new ForensicTimelineEvent(
                            seq++,
                            "EXTERNAL_LOOKUP",
                            rdap.lookupTimestamp(),
                            "Live RDAP (" + rdap.domain() + ")",
                            "Domain registration recorded as " + rdap.registrationDate() + " (current age: " + rdap.ageDays() + " days)",
                            null,
                            rdap.newlyRegistered(),
                            "Live lookup reflects current registry state at analysis time, not historical delivery-time state."
                    ));
                }
            }
        }

        events.add(new ForensicTimelineEvent(
                seq,
                "ANALYSIS_TIME",
                analyzedAt,
                "Email Forensics Workbench",
                airGapped ? "Completed offline static forensic analysis (AIR-GAPPED)" : "Completed full forensic analysis with live enrichment",
                null,
                false,
                "Workbench execution timestamp."
        ));

        return events;
    }

    public IocGraphData buildIocRelationshipGraph(
            String sourceName,
            int riskScore,
            AddressInfo from,
            AddressInfo returnPath,
            AddressInfo replyTo,
            boolean hasDomainMismatch,
            List<ReceivedHop> hops,
            List<ExtractedLink> links,
            List<AttachmentInfo> attachments
    ) {
        Map<String, GraphNode> nodes = new LinkedHashMap<>();
        List<GraphEdge> edges = new ArrayList<>();

        String emailNodeId = "email:artifact";
        String emailSev = riskScore >= 75 ? "CRITICAL" : (riskScore >= 50 ? "HIGH" : (riskScore >= 25 ? "MEDIUM" : "LOW"));
        nodes.put(emailNodeId, new GraphNode(emailNodeId, "EMAIL", sourceName, emailSev));

        addDomainNode(nodes, edges, emailNodeId, from, "CLAIMS_FROM", hasDomainMismatch ? "HIGH" : "LOW");
        addDomainNode(nodes, edges, emailNodeId, returnPath, "RETURN_PATH", hasDomainMismatch ? "HIGH" : "LOW");
        addDomainNode(nodes, edges, emailNodeId, replyTo, "REPLY_TO", hasDomainMismatch ? "HIGH" : "LOW");

        for (ReceivedHop hop : hops) {
            for (IpEnrichment ip : hop.enrichedIps()) {
                if (ip.internal()) continue;
                String ipId = "ip:" + ip.ip();
                boolean ipBad = (ip.spamhaus() != null && ip.spamhaus().listed())
                        || (ip.virusTotal() != null && ip.virusTotal().malicious() > 0)
                        || (ip.abuseIpDb() != null && (ip.abuseIpDb().abuseConfidenceScore() >= 25 || ip.abuseIpDb().isTor()));
                nodes.putIfAbsent(ipId, new GraphNode(ipId, "IP", ip.ip(), ipBad ? "CRITICAL" : "INFO"));
                edges.add(new GraphEdge(emailNodeId, ipId, "RELAYED_VIA_HOP_" + hop.hopNumber()));

                if (ip.asn() != null && !ip.asn().isBlank() && !"N/A".equalsIgnoreCase(ip.asn()) && !"PRIVATE".equalsIgnoreCase(ip.asn())) {
                    String asnId = "asn:" + ip.asn();
                    nodes.putIfAbsent(asnId, new GraphNode(asnId, "ASN", ip.asn(), "INFO"));
                    edges.add(new GraphEdge(ipId, asnId, "ANNOUNCED_BY"));
                }
            }
        }

        int linkIdx = 0;
        for (ExtractedLink link : links) {
            if (linkIdx >= 12) break;
            String urlId = "url:" + (++linkIdx);
            boolean bad = link.deceptiveMismatch() || (link.urlHaus() != null && link.urlHaus().listed()) || link.punycodeHost();
            String shortLbl = link.defangedUrl().length() > 42 ? link.defangedUrl().substring(0, 42) + "..." : link.defangedUrl();
            nodes.put(urlId, new GraphNode(urlId, "URL", shortLbl, bad ? "CRITICAL" : "INFO"));
            edges.add(new GraphEdge(emailNodeId, urlId, link.deceptiveMismatch() ? "DECEPTIVE_LINK" : "CONTAINS_URL"));

            if (link.targetHost() != null && !link.targetHost().isBlank()) {
                String hostId = "domain:" + link.targetHost().toLowerCase(Locale.ROOT);
                nodes.putIfAbsent(hostId, new GraphNode(hostId, "DOMAIN", link.targetHost(), bad ? "HIGH" : "INFO"));
                edges.add(new GraphEdge(urlId, hostId, "RESOLVES_HOST"));
            }
        }

        for (AttachmentInfo att : attachments) {
            String attId = "att:" + att.sha256().substring(0, 12);
            String shaId = "sha256:" + att.sha256().substring(0, 16);
            String sev = att.suspicious() ? "CRITICAL" : "LOW";
            nodes.putIfAbsent(attId, new GraphNode(attId, "ATTACHMENT", att.filename().replace("\u202E", "[RTLO]"), sev));
            edges.add(new GraphEdge(emailNodeId, attId, "HAS_ATTACHMENT"));

            nodes.putIfAbsent(shaId, new GraphNode(shaId, "HASH", "SHA256:" + att.sha256().substring(0, 16), sev));
            edges.add(new GraphEdge(attId, shaId, "IDENTIFIED_BY"));
        }

        return new IocGraphData(new ArrayList<>(nodes.values()), edges);
    }

    private void addDomainNode(
            Map<String, GraphNode> nodes,
            List<GraphEdge> edges,
            String emailNodeId,
            AddressInfo info,
            String relation,
            String severity
    ) {
        if (info == null || !info.present() || info.domain() == null) return;
        String id = "domain:" + info.domain().toLowerCase(Locale.ROOT);
        nodes.putIfAbsent(id, new GraphNode(id, "DOMAIN", info.domain(), severity));
        edges.add(new GraphEdge(emailNodeId, id, relation));
    }
}
