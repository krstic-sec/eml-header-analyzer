package com.eml.analyzer.util;

import com.eml.analyzer.model.IpEntry;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class IpAddressUtils {

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "(?<![0-9A-Za-z._/-])((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3})(?![0-9A-Za-z._-])"
    );
    private static final Pattern IPV6_BRACKET_PATTERN = Pattern.compile(
            "\\[(?:IPv6:)?([0-9a-fA-F:]+:[0-9a-fA-F:]+)\\]",
            Pattern.CASE_INSENSITIVE
    );

    private IpAddressUtils() {
    }

    public static List<IpEntry> extractIps(String rawText) {
        Map<String, IpEntry> uniqueIps = new LinkedHashMap<>();
        if (rawText == null || rawText.isBlank()) {
            return List.of();
        }

        Matcher ipv4Matcher = IPV4_PATTERN.matcher(rawText);
        while (ipv4Matcher.find()) {
            String ip = ipv4Matcher.group(1);
            uniqueIps.putIfAbsent(ip, new IpEntry(ip, "IPv4", isInternalIpv4(ip)));
        }

        Matcher ipv6Matcher = IPV6_BRACKET_PATTERN.matcher(rawText);
        while (ipv6Matcher.find()) {
            String candidate = ipv6Matcher.group(1).trim();
            if (isValidIpv6(candidate)) {
                uniqueIps.putIfAbsent(candidate, new IpEntry(candidate, "IPv6", isInternalIpv6(candidate)));
            }
        }

        return new ArrayList<>(uniqueIps.values());
    }

    public static boolean isInternalIpv4(String ip) {
        if (ip == null || !ip.contains(".")) return false;
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false;
        try {
            int first = Integer.parseInt(parts[0]);
            int second = Integer.parseInt(parts[1]);
            if (first == 10 || first == 127 || first == 0) return true;
            if (first == 172 && second >= 16 && second <= 31) return true;
            if (first == 192 && second == 168) return true;
            if (first == 169 && second == 254) return true; // link-local / cloud metadata
            if (first == 100 && second >= 64 && second <= 127) return true; // CGNAT
            if (first >= 224) return true; // multicast / reserved
            return false;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static boolean isValidIpv6(String candidate) {
        if (candidate == null || !candidate.contains(":")) return false;
        try {
            InetAddress addr = InetAddress.getByName(candidate);
            return addr.getAddress().length == 16;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isInternalIpv6(String ip) {
        if (ip == null || !ip.contains(":")) return false;
        String lower = ip.toLowerCase(Locale.ROOT);
        return lower.equals("::1")
                || lower.equals("::")
                || lower.startsWith("fe80:")
                || lower.startsWith("fc")
                || lower.startsWith("fd")
                || lower.startsWith("ff")
                || lower.startsWith("::ffff:");
    }

    /**
     * Strict SSRF check on resolved InetAddress (handles IPv4, IPv6, link-local, loopback,
     * site-local, CGNAT, multicast, cloud metadata, and IPv4-mapped IPv6 addresses).
     */
    public static boolean isBlockedForOutboundConnection(InetAddress addr) {
        if (addr == null) return true;
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }

        byte[] raw = addr.getAddress();
        if (addr instanceof Inet4Address || raw.length == 4) {
            return isBlockedIpv4Bytes(raw);
        }
        if (addr instanceof Inet6Address && raw.length == 16) {
            // Check ULA fc00::/7 (includes fd00:ec2::254 AWS metadata IPv6)
            int firstByte = raw[0] & 0xFF;
            if ((firstByte & 0xFE) == 0xFC) {
                return true;
            }
            // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
            boolean isV4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (raw[i] != 0) {
                    isV4Mapped = false;
                    break;
                }
            }
            if (isV4Mapped && (raw[10] & 0xFF) == 0xFF && (raw[11] & 0xFF) == 0xFF) {
                byte[] v4 = new byte[]{raw[12], raw[13], raw[14], raw[15]};
                return isBlockedIpv4Bytes(v4);
            }
            // Check 6to4 / Teredo / documentation ranges (2001:db8::/32)
            if (firstByte == 0x20 && (raw[1] & 0xFF) == 0x01 && (raw[2] & 0xFF) == 0x0D && (raw[3] & 0xFF) == 0xB8) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBlockedIpv4Bytes(byte[] raw) {
        int b0 = raw[0] & 0xFF;
        int b1 = raw[1] & 0xFF;
        int b2 = raw[2] & 0xFF;

        if (b0 == 0 || b0 == 10 || b0 == 127) return true;
        if (b0 == 100 && b1 >= 64 && b1 <= 127) return true; // RFC 6598 CGNAT
        if (b0 == 169 && b1 == 254) return true; // Link-local & AWS/GCP/Azure metadata
        if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
        if (b0 == 192 && b1 == 168) return true;
        if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) return true; // IETF / TEST-NET-1
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return true; // Benchmarking
        if (b0 == 198 && b1 == 51 && b2 == 100) return true; // TEST-NET-2
        if (b0 == 203 && b1 == 0 && b2 == 113) return true; // TEST-NET-3
        if (b0 >= 224) return true; // Multicast & Reserved
        return false;
    }
}
