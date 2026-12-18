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
    private static final Pattern IPV4_EXACT_PATTERN = Pattern.compile(
            "^(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$"
    );
    private static final Pattern IPV6_HEX_CHARS_ONLY = Pattern.compile("^[0-9a-fA-F:.]+$");
    private static final Pattern IPV6_BRACKET_PATTERN = Pattern.compile(
            "\\[(?:IPv6:)?([0-9a-fA-F:.]+:[0-9a-fA-F:.]+)\\]",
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

    public static boolean isIpLiteral(String host) {
        if (host == null || host.isBlank()) return false;
        String clean = host.trim();
        if (clean.startsWith("[") && clean.endsWith("]")) {
            clean = clean.substring(1, clean.length() - 1);
        }
        return IPV4_EXACT_PATTERN.matcher(clean).matches() || isValidIpv6(clean);
    }

    public static boolean isInternalIpv4(String ip) {
        if (ip == null || !ip.contains(".")) return false;
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false;
        try {
            byte[] raw = new byte[4];
            for (int i = 0; i < 4; i++) {
                int val = Integer.parseInt(parts[i]);
                if (val < 0 || val > 255) return false;
                raw[i] = (byte) val;
            }
            return isBlockedIpv4Bytes(raw);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static boolean isValidIpv6(String candidate) {
        if (candidate == null || !candidate.contains(":")) return false;
        String trimmed = candidate.trim();
        if (!IPV6_HEX_CHARS_ONLY.matcher(trimmed).matches()) return false;
        try {
            InetAddress addr = InetAddress.getByName(trimmed);
            int len = addr.getAddress().length;
            // Note: Java unwraps RFC 4291 IPv4-mapped IPv6 literals (::ffff:a.b.c.d) into 4-byte Inet4Address
            return len == 16 || len == 4;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isInternalIpv6(String ip) {
        if (!isValidIpv6(ip)) {
            if (ip == null || !ip.contains(":")) return false;
            String lower = ip.toLowerCase(Locale.ROOT);
            return lower.equals("::1") || lower.equals("::") || lower.startsWith("fe80:")
                    || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("ff")
                    || lower.startsWith("::ffff:");
        }
        try {
            return isBlockedForOutboundConnection(InetAddress.getByName(ip.trim()));
        } catch (Exception e) {
            return true;
        }
    }

    /**
     * Strict SSRF check on resolved InetAddress covering IPv4 and IPv6:
     * loopback, unspecified, RFC1918 private, link-local, site-local, CGNAT, cloud metadata,
     * multicast, reserved, documentation, ULA (fc00::/7), IPv4-mapped (::ffff:0:0/96),
     * IPv4-compatible (::/96), IPv4-translated (::ffff:0:0:0/96), NAT64 (64:ff9b::/96 & 64:ff9b:1::/48),
     * 6to4 (2002::/16), Teredo (2001:0000::/32), and discard-only (100::/64).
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
        if (raw == null) return true;
        if (addr instanceof Inet4Address || raw.length == 4) {
            return raw.length != 4 || isBlockedIpv4Bytes(raw);
        }
        if (addr instanceof Inet6Address || raw.length == 16) {
            if (raw.length != 16) return true;
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            int b2 = raw[2] & 0xFF;
            int b3 = raw[3] & 0xFF;

            // Unique Local Address fc00::/7 (includes AWS IPv6 IMDS fd00:ec2::254)
            if ((b0 & 0xFE) == 0xFC) {
                return true;
            }
            // Link-local fe80::/10 & Site-local fec0::/10 & Multicast ff00::/8
            if (b0 == 0xFE && ((b1 & 0xC0) == 0x80 || (b1 & 0xC0) == 0xC0)) {
                return true;
            }
            if (b0 == 0xFF) {
                return true;
            }
            // Discard-only 100::/64 (RFC 6666)
            if (b0 == 0x01 && b1 == 0x00 && allZero(raw, 2, 8)) {
                return true;
            }
            // IPv4-mapped ::ffff:a.b.c.d
            if (allZero(raw, 0, 10) && (raw[10] & 0xFF) == 0xFF && (raw[11] & 0xFF) == 0xFF) {
                return isBlockedIpv4Bytes(slice4(raw, 12));
            }
            // Deprecated IPv4-compatible ::a.b.c.d (first 12 bytes zero)
            if (allZero(raw, 0, 12)) {
                return isBlockedIpv4Bytes(slice4(raw, 12));
            }
            // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765 SIIT)
            if (allZero(raw, 0, 8) && (raw[8] & 0xFF) == 0xFF && (raw[9] & 0xFF) == 0xFF && raw[10] == 0 && raw[11] == 0) {
                return isBlockedIpv4Bytes(slice4(raw, 12));
            }
            // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) & local-use 64:ff9b:1::/48 (RFC 8215)
            if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) {
                if (allZero(raw, 4, 12)) {
                    return isBlockedIpv4Bytes(slice4(raw, 12));
                }
                if (raw[4] == 0x00 && (raw[5] & 0xFF) == 0x01) {
                    return true;
                }
            }
            // 6to4 2002::/16 (RFC 3056) embeds IPv4 in bytes 2..5
            if (b0 == 0x20 && b1 == 0x02) {
                return isBlockedIpv4Bytes(slice4(raw, 2));
            }
            // Teredo 2001:0000::/32 (RFC 4380) & Documentation 2001:db8::/32 (RFC 3849)
            if (b0 == 0x20 && b1 == 0x01) {
                if (b2 == 0x00 && b3 == 0x00) return true; // Teredo
                if (b2 == 0x0D && b3 == 0xB8) return true; // Documentation
            }
            return false;
        }
        return true;
    }

    private static boolean allZero(byte[] arr, int fromInclusive, int toExclusive) {
        for (int i = fromInclusive; i < toExclusive; i++) {
            if (arr[i] != 0) return false;
        }
        return true;
    }

    private static byte[] slice4(byte[] arr, int offset) {
        return new byte[]{arr[offset], arr[offset + 1], arr[offset + 2], arr[offset + 3]};
    }

    private static boolean isBlockedIpv4Bytes(byte[] raw) {
        int b0 = raw[0] & 0xFF;
        int b1 = raw[1] & 0xFF;
        int b2 = raw[2] & 0xFF;

        if (b0 == 0 || b0 == 10 || b0 == 127) return true;
        if (b0 == 100 && b1 >= 64 && b1 <= 127) return true; // RFC 6598 CGNAT & Alibaba Cloud metadata
        if (b0 == 169 && b1 == 254) return true; // Link-local & AWS/GCP/Azure/Oracle IMDS
        if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
        if (b0 == 192 && b1 == 168) return true;
        if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) return true; // IETF Protocol / TEST-NET-1
        if (b0 == 192 && b1 == 88 && b2 == 99) return true; // RFC 3068 6to4 Relay Anycast
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return true; // RFC 2544 Benchmarking
        if (b0 == 198 && b1 == 51 && b2 == 100) return true; // TEST-NET-2
        if (b0 == 203 && b1 == 0 && b2 == 113) return true; // TEST-NET-3
        if (b0 >= 224) return true; // Multicast, Reserved & Broadcast
        return false;
    }
}
