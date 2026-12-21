package com.eml.analyzer.util;

import com.eml.analyzer.analyzer.PhishingContentAnalyzer;
import com.eml.analyzer.model.ExtractedLink;
import com.eml.analyzer.security.ArchiveSafetyGuard;
import com.eml.analyzer.service.BodyAndAttachmentParserService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Deterministic unit & integration regression suite for Guava Mozilla Public Suffix List (PSL)
 * registrable domain ({@code eTLD+1}) extraction in {@link DomainUtils}.
 */
class DomainUtilsPslTest {

    @Test
    void privateSectionPolicyToggleRemainsExplicitlyDisabled() {
        assertThat(DomainUtils.PSL_PRIVATE_SECTION_ENABLED).isFalse();
    }

    @ParameterizedTest
    @CsvSource({
            // Standard gTLDs & ccTLDs
            "example.com, example.com",
            "sub.mail.example.com, example.com",
            "a.b.c.d.example.org, example.org",
            "EXAMPLE.COM., example.com",
            "  Sub.Example.Co.Uk.  , example.co.uk",
            // Multi-part ICANN registry suffixes previously or newly supported via Mozilla PSL
            "example.co.uk, example.co.uk",
            "login.portal.example.co.uk, example.co.uk",
            "example.com.au, example.com.au",
            "mail.example.com.au, example.com.au",
            "example.co.jp, example.co.jp",
            "auth.example.co.jp, example.co.jp",
            "example.co.rs, example.co.rs",
            "mail.gov.rs, mail.gov.rs",
            "portal.ministry.gov.uk, ministry.gov.uk",
            "shop.example.com.br, example.com.br",
            "bank.example.co.nz, example.co.nz",
            "corp.example.co.za, example.co.za",
            // Multi-part ccTLD / municipality suffixes beyond the legacy 20-entry set
            "portal.example.k12.ca.us, example.k12.ca.us",
            "mail.example.pvt.k12.ma.us, example.pvt.k12.ma.us",
            "service.example.tokyo.jp, example.tokyo.jp",
            "host.sub.example.com.sg, example.com.sg",
            "app.example.co.kr, example.co.kr",
            "secure.example.com.tw, example.com.tw"
    })
    void resolvesIcannRegistryDomainsAndDeepSubdomains(String input, String expected) {
        assertThat(DomainUtils.extractRegistrableDomain(input)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({
            // PSL wildcard rule "*.ck" with exception "!www.ck"
            "foo.bar.ck, foo.bar.ck",
            "sub.foo.bar.ck, foo.bar.ck",
            "www.ck, www.ck",
            "sub.www.ck, www.ck",
            // PSL wildcard rule "*.kawasaki.jp" with exception "!city.kawasaki.jp"
            "shop.ward.kawasaki.jp, shop.ward.kawasaki.jp",
            "sub.shop.ward.kawasaki.jp, shop.ward.kawasaki.jp",
            "city.kawasaki.jp, city.kawasaki.jp",
            "portal.city.kawasaki.jp, city.kawasaki.jp"
    })
    void respectsPslWildcardsAndExceptionRules(String input, String expected) {
        assertThat(DomainUtils.extractRegistrableDomain(input)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({
            // Unicode IDNs & Punycode labels
            "münchen.de, xn--mnchen-3ya.de",
            "mail.münchen.de, xn--mnchen-3ya.de",
            "xn--mnchen-3ya.de, xn--mnchen-3ya.de",
            "sub.xn--mnchen-3ya.de, xn--mnchen-3ya.de",
            "bücher.co.uk, xn--bcher-kva.co.uk",
            "login.bücher.co.uk, xn--bcher-kva.co.uk",
            "例え.jp, xn--r8jz45g.jp",
            "mail.例え.jp, xn--r8jz45g.jp",
            // Fullwidth dot normalization (IDNA2003 / UTS #46 label separator)
            "mail\u3002example\uFF0Eco\uFF61uk, example.co.uk"
    })
    void normalizesValidUnicodeAndPunycodeIdnsToLowercaseAscii(String input, String expected) {
        assertThat(DomainUtils.extractRegistrableDomain(input)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            // Bare ICANN public suffixes (single and multi-label, plus wildcard public suffixes)
            "com",
            "org",
            "uk",
            "co.uk",
            "gov.uk",
            "com.au",
            "co.jp",
            "co.rs",
            "k12.ca.us",
            "bar.ck",
            "ward.kawasaki.jp",
            "xn--p1ai",
            // Single-label hostnames
            "localhost",
            "intranet",
            // IPv4 and IPv6 literals / all-numeric TLD labels
            "93.184.216.34",
            "127.0.0.1",
            "192.168.1.1",
            "foo.123",
            "[2001:db8::1]",
            "2001:db8::1",
            "::1",
            // Malformed Punycode labels
            "xn--.com",
            "xn---.com",
            "xn--a.com",
            "sub.xn--.co.uk",
            "xn--invalid-.com",
            // Malformed dots, delimiters, URLs, emails, ports, whitespace, control chars
            ".",
            "..",
            ".example.com",
            "example.com..",
            "a..b.com",
            "-leadinghyphen.com",
            "trailinghyphen-.com",
            "user@example.com",
            "https://example.com",
            "example.com/login",
            "example.com:8080",
            "example.com?x=1",
            "example.com#frag",
            "exam ple.com",
            "example\t.com"
    })
    @NullAndEmptySource
    void rejectsBarePublicSuffixesIpLiteralsAndMalformedInputs(String invalid) {
        assertThat(DomainUtils.extractRegistrableDomain(invalid)).isNull();
        if (invalid != null) {
            assertThat(DomainUtils.extractRegistrableDomain("   ")).isNull();
        }
    }

    @Test
    void rejectsOverlongDomainsExceeding253AsciiChars() {
        String label63 = "a".repeat(63);
        // 63 * 4 + 3 dots = 255 chars > 253
        String overlong = label63 + "." + label63 + "." + label63 + "." + label63;
        assertThat(DomainUtils.extractRegistrableDomain(overlong)).isNull();
    }

    @ParameterizedTest
    @CsvSource({
            // RFC 2606 / RFC 6761 synthetic & unlisted TLDs via Mozilla PSL Rule #2 prevailing '*' fallback
            "microsoft-security.example, microsoft-security.example",
            "login.microsoft-security.example, microsoft-security.example",
            "a.b.evil.example, evil.example",
            "mx.recipient.invalid, recipient.invalid",
            "mail.corp.unlistedgtld, corp.unlistedgtld"
    })
    void fallsBackToLastTwoLabelsForUnlistedAndReservedTlds(String input, String expected) {
        assertThat(DomainUtils.extractRegistrableDomain(input)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({
            // PSL PRIVATE section must remain disabled (ICANN Registry-only)
            "withgoogle.com, withgoogle.com",
            "events.withgoogle.com, withgoogle.com",
            "appspot.com, appspot.com",
            "my-tenant-app.appspot.com, appspot.com",
            "googleusercontent.com, googleusercontent.com",
            "doc-0s-2c.googleusercontent.com, googleusercontent.com",
            "amazonaws.com, amazonaws.com",
            "s3.us-east-1.amazonaws.com, amazonaws.com",
            "azurewebsites.net, azurewebsites.net",
            "phish-app.azurewebsites.net, azurewebsites.net",
            "github.io, github.io",
            "project.github.io, github.io",
            "cloudfront.net, cloudfront.net",
            "d111111abcdef8.cloudfront.net, cloudfront.net"
    })
    void treatsMultiTenantPrivateHostingDomainsUsingIcannRegistryBoundary(String input, String expected) {
        assertThat(DomainUtils.extractRegistrableDomain(input)).isEqualTo(expected);
    }

    @Test
    void everyOfficialBrandAllowlistDomainEqualsItsOwnRegistrableDomain() {
        Map<String, Set<String>> allowlist = PhishingContentAnalyzer.officialDomainAllowlist();
        assertThat(allowlist).isNotEmpty();

        int count = 0;
        for (Map.Entry<String, Set<String>> entry : allowlist.entrySet()) {
            String brand = entry.getKey();
            for (String officialDomain : entry.getValue()) {
                count++;
                String extracted = DomainUtils.extractRegistrableDomain(officialDomain);
                assertThat(extracted)
                        .as("Brand %s official allowlist entry '%s' must be an exact ICANN eTLD+1", brand, officialDomain)
                        .isEqualTo(officialDomain);
                assertThat(DomainUtils.extractRegistrableDomain("mail.notify." + officialDomain))
                        .as("Subdomain of %s official domain '%s' must collapse to '%s'", brand, officialDomain, officialDomain)
                        .isEqualTo(officialDomain);
            }
        }
        assertThat(count).isGreaterThanOrEqualTo(61);
    }

    @Test
    void bodyParserFlagsDeceptiveAnchorWhenHrefTargetsIpLiteralAndTextClaimsBrandDomain() {
        BodyAndAttachmentParserService bodyParser = new BodyAndAttachmentParserService(new ArchiveSafetyGuard());
        String rawBody = """
                <html><body>
                  <a href="http://93.184.216.34/login">https://microsoft.com/login</a>
                  <a href="http://93.184.216.34/portal">http://93.184.216.34/portal</a>
                </body></html>
                """;
        List<com.eml.analyzer.model.HeaderEntry> headers = List.of(
                new com.eml.analyzer.model.HeaderEntry("Content-Type", "text/html; charset=UTF-8", 1, 1)
        );

        BodyAndAttachmentParserService.BodyAnalysis analysis = bodyParser.parse(headers, rawBody);
        assertThat(analysis.links()).hasSize(2);

        ExtractedLink deceptiveIpLink = analysis.links().stream()
                .filter(l -> l.displayText().contains("microsoft.com"))
                .findFirst()
                .orElseThrow();
        assertThat(deceptiveIpLink.targetHost()).isEqualTo("93.184.216.34");
        assertThat(deceptiveIpLink.displayHost()).isEqualTo("microsoft.com");
        assertThat(deceptiveIpLink.deceptiveMismatch()).isTrue();

        ExtractedLink matchingIpLink = analysis.links().stream()
                .filter(l -> l.displayText().contains("93.184.216.34"))
                .findFirst()
                .orElseThrow();
        assertThat(matchingIpLink.deceptiveMismatch()).isFalse();
    }

    @Test
    void malformedPunycodeSenderStillTriggersBrandImpersonationSafelyWithNullRegistrableDomain() {
        PhishingContentAnalyzer analyzer = new PhishingContentAnalyzer();
        var from = DomainUtils.parseAddress("alert@xn--icrosoft-t7a.com");
        assertThat(from.domain()).isEqualTo("xn--icrosoft-t7a.com");
        assertThat(from.registrableDomain()).isNull();

        var match = analyzer.detectBrandImpersonation(
                new PhishingContentAnalyzer.PhishingContentSignals("", "Your Microsoft account notice.", "", List.of(), List.of()),
                List.of(),
                from
        );
        assertThat(match).isPresent();
        assertThat(match.get().registrableFromDomain()).isNull();
    }
}
