package com.eml.analyzer.analyzer;

import com.eml.analyzer.model.AddressInfo;
import com.eml.analyzer.model.AttachmentInfo;
import com.eml.analyzer.model.AuthProtocolStatus;
import com.eml.analyzer.model.AuthResults;
import com.eml.analyzer.model.AuthState;
import com.eml.analyzer.model.DkimVerificationResult;
import com.eml.analyzer.model.DmarcEvaluationResult;
import com.eml.analyzer.model.DomainMismatchWarning;
import com.eml.analyzer.model.LiveDnsReport;
import com.eml.analyzer.util.DomainUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Deterministic, offline content-level phishing detectors that feed the existing six-category scoring engine
 * ({@code RiskScoringService}). This class performs no network I/O and never renders, executes, or installs content.
 *
 * <h2>Detectors</h2>
 * <ul>
 *   <li>{@code ATT-MOBILECONFIG} — Apple configuration profile attachment (filename suffix, case-insensitive).</li>
 *   <li>{@code CNT-BRAND-IMPERSONATION} — a recognizable brand is referenced in message content while the sender's
 *       registrable From domain (eTLD+1) is not on that brand's official domain allowlist.</li>
 *   <li>{@code CNT-BILLING-LURE} — a billing / account-action lure corroborated by sender-domain or authentication
 *       inconsistency. Billing language alone never triggers this detector.</li>
 * </ul>
 *
 * <h2>Brand matching</h2>
 * Brand tokens are matched with letter/digit boundaries {@code (?<![\p{L}\p{N}])...(?![\p{L}\p{N}])}, so
 * {@code pineapple}, {@code applet}, {@code microsoftware}, or {@code dhl2026} never match, while
 * {@code Microsoft_Profile.mobileconfig} or {@code paypal-logo.png} do. Generic dictionary words that double as
 * product names ({@code office}, {@code live}, {@code outlook}, {@code prime}) are intentionally NOT brand tokens.
 * Email addresses are stripped from body text before matching so that recipient/sender addresses quoted in the body
 * do not count as brand references.
 */
public final class PhishingContentAnalyzer {

    /** Content surfaces extracted by the MIME parser that are inspected for brand references and lure phrases. */
    public record PhishingContentSignals(
            String subject,
            String plainTextBody,
            String htmlVisibleText,
            List<String> imageAltTexts,
            List<String> imageFilenames
    ) {
        public static PhishingContentSignals empty() {
            return new PhishingContentSignals("", "", "", List.of(), List.of());
        }

        public PhishingContentSignals {
            subject = subject != null ? subject : "";
            plainTextBody = plainTextBody != null ? plainTextBody : "";
            htmlVisibleText = htmlVisibleText != null ? htmlVisibleText : "";
            imageAltTexts = imageAltTexts != null ? List.copyOf(imageAltTexts) : List.of();
            imageFilenames = imageFilenames != null ? List.copyOf(imageFilenames) : List.of();
        }
    }

    /** One brand detected in the message together with every surface where it was observed. */
    public record BrandReference(String brand, List<String> surfaces) {}

    public record BrandImpersonationMatch(
            List<BrandReference> brands,
            String fromDomain,
            String registrableFromDomain,
            Map<String, List<String>> officialDomainSample,
            String explanation
    ) {
        public List<String> brandNames() {
            return brands.stream().map(BrandReference::brand).toList();
        }
    }

    public record BillingLureMatch(
            String severity,
            int baseWeight,
            List<String> phrases,
            List<String> strongInconsistencies,
            List<String> contextualWeaknesses,
            String explanation
    ) {}

    public record MobileConfigMatch(List<String> filenames, List<String> sha256s) {}

    private record BrandDefinition(String name, Pattern pattern, Set<String> officialDomains) {}

    /**
     * Centralized official-domain allowlist (registrable domains, lowercase ASCII). A From domain is official for a
     * brand when its registrable domain (eTLD+1, via {@link DomainUtils#extractRegistrableDomain}) is in this set;
     * subdomains such as {@code mail.billing.microsoft.com} therefore resolve to {@code microsoft.com}. Lookalikes such as
     * {@code microsoft-security.example} have a different registrable domain and are never official.
     * Note: free-mail domains (e.g. {@code outlook.com}, {@code gmail.com}) are listed because the brand operates them,
     * but anyone can register a mailbox there — allowlist membership only suppresses the brand/domain MISMATCH rule;
     * it is not a statement that the message is safe.
     */
    private static final List<BrandDefinition> BRANDS = List.of(
            brand("Microsoft", "microsoft|office[\\s_-]*365|microsoft[\\s_-]*365",
                    "microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "hotmail.com",
                    "onmicrosoft.com", "msn.com", "azure.com", "microsoftonline.com", "sharepoint.com",
                    "visualstudio.com", "skype.com", "microsoftstore.com", "xbox.com"),
            brand("Apple", "apple|icloud|itunes",
                    "apple.com", "icloud.com", "me.com", "mac.com", "itunes.com", "cdn-apple.com", "apple.news"),
            brand("PayPal", "paypal",
                    "paypal.com", "paypal.me", "paypal-communication.com", "paypal-communications.com",
                    "braintreepayments.com", "venmo.com"),
            brand("Google", "google|gmail",
                    "google.com", "gmail.com", "googlemail.com", "youtube.com", "withgoogle.com", "abc.xyz",
                    "android.com", "appspot.com", "googleusercontent.com", "google.co.uk"),
            brand("Amazon", "amazon",
                    "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.ca",
                    "amazon.co.jp", "amazon.com.au", "amazon.com.br", "amazon.in", "amazonses.com", "amazonaws.com",
                    "primevideo.com", "aws.com"),
            brand("Netflix", "netflix",
                    "netflix.com", "netflix.net", "nflxso.net", "nflxext.com", "nflximg.net"),
            brand("DHL", "dhl",
                    "dhl.com", "dhl.de", "dhl.co.uk", "dhl-news.com", "dpdhl.com", "dhl.fr", "dhl.nl")
    );

    /** Billing/account lure phrases. Multi-word only; isolated words like "billing" or "payment" never count. */
    private static final List<String> LURE_PHRASES = List.of(
            "billing information", "payment method", "service terms", "update your payment", "account suspended",
            "review your billing", "verify your billing", "account has been suspended", "subscription suspended",
            "avoid service interruption", "updated service terms", "payment details", "billing details",
            "update your billing", "payment information"
    );

    /** Explicit account-action / suspension phrases: a single one constitutes a meaningful lure on its own. */
    private static final Set<String> ACTION_PHRASES = Set.of(
            "update your payment", "account suspended", "review your billing", "verify your billing",
            "account has been suspended", "subscription suspended", "avoid service interruption", "update your billing"
    );

    private static final int MAX_INSPECT_CHARS = 128 * 1024;

    private static final Map<String, Pattern> LURE_PATTERNS = buildLurePatterns();

    private static final Pattern EMAIL_ADDRESS = Pattern.compile(
            "(?iu)(?<![\\p{L}\\p{N}._%+'-])[\\p{L}\\p{N}._%+'-]++@[\\p{L}\\p{N}.-]++"
    );
    private static final Pattern WS = Pattern.compile("[\\s\\u00A0]++");

    private static Map<String, Pattern> buildLurePatterns() {
        Map<String, Pattern> map = new LinkedHashMap<>();
        for (String phrase : LURE_PHRASES) {
            map.put(phrase, Pattern.compile("(?<![\\p{L}\\p{N}])" + Pattern.quote(phrase) + "(?![\\p{L}\\p{N}])"));
        }
        return Map.copyOf(map);
    }

    private static BrandDefinition brand(String name, String tokenAlternation, String... domains) {
        Pattern p = Pattern.compile("(?iu)(?<![\\p{L}\\p{N}])(?:" + tokenAlternation + ")(?![\\p{L}\\p{N}])");
        return new BrandDefinition(name, p, Set.of(domains));
    }

    /** Exposes the documented allowlist (read-only) for reporting and tests. */
    public static Map<String, Set<String>> officialDomainAllowlist() {
        Map<String, Set<String>> m = new LinkedHashMap<>();
        for (BrandDefinition b : BRANDS) m.put(b.name(), b.officialDomains());
        return m;
    }

    // ---------------------------------------------------------------------------------------------
    // ATT-MOBILECONFIG
    // ---------------------------------------------------------------------------------------------

    public static boolean isMobileConfigFilename(String filename) {
        if (filename == null) return false;
        String cleaned = filename.replaceAll("[\\u202E\\u202D\\u200F\\u200E\\u200B]", "").trim()
                .replaceAll("[.\\s]+$", "");
        return cleaned.toLowerCase(Locale.ROOT).endsWith(".mobileconfig");
    }

    public Optional<MobileConfigMatch> detectMobileConfig(List<AttachmentInfo> attachments) {
        if (attachments == null || attachments.isEmpty()) return Optional.empty();
        List<String> names = new ArrayList<>();
        List<String> hashes = new ArrayList<>();
        for (AttachmentInfo att : attachments) {
            if (isMobileConfigFilename(att.filename()) || isMobileConfigFilename(att.declaredFilename())) {
                names.add(att.filename());
                hashes.add(att.sha256());
            }
        }
        return names.isEmpty() ? Optional.empty() : Optional.of(new MobileConfigMatch(names, hashes));
    }

    // ---------------------------------------------------------------------------------------------
    // CNT-BRAND-IMPERSONATION
    // ---------------------------------------------------------------------------------------------

    public List<BrandReference> detectBrandReferences(PhishingContentSignals signals, List<AttachmentInfo> attachments) {
        PhishingContentSignals s = signals != null ? signals : PhishingContentSignals.empty();
        Map<String, Set<String>> surfaces = new LinkedHashMap<>();
        scanSurface(surfaces, "HTML body text", stripEmails(s.htmlVisibleText()));
        scanSurface(surfaces, "plain-text body", stripEmails(s.plainTextBody()));
        for (String alt : s.imageAltTexts()) scanSurface(surfaces, "image alt text", stripEmails(alt));
        for (String fn : s.imageFilenames()) scanSurface(surfaces, "image filename", fn);
        if (attachments != null) {
            for (AttachmentInfo att : attachments) {
                scanSurface(surfaces, "attachment filename", att.filename());
                if (att.declaredFilename() != null && !att.declaredFilename().equals(att.filename())) {
                    scanSurface(surfaces, "attachment filename", att.declaredFilename());
                }
            }
        }
        List<BrandReference> out = new ArrayList<>();
        for (BrandDefinition b : BRANDS) {
            Set<String> found = surfaces.get(b.name());
            if (found != null && !found.isEmpty()) out.add(new BrandReference(b.name(), List.copyOf(found)));
        }
        return out;
    }

    public Optional<BrandImpersonationMatch> detectBrandImpersonation(
            PhishingContentSignals signals, List<AttachmentInfo> attachments, AddressInfo from) {
        List<BrandReference> refs = detectBrandReferences(signals, attachments);
        if (refs.isEmpty()) return Optional.empty();

        String fromDomain = from != null && from.present() ? from.domain() : null;
        String registrable = normalizedRegistrable(fromDomain);

        // Sender domain is official for at least one referenced brand -> no brand/domain mismatch.
        if (registrable != null && refs.stream().anyMatch(r -> isOfficialFor(r.brand(), registrable))) {
            return Optional.empty();
        }

        Map<String, List<String>> sample = new LinkedHashMap<>();
        for (BrandReference r : refs) {
            sample.put(r.brand(), officialDomainsOf(r.brand()).stream().sorted().limit(5).toList());
        }
        String brandList = String.join(", ", refs.stream().map(BrandReference::brand).toList());
        String explanation = "Message content references " + brandList + " ("
                + String.join("; ", refs.stream().map(r -> r.brand() + " in " + String.join(", ", r.surfaces())).toList())
                + "), but the registrable From domain '" + (registrable != null ? registrable : "<missing>")
                + "' is not on the official domain allowlist for "
                + (refs.size() == 1 ? "that brand" : "any of those brands")
                + ". A familiar display name or brand logo does not establish domain authenticity.";
        return Optional.of(new BrandImpersonationMatch(refs, fromDomain, registrable, sample, explanation));
    }

    // ---------------------------------------------------------------------------------------------
    // CNT-BILLING-LURE
    // ---------------------------------------------------------------------------------------------

    public List<String> detectLurePhrases(PhishingContentSignals signals) {
        PhishingContentSignals s = signals != null ? signals : PhishingContentSignals.empty();
        StringBuilder sb = new StringBuilder();
        sb.append(' ').append(s.subject()).append(' ').append(s.plainTextBody()).append(' ').append(s.htmlVisibleText());
        for (String alt : s.imageAltTexts()) sb.append(' ').append(alt);
        String combined = sb.length() > MAX_INSPECT_CHARS ? sb.substring(0, MAX_INSPECT_CHARS) : sb.toString();
        String norm = WS.matcher(combined.toLowerCase(Locale.ROOT)).replaceAll(" ");
        List<String> hits = new ArrayList<>();
        for (Map.Entry<String, Pattern> entry : LURE_PATTERNS.entrySet()) {
            if (entry.getValue().matcher(norm).find()) hits.add(entry.getKey());
        }
        return hits;
    }

    public Optional<BillingLureMatch> detectBillingLure(
            PhishingContentSignals signals,
            AddressInfo from,
            List<DomainMismatchWarning> domainWarnings,
            AuthResults auth,
            List<DkimVerificationResult> dkimVerifications,
            LiveDnsReport liveDns,
            Optional<BrandImpersonationMatch> brandMatch,
            List<BrandReference> brandRefs
    ) {
        List<String> phrases = detectLurePhrases(signals);
        boolean meaningful = phrases.size() >= 2 || phrases.stream().anyMatch(ACTION_PHRASES::contains);
        if (!meaningful) return Optional.empty();

        String fromRegistrable = normalizedRegistrable(from != null && from.present() ? from.domain() : null);
        boolean fromOfficialForAnyBrand = fromRegistrable != null && BRANDS.stream()
                .anyMatch(b -> b.officialDomains().contains(fromRegistrable));

        List<String> strong = new ArrayList<>();
        List<String> contextual = new ArrayList<>();

        if (brandMatch != null && brandMatch.isPresent()) {
            strong.add("CNT-BRAND-IMPERSONATION: " + String.join(", ", brandMatch.get().brandNames())
                    + " referenced from non-official domain " + brandMatch.get().registrableFromDomain());
        }
        if (domainWarnings != null) {
            for (DomainMismatchWarning w : domainWarnings) {
                if (!"HIGH".equalsIgnoreCase(w.severity()) || w.comparedFields() == null) continue;
                String cf = w.comparedFields();
                if (cf.contains("From") && cf.contains("Reply-To")) {
                    strong.add("From vs Reply-To domain mismatch (" + w.firstDomain() + " != " + w.secondDomain() + ")");
                } else if (cf.contains("From") && cf.contains("Return-Path")) {
                    if (!sameBrandOfficial(w.firstDomain(), w.secondDomain())) {
                        strong.add("From vs Return-Path domain mismatch (" + w.firstDomain() + " != " + w.secondDomain() + ")");
                    }
                }
            }
        }

        // Definite authentication failures (independent verification first, then historical MTA claims)
        if (auth != null) {
            AuthState indDmarc = AuthState.fromIndependentDmarc(auth.dmarcEvaluation());
            AuthState indDkim = AuthState.fromIndependentDkimList(dkimVerifications);
            AuthState indSpf = AuthState.fromIndependentSpf(liveDns != null ? liveDns.spf() : null);
            addIfFailure(strong, "independent SPF", indSpf);
            addIfFailure(strong, "independent DKIM", indDkim);
            addIfFailure(strong, "independent DMARC", indDmarc);
            addIfFailure(strong, "MTA-reported SPF", mtaState(auth.spf()));
            addIfFailure(strong, "MTA-reported DKIM", mtaState(auth.dkim()));
            addIfFailure(strong, "MTA-reported DMARC", mtaState(auth.dmarc()));

            // Contextual DMARC weakness (never treated as PASS, never sufficient for HIGH on its own)
            AuthProtocolStatus mtaDmarc = auth.dmarc();
            String rawMtaDmarc = mtaDmarc != null && mtaDmarc.status() != null ? mtaDmarc.status().trim().toUpperCase(Locale.ROOT) : "";
            boolean mtaDmarcHeaderPresent = mtaDmarc != null && mtaDmarc.sourceHeader() != null;
            boolean dmarcPassedSomewhere = indDmarc == AuthState.PASS || "PASS".equals(rawMtaDmarc);
            if ("BESTGUESSPASS".equals(rawMtaDmarc)) {
                contextual.add("MTA reported dmarc=bestguesspass (no DMARC record published; heuristic only, not a DMARC PASS)");
            } else if ("NONE".equals(rawMtaDmarc) && mtaDmarcHeaderPresent) {
                contextual.add("MTA reported dmarc=none (no enforceable DMARC result)");
            }
            if (indDmarc == AuthState.NONE) {
                contextual.add("independent DMARC discovery found no published policy for the From domain");
            } else if (!dmarcPassedSomewhere && contextual.isEmpty() && !fromOfficialForAnyBrand
                    && (indDmarc == AuthState.NOT_EVALUATED || indDmarc == AuthState.UNAVAILABLE)) {
                // Missing/unavailable DMARC is contextual only for non-brand senders; an official brand domain
                // whose DNS simply could not be queried (e.g. offline mode) must not be penalized.
                contextual.add("DMARC result missing or unavailable (" + indDmarc + "); sender alignment could not be confirmed");
            }
        }

        if (strong.isEmpty() && contextual.isEmpty()) return Optional.empty();

        boolean high = !strong.isEmpty();
        String severity = high ? "HIGH" : "MEDIUM";
        int weight = high ? 20 : 14;
        String explanation = "Billing/account-action lure phrases (" + String.join(", ", phrases)
                + ") co-occur with sender-domain or authentication inconsistencies ("
                + String.join("; ", concat(strong, contextual))
                + "). Payment-update pressure from a sender whose identity cannot be tied to the referenced service is a"
                + " common credential- and card-harvesting pattern. Authentication weaknesses are contextual evidence,"
                + " not standalone proof of phishing.";
        return Optional.of(new BillingLureMatch(severity, weight, phrases, strong, contextual, explanation));
    }

    // ---------------------------------------------------------------------------------------------
    // helpers
    // ---------------------------------------------------------------------------------------------

    private static void scanSurface(Map<String, Set<String>> surfaces, String surface, String text) {
        if (text == null || text.isBlank()) return;
        String bounded = text.length() > MAX_INSPECT_CHARS ? text.substring(0, MAX_INSPECT_CHARS) : text;
        for (BrandDefinition b : BRANDS) {
            if (b.pattern().matcher(bounded).find()) {
                surfaces.computeIfAbsent(b.name(), k -> new LinkedHashSet<>()).add(surface);
            }
        }
    }

    private static String stripEmails(String text) {
        if (text == null || text.isEmpty()) return "";
        String bounded = text.length() > MAX_INSPECT_CHARS ? text.substring(0, MAX_INSPECT_CHARS) : text;
        if (bounded.indexOf('@') < 0) return bounded;
        return EMAIL_ADDRESS.matcher(bounded).replaceAll(" ");
    }

    private static String normalizedRegistrable(String domain) {
        if (domain == null || domain.isBlank()) return null;
        String ascii = DomainUtils.toAsciiDomain(domain);
        String reg = DomainUtils.extractRegistrableDomain(ascii);
        return reg != null ? reg.toLowerCase(Locale.ROOT) : null;
    }

    private static boolean isOfficialFor(String brand, String registrable) {
        return officialDomainsOf(brand).contains(registrable);
    }

    private static Set<String> officialDomainsOf(String brand) {
        for (BrandDefinition b : BRANDS) if (b.name().equals(brand)) return b.officialDomains();
        return Set.of();
    }

    private static boolean sameBrandOfficial(String d1, String d2) {
        String r1 = normalizedRegistrable(d1);
        String r2 = normalizedRegistrable(d2);
        if (r1 == null || r2 == null) return false;
        for (BrandDefinition b : BRANDS) {
            if (b.officialDomains().contains(r1) && b.officialDomains().contains(r2)) return true;
        }
        return false;
    }

    private static AuthState mtaState(AuthProtocolStatus st) {
        if (st == null) return AuthState.NOT_EVALUATED;
        return st.standardizedState() != null
                ? st.standardizedState()
                : AuthState.fromMtaReportedToken(st.status(), st.sourceHeader() != null);
    }

    private static void addIfFailure(List<String> out, String label, AuthState st) {
        if (st == AuthState.FAIL || st == AuthState.PERMERROR || st == AuthState.INVALID || st == AuthState.SOFTFAIL) {
            out.add(label + " = " + st);
        }
    }

    private static List<String> concat(List<String> a, List<String> b) {
        List<String> r = new ArrayList<>(a);
        r.addAll(b);
        return r;
    }
}
