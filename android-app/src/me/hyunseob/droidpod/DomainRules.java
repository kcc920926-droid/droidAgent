package me.hyunseob.droidpod;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import me.hyunseob.droidpod.browser.HostNames;

/**
 * URL domain rules for {@code open_url}. Supports exact domains (e.g.
 * {@code example.com}) and wildcard subdomain rules ({@code *.example.com},
 * which also matches the apex {@code example.com}) in either blocklist or
 * allowlist mode. Plain Java so it runs in the JVM tests.
 */
final class DomainRules {
    static final String MODE_BLOCKLIST = "blocklist";
    static final String MODE_ALLOWLIST = "allowlist";
    private static final int MAX_DOMAIN_LEN = 255;

    private DomainRules() {
    }

    /** Parses comma/whitespace-separated domain rules, dropping invalid entries. */
    static List<String> parse(String savedRules) {
        Set<String> out = new LinkedHashSet<>();
        if (savedRules == null || savedRules.isEmpty()) return new ArrayList<>();
        for (String piece : savedRules.split("[,\\s]+")) {
            String normalized = normalizeEntry(piece);
            if (!normalized.isEmpty()) out.add(normalized);
        }
        return new ArrayList<>(out);
    }

    static String normalizeEntry(String raw) {
        if (raw == null) return "";
        String s = raw.trim().toLowerCase(Locale.ROOT);
        if (s.isEmpty() || s.length() > MAX_DOMAIN_LEN) return "";
        boolean wildcard = s.startsWith("*.");
        String body = wildcard ? s.substring(2) : s;
        if (body.isEmpty() || body.contains("*") || body.contains("/") || body.contains(":")
                || body.contains("?") || body.contains("#") || body.contains("@")) {
            return "";
        }
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c <= 0x20 || c >= 0x7f || c == '\\') {
                // Allow Unicode IDNA labels; HostNames.comparable handles punycode mapping.
                if (c <= 0x20 || c == '\\' || c == 0x7f) return "";
            }
        }
        String host = HostNames.comparable(body);
        if (host.isEmpty() || host.startsWith(".") || host.endsWith(".") || host.contains("..")) return "";
        return wildcard ? "*." + host : host;
    }

    /** Whether {@code url} is allowed under {@code mode} and {@code savedRules}. */
    static boolean isAllowed(String url, String mode, String savedRules) {
        boolean allowMode = MODE_ALLOWLIST.equals(mode);
        List<String> rules = parse(savedRules);
        String host = SafeUrls.hostOf(url);
        if (host.isEmpty()) return !allowMode;
        boolean matched = false;
        for (String rule : rules) {
            if (matches(rule, host)) {
                matched = true;
                break;
            }
        }
        return allowMode ? matched : !matched;
    }

    private static boolean matches(String rule, String host) {
        if (rule.startsWith("*.")) {
            String base = rule.substring(2);
            return host.equals(base) || host.endsWith("." + base);
        }
        return host.equals(rule);
    }
}
