package me.hyunseob.droidpod;

final class DomainRulesTest {
    static void run() {
        blocklist();
        allowlist();
        normalization();
    }

    private static void blocklist() {
        Check.that(DomainRules.isAllowed("https://example.com/a", DomainRules.MODE_BLOCKLIST, ""),
                "empty blocklist allows all");
        Check.that(!DomainRules.isAllowed("https://bank.example.com/login", DomainRules.MODE_BLOCKLIST, "bank.example.com"),
                "exact blocklist match blocks");
        Check.that(DomainRules.isAllowed("https://sub.bank.example.com/", DomainRules.MODE_BLOCKLIST, "bank.example.com"),
                "exact rule does not block subdomain");
        Check.that(!DomainRules.isAllowed("https://m.naver.com/foo", DomainRules.MODE_BLOCKLIST, "*.naver.com"),
                "wildcard blocks subdomain");
        Check.that(!DomainRules.isAllowed("https://naver.com/", DomainRules.MODE_BLOCKLIST, "*.naver.com"),
                "wildcard blocks apex");
        Check.that(DomainRules.isAllowed("https://notnaver.com/", DomainRules.MODE_BLOCKLIST, "*.naver.com"),
                "wildcard respects dot boundary");
        Check.that(DomainRules.isAllowed("mailto:test@example.com", DomainRules.MODE_BLOCKLIST, "*.example.com"),
                "opaque URI without host allowed in blocklist");
    }

    private static void allowlist() {
        Check.that(!DomainRules.isAllowed("https://example.com/", DomainRules.MODE_ALLOWLIST, ""),
                "empty allowlist blocks everything");
        Check.that(DomainRules.isAllowed("https://API.Example.COM:8443/v1", DomainRules.MODE_ALLOWLIST, "*.example.com"),
                "allowlist wildcard matches uppercase with port");
        Check.that(DomainRules.isAllowed("https://example.com/path", DomainRules.MODE_ALLOWLIST, "*.example.com"),
                "allowlist wildcard matches apex");
        Check.that(!DomainRules.isAllowed("https://evil.com/", DomainRules.MODE_ALLOWLIST, "*.example.com"),
                "allowlist blocks unlisted host");
        Check.that(!DomainRules.isAllowed("https://user@notexample.com/", DomainRules.MODE_ALLOWLIST, "*.example.com"),
                "allowlist rejects userinfo spoof");
        Check.that(!DomainRules.isAllowed("mailto:test@example.com", DomainRules.MODE_ALLOWLIST, "*.example.com"),
                "opaque URI without host blocked in allowlist");
    }

    private static void normalization() {
        Check.eq("[*.google.com, naver.com]",
                DomainRules.parse(" *.GOOGLE.com, naver.com, bad/path, *., *.a*b, naver.com ").toString(),
                "parse deduplicates, lowercases, and drops invalid entries");
    }
}
