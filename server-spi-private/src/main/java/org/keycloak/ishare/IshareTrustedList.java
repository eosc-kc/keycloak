package org.keycloak.ishare;

import java.net.HttpURLConnection;
import java.security.cert.CertificateException;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;

import org.jboss.logging.Logger;
import org.keycloak.common.util.Time;
import org.keycloak.representations.JsonWebToken;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

public class IshareTrustedList {
    private static final Logger logger = Logger.getLogger(IshareTrustedList.class);

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Response(String trustedListToken) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Authority(String certificateFingerprint, String validity, String status) {
    }

    static final class Token extends JsonWebToken {
        @JsonProperty("trustedList")
        public List<Authority> authorities;
    }

    record Source(String realm, String registryUrl, String registryId, String callerId,
                  Set<String> registryRoots) {
    }

    record Snapshot(Set<String> fingerprints, long expiresAt) {
    }

    private static final Map<Source, IshareTrustedList> CACHE = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<Source, IshareTrustedList> eldest) {
                    return size() > 256;
                }
            });
    private Snapshot current;

    static Set<String> get(Source source, Callable<Snapshot> fetch) throws Exception {
        return CACHE.computeIfAbsent(source, ignored -> new IshareTrustedList()).getOrRefresh(fetch);
    }

    // Serialize refreshes only for the same realm, registry and trust configuration.
    private synchronized Set<String> getOrRefresh(Callable<Snapshot> fetch) throws Exception {
        long now = Time.currentTime();
        if (current != null && now < current.expiresAt()) {
            logger.debugf("Trusted list cache hit (%d eligible CA(s), expiresAt=%d, now=%d): %s",
                    current.fingerprints().size(), current.expiresAt(), now, current.fingerprints());
            return current.fingerprints();
        }
        logger.debugf("Trusted list cache miss (hadCached=%s, expiresAt=%s, now=%d)",
                current != null, current != null ? current.expiresAt() : null, now);
        current = null;
        Snapshot fresh = fetch.call();
        if (now < fresh.expiresAt()) {
            current = fresh;
            logger.debugf("Trusted list cached until %d (%d eligible CA(s))",
                    fresh.expiresAt(), fresh.fingerprints().size());
        } else {
            logger.debugf("Trusted list not cached (expiresAt=%d <= now=%d); %d eligible CA(s)",
                    fresh.expiresAt(), now, fresh.fingerprints().size());
        }
        return fresh.fingerprints();
    }

    static Set<String> eligibleRoots(List<Authority> authorities) throws CertificateException {
        if (authorities == null) {
            throw new CertificateException("Missing trustedList in trustedListToken");
        }
        Set<String> eligible = new HashSet<>();
        Set<String> excluded = new HashSet<>();
        for (Authority authority : authorities) {
            String fingerprint = IshareCertificates.normalizeFingerprint(authority.certificateFingerprint());
            boolean accepted = "valid".equals(authority.validity()) && "granted".equals(authority.status());
            if (accepted) {
                eligible.add(fingerprint);
            } else {
                excluded.add(fingerprint);
            }
            logger.debugf("Trusted list entry sha256=%s validity=%s status=%s eligible=%s",
                    fingerprint, authority.validity(), authority.status(), accepted);
        }
        eligible.removeAll(excluded);
        if (!excluded.isEmpty()) {
            logger.debugf("Excluded CA fingerprint(s) after conflict/non-grant filter: %s", excluded);
        }
        logger.debugf("Eligible trusted CA fingerprint(s) (%d of %d): %s",
                eligible.size(), authorities.size(), eligible);
        if (eligible.isEmpty()) {
            throw new CertificateException("Trusted list contained no valid+granted CA fingerprints");
        }
        return Set.copyOf(eligible);
    }

    static long cacheUntil(HttpURLConnection connection, long tokenExpiry) {
        List<String> directives = connection.getHeaderFields().entrySet().stream()
                .filter(entry -> "Cache-Control".equalsIgnoreCase(entry.getKey()))
                .flatMap(entry -> entry.getValue().stream())
                .toList();
        return cacheUntil(directives, connection.getDate() / 1000, connection.getHeaderFieldLong("Age", 0),
                tokenExpiry, Time.currentTime());
    }

    static long cacheUntil(List<String> headers, long date, long age, long tokenExpiry, long now) {
        long maxAge = -1;
        for (String header : headers) {
            for (String directive : header.split(",")) {
                String[] parts = directive.trim().split("=", 2);
                String name = parts[0].trim();
                if ("no-store".equalsIgnoreCase(name) || "no-cache".equalsIgnoreCase(name)) {
                    return 0;
                }
                if ("max-age".equalsIgnoreCase(name)) {
                    if (maxAge >= 0 || parts.length != 2 || !parts[1].trim().matches("[0-9]{1,10}")) {
                        return 0;
                    }
                    maxAge = Long.parseLong(parts[1].trim());
                }
            }
        }
        if (age < 0 || maxAge <= age) {
            return 0;
        }
        long effectiveAge = date > 0 ? Math.max(age, now - date) : age;
        return Math.min(tokenExpiry, now + maxAge - effectiveAge);
    }
}
