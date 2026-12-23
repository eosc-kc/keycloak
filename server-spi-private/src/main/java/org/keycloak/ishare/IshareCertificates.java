package org.keycloak.ishare;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class IshareCertificates {
    private IshareCertificates() {
    }

    static String fingerprint(X509Certificate certificate) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
        return HexFormat.of().withUpperCase().formatHex(digest);
    }

    static String normalizeFingerprint(String value) throws CertificateException {
        if (value == null || !value.matches("[0-9a-fA-F]{64}")) {
            throw new CertificateException("Expected a SHA-256 certificate fingerprint (64 hex characters)");
        }
        return value.toUpperCase(Locale.ROOT);
    }

    static Set<String> readRoots(String path) throws Exception {
        Set<String> roots = new HashSet<>();
        try (InputStream input = Files.newInputStream(Path.of(path))) {
            for (Certificate certificate : CertificateFactory.getInstance("X.509").generateCertificates(input)) {
                X509Certificate root = (X509Certificate) certificate;
                checkRoot(root);
                roots.add(fingerprint(root));
            }
        }
        if (roots.isEmpty()) {
            throw new CertificateException("No Participant Registry roots in ishare-ca-file");
        }
        return Set.copyOf(roots);
    }

    private static void checkRoot(X509Certificate root) throws GeneralSecurityException {
        boolean[] usage = root.getKeyUsage();
        if (root.getBasicConstraints() < 0 || (usage != null && !usage[5])
                || !root.getIssuerX500Principal().equals(root.getSubjectX500Principal())) {
            throw new CertificateException("Expected a self-signed CA root");
        }
        root.verify(root.getPublicKey());
    }

    // Only the independently authenticated fingerprint set can authorise the last x5c certificate.
    static void validatePath(List<X509Certificate> chain, Set<String> trustedRoots) throws GeneralSecurityException {
        if (chain.size() < 2) {
            throw new CertificateException("iSHARE x5c must include the signing certificate and root");
        }
        X509Certificate root = chain.get(chain.size() - 1);
        if (!trustedRoots.contains(fingerprint(root))) {
            throw new CertificateException("Untrusted iSHARE root certificate");
        }
        checkRoot(root);
        root.checkValidity();
        X509Certificate leaf = chain.get(0);
        boolean[] usage = leaf.getKeyUsage();
        if (leaf.getBasicConstraints() >= 0 || (usage != null && !usage[0] && !usage[1])) {
            throw new CertificateException("Invalid iSHARE signing certificate");
        }
        CertPath path = CertificateFactory.getInstance("X.509").generateCertPath(chain.subList(0, chain.size() - 1));
        PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        // Use the JVM's configured revocation policy. Test CAs may have no CRL or OCSP endpoints.
        parameters.setRevocationEnabled(Boolean.getBoolean("com.sun.net.ssl.checkRevocation"));
        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }
}
