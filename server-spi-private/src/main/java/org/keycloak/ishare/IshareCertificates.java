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

import org.jboss.logging.Logger;

public class IshareCertificates {
    private static final Logger logger = Logger.getLogger(IshareCertificates.class);

    private IshareCertificates() {
    }

    static String fingerprint(X509Certificate certificate) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
        return HexFormat.of().withUpperCase().formatHex(digest);
    }

    static String normalizeFingerprint(String value) throws CertificateException {
        if (value == null) {
            throw new CertificateException("Expected a SHA-256 certificate fingerprint (64 hex characters)");
        }
        // Accept common display forms (colons, spaces); iSHARE defines SHA-256 hex.
        String hex = value.replaceAll("[^0-9a-fA-F]", "");
        if (hex.length() != 64) {
            throw new CertificateException("Expected a SHA-256 certificate fingerprint (64 hex characters)");
        }
        return hex.toUpperCase(Locale.ROOT);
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
        logger.debugf("Loaded %d Participant Registry root fingerprint(s) from %s: %s", roots.size(), path, roots);
        return Set.copyOf(roots);
    }

    // Local bootstrap roots for the Participant Registry must be self-signed CA certificates.
    private static void checkRoot(X509Certificate root) throws GeneralSecurityException {
        boolean[] usage = root.getKeyUsage();
        if (root.getBasicConstraints() < 0 || (usage != null && !usage[5])
                || !root.getIssuerX500Principal().equals(root.getSubjectX500Principal())) {
            throw new CertificateException("Expected a self-signed CA root");
        }
        root.verify(root.getPublicKey());
    }

    /**
     * Establish trust using fingerprints from an independently authenticated source
     * (local PR roots or the dynamic /trustedList).
     * <p>
     * iSHARE requires the x5c chain to include the issuing CA that is listed on the trusted list
     * (JWT: client first, root/CA last). The trusted list itself may contain intermediate CAs,
     * not only self-signed roots, so the trust anchor is the highest certificate in the chain
     * whose SHA-256 fingerprint appears in {@code trustedRoots}.
     */
    static void validatePath(List<X509Certificate> chain, Set<String> trustedRoots) throws GeneralSecurityException {
        if (chain == null || chain.size() < 2) {
            throw new CertificateException("iSHARE x5c must include the signing certificate and root");
        }

        if (logger.isDebugEnabled()) {
            for (int i = 0; i < chain.size(); i++) {
                X509Certificate cert = chain.get(i);
                logger.debugf("x5c[%d] subject=%s issuer=%s sha256=%s ca=%s selfSigned=%s",
                        i, cert.getSubjectX500Principal(), cert.getIssuerX500Principal(),
                        fingerprint(cert), cert.getBasicConstraints() >= 0,
                        cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal()));
            }
            logger.debugf("Trusted CA fingerprint set (%d): %s", trustedRoots.size(), trustedRoots);
        }

        X509Certificate root = chain.get(chain.size() - 1);
        String fp = fingerprint(root);
        logger.debugf("Selected root trust anchor sha256=%s subject=%s", fp, root.getSubjectX500Principal());
        if (!trustedRoots.contains(fp)) {
            throw new CertificateException("Untrusted iSHARE root certificate");
        }

        //proposed from another LLM not to be so strict instead of checkRoot(root): Dropped self-signed requirement for fingerprint-authorized CAs (still require CA + keyCertSign when KeyUsage is present)

        //// Trusted-list entries include intermediate CAs; do not require a self-signed root here.
//        boolean[] anchorUsage = root.getKeyUsage();
//        if (root.getBasicConstraints() < 0 || (anchorUsage != null && !anchorUsage[5])) {
//            throw new CertificateException("Trusted iSHARE CA is not a CA certificate");
//        }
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
