package org.keycloak.ishare;

import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Serializable;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.keycloak.common.util.PemUtils;
import org.keycloak.common.util.Time;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.jose.jwe.JWE;
import org.keycloak.jose.jwe.JWEException;
import org.keycloak.jose.jws.Algorithm;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.jose.jws.JWSHeader;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.jose.jws.JWSInputException;
import org.keycloak.jose.jws.crypto.RSAProvider;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.util.JsonSerialization;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonSubTypes;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.JsonNode;
import org.jboss.logging.Logger;

@JsonIgnoreProperties(ignoreUnknown = true)
class ISHAREAuthenticatorConfig implements Serializable {
    @JsonProperty(value="satellite-id", required=true)
    public String satelliteId;

    @JsonProperty(value="satellite-url", required=true)
    public String satelliteUrl;

    @JsonProperty(value="ishare-ca-file", required=true)
    public String ishareCaFile;
}

class ISHARESatellitePartiesResponse implements Serializable {
    @JsonProperty("partyToken")
    public String partyToken;
}

class ISHARESatelliteResponse implements Serializable {
    @JsonProperty("status")
    public String status;

    @JsonProperty("message")
    public String message;

    @JsonProperty("access_token")
    public String access_token;

    @JsonProperty("token_type")
    public String token_type;

    @JsonProperty("expires_in")
    public int expires_in;

    public ISHARESatelliteResponse() {}
}

class ISHAREPartyToken extends JsonWebToken {
    @JsonProperty("partyInfo")
    public ISHAREPartyInfo partyInfo;
}

@JsonIgnoreProperties(ignoreUnknown = true)
class Adherence implements Serializable
{
    @JsonProperty("status")
    public String status;
}

@JsonIgnoreProperties(ignoreUnknown = true)
class ISHAREPartyInfo implements Serializable {
    @JsonProperty("id")
    public String id;

    @JsonProperty("name")
    public String name;

    @JsonProperty("alsoKnownAs")
    public List<String> alsoKnownAs;

    @JsonProperty("claims")
    public List<ISHAREClaim> claims;
}

@JsonIgnoreProperties(ignoreUnknown = true)
@JsonTypeInfo(
        use = JsonTypeInfo.Id.NAME,
        include = JsonTypeInfo.As.EXISTING_PROPERTY,
        property = "type",
        visible = true,
        defaultImpl = ISHAREClaim.class
)
@JsonSubTypes({
        @JsonSubTypes.Type(value = ISHARECertificateClaim.class, name = "x509Certificate"),
        @JsonSubTypes.Type(value = ISHAREFrameworkComplianceClaim.class, name = "frameworkCompliance"),
        @JsonSubTypes.Type(value = ISHAREFrameworkRoleClaim.class, name = "frameworkRole"),
        @JsonSubTypes.Type(value = ISHAREFrameworkAgreementClaim.class, name = "frameworkAgreement")
})
class ISHAREClaim implements Serializable {
    @JsonProperty("id")
    public String id;

    @JsonProperty("status")
    public String status;

    @JsonProperty("registrarId")
    public String registrarId;

    @JsonProperty("startDate")
    public String startDate; // or Instant / OffsetDateTime

    @JsonProperty("endDate")
    public String endDate;   // or Instant / OffsetDateTime

    @JsonProperty("type")
    public String type;
}

@JsonIgnoreProperties(ignoreUnknown = true)
class ISHARECertificateClaim extends ISHAREClaim {
    @JsonProperty("subjectName")
    public String subjectName;

    @JsonProperty("certificateType")
    public String certificateType;

    @JsonProperty("x5c")
    public JsonNode x5c;

    @JsonProperty("x5t#s256")
    public String x5tS256;
}

@JsonIgnoreProperties(ignoreUnknown = true)
class ISHAREFrameworkComplianceClaim extends ISHAREClaim {
    @JsonProperty("frameworkId")
    public String frameworkId;
}

@JsonIgnoreProperties(ignoreUnknown = true)
class ISHAREFrameworkRoleClaim extends ISHAREClaim {
    @JsonProperty("frameworkId")
    public String frameworkId;

    @JsonProperty("roleId")
    public String roleId;

    @JsonProperty("title")
    public String title;

    @JsonProperty("loa")
    public String loa;

    @JsonProperty("compliancyVerified")
    public String compliancyVerified;

    @JsonProperty("legalAdherence")
    public String legalAdherence;
}

@JsonIgnoreProperties(ignoreUnknown = true)
class ISHAREFrameworkAgreementClaim extends ISHAREClaim {
    @JsonProperty("frameworkId")
    public String frameworkId;

    @JsonProperty("agreementType")
    public String agreementType;

    @JsonProperty("agreementId")
    public String agreementId;

    @JsonProperty("title")
    public String title;

    @JsonProperty("verificationHash")
    public String verificationHash;
}

@JsonIgnoreProperties(ignoreUnknown = true)
class JWEHeaderCerts implements Serializable {
    @JsonProperty("x5c")
    public String[] x5c;
}

public class Ishare {

    private static final Logger logger = Logger.getLogger(Ishare.class);
    private static final AtomicBoolean LEGACY_REGISTRY_X5C_WARNED = new AtomicBoolean();
    private static final Pattern BARE_EORI = Pattern.compile("EU\\.EORI\\.[A-Z]{2}[A-Za-z0-9]+");
    public static final String CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    private static final String SUB_FOR_AUTHORIZATION = "urn:TBD";
    private static final List<Algorithm> JWS_HEADER_APPROVED_ALGORITHMS = Stream.of(Algorithm.RS256, Algorithm.RS384, Algorithm.RS512).toList();

    String iSHARESatellitePartyId;
    String iSHARESatelliteBaseUrl;
    X509Certificate iSHARE_CA;
    KeycloakSession session;
    private boolean useTrustedList;
    private Set<String> registryRoots;

    public Ishare(KeycloakSession session) throws RuntimeException {
        this.session = session;
        if (!init()) {
            throw new RuntimeException("Error initializing iSHARE");
        }
    }

    private void configure(ISHAREAuthenticatorConfig cfg) throws Exception {
        iSHARESatellitePartyId = cfg.satelliteId;
        // Remove trailing slash to avoid double slashes like //parties/
        iSHARESatelliteBaseUrl = cfg.satelliteUrl != null ? cfg.satelliteUrl.replaceAll("/+$", "") : null;

        RealmModel realm = session != null && session.getContext() != null ? session.getContext().getRealm() : null;
        useTrustedList = realm.getAttribute(Constants.ISHARE_USE_TRUSTED_LIST, Boolean.FALSE);

        if (!useTrustedList) {
            // Existing installations keep their single-CA behaviour until explicitly migrated.
            try (FileInputStream inStream = new FileInputStream(cfg.ishareCaFile)) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                iSHARE_CA = (X509Certificate) cf.generateCertificate(inStream);
            }
            return;
        }

        URL registry = new URL(iSHARESatelliteBaseUrl);
        if (!"https".equalsIgnoreCase(registry.getProtocol()) || registry.getHost().isBlank()
                || registry.getUserInfo() != null || registry.getQuery() != null || registry.getRef() != null
                || iSHARESatellitePartyId == null || iSHARESatellitePartyId.isBlank()) {
            throw new IllegalArgumentException("Trusted list mode requires an HTTPS registry and satellite-id");
        }
        registryRoots = IshareCertificates.readRoots(cfg.ishareCaFile);
    }

    protected boolean init() {
        try {
            // TO-DO: Realm settings
            String keycloakHome = System.getenv("QUARKUS_HOME");

            String configFilePath = (keycloakHome != null ? keycloakHome : "/srv/keycloak") + "/conf/ishare.json";
            logger.infof("use ishare config %s", configFilePath);

            String configFileContent = getFileContent(new FileInputStream(configFilePath), "utf-8");

            ISHAREAuthenticatorConfig cfg = JsonSerialization.readValue(configFileContent, ISHAREAuthenticatorConfig.class);

            configure(cfg);
        } catch (Exception e) {
            logger.errorf(e, "Exception during init");
            return false;
        }

        logger.info("ISHAREAuthenticator init done");
        return true;
    }

    private String getFileContent(FileInputStream fis, String encoding) throws IOException {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(fis, encoding))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
            return sb.toString();
        }
    }

    public static void warnIfBareEoriClientId(String clientId) {
        if (clientId != null && BARE_EORI.matcher(clientId).matches()) {
            logger.warnf("Received iSHARE client_id '%s' without the 'eori:' prefix", clientId);
        }
    }

    public boolean verifyClientToken(String idpEORI, String prIdpEORI, String incoming_token, String clientId) {
        try {
            JWSInput jws = new JWSInput(incoming_token);
            List<X509Certificate> chain = verifySignedChain(jws);

            JsonWebToken token = jws.readJsonContent(JsonWebToken.class);
            logger.debugf("Trying to validate jws token of ishare client authenticator. Token is: %s",
                    JsonSerialization.writeValueAsString(token));
            if (!validateJwtToken(token, idpEORI)) {
                return false;
            }
            if (token.getExp() == null || token.getIat() == null || token.getExp() - token.getIat() != 30L) {
                logger.error("exp - iat must be exactly 30 seconds");
                return false;
            }

            if (token.getIssuer() == null || !token.getIssuer().equals(token.getSubject()) || !token.getIssuer().equals(clientId)) {
                logger.error("Iss and sub must be equal to client_id");
                return false;
            }

            String callerId = prIdpEORI != null ? prIdpEORI : idpEORI;
            return verifyClientAtSatellite(
                    clientId,
                    jws.getHeader().getX5c().get(0),
                    chain,
                    callerId,
                    createSatelliteClientAssertion(callerId, this.session)
            );
        } catch (Exception e) {
            logger.errorf(e, "Exception validating client_assertion");
            return false;
        }
    }

    public boolean isProbablyJwe(String incoming_token) {
        String[] parts = incoming_token.split("\\.");
        return parts.length == 5;
    }

    JWE getDecryptedJWE(String incoming_token) throws JWEException {
        JWE jwe = new JWE();
        KeyWrapper key = this.session.keys().getActiveKey(session.getContext().getRealm(), KeyUse.SIG, "RS256");
        jwe.getKeyStorage().setDecryptionKey((PrivateKey) key.getPrivateKey());
        jwe.verifyAndDecodeJwe(incoming_token);
        return jwe;
    }

    public boolean decryptAndVerifyClientTokenAndParty(String idpEORI, String prIdpEORI, String clientId, String incoming_token) {
        try {
            JWE jwe = this.getDecryptedJWE(incoming_token);

            byte[] content = jwe.getContent();
            String client_assertion = new String(content, StandardCharsets.UTF_8);

            return this.verifyAuthorizationClientToken(idpEORI, prIdpEORI, clientId, client_assertion);
        } catch (Exception e) {
            logger.errorf(e, "Exception validating client_assertion");
        }
        return false;
    }

    public boolean verifyAuthorizationClientToken(String idpEORI, String prIdpEORI, String clientId, String incoming_token) {
        try {
            JWSInput jws = new JWSInput(incoming_token);
            List<X509Certificate> chain = verifySignedChain(jws);

            JsonWebToken token = jws.readJsonContent(JsonWebToken.class);
            if (!validateJwtToken(token, idpEORI)) {
                return false;
            }
            if (token.getExp() == null || token.getIat() == null || token.getExp() <= token.getIat()) {
                logger.error("exp must be after iat");
                return false;
            }
            if (!clientId.equals(token.getIssuer())) {
                logger.error("Iss must be equal to client_id");
                return false;
            }
            if (!SUB_FOR_AUTHORIZATION.equals(token.getSubject())) {
                logger.errorf("Sub must be equal to %s", SUB_FOR_AUTHORIZATION);
                return false;
            }

            String callerId = prIdpEORI != null ? prIdpEORI : idpEORI;
            return verifyClientAtSatellite(
                    clientId,
                    jws.getHeader().getX5c().get(0),
                    chain,
                    callerId,
                    createSatelliteClientAssertion(callerId, this.session)
            );
        } catch (Exception e) {
            logger.errorf(e, "Exception validating client_assertion");
        }
        return false;
    }

    private String getParamsString(Map<String, String> params) {
        StringBuilder result = new StringBuilder();
        for (Map.Entry<String, String> entry : params.entrySet()) {
            result.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8));
            result.append("=");
            result.append(URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
            result.append("&");
        }
        return result.length() > 0 ? result.substring(0, result.length() - 1) : "";
    }

    private String createSatelliteClientAssertion(String idpEORI, KeycloakSession session) {
        JWSBuilder jwsBuilder = new JWSBuilder();

        SignatureProvider signatureProvider = session.getProvider(SignatureProvider.class, "RS256");
        SignatureSignerContext signer = signatureProvider.signer();
        List<X509Certificate> certs = signer.getCertificateChain();

        Map<String, Object> claims = new HashMap<>();
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("iss", idpEORI);
        claims.put("sub", idpEORI);
        claims.put("aud", iSHARESatellitePartyId);
        Instant now = Instant.now();
        claims.put("iat", now.getEpochSecond());
        claims.put("nbf", now.getEpochSecond());
        claims.put("exp", now.plus(30L, ChronoUnit.SECONDS).getEpochSecond());

        if (certs != null && !certs.isEmpty()) {
            jwsBuilder = jwsBuilder.x5c(certs);
        }

        String client_assertion = jwsBuilder
                .type("JWT")
                .jsonContent(claims)
                .sign(signer);

        logger.debugf("Created client_assertion for satellite: %s", client_assertion);
        return client_assertion;
    }

    private String readBody(HttpURLConnection connection) throws Exception {
        InputStream stream = connection.getResponseCode() >= 400
                ? connection.getErrorStream()
                : connection.getInputStream();
        if (stream == null) {
            return "";
        }
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            StringBuilder content = new StringBuilder();
            String inputLine;
            while ((inputLine = reader.readLine()) != null) {
                content.append(inputLine);
            }
            return content.toString();
        }
    }

    private HttpURLConnection openRegistryConnection(String path) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(iSHARESatelliteBaseUrl + path).openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setUseCaches(false);
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(10000);
        connection.setRequestProperty("Accept", "application/json");
        return connection;
    }

    private HttpURLConnection registryGet(String path, String accessToken) throws IOException {
        HttpURLConnection connection = openRegistryConnection(path);
        connection.setRequestProperty("Authorization", "Bearer " + accessToken);
        return connection;
    }

    private String getAccessTokenFromSatellite(String idpEORI, String client_assertion) throws Exception {
        HttpURLConnection connection = openRegistryConnection("/connect/token");
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");

        Map<String, String> parameters = new HashMap<>();
        parameters.put("grant_type", "client_credentials");
        parameters.put("client_assertion_type", CLIENT_ASSERTION_TYPE);
        parameters.put("client_assertion", client_assertion);
        parameters.put("scope", Constants.ISHARE_SCOPE);
        parameters.put("client_id", idpEORI);

        byte[] postDataBytes = getParamsString(parameters).getBytes(StandardCharsets.UTF_8);
        connection.setRequestProperty("Content-Length", String.valueOf(postDataBytes.length));
        connection.setDoOutput(true);

        try (DataOutputStream out = new DataOutputStream(connection.getOutputStream())) {
            out.write(postDataBytes);
            out.flush();
        }

        int status = connection.getResponseCode();
        logger.tracef("Satellite response status: %d", status);

        if (status == 200) {
            String body = readBody(connection);

            ISHARESatelliteResponse resp = JsonSerialization.readValue(body, ISHARESatelliteResponse.class);
            if (resp.access_token == null || resp.access_token.isEmpty()) {
                // no access token means error
                logger.errorf("Couldn't obtain token from Satellite: %s", resp.message != null ? resp.message : "unknown error");
                return null;
            }
            return resp.access_token;
        } else {
            logger.errorf("Satellite returned error. Statuscode: %d. Error message: %s", status, readBody(connection));
            return null;
        }
    }

    private IshareTrustedList.Snapshot fetchTrustedList(String callerId, String accessToken) throws Exception {
        HttpURLConnection connection = registryGet("/trustedList", accessToken);
        try {
            int status = connection.getResponseCode();
            if (status != HttpURLConnection.HTTP_OK) {
                throw new IOException("Participant Registry /trustedList returned HTTP " + status);
            }
            IshareTrustedList.Response response = JsonSerialization.readValue(readBody(connection), IshareTrustedList.Response.class);
            IshareTrustedList.Token token = verifyRegistryToken(response.trustedListToken(), callerId, IshareTrustedList.Token.class);
            int authorityCount = token.authorities == null ? -1 : token.authorities.size();
            logger.debugf("Fetched trustedListToken iss=%s sub=%s aud=%s exp=%s authorities=%d",
                    token.getIssuer(), token.getSubject(), Arrays.toString(token.getAudience()),
                    token.getExp(), authorityCount);
            Set<String> eligible = IshareTrustedList.eligibleRoots(token.authorities);
            long expiresAt = IshareTrustedList.cacheUntil(connection, token.getExp());
            logger.debugf("Trusted list eligible CA fingerprints=%s cacheUntil=%d", eligible, expiresAt);
            return new IshareTrustedList.Snapshot(eligible, expiresAt);
        } finally {
            connection.disconnect();
        }
    }

    private boolean verifyClientAtSatellite(String clientId, String clientCert, List<X509Certificate> chain,
                                            String idpEORI, String client_assertion) throws Exception {
        if (!useTrustedList) {
            verifyLegacyChain(chain);
        }
        String access_token = getAccessTokenFromSatellite(idpEORI, client_assertion);
        if (access_token == null) {
            return false;
        }

        if (useTrustedList) {
            IshareTrustedList.Source source = new IshareTrustedList.Source(session.getContext().getRealm().getId(),
                    iSHARESatelliteBaseUrl, iSHARESatellitePartyId, idpEORI, registryRoots);
            Set<String> trusted = IshareTrustedList.get(source, () -> fetchTrustedList(idpEORI, access_token));
            logger.debugf("Validating client_id=%s x5c chain (%d certs) against %d trusted CA fingerprint(s)",
                    clientId, chain.size(), trusted.size());
            IshareCertificates.validatePath(chain, trusted);
        }

        // URL-encode clientId so did:ishare:... becomes did%3Aishare%3A...
        String encodedClientId = URLEncoder.encode(clientId, StandardCharsets.UTF_8);
        HttpURLConnection connection = registryGet("/parties/" + encodedClientId, access_token);

        int status = connection.getResponseCode();
        if (status != 200) {
            logger.errorf("error getting parties: %d. Error message: %s", status, readBody(connection));
            return false;
        }

        String body = readBody(connection);

        ISHARESatellitePartiesResponse resp = JsonSerialization.readValue(body, ISHARESatellitePartiesResponse.class);

        if (resp == null || resp.partyToken == null || resp.partyToken.isEmpty()) {
            logger.error("error getting parties: missing partyToken in response");
            return false;
        }

        // The Registry resolves the requested client_id via GET /parties/{id}.
        return validatePartiesToken(resp.partyToken, clientCert, idpEORI);
    }

    // Only use for responses received directly from the configured HTTPS registry.
    // The authenticated HTTPS origin supplies the PR signing key in the signed response.
    private <T extends JsonWebToken> T verifyRegistryToken(String encoded, String callerId, Class<T> type) throws Exception {
        JWSInput jws = new JWSInput(encoded);
        if (!validateJwtCert(jws)) {
            throw new CertificateException("Invalid Participant Registry signer");
        }
        T token = jws.readJsonContent(type);
        if (!validateJwtToken(token, callerId) || !iSHARESatellitePartyId.equals(token.getIssuer())
                || !iSHARESatellitePartyId.equals(token.getSubject())) {
            throw new IOException("Invalid Participant Registry token claims");
        }
        if (useTrustedList && (token.getExp() == null || token.getExp() <= Time.currentTime()
                || token.getExp() <= token.getIat() || !token.isActive(0))) {
            throw new IOException("Invalid Participant Registry token lifetime");
        }
        return token;
    }

    private boolean validatePartiesToken(String partiesToken, String clientCert, String idpEORI) throws Exception {
        ISHAREPartyToken partyInfoToken = verifyRegistryToken(partiesToken, idpEORI, ISHAREPartyToken.class);
        ISHAREPartyInfo partyInfo = partyInfoToken.partyInfo;

        if (partyInfo == null) {
            logger.error("Error validating parties token. Missing partyInfo in token");
            return false;
        }

        if (partyInfo.claims == null || partyInfo.claims.isEmpty()) {
            logger.error("Error validating parties token. No claims found in partyInfo");
            return false;
        }

        Instant now = Instant.now();

        // Validate active frameworkCompliance claim for iSHARE
        boolean isCompliant = partyInfo.claims.stream()
                .filter(ISHAREFrameworkComplianceClaim.class::isInstance)
                .map(ISHAREFrameworkComplianceClaim.class::cast)
                .anyMatch(claim -> isClaimActive(claim, now) && "iSHARE".equalsIgnoreCase(claim.frameworkId));

        if (!isCompliant) {
            logger.error("Error validating parties token. party has no active iSHARE frameworkCompliance claim");
            return false;
        }

        // Match the client certificate against an active x509Certificate claim.
        boolean atLeastOneCert = partyInfo.claims.stream()
                .filter(ISHARECertificateClaim.class::isInstance)
                .map(ISHARECertificateClaim.class::cast)
                .filter(claim -> isClaimActive(claim, now))
                .anyMatch(claim -> matchesRegisteredCertificate(clientCert, claim));

        if (!atLeastOneCert) {
            logger.error("Error validating parties token. no matching active certificate found in jwt");
        }

        return atLeastOneCert;
    }

    static boolean matchesRegisteredCertificate(String clientCert, ISHARECertificateClaim claim) {
        JsonNode x5c = claim.x5c;
        if (x5c == null || clientCert == null || clientCert.isBlank()) {
            return false;
        }

        // iSHARE 3.0.1 specifies a leaf-first array. Older registries return the leaf as a string.
        JsonNode leaf = x5c;
        if (x5c.isArray()) {
            for (JsonNode certificate : x5c) {
                if (!certificate.isTextual() || certificate.textValue().isBlank()) {
                    return false;
                }
            }
            leaf = x5c.path(0);
        }
        if (!leaf.isTextual() || !normalizeCert(clientCert).equals(normalizeCert(leaf.textValue()))) {
            return false;
        }

        if (x5c.isTextual() && LEGACY_REGISTRY_X5C_WARNED.compareAndSet(false, true)) {
            logger.warn("Accepted a legacy string x5c in a Participant Registry x509Certificate claim. "
                    + "iSHARE 3.0.1 expects an array. This warning is logged once per server instance.");
        }
        return true;
    }

    private static String normalizeCert(String cert) {
        return cert.replaceAll("\\s+", "");
    }

    private boolean isClaimActive(ISHAREClaim claim, Instant now) {
        if (!"active".equalsIgnoreCase(claim.status)) {
            return false;
        }
        try {
            if ((claim.startDate != null && now.isBefore(Instant.parse(claim.startDate)))
                    || (claim.endDate != null && now.isAfter(Instant.parse(claim.endDate)))) {
                return false;
            }
        } catch (DateTimeParseException e) {
            logger.warnf("Invalid date format in claim %s: start=%s, end=%s",
                    claim.id, claim.startDate, claim.endDate);
            return false;
        }
        return true;
    }

    public boolean validateJwtToken(JsonWebToken token, String idpEORI) {
        if (!token.isActive()) {
            logger.error("token is not active anymore");
            return false;
        }
        if (token.getIat() == null || token.getIat() > Time.currentTime()) {
            logger.error("token iat must be declared and be before now");
            return false;
        }
        if (token.getId() == null || token.getId().isEmpty()) {
            logger.error("token jti must be declared");
            return false;
        }

        String[] audiences = token.getAudience();
        if (audiences == null || audiences.length != 1 || !idpEORI.equals(audiences[0])) {
            logger.errorf("Invalid aud: %s. Must be a single audience matching: %s", Arrays.toString(audiences), idpEORI);
            return false;
        }

        return true;
    }

    public Map<String, Object> getClaimsFromClientAssertion(String assertion) {
        if (this.isProbablyJwe(assertion)) {
            try {
                JWE jwe = this.getDecryptedJWE(assertion);

                String nested_assertion = new String(jwe.getContent(), StandardCharsets.UTF_8);

                JWSInput jws = new JWSInput(nested_assertion);
                return jws.readJsonContent(JsonWebToken.class).getOtherClaims();
            } catch (JWEException e) {
                logger.errorf("JWE Exception");
                return new HashMap<>();
            } catch (JWSInputException e) {
                logger.errorf("Invalid JWS Input");
                return new HashMap<>();
            }
        } else {
            try {
                JWSInput jws = new JWSInput(assertion);
                return jws.readJsonContent(JsonWebToken.class).getOtherClaims();
            } catch (JWSInputException e) {
                logger.errorf(e, "Invalid JWS Input");
                return new HashMap<>();
            }
        }
    }

    // Registry responses must be independently authenticated, even on a cold cache.
    public boolean validateJwtCert(JWSInput jws) throws Exception {
        List<X509Certificate> chain = verifySignedChain(jws);
        if (useTrustedList) {
            IshareCertificates.validatePath(chain, registryRoots);
        } else {
            verifyLegacyChain(chain);
        }
        return true;
    }

    private void verifyLegacyChain(List<X509Certificate> chain) throws Exception {
        for (int i = 0; i < chain.size() - 1; i++) {
            chain.get(i).verify(chain.get(i + 1).getPublicKey());
        }
        X509Certificate topCert = chain.get(chain.size() - 1);
        if (!topCert.equals(iSHARE_CA)) {
            logger.debug("Try to verify with iSHARE CA:\n" + iSHARE_CA.toString());
            topCert.verify(iSHARE_CA.getPublicKey());
        }
    }

    // Verify proof of possession locally. The caller must still establish trust in the returned chain.
    private List<X509Certificate> verifySignedChain(JWSInput jws) throws Exception {
        JWSHeader header = jws.getHeader();
        if (header.getAlgorithm() == null || !JWS_HEADER_APPROVED_ALGORITHMS.contains(header.getAlgorithm())
                || !"JWT".equals(header.getType())) {
            throw new CertificateException("Invalid iSHARE JWT algorithm or type");
        }
        List<String> x5c = header.getX5c();
        if (x5c == null || x5c.isEmpty()) {
            throw new CertificateException("Missing iSHARE x5c");
        }
        logger.debugf("x5c header (%d certs): %s", x5c.size(), x5c);
        if (useTrustedList && x5c.size() < 2) {
            throw new CertificateException("Missing root in iSHARE x5c");
        }
        List<X509Certificate> chain = new ArrayList<>();
        for (String certB64 : x5c) {
            X509Certificate certificate = PemUtils.decodeCertificate(certB64);
            certificate.checkValidity();
            if (!(certificate.getPublicKey() instanceof RSAPublicKey rsaKey)
                    || rsaKey.getModulus().bitLength() < 2048) {
                throw new CertificateException("Invalid certificate in x5c: key must be RSA with at least 2048 bits");
            }
            chain.add(certificate);
        }
        if (jws.getSignature() == null || !RSAProvider.verify(jws, chain.get(0).getPublicKey())) {
            throw new CertificateException("Invalid iSHARE JWT signature");
        }
        return chain;
    }
}
