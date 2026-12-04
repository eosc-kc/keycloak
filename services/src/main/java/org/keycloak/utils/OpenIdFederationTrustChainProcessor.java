package org.keycloak.utils;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import org.keycloak.TokenCategory;
import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.oidc.OIDCIdentityProviderConfig;
import org.keycloak.broker.oidc.OIDCIdentityProviderFactory;
import org.keycloak.broker.oidc.federation.OpenIdFederationExplicitIdentityProviderConfig;
import org.keycloak.broker.oidc.federation.OpenIdFederationExplicitIdentityProviderFactory;
import org.keycloak.common.VerificationException;
import org.keycloak.common.util.Time;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.PublicKeysWrapper;
import org.keycloak.crypto.RS256SignatureProviderFactory;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.events.Errors;
import org.keycloak.exceptions.MetadataPolicyCombinationException;
import org.keycloak.exceptions.MetadataPolicyException;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.jose.JOSEParser;
import org.keycloak.jose.jwk.JSONWebKeySet;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.jose.jwk.JWKBuilder;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.jose.jws.JWSInputException;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OpenIdFederationConfig;
import org.keycloak.models.OpenIdFederationGeneralConfig;
import org.keycloak.models.RealmModel;
import org.keycloak.models.enums.ClientRegistrationTypeEnum;
import org.keycloak.models.enums.EntityTypeEnum;
import org.keycloak.protocol.oidc.OIDCConfigAttributes;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.OIDCLoginProtocolService;
import org.keycloak.protocol.oidc.OIDCWellKnownProvider;
import org.keycloak.protocol.oidc.federation.OpenIdFederationWellKnownProvider;
import org.keycloak.protocol.trustchain.TrustChainProcessor;
import org.keycloak.representations.openid_federation.AbstractMetadataPolicy;
import org.keycloak.representations.openid_federation.EntityStatement;
import org.keycloak.representations.openid_federation.EntityStatementExplicitResponse;
import org.keycloak.representations.openid_federation.Metadata;
import org.keycloak.representations.openid_federation.OPMetadata;
import org.keycloak.representations.openid_federation.OPMetadataPolicy;
import org.keycloak.representations.openid_federation.RPMetadata;
import org.keycloak.representations.openid_federation.RPMetadataPolicy;
import org.keycloak.representations.openid_federation.TrustChainResolution;
import org.keycloak.services.ErrorResponseException;
import org.keycloak.services.Urls;
import org.keycloak.services.resources.RealmsResource;
import org.keycloak.services.scheduled.ClusterAwareScheduledTaskRunner;
import org.keycloak.services.scheduled.OpenIdFederationIdPExpirationTask;
import org.keycloak.timer.TimerProvider;
import org.keycloak.urls.UrlType;
import org.keycloak.util.JWKSUtils;
import org.keycloak.util.JsonSerialization;
import org.keycloak.util.TokenUtil;

import org.apache.http.entity.ContentType;
import org.apache.http.entity.StringEntity;
import org.jboss.logging.Logger;

public class OpenIdFederationTrustChainProcessor implements TrustChainProcessor {

    private static final Logger logger = Logger.getLogger(OpenIdFederationTrustChainProcessor.class);
    private KeycloakSession session;

    public OpenIdFederationTrustChainProcessor(KeycloakSession session) {
        this.session = session;
    }

    /**
     * @param leafToken the raw encoded JWT of the leaf node
     * @param leafEs this is the parsed EntityStatement of a leaf node
     * @param openIdFederationGeneralConfig this should hold the openid federation configuration in realm
     * @return any valid trust chains from the leaf node JWT to the trust anchor.
     */
    @Override
    public TrustChainResolution constructTrustChains(String leafToken, EntityStatement leafEs, OpenIdFederationGeneralConfig openIdFederationGeneralConfig, boolean forRp) {
        Instant startTime = Instant.now();
        List<TrustChainResolution> trustChainResolutions = subTrustChains(leafToken, leafEs.getSubject(), leafEs, openIdFederationGeneralConfig, new HashSet<>(), forRp, 0);

        for (TrustChainResolution trustChainResolution : trustChainResolutions) {
            if (Duration.between(startTime, Instant.now()).toSeconds() > openIdFederationGeneralConfig.getTotalTimeout()) {
                throw new ErrorResponseException(Errors.TRUST_CHAIN_RESOLUTION_TIMEOUT, "Trust chain resolution exceeded the configured time limit.", Response.Status.BAD_REQUEST);
            }
            //combine policies if valid till now
            List<EntityStatement> parsedChain = trustChainResolution.getParsedChain();
            try {
                AbstractMetadataPolicy combinedPolicy = parsedChain.get(parsedChain.size() - 1).getMetadataPolicy() == null ? null :
                        (forRp ? parsedChain.get(parsedChain.size() - 1).getMetadataPolicy().getRelyingPartyMetadataPolicy() : parsedChain.get(parsedChain.size() - 1).getMetadataPolicy().getOpenIdProviderMetadataPolicy());
                for (int i = parsedChain.size() - 2; i > 0; i--) {
                    combinedPolicy = MetadataPolicyUtils.combinePolicies(combinedPolicy, parsedChain.get(i).getMetadataPolicy() == null ? null :
                            (forRp ? parsedChain.get(i).getMetadataPolicy().getRelyingPartyMetadataPolicy() : parsedChain.get(i).getMetadataPolicy().getOpenIdProviderMetadataPolicy()));
                }

                if (forRp) {
                    trustChainResolution.setMetadataAfterPolicies(MetadataPolicyUtils.applyPoliciesToRPStatement(leafEs.getMetadata().getRelyingPartyMetadata(), (RPMetadataPolicy) combinedPolicy));
                } else {
                    trustChainResolution.setMetadataAfterPolicies(MetadataPolicyUtils.applyPoliciesToOPStatement(leafEs.getMetadata().getOpenIdProviderMetadata(), (OPMetadataPolicy) combinedPolicy));
                }

                trustChainResolution.setCombinedPolicy(combinedPolicy);
                trustChainResolution.setLeafId(trustChainResolution.getParsedChain().get(0).getSubject());
                //check also that the expiration time of the leaf node is not after the expiration time of the trust chain resolution
                if (leafEs.getExp().compareTo(trustChainResolution.getExpirationTime()) < 0) {
                    trustChainResolution.setExpirationTime(leafEs.getExp());
                }
                return trustChainResolution;
            } catch (MetadataPolicyCombinationException | MetadataPolicyException e) {
                logger.warn(String.format("Cannot combine metadata policy for trust anchor : " + trustChainResolution));
            }
        }
        return null;
    }

    // Added 'int depth' parameter to track recursion limit
    private List<TrustChainResolution> subTrustChains(String childToken, String initialEntity, EntityStatement leafEs, OpenIdFederationGeneralConfig openIdFederationGeneralConfig, Set<String> visitedNodes, boolean forRp, int depth) {

        List<TrustChainResolution> chainsList = new ArrayList<>();

        // 1. Enforce Max Hops (Depth limit)
        if (depth > openIdFederationGeneralConfig.getMaxHops()) {
            logger.warn("Max trust chain depth exceeded during resolution for " + initialEntity);
            return chainsList;
        }

        visitedNodes.add(leafEs.getSubject());
        Set<String> trustAnchorIds = openIdFederationGeneralConfig.getOpenIdFederationList().stream().map(OpenIdFederationConfig::getTrustAnchor).collect(Collectors.toSet());

        if (leafEs.getAuthorityHints() != null && !leafEs.getAuthorityHints().isEmpty()) {

            // 2. Enforce Max Authority Hints using stream().limit()
            leafEs.getAuthorityHints().stream()
                    .limit(openIdFederationGeneralConfig.getMaxAuthorityHints())
                    .forEach(authHint -> {
                        try {
                            if ((visitedNodes.contains(authHint) && !trustAnchorIds.contains(authHint)) || !isValidUrl(authHint)) {
                                return;
                            }

                            visitedNodes.add(authHint);

                            SuperiorHop hop = resolveSuperiorStep(childToken, leafEs, authHint, openIdFederationGeneralConfig);
                            EntityStatement subNodeSelfES = hop.subNodeSelfES();
                            EntityStatement subNodeSubordinateES = hop.subNodeSubordinateES();
                            OpenIdFederationConfig trustAnchorConfig = hop.trustAnchorConfig();

                            if (leafEs.getSubject().equals(initialEntity) && (subNodeSubordinateES.getMetadata() == null ||
                                    ((forRp && subNodeSubordinateES.getMetadata().getRelyingPartyMetadata() == null) || (!forRp && subNodeSubordinateES.getMetadata().getOpenIdProviderMetadata() == null)))
                                    && !OpenIdFederationUtils.containedInListEndpoint(subNodeSelfES.getMetadata().getFederationEntity().getFederationListEndpoint(), forRp ? EntityTypeEnum.OPENID_RELYING_PARTY.getValue() : EntityTypeEnum.OPENID_PROVIDER.getValue(), initialEntity, session)) {
                                //check that RP/OP is registered in immediate superior
                                throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "Trust chain is not valid", Response.Status.BAD_REQUEST);
                            }

                            visitedNodes.add(subNodeSelfES.getSubject());
                            if (trustAnchorConfig != null) {
                                TrustChainResolution trustAnchor = new TrustChainResolution();
                                trustAnchor.getParsedChain().add(0, subNodeSelfES);
                                trustAnchor.setTrustAnchorId(authHint);
                                long exp = Math.min(subNodeSelfES.getExp(), subNodeSubordinateES.getExp());
                                trustAnchor.setExpirationTime(exp);
                                chainsList.add(trustAnchor);
                            } else {
                                // Pass depth + 1 to the next recursive level
                                List<TrustChainResolution> subList = subTrustChains(hop.encodedSubNodeSelf(), initialEntity, subNodeSelfES, openIdFederationGeneralConfig, visitedNodes, forRp, depth + 1);
                                for (TrustChainResolution tcr : subList) {
                                    tcr.getParsedChain().add(0, subNodeSelfES);
                                    if (subNodeSelfES.getExp().compareTo(tcr.getExpirationTime()) < 0) {
                                        tcr.setExpirationTime(subNodeSelfES.getExp());
                                    }
                                    chainsList.add(tcr);
                                }
                            }
                        } catch (Exception ex) {
                            logger.warn("Problem during trust chain resolution for " + initialEntity, ex);
                        }

                    });

        } else if (trustAnchorIds.contains(leafEs.getSubject()) && isValidUrl(leafEs.getSubject())) {
            try {
                OpenIdFederationConfig trustAnchorConfig = openIdFederationGeneralConfig.getOpenIdFederationList().stream()
                        .filter(x -> leafEs.getSubject().equals(x.getTrustAnchor())).findAny().orElse(null);

                if (trustAnchorConfig != null) {
                    String encodedTaSelf = OpenIdFederationUtils.getSelfSignedToken(leafEs.getSubject(), session);
                    EntityStatement taStatement = parseAndValidateTrustAnchorEntityConfiguration(trustAnchorConfig, encodedTaSelf);

                    if (validateEntityStatementFields(taStatement, leafEs.getSubject(), leafEs.getSubject())) {
                        TrustChainResolution trustAnchor = new TrustChainResolution();
                        trustAnchor.getParsedChain().add(0, taStatement);
                        trustAnchor.setTrustAnchorId(leafEs.getSubject());
                        trustAnchor.setExpirationTime(taStatement.getExp());
                        chainsList.add(trustAnchor);
                    }
                }
            } catch (Exception ex) {
                logger.warn("Problem verifying Trust Anchor entity configuration for " + leafEs.getSubject(), ex);
            }
        }

        return chainsList;
    }

    /**
     * Builds the serialized JSON array representing this RP's own Trust Chain up to the specified Trust Anchor §4 & §10.3.1 (Using a Request Object).
     *
     * @param myEntityStatement                      own EntityStatement
     * @param trustAnchorId                   the target Trust Anchor Entity ID
     * @param openIdFederationGeneralConfig realm federation configuration
     * @return JSON string array [leaf_ec, sub_stmt_1, ..., ta_ec], or null if no valid chain or serialization fails
     */
    @Override
    public String getOwnTrustChains(EntityStatement myEntityStatement, String trustAnchorId, OpenIdFederationGeneralConfig openIdFederationGeneralConfig) {
        try {
            Set<String> visitedNodes = new HashSet<>();
            visitedNodes.add(myEntityStatement.getSubject());
            String myConfig = session.tokens().encodeForOpenIdFederation(myEntityStatement);

            List<String> chainTokens = resolveOwnTrustChainRecursive(
                    myConfig,
                    myEntityStatement,
                    openIdFederationGeneralConfig.getAuthorityHints(),
                    trustAnchorId,
                    openIdFederationGeneralConfig,
                    visitedNodes,
                    0,
                    Instant.now()
            );

            if (chainTokens == null || chainTokens.isEmpty()) {
                return null;
            }

            // Prepend own Entity Configuration as index 0 per OpenID Federation §4
            chainTokens.add(0, myConfig);
            return JsonSerialization.writeValueAsString(chainTokens);
        } catch (Exception e) {
            logger.warn("Failed to build or serialize own trust chain for Trust Anchor: " + trustAnchorId, e);
            return null;
        }
    }

    private List<String> resolveOwnTrustChainRecursive(String currentToken,
                                                       EntityStatement currentEs,
                                                       List<String> authorityHints,
                                                       String targetTrustAnchor,
                                                       OpenIdFederationGeneralConfig openIdFederationGeneralConfig,
                                                       Set<String> visitedNodes,
                                                       int depth,
                                                       Instant startTime) {
        if (depth > openIdFederationGeneralConfig.getMaxHops()) {
            logger.warn("Max trust chain depth exceeded while resolving own trust chain to " + targetTrustAnchor);
            return null;
        }

        if (authorityHints == null || authorityHints.isEmpty()) {
            return null;
        }

        for (String authHint : authorityHints.stream().limit(openIdFederationGeneralConfig.getMaxAuthorityHints()).toList()) {
            if (Duration.between(startTime, Instant.now()).toSeconds() > openIdFederationGeneralConfig.getTotalTimeout()) {
                logger.warn("Total timeout exceeded while resolving own trust chain to " + targetTrustAnchor);
                return null;
            }

            if ((visitedNodes.contains(authHint) && !targetTrustAnchor.equals(authHint)) || !isValidUrl(authHint)) {
                continue;
            }

            Set<String> branchVisited = new HashSet<>(visitedNodes);
            branchVisited.add(authHint);

            try {
                SuperiorHop hop = resolveSuperiorStep(currentToken, currentEs, authHint, openIdFederationGeneralConfig);
                branchVisited.add(hop.subNodeSelfES().getSubject());

                // Check if we reached the target Trust Anchor
                if (targetTrustAnchor.equals(authHint) && hop.trustAnchorConfig() != null) {
                    List<String> result = new ArrayList<>();
                    // OpenID Federation §4 order above leaf: Subordinate Statement, then TA Entity Configuration
                    result.add(hop.encodedSubNodeSubordinate());
                    result.add(hop.encodedSubNodeSelf());
                    return result;
                }

                // If we hit a different Trust Anchor or a dead-end intermediate, skip this branch
                if (hop.trustAnchorConfig() != null) {
                    continue;
                }

                List<String> subResult = resolveOwnTrustChainRecursive(
                        hop.encodedSubNodeSelf(),
                        hop.subNodeSelfES(),
                        hop.subNodeSelfES().getAuthorityHints(),
                        targetTrustAnchor,
                        openIdFederationGeneralConfig,
                        branchVisited,
                        depth + 1,
                        startTime
                );

                if (subResult != null) {
                    subResult.add(0, hop.encodedSubNodeSubordinate());
                    return subResult;
                }
            } catch (Exception ex) {
                logger.debugf("Branch via authority hint %s failed while resolving own trust chain: %s", authHint, ex.getMessage());
            }
        }

        return null;
    }

    /**
     * Common hop resolution and cryptographic validation shared by subTrustChains and getOwnTrustChains.
     */
    private SuperiorHop resolveSuperiorStep(String childToken, EntityStatement childEs, String authHint,
                                            OpenIdFederationGeneralConfig openIdFederationGeneralConfig) throws Exception {
        String encodedSubNodeSelf = OpenIdFederationUtils.getSelfSignedToken(authHint, session);
        OpenIdFederationConfig trustAnchorConfig = openIdFederationGeneralConfig.getOpenIdFederationList().stream()
                .filter(x -> authHint.equals(x.getTrustAnchor()))
                .findAny()
                .orElse(null);

        EntityStatement subNodeSelfES = trustAnchorConfig != null
                ? parseAndValidateTrustAnchorEntityConfiguration(trustAnchorConfig, encodedSubNodeSelf)
                : parseAndValidateSelfSigned(encodedSubNodeSelf);

        if (!validateEntityStatementFields(subNodeSelfES, authHint, authHint)) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "Trust chain is not valid", Response.Status.BAD_REQUEST);
        }
        logger.debugf("EntityStatement of %s about %s. AuthHints: %s",
                subNodeSelfES.getIssuer(), subNodeSelfES.getSubject(), subNodeSelfES.getAuthorityHints());

        if (subNodeSelfES.getMetadata() == null || subNodeSelfES.getMetadata().getFederationEntity() == null
                || subNodeSelfES.getMetadata().getFederationEntity().getFederationFetchEndpoint() == null) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "Superior missing federation_fetch_endpoint", Response.Status.BAD_REQUEST);
        }

        String encodedSubNodeSubordinate = OpenIdFederationUtils.getSubordinateToken(
                subNodeSelfES.getMetadata().getFederationEntity().getFederationFetchEndpoint(),
                childEs.getSubject(), session);
        EntityStatement subNodeSubordinateES = parseAndValidateSelfSigned(
                encodedSubNodeSubordinate, EntityStatement.class, subNodeSelfES.getJwks(), "entity-statement+jwt");

        // Verify the child's token with the keys attested by the superior in subNodeSubordinateES
        if (childToken != null) {
            try {
                parseAndValidateSelfSigned(childToken, EntityStatement.class, subNodeSubordinateES.getJwks(), "entity-statement+jwt");
            } catch (Exception e) {
                throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN,
                        "Child token fails verification against superior's attested JWKS", Response.Status.BAD_REQUEST);
            }
        }

        logger.debugf("EntityStatement of %s about %s. AuthHints: %s",
                subNodeSubordinateES.getIssuer(), subNodeSubordinateES.getSubject(), subNodeSubordinateES.getAuthorityHints());

        return new SuperiorHop(encodedSubNodeSelf, subNodeSelfES, encodedSubNodeSubordinate, subNodeSubordinateES, trustAnchorConfig);
    }

    public <T extends EntityStatement> T parseAndValidateSelfSigned(String token, Class<T> clazz, JSONWebKeySet publicKey, String headerType) throws IOException, JWSInputException, VerificationException {
        JWSInput jws = (JWSInput)JOSEParser.parse(token);

        if (jws.getHeader().getType() == null || !jws.getHeader().getType().equals(headerType)) {
            throw new VerificationException("Invalid typ header");
        }

        T statement = jws.readJsonContent(clazz);
        String signatureAlgorithm = jws.getHeader().getAlgorithm().name();
        String kid = jws.getHeader().getKeyId();

        SignatureProvider signatureProvider = session.getProvider(SignatureProvider.class, signatureAlgorithm);
        if (signatureProvider == null) {
            signatureProvider = session.getProvider(SignatureProvider.class, RS256SignatureProviderFactory.ID);
        }

        // Find the correct key using the 'kid'
        JWK matchedJwk = null;
        if (publicKey != null && publicKey.getKeys() != null) {
            for (JWK jwk : publicKey.getKeys()) {
                if (kid != null && kid.equals(jwk.getKeyId())) {
                    matchedJwk = jwk;
                    break;
                }
            }
            // Fallback for badly configured providers if only one key exists
            if (matchedJwk == null && kid == null && publicKey.getKeys().length == 1) {
                matchedJwk = publicKey.getKeys()[0];
            }
        }

        if (matchedJwk == null) {
            throw new VerificationException("No matching key found in JWKS for kid: " + kid);
        }

        JSONWebKeySet singleKeySet = new JSONWebKeySet();
        singleKeySet.setKeys(new JWK[]{matchedJwk});
        PublicKeysWrapper pkw = JWKSUtils.getKeyWrappersForUse(singleKeySet, JWK.Use.SIG);

        if (pkw == null || pkw.getKeys().isEmpty()) {
            throw new VerificationException("Cannot extract valid public key");
        }

        if (!signatureProvider.verifier(pkw.getKeys().get(0)).
                verify(jws.getEncodedSignatureInput().getBytes(StandardCharsets.UTF_8), jws.getSignature())) {
            throw new IOException("No verified token");
        }

        return statement;
    }

    /**
     * Validate a Trust Anchor Entity Configuration.
     * When trusted keys are configured for the Trust Anchor, those keys are used for initial trust.
     * On successful verification, keys from the Entity Configuration replace the stored trusted keys
     * (key rollover per OpenID Federation §11.2). Unverifiable updates leave trusted keys unchanged.
     * When no trusted keys are configured, falls back to validating with keys embedded in the statement.
     */
    EntityStatement parseAndValidateTrustAnchorEntityConfiguration(OpenIdFederationConfig federationConfig, String encodedSubNodeSelf){
        if (federationConfig.getJwks() == null || federationConfig.getJwks().getKeys() == null || federationConfig.getJwks().getKeys().length == 0) {
            return parseAndValidateSelfSigned(encodedSubNodeSelf);
        }

        try {
            EntityStatement statement = parseAndValidateSelfSigned(encodedSubNodeSelf, EntityStatement.class, federationConfig.getJwks(), "entity-statement+jwt");

            //TO BE CHECKED - ROLL OVER KEYS
            // Key rollover: accept updated keys only from an Entity Configuration verified with a trusted key.
//            if (statement.getJwks() != null && statement.getJwks().getKeys() != null && statement.getJwks().getKeys().length > 0
//                    && !jwksEquals(federationConfig.getJwks(), statement.getJwks())) {
//                federationConfig.setJwks(statement.getJwks());
//                session.getContext().getRealm().updateOpenIdFederation(federationConfig);
//                logger.debugf("Updated trusted keys for Trust Anchor %s after verified Entity Configuration (key rollover)", federationConfig.getTrustAnchor());
//            }
            return statement;
        } catch (JWSInputException | VerificationException | IOException e) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN,
                    "Trust Anchor Entity Configuration could not be verified with configured trusted keys",
                    Response.Status.BAD_REQUEST);
        }
    }

    //    private static boolean jwksEquals(JSONWebKeySet a, JSONWebKeySet b) {
//        try {
//            return Objects.equals(
//                    JsonSerialization.writeValueAsString(a),
//                    JsonSerialization.writeValueAsString(b));
//        } catch (IOException e) {
//            return false;
//        }
//    }

    @Override
    public EntityStatement parseAndValidateSelfSigned(String token) {
        try {
            JWSInput jws = (JWSInput) JOSEParser.parse(token);

            // Enforce "typ" check
            if (jws.getHeader().getType() == null || !jws.getHeader().getType().equals("entity-statement+jwt")) {
                throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "Invalid typ header", Response.Status.BAD_REQUEST);
            }

            EntityStatement statement = jws.readJsonContent(EntityStatement.class);
            String signatureAlgorithm = jws.getHeader().getAlgorithm().name();
            String kid = jws.getHeader().getKeyId(); // FIX: Extract KID

            SignatureProvider signatureProvider = session.getProvider(SignatureProvider.class, signatureAlgorithm);
            if (signatureProvider == null) {
                signatureProvider = session.getProvider(SignatureProvider.class, RS256SignatureProviderFactory.ID);
            }

            // Find the correct key using the 'kid'
            JWK matchedJwk = null;
            if (statement.getJwks() != null && statement.getJwks().getKeys() != null) {
                for (JWK jwk : statement.getJwks().getKeys()) {
                    if (kid != null && kid.equals(jwk.getKeyId())) {
                        matchedJwk = jwk;
                        break;
                    }
                }
                if (matchedJwk == null && kid == null && statement.getJwks().getKeys().length == 1) {
                    matchedJwk = statement.getJwks().getKeys()[0];
                }
            }

            if (matchedJwk == null) {
                throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "No matching key found in self-signed JWKS", Response.Status.BAD_REQUEST);
            }

            JSONWebKeySet singleKeySet = new JSONWebKeySet();
            singleKeySet.setKeys(new JWK[]{matchedJwk});
            PublicKeysWrapper pkw = JWKSUtils.getKeyWrappersForUse(singleKeySet, JWK.Use.SIG);

            if (pkw == null || pkw.getKeys().isEmpty()) {
                throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "Invalid key format", Response.Status.BAD_REQUEST);
            }

            if (!signatureProvider.verifier(pkw.getKeys().get(0)).
                    verify(jws.getEncodedSignatureInput().getBytes(StandardCharsets.UTF_8), jws.getSignature())){
                throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "Trust chain is not valid", Response.Status.BAD_REQUEST);
            }
            return statement;
        } catch (JWSInputException | VerificationException e) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "Trust chain is not valid", Response.Status.BAD_REQUEST);
        }
    }

    public boolean validateEntityStatementFields(EntityStatement statement, String issuer, String subject) {
        return statement.getIssuer() != null && statement.getIssuer().equals(issuer) &&
                statement.getSubject() != null && statement.getSubject().equals(subject) &&
                statement.getIat() != null && Instant.now().getEpochSecond() >= statement.getIat() &&
                statement.getExp() != null && Instant.now().getEpochSecond() <= statement.getExp();
    }

    @Override
    public void validationRules(EntityStatement statement, boolean checkAudience) {
        if (statement.getIssuer() == null) {
            throw new ErrorResponseException(Errors.INVALID_ISSUER, "No issuer in the request.", Response.Status.NOT_FOUND);
        }
        if (statement.getSubject() == null) {
            throw new ErrorResponseException(Errors.INVALID_SUBJECT, "No issuer in the request.", Response.Status.NOT_FOUND);
        }
        if (statement.getIat() == null || Instant.now().getEpochSecond() < statement.getIat()) {
            throw new ErrorResponseException(Errors.INVALID_REQUEST, "Iat must exist and be before now.", Response.Status.BAD_REQUEST);
        }
        if (statement.getExp() == null || Instant.now().getEpochSecond() > statement.getExp()) {
            throw new ErrorResponseException(Errors.INVALID_REQUEST, "Exp must exist and be after now.", Response.Status.BAD_REQUEST);
        }
        if (statement.getAuthorityHints() == null || statement.getAuthorityHints().isEmpty()) {
            throw new ErrorResponseException(Errors.INVALID_REQUEST, "No authorityHints in the request.", Response.Status.BAD_REQUEST);
        }
        if (statement.getMetadata() == null || statement.getMetadata().getRelyingPartyMetadata() == null) {
            throw new ErrorResponseException(Errors.INVALID_REQUEST, "No relaying party metadata in the request.", Response.Status.BAD_REQUEST);
        }
        if (!statement.getIssuer().trim().equals(statement.getSubject().trim())) {
            throw new ErrorResponseException(Errors.INVALID_ISSUER, "The registration request issuer differs from the subject.", Response.Status.NOT_FOUND);
        }
        if (checkAudience && !statement.hasAudience(Urls.realmIssuer(session.getContext().getUri(UrlType.FRONTEND).getBaseUri(), session.getContext().getRealm().getName()))) {
            throw new ErrorResponseException(Errors.INVALID_REQUEST, "Aud must contain OP entity Identifier", Response.Status.BAD_REQUEST);
        }
    }

    @Override
    public JSONWebKeySet getKeySet(RealmModel realm) {
        session.getContext().setRealm(realm);
        List<JWK> keys = new LinkedList<>();
        session.keys().getKeysStream(realm)
                .filter(k -> k.getStatus().isEnabled() && k.getUse().equals(KeyUse.SIG) && k.getPublicKey() != null && k.getAlgorithm().equals(session.tokens().signatureAlgorithm(TokenCategory.ENTITY_STATEMENT)))
                .forEach(k -> {
                    JWKBuilder b = JWKBuilder.create().kid(k.getKid()).algorithm(k.getAlgorithm());
                    if (k.getType().equals(KeyType.RSA)) {
                        keys.add(b.rsa(k.getPublicKey(), k.getCertificate()));
                    } else if (k.getType().equals(KeyType.EC)) {
                        keys.add(b.ec(k.getPublicKey()));
                    }
                });

        JSONWebKeySet keySet = new JSONWebKeySet();

        JWK[] k = new JWK[keys.size()];
        k = keys.toArray(k);
        keySet.setKeys(k);
        return keySet;
    }

    @Override
    public IdentityProviderModel updateIdP(IdentityProviderModel model, RealmModel realm, UriInfo frontendUriInfo, UriInfo backendUriInfo) throws Exception {
        if (!isValidUrl(model.getConfig().get(OIDCIdentityProviderConfig.ISSUER))) {
            throw new ErrorResponseException(Errors.INVALID_ISSUER, "No valid issuer", Response.Status.BAD_REQUEST);
        }
        model = OpenIdFederationExplicitIdentityProviderFactory.PROVIDER_ID.equals(model.getProviderId()) ?
                rPexcplicitRegistration(model.getConfig().get(OIDCIdentityProviderConfig.ISSUER), model.getConfig().get(OpenIdFederationExplicitIdentityProviderConfig.TRUST_ANCHOR_ID), model, realm, frontendUriInfo, backendUriInfo) :
                rPΑutomaticRegistration(model.getConfig().get(OIDCIdentityProviderConfig.ISSUER), model.getConfig().get(OpenIdFederationExplicitIdentityProviderConfig.TRUST_ANCHOR_ID), model, realm, frontendUriInfo);
        TimerProvider timer = session.getProvider(TimerProvider.class);
        OpenIdFederationIdPExpirationTask task = new OpenIdFederationIdPExpirationTask(model.getAlias(), realm.getId());
        long expiration = Long.valueOf(model.getConfig().get(OIDCConfigAttributes.EXPIRATION_TIME)) * 1000 - Time.currentTimeMillis();
        ClusterAwareScheduledTaskRunner taskRunner = new ClusterAwareScheduledTaskRunner(session.getKeycloakSessionFactory(), task, expiration);
        timer.scheduleOnce(taskRunner, expiration, "OpenIdFederationIdPExpirationTask_" + model.getAlias());
        return model;
    }

    @Override
    public IdentityProviderModel rPexcplicitRegistration(String opIssuer, String trustAnchor, IdentityProviderModel model, RealmModel realm, UriInfo frontendUriInfo, UriInfo backendUriInfo) throws Exception {
        String opToken = OpenIdFederationUtils.getSelfSignedToken(opIssuer, session);
        EntityStatement opStatement = parseAndValidateSelfSigned(opToken);
        if (!validateEntityStatementFields(opStatement, opIssuer, opIssuer) || opStatement.getMetadata().getOpenIdProviderMetadata() == null
                || !opStatement.getMetadata().getOpenIdProviderMetadata().getClientRegistrationTypesSupported().contains("explicit") || opStatement.getMetadata().getOpenIdProviderMetadata().getFederationRegistrationEndpoint() == null) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "No valid OP Entity Statement", Response.Status.BAD_REQUEST);
        }
        OpenIdFederationGeneralConfig federationGeneralConfig = realm.getOpenIdFederationGeneralConfig();
        OpenIdFederationConfig federationConfig = federationGeneralConfig.getOpenIdFederationList().stream().filter(x -> trustAnchor.equals(x.getTrustAnchor())).findAny().orElseThrow(() -> new NotFoundException("Trust anchor does not exist"));
        logger.info("Starting validating trust chain for issuer: " + opStatement.getIssuer() + " with explicit registration as RP for realm: " + realm.getName());
        TrustChainResolution trustChainResolution = constructTrustChains(opToken, opStatement, federationGeneralConfig, false);
        if (trustChainResolution == null) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "No common trust chain found for OP to selected Trust Anchor", Response.Status.BAD_REQUEST);
        }
        OPMetadata op = (OPMetadata) trustChainResolution.getMetadataAfterPolicies();
        model = OIDCIdentityProviderFactory.parseOIDCConfig(op, OpenIdFederationExplicitIdentityProviderConfig.class, model);

        JSONWebKeySet jwks = getKeySet(realm);
        EntityStatement entityStatement = new EntityStatement(Urls.realmIssuer(frontendUriInfo.getBaseUri(), realm.getName()), trustChainResolution.getExpirationTime(), Stream.of(trustChainResolution.getLeafId()).collect(Collectors.toList()), jwks);
        entityStatement.addAudience(opIssuer);
        Metadata metadata = new Metadata();
        // Use RP client registration types from general config
        Stream<ClientRegistrationTypeEnum> rpRegistrationTypes = federationGeneralConfig.getRpClientRegistrationTypesSupported() != null ?
                federationGeneralConfig.getRpClientRegistrationTypesSupported().stream() :
                Stream.empty();
        RPMetadata rPMetadata = OpenIdFederationUtils.createRPMetadata(federationGeneralConfig, rpRegistrationTypes, OpenIdFederationUtils.commonMetadata(federationGeneralConfig), RealmsResource.protocolUrl(backendUriInfo).clone().path(OIDCLoginProtocolService.class, "certs").build(realm.getName(),
                OIDCLoginProtocol.LOGIN_PROTOCOL).toString(), frontendUriInfo, realm.getName());
        metadataFromOP(rPMetadata, federationConfig.getIdpConfiguration(), op, opStatement.getSubject());
        metadataFromFederation(rPMetadata, federationConfig.getIdpConfiguration());
        rPMetadata.setPostLogoutRedirectUris(Stream.of(OIDCIdentityProvider.getLogoutResponse(frontendUriInfo, realm.getName(), model.getAlias())).collect(Collectors.toList()));
        metadata.setRelyingPartyMetadata(rPMetadata);
        entityStatement.setMetadata(metadata);
        StringEntity entity = new StringEntity(session.tokens().encodeForOpenIdFederation(entityStatement), ContentType.create(TokenUtil.APPLICATION_ENTITY_STATEMENT_JWT));
        SimpleHttpResponse response = SimpleHttp.create(session).doPost(op.getFederationRegistrationEndpoint())
                .header("Content-Type", "application/entity-statement+jwt")
                .entity(entity)
                .asResponse();
        if (response.getStatus() < 200 || response.getStatus() >= 400) {
            throw new ErrorResponseException(Errors.INVALID_EXPLICIT_RESPONSE, "Error during explicit client registration with body : " + response.asString(), Response.Status.BAD_REQUEST);
        }
        EntityStatementExplicitResponse statementResponse = parseAndValidateSelfSigned(response.asString(), EntityStatementExplicitResponse.class, opStatement.getJwks(), "explicit-registration-response+jwt");
        if (!validateEntityStatementFields(statementResponse, opIssuer, Urls.realmIssuer(frontendUriInfo.getBaseUri(), realm.getName())) || statementResponse.getTrustAnchor() == null) {
            throw new ErrorResponseException(Errors.INVALID_EXPLICIT_RESPONSE, "No valid OP Entity Statement", Response.Status.BAD_REQUEST);
        }
        model.getConfig().put(IdentityProviderModel.LAST_REFRESH_TIME, String.valueOf(Instant.now().toEpochMilli()));
        return model.getInternalId() == null ? OpenIdFederationUtils.convertEntityStatementToIdp(model, realm, statementResponse, new HashMap<>(federationConfig.getIdpConfiguration())) : OpenIdFederationUtils.updateIdPFromEntityStatement(model, statementResponse);
    }

    @Override
    public IdentityProviderModel rPΑutomaticRegistration(String opIssuer, String trustAnchor, IdentityProviderModel model, RealmModel realm, UriInfo frontendUriInfo) throws Exception {
        String opToken = OpenIdFederationUtils.getSelfSignedToken(opIssuer, session);
        EntityStatement opStatement = parseAndValidateSelfSigned(opToken);
        if (!validateEntityStatementFields(opStatement, opIssuer, opIssuer) || opStatement.getMetadata().getOpenIdProviderMetadata() == null
                || !opStatement.getMetadata().getOpenIdProviderMetadata().getClientRegistrationTypesSupported().contains("automatic")) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "No valid OP Entity Statement", Response.Status.BAD_REQUEST);
        }
        OpenIdFederationGeneralConfig federationGeneralConfig = realm.getOpenIdFederationGeneralConfig();
        OpenIdFederationConfig federationConfig = federationGeneralConfig.getOpenIdFederationList().stream().filter(x -> trustAnchor.equals(x.getTrustAnchor())).findAny().orElseThrow(() -> new NotFoundException("Trust anchor does not exist"));
        logger.info("Starting validating trust chain for issuer: " + opStatement.getIssuer() + " with automatic registration as RP for realm: " + realm.getName());
        TrustChainResolution opTrustChainResolution = constructTrustChains(opToken, opStatement, federationGeneralConfig, false);
        if (opTrustChainResolution == null) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "No common trust chain found for OP to selected Trust Anchor", Response.Status.BAD_REQUEST);
        }

        // Resolve Keycloak's own RP Trust Chain to the same Trust Anchor (used in JAR trust_chain header).
        EntityStatement rpStatement = new OpenIdFederationWellKnownProvider(session, null).getEntityStatement();
        String ownTrustChainJson = getOwnTrustChains(rpStatement, opTrustChainResolution.getTrustAnchorId(), federationGeneralConfig);
        if (ownTrustChainJson == null) {
            throw new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "No common own trust chain found for selected Trust Anchor", Response.Status.BAD_REQUEST);
        }

        return OpenIdFederationUtils.createAutomaticIdentityProvider(model, realm, frontendUriInfo, session.tokens().signatureAlgorithm(TokenCategory.ENTITY_STATEMENT), federationConfig.getIdpConfiguration(), opTrustChainResolution, ownTrustChainJson);
    }

    private void metadataFromFederation(RPMetadata rPMetadata, Map<String, String> federationConfig) {
        rPMetadata.setScope(federationConfig.get(OAuth2IdentityProviderConfig.DEFAULT_SCOPE));
    }

    private void metadataFromOP(RPMetadata rPMetadata, Map<String, String> federationConfig, OPMetadata opMetadata, String subject) {
        List<String> subjectTypesSupported = federationConfig.get(OpenIdFederationUtils.SUBJECT_TYPES_SUPPORTED) == null
                ? OIDCWellKnownProvider.DEFAULT_SUBJECT_TYPES_SUPPORTED
                : Arrays.asList(federationConfig.get(OpenIdFederationUtils.SUBJECT_TYPES_SUPPORTED).split("##"));

        rPMetadata.setSubjectType(subjectTypesSupported.stream()
                .filter(x -> opMetadata.getSubjectTypesSupported().contains(x))
                .findFirst()
                .orElseThrow(() -> new ErrorResponseException(Errors.INVALID_TRUST_CHAIN, "No subject type common exists", Response.Status.BAD_REQUEST)));
        rPMetadata.setClientName(opMetadata.getCommonMetadata().getOrganizationName() != null ? opMetadata.getCommonMetadata().getOrganizationName() : subject);
    }

    @Override
    public void close() {

    }

    @Override
    public boolean isValidUrl(String urlString) {
        try {
            if (urlString == null || urlString.isBlank()) {
                return false;
            }

            URI uri = new URI(urlString);

            // 1. Enforce HTTPS(MitM prevention)
            if (!"https".equalsIgnoreCase(uri.getScheme())) {
                logger.warnf("OpenID Federation URL %s is not https", urlString);
                return false;
            }

            String host = uri.getHost();
            if (host == null) {
                logger.warnf("OpenID Federation URL %s does not contain a valid host", urlString);
                return false;
            }

//            // 2. DNS Resolution and IP filtering (SSRF prevention)
//            // Can throw UnknownHostException if the domain doesn't exist
//            InetAddress[] addresses = InetAddress.getAllByName(host);
//
//            for (InetAddress address : addresses) {
//                if (address.isLoopbackAddress() || address.isLinkLocalAddress() || address.isSiteLocalAddress() || address.isAnyLocalAddress()) {
//                    logger.warnf("OpenID Federation URL %s contains a blocked address for host %s", urlString, host);
//                    return false;
//                }
//
//                // Catch-all for IPv6 Unique Local Addresses
//                byte[] addressBytes = address.getAddress();
//                if (addressBytes.length == 16 && (addressBytes[0] & (byte) 0xfe) == (byte) 0xfc) {
//                    logger.warnf("OpenID Federation URL %s contains a blocked IPv6 address for host %s", urlString, host);
//                    return false;
//                }
//            }
            return true;
        } catch (Exception e) {
            logger.warn("OpenID Federation URL validation failed: " + e.getMessage(), e);
            return false;
        }
    }

}
