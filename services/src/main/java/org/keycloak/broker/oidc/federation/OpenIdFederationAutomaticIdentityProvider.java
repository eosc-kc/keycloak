package org.keycloak.broker.oidc.federation;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jakarta.ws.rs.core.UriBuilder;

import org.keycloak.OAuth2Constants;
import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.AuthenticationRequest;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.common.util.Base64Url;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OpenIdFederationGeneralConfig;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.OIDCConfigAttributes;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.federation.OpenIdFederationWellKnownProvider;
import org.keycloak.protocol.oidc.utils.PkceUtils;
import org.keycloak.protocol.trustchain.TrustChainProcessor;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.representations.openid_federation.EntityStatement;
import org.keycloak.representations.openid_federation.OPMetadata;
import org.keycloak.representations.openid_federation.TrustChainResolution;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.Booleans;
import org.keycloak.util.TokenUtil;
import org.keycloak.utils.OpenIdFederationTrustChainProcessor;
import org.keycloak.utils.OpenIdFederationTrustChainProcessorFactory;
import org.keycloak.utils.OpenIdFederationUtils;
import org.keycloak.utils.StringUtil;

import org.jboss.logging.Logger;

/**
 * OpenID Federation Automatic Registration IdP (Keycloak as RP).
 * <p>
 * Differs from {@link OpenIdFederationExplicitIdentityProvider} (explicit registration) by:
 * <ul>
 *   <li>Authorization: signed JAR ({@code request}) with required federation claims and
 *       {@code trust_chain} JWS header (RP chain to selected Trust Anchor)</li>
 *   <li>Token endpoint: {@code private_key_jwt} with RP Entity ID as client_id / assertion iss+sub,
 *       audience = OP Entity Identifier</li>
 * </ul>
 * Initial implementation sends JAR directly to the authorization endpoint (no PAR).
 */
public class OpenIdFederationAutomaticIdentityProvider extends OpenIdFederationExplicitIdentityProvider {

    private static final Logger logger = Logger.getLogger(OpenIdFederationAutomaticIdentityProvider.class);

    public OpenIdFederationAutomaticIdentityProvider(KeycloakSession session, OpenIdFederationAutomaticIdentityProviderConfig config) {
        super(session, config);
    }

    @Override
    public OpenIdFederationAutomaticIdentityProviderConfig getConfig() {
        return (OpenIdFederationAutomaticIdentityProviderConfig) super.getConfig();
    }

    /**
     * Build authorization URL with a signed Request Object (JAR) per OpenID Federation §12.1.1.1.
     * Outer query carries {@code client_id} and {@code request}; OIDC params live inside the JWT.
     * Before sending: validate OP Trust Chain / resolve metadata, and ensure RP Trust Chain for the header.
     */
    @Override
    protected UriBuilder createAuthorizationUrl(AuthenticationRequest request) {
        OpenIdFederationAutomaticIdentityProviderConfig config = getConfig();

        // §12.1: RP MUST resolve OP Trust Chain and metadata before the Authentication Request.
        validateOpTrustChainAndMetadata(config);
        List<String> rpTrustChain = ensureRpTrustChain(config);

        AuthenticationSessionModel authenticationSession = request.getAuthenticationSession();
        Map<String, Object> claims = new HashMap<>();

        claims.put(OAUTH2_PARAMETER_RESPONSE_TYPE, "code");
        claims.put(OAUTH2_PARAMETER_CLIENT_ID, config.getClientId());
        claims.put(OAUTH2_PARAMETER_REDIRECT_URI, request.getRedirectUri());
        claims.put(OAUTH2_PARAMETER_STATE, request.getState().getEncoded());

        String scope = config.getDefaultScope();
        if (StringUtil.isBlank(scope)) {
            scope = OAuth2Constants.SCOPE_OPENID;
        } else {
            scope = TokenUtil.attachOIDCScope(scope);
        }
        claims.put(OAUTH2_PARAMETER_SCOPE, scope);

        if (!config.isDisableNonce()) {
            String nonce = Base64Url.encode(SecretGenerator.getInstance().randomBytes(16));
            authenticationSession.setClientNote(OIDCIdentityProvider.BROKER_NONCE_PARAM, nonce);
            claims.put(OIDCLoginProtocol.NONCE_PARAM, nonce);
        }

        String loginHint = authenticationSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        if (Booleans.isTrue(config.isLoginHint()) && loginHint != null) {
            claims.put(OIDCLoginProtocol.LOGIN_HINT_PARAM, loginHint);
        }

        if (config.isUiLocales()) {
            claims.put(OIDCLoginProtocol.UI_LOCALES_PARAM, session.getContext().resolveLocale(null).toLanguageTag());
        }

        String prompt = config.getPrompt();
        if (StringUtil.isBlank(prompt)) {
            prompt = authenticationSession.getClientNote(OAuth2Constants.PROMPT);
        }
        if (StringUtil.isNotBlank(prompt)) {
            claims.put(OAuth2Constants.PROMPT, prompt);
        }

        String maxAge = authenticationSession.getClientNote(OIDCLoginProtocol.MAX_AGE_PARAM);
        if (Booleans.isTrue(config.isPassMaxAge()) && maxAge != null) {
            claims.put(OIDCLoginProtocol.MAX_AGE_PARAM, maxAge);
        }

        if (config.isPkceEnabled()) {
            String codeVerifier = PkceUtils.generateCodeVerifier();
            String codeChallengeMethod = config.getPkceMethod();
            authenticationSession.setClientNote(AbstractOAuth2IdentityProvider.BROKER_CODE_CHALLENGE_PARAM, codeVerifier);
            authenticationSession.setClientNote(AbstractOAuth2IdentityProvider.BROKER_CODE_CHALLENGE_METHOD_PARAM, codeChallengeMethod);
            claims.put(OAuth2Constants.CODE_CHALLENGE, PkceUtils.encodeCodeChallenge(codeVerifier, codeChallengeMethod));
            claims.put(OAuth2Constants.CODE_CHALLENGE_METHOD, codeChallengeMethod);
        }

        // Required Request Object claims (§12.1.1.1). sub MUST NOT be present.
        JsonWebToken requestObject = new JsonWebToken();
        requestObject.id(SecretGenerator.getInstance().generateSecureID());
        requestObject.issuer(config.getClientId());
        requestObject.audience(config.getIssuer());
        requestObject.exp((long) Time.currentTime() + session.getContext().getRealm().getAccessCodeLifespan());
        requestObject.issuedNow();
        requestObject.getOtherClaims().putAll(claims);

        JWSBuilder jwsBuilder = new JWSBuilder().type(TokenUtil.OAUTH_AUTHZ_REQUEST_JWT);
        if (rpTrustChain != null && !rpTrustChain.isEmpty()) {
            // Spec prefers trust_chain as a JWS header (§4.3 / §12.1.1.1).
            jwsBuilder.headerClaim(TokenUtil.TRUST_CHAIN, rpTrustChain);
        }

        String jar = jwsBuilder
                .jsonContent(requestObject)
                .sign(getSignatureContext());

        return UriBuilder.fromUri(config.getAuthorizationUrl())
                .queryParam(OAUTH2_PARAMETER_CLIENT_ID, config.getClientId())
                .queryParam(OAUTH2_PARAMETER_RESPONSE_TYPE, "code")
                .queryParam(OIDCLoginProtocol.REQUEST_PARAM, jar);
    }

    /**
     * private_key_jwt for automatic registration: aud MUST be the OP Entity Identifier only.
     * Configured via {@link OpenIdFederationAutomaticIdentityProviderConfig#setClientAssertionAudience};
     * override keeps the guarantee even if config is incomplete.
     */
    @Override
    protected JsonWebToken generateToken() {
        JsonWebToken jwt = super.generateToken();
        String opEntityId = getConfig().getClientAssertionAudience();
        if (StringUtil.isBlank(opEntityId)) {
            opEntityId = getConfig().getIssuer();
        }
        jwt.audience(opEntityId);
        jwt.issuer(getConfig().getClientId());
        jwt.subject(getConfig().getClientId());
        return jwt;
    }

    /**
     * Re-validate the OP Trust Chain and apply resolved metadata to this request's config (§12.1).
     */
    private void validateOpTrustChainAndMetadata(OpenIdFederationAutomaticIdentityProviderConfig config) {
        try {
            RealmModel realm = session.getContext().getRealm();
            OpenIdFederationGeneralConfig federationGeneralConfig = realm.getOpenIdFederationGeneralConfig();
            String opIssuer = config.getIssuer();
            String trustAnchor = config.getTrustAnchorId();

            String opToken = OpenIdFederationUtils.getSelfSignedToken(opIssuer, session);
            TrustChainProcessor trustChainProcessor = session.getProvider(TrustChainProcessor.class, OpenIdFederationTrustChainProcessorFactory.PROVIDER_ID);
            EntityStatement opStatement = trustChainProcessor.parseAndValidateSelfSigned(opToken);
            if (!trustChainProcessor.validateEntityStatementFields(opStatement, opIssuer, opIssuer)
                    || opStatement.getMetadata() == null
                    || opStatement.getMetadata().getOpenIdProviderMetadata() == null
                    || opStatement.getMetadata().getOpenIdProviderMetadata().getClientRegistrationTypesSupported() == null
                    || !opStatement.getMetadata().getOpenIdProviderMetadata().getClientRegistrationTypesSupported().contains("automatic")) {
                throw new IdentityBrokerException("No valid OP Entity Statement for automatic registration: " + opIssuer);
            }

            TrustChainResolution opResolution;
            if (trustChainProcessor instanceof OpenIdFederationTrustChainProcessor processor) {
                opResolution = processor.constructTrustChains(opToken, opStatement, federationGeneralConfig, false, trustAnchor);
            } else {
                opResolution = trustChainProcessor.constructTrustChains(opToken, opStatement, federationGeneralConfig, false);
            }
            if (opResolution == null) {
                throw new IdentityBrokerException("No common trust chain found for OP " + opIssuer + " to Trust Anchor " + trustAnchor);
            }

            OPMetadata op = (OPMetadata) opResolution.getMetadataAfterPolicies();
            config.setIssuer(op.getIssuer());
            config.setAuthorizationUrl(op.getAuthorizationEndpoint());
            config.setTokenUrl(op.getTokenEndpoint());
            config.setUserInfoUrl(op.getUserinfoEndpoint());
            config.setLogoutUrl(op.getLogoutEndpoint());
            if (op.getJwksUri() != null) {
                config.setValidateSignature(true);
                config.setUseJwksUrl(true);
                config.setJwksUrl(op.getJwksUri());
            }
            config.setClientAssertionAudience(op.getIssuer());
        } catch (IdentityBrokerException e) {
            throw e;
        } catch (Exception e) {
            throw new IdentityBrokerException("Failed to validate OP trust chain before authentication request", e);
        }
    }

    /**
     * Use cached RP Trust Chain when present; otherwise resolve and cache it for subsequent logins.
     */
    private List<String> ensureRpTrustChain(OpenIdFederationAutomaticIdentityProviderConfig config) {
        List<String> cached = config.getTrustChain();
        if (cached != null && !cached.isEmpty() && isTrustChainUnexpired(config)) {
            return cached;
        }
        if (cached != null && !cached.isEmpty()) {
            logger.infof("Cached RP trust_chain for IdP %s has expired; re-resolving", config.getAlias());
        }

        try {
            RealmModel realm = session.getContext().getRealm();
            OpenIdFederationGeneralConfig federationGeneralConfig = realm.getOpenIdFederationGeneralConfig();
            String trustAnchor = config.getTrustAnchorId();
            String rpToken = (String) new OpenIdFederationWellKnownProvider(session, null).getConfig();
            TrustChainProcessor trustChainProcessor = session.getProvider(TrustChainProcessor.class, OpenIdFederationTrustChainProcessorFactory.PROVIDER_ID);
            EntityStatement rpStatement = trustChainProcessor.parseAndValidateSelfSigned(rpToken);
            if (rpStatement.getMetadata() == null || rpStatement.getMetadata().getRelyingPartyMetadata() == null) {
                throw new IdentityBrokerException("Realm Entity Configuration does not contain openid_relying_party metadata");
            }

            TrustChainResolution rpResolution;
            if (trustChainProcessor instanceof OpenIdFederationTrustChainProcessor processor) {
                rpResolution = processor.constructTrustChains(rpToken, rpStatement, federationGeneralConfig, true, trustAnchor);
            } else {
                rpResolution = trustChainProcessor.constructTrustChains(rpToken, rpStatement, federationGeneralConfig, true);
            }
            if (rpResolution == null) {
                throw new IdentityBrokerException("No common trust chain found for RP to Trust Anchor " + trustAnchor);
            }

            config.setTrustChain(rpResolution.getEncodedTrustChain());
            config.setExpirationTime(rpResolution.getExpirationTime());
            // Persist so subsequent logins skip RP chain resolution.
            realm.updateIdentityProvider(config);
            return rpResolution.getEncodedTrustChain();
        } catch (IdentityBrokerException e) {
            throw e;
        } catch (Exception e) {
            throw new IdentityBrokerException("Failed to obtain RP trust chain for Request Object", e);
        }
    }

    private static boolean isTrustChainUnexpired(OpenIdFederationAutomaticIdentityProviderConfig config) {
        String raw = config.getConfig().get(OIDCConfigAttributes.EXPIRATION_TIME);
        if (StringUtil.isBlank(raw)) {
            return false;
        }
        try {
            return Long.parseLong(raw) > Time.currentTime();
        } catch (NumberFormatException e) {
            return false;
        }
    }

}
