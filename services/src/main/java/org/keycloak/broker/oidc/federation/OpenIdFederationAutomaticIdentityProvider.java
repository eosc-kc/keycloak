package org.keycloak.broker.oidc.federation;

import java.time.Instant;
import java.util.HashMap;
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
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.utils.PkceUtils;
import org.keycloak.protocol.trustchain.TrustChainProcessor;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.urls.UrlType;
import org.keycloak.util.Booleans;
import org.keycloak.util.TokenUtil;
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

        // §12.1: If Idp has expired, try resolve OP Trust Chain and metadata before the Authentication Request ( same as createAutomaticIdentityProvider update).
        if (!config.isEnabled() || Instant.now().getEpochSecond() >= config.getExpirationTime()) {
            try {
                TrustChainProcessor trustChainProcessor = session.getProvider(TrustChainProcessor.class, "openid-federation");
                trustChainProcessor.updateIdP(config, session.getContext().getRealm(), session.getContext().getUri(UrlType.FRONTEND), session.getContext().getUri(UrlType.BACKEND));
                session.identityProviders().update(config);
            } catch (Exception e) {
                logger.error("OpenId Federation IdP with alias= " + getConfig().getAlias() + " has expired. Attempting to resolve OP Trust Chain and metadata before authentication request was failed.");
                config.setEnabled(false);
                session.identityProviders().update(config);
                throw new IdentityBrokerException("Failed to validate OP trust chain before authentication request");
            }
        }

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
        // Spec prefers trust_chain as a JWS header (§4.3 / §12.1.1.1).
        jwsBuilder.headerClaim(TokenUtil.TRUST_CHAIN, config.getTrustChain());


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

}
