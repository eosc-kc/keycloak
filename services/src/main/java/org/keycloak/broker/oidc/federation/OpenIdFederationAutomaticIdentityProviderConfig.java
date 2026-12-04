package org.keycloak.broker.oidc.federation;

import java.util.Collections;
import java.util.List;

import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.util.JsonSerialization;
import org.keycloak.util.TokenUtil;
import org.keycloak.utils.StringUtil;

import org.jboss.logging.Logger;

/**
 * Config for OpenID Federation Automatic Registration when Keycloak is the RP.
 * Forces asymmetric client authentication ({@code private_key_jwt}) and RP Entity ID as {@code client_id}.
 * Stores the RP Trust Chain used in Request Object {@code trust_chain} headers.
 */
public class OpenIdFederationAutomaticIdentityProviderConfig extends OpenIdFederationExplicitIdentityProviderConfig {

    private static final Logger logger = Logger.getLogger(OpenIdFederationAutomaticIdentityProviderConfig.class);

    public OpenIdFederationAutomaticIdentityProviderConfig() {
        super();
        applyAutomaticDefaults();
    }

    public OpenIdFederationAutomaticIdentityProviderConfig(IdentityProviderModel model) {
        super(model);
        applyAutomaticDefaults();
    }

    private void applyAutomaticDefaults() {
        setClientAuthMethod(OIDCLoginProtocol.PRIVATE_KEY_JWT);
        // Audience of private_key_jwt MUST be the OP Entity Identifier (§12.1.1.2).
        if (StringUtil.isNotBlank(getIssuer()) && StringUtil.isBlank(getClientAssertionAudience())) {
            setClientAssertionAudience(getIssuer());
        }
    }

    /**
     * Pre-resolved RP trust chain (array of entity-statement JWTs) for the Request Object
     * {@code trust_chain} JWS header. Points to the selected Trust Anchor — not the OP's chain.
     */
    @SuppressWarnings("unchecked")
    public List<String> getTrustChain() {
        String raw = getConfig().get(TokenUtil.TRUST_CHAIN);
        if (StringUtil.isBlank(raw)) {
            return Collections.emptyList();
        }
        try {
            return JsonSerialization.readValue(raw, List.class);
        } catch (Exception e) {
            logger.warn("Failed to parse trust_chain from IdP config", e);
            return Collections.emptyList();
        }
    }

    public void setTrustChain(List<String> trustChain) {
        if (trustChain == null || trustChain.isEmpty()) {
            getConfig().remove(TokenUtil.TRUST_CHAIN);
            return;
        }
        try {
            getConfig().put(TokenUtil.TRUST_CHAIN, JsonSerialization.writeValueAsString(trustChain));
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed to serialize trust_chain", e);
        }
    }

    @Override
    public void validate(RealmModel realm) {
        if (StringUtil.isBlank(getClientAuthMethod()) || !OIDCLoginProtocol.PRIVATE_KEY_JWT.equals(getClientAuthMethod())) {
            throw new IllegalArgumentException("OpenID Federation automatic registration requires private_key_jwt client authentication");
        }
        if (StringUtil.isBlank(getClientAssertionAudience())) {
            throw new IllegalArgumentException("OpenID Federation automatic registration requires client assertion audience set to the OP Entity Identifier");
        }
        super.validate(realm);
    }
}
