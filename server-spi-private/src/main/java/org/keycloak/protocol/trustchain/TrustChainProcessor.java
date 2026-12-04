package org.keycloak.protocol.trustchain;


import jakarta.ws.rs.core.UriInfo;

import org.keycloak.jose.jwk.JSONWebKeySet;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.OpenIdFederationGeneralConfig;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.Provider;
import org.keycloak.representations.openid_federation.EntityStatement;
import org.keycloak.representations.openid_federation.TrustChainResolution;

public interface TrustChainProcessor extends Provider {

    TrustChainResolution constructTrustChains(String leafToken, EntityStatement leafEs, OpenIdFederationGeneralConfig openIdFederationGeneralConfig, boolean forRp);
    String getOwnTrustChains(EntityStatement myEntityStatement, String trustAnchor, OpenIdFederationGeneralConfig openIdFederationGeneralConfig);
    EntityStatement parseAndValidateSelfSigned(String token);
    boolean validateEntityStatementFields(EntityStatement statement, String issuer, String subject);
    void validationRules(EntityStatement statement, boolean checkAudience);
    JSONWebKeySet getKeySet(RealmModel realm);
    IdentityProviderModel updateIdP(IdentityProviderModel model, RealmModel realm, UriInfo frontendUriInfo, UriInfo backendUriInfo) throws Exception;
    IdentityProviderModel rPexcplicitRegistration(String opIssuer, String trustAnchor, IdentityProviderModel model, RealmModel realm, UriInfo frontendUriInfo, UriInfo backendUriInfo) throws Exception;
    IdentityProviderModel rPΑutomaticRegistration(String opIssuer, String trustAnchor, IdentityProviderModel model, RealmModel realm, UriInfo frontendUriInfo) throws Exception;
    boolean isValidUrl(String urlString);

}
