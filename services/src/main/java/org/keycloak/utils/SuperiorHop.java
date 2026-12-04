package org.keycloak.utils;

import org.keycloak.models.OpenIdFederationConfig;
import org.keycloak.representations.openid_federation.EntityStatement;

public record SuperiorHop(
    String encodedSubNodeSelf,
    EntityStatement subNodeSelfES,
    String encodedSubNodeSubordinate,
    EntityStatement subNodeSubordinateES,
    OpenIdFederationConfig trustAnchorConfig
) {}
