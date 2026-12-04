package org.keycloak.representations.openid_federation;

import java.util.ArrayList;
import java.util.List;

public class TrustChainResolution {
    private List<EntityStatement> parsedChain;

    /**
     * Encoded Entity Statement JWTs forming the Trust Chain as defined in OpenID Federation §4:
     * Leaf Entity Configuration, Subordinate Statement(s), Trust Anchor Entity Configuration.
     * Suitable for the {@code trust_chain} JWS header parameter.
     */
    private List<String> encodedTrustChain;

    private AbstractMetadataPolicy combinedPolicy;

    private String trustAnchorId;

    private String leafId;

    private Long expirationTime;

    private MetadataInterface metadataAfterPolicies;

    public TrustChainResolution() {
        parsedChain = new ArrayList<>();
        encodedTrustChain = new ArrayList<>();
        combinedPolicy = new RPMetadataPolicy();
    }

    public List<EntityStatement> getParsedChain() {
        return parsedChain;
    }

    public void setParsedChain(List<EntityStatement> parsedChain) {
        this.parsedChain = parsedChain;
    }

    public List<String> getEncodedTrustChain() {
        return encodedTrustChain;
    }

    public void setEncodedTrustChain(List<String> encodedTrustChain) {
        this.encodedTrustChain = encodedTrustChain;
    }

    public AbstractMetadataPolicy getCombinedPolicy() {
        return combinedPolicy;
    }

    public void setCombinedPolicy(AbstractMetadataPolicy combinedPolicy) {
        this.combinedPolicy = combinedPolicy;
    }

    public String getTrustAnchorId() {
        return trustAnchorId;
    }

    public void setTrustAnchorId(String trustAnchorId) {
        this.trustAnchorId = trustAnchorId;
    }

    public String getLeafId() {
        return leafId;
    }

    public void setLeafId(String leafId) {
        this.leafId = leafId;
    }

    public Long getExpirationTime() {
        return expirationTime;
    }

    public void setExpirationTime(Long expirationTime) {
        this.expirationTime = expirationTime;
    }

    public MetadataInterface getMetadataAfterPolicies() {
        return metadataAfterPolicies;
    }

    public void setMetadataAfterPolicies(MetadataInterface metadataAfterPolicies) {
        this.metadataAfterPolicies = metadataAfterPolicies;
    }
}
