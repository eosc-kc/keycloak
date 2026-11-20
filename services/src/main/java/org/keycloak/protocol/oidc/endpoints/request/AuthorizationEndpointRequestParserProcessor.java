/*
 * Copyright 2016 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.keycloak.protocol.oidc.endpoints.request;

import java.io.InputStream;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.keycloak.OAuth2Constants;
import org.keycloak.common.Profile;
import org.keycloak.common.util.StreamUtil;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.ishare.Ishare;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.protocol.LoginProtocol;
import org.keycloak.protocol.oidc.OIDCAdvancedConfigWrapper;
import org.keycloak.protocol.oidc.OIDCConfigAttributes;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.OIDCProviderConfig;
import org.keycloak.protocol.oidc.federation.OpenIdFederationAuthzEndpointRequestObjectParser;
import org.keycloak.protocol.oidc.par.endpoints.request.AuthzEndpointParParser;
import org.keycloak.protocol.oidc.utils.RedirectUtils;
import org.keycloak.services.ErrorPageException;
import org.keycloak.services.ServicesLogger;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.util.AuthorizationContextUtil;
import org.keycloak.util.JsonSerialization;
import org.keycloak.util.TokenUtil;

import org.jboss.logging.Logger;

/**
 * @author <a href="mailto:mposolda@redhat.com">Marek Posolda</a>
 */
public class AuthorizationEndpointRequestParserProcessor {

    private static final Logger logger = Logger.getLogger(AuthorizationEndpointRequestParserProcessor.class);
    private static final List<String> ISHARE_REQUIRED_PARAMS = List.of(OIDCLoginProtocol.CLIENT_ID_PARAM, OIDCLoginProtocol.RESPONSE_TYPE_PARAM, OIDCLoginProtocol.REDIRECT_URI_PARAM, OIDCLoginProtocol.SCOPE_PARAM, OIDCLoginProtocol.STATE_PARAM, OIDCLoginProtocol.NONCE_PARAM, OIDCLoginProtocol.ACR_PARAM);

    public static AuthorizationEndpointRequest parseRequest(EventBuilder event, KeycloakSession session, ClientModel client, MultivaluedMap<String, String> requestParams, EndpointType endpointType, boolean ishareRequest) {
        try {
            AuthorizationEndpointRequest request = parseRequestCommon(session, requestParams, endpointType);

            String requestParam = requestParams.getFirst(OIDCLoginProtocol.REQUEST_PARAM);
            String requestUriParam = requestParams.getFirst(OIDCLoginProtocol.REQUEST_URI_PARAM);

            // request_uri is stored in the authentication session, so it is always size-checked
            getOidcConfig(session).checkParameterLength(OIDCLoginProtocol.REQUEST_URI_PARAM, requestUriParam);

            if (requestParam != null && requestUriParam != null) {
                throw new RuntimeException("Illegal to use both 'request' and 'request_uri' parameters together");
            } else  if (ishareRequest && requestParam == null) {
                throw new RuntimeException("Illegal to use 'iSHARE' scope without 'request' parameters");
            }

            String requestObjectRequired = OIDCAdvancedConfigWrapper.fromClientModel(client).getRequestObjectRequired();

            if (OIDCConfigAttributes.REQUEST_OBJECT_REQUIRED_REQUEST_OR_REQUEST_URI.equals(requestObjectRequired)
                    && requestParam == null && requestUriParam == null) {
                throw new RuntimeException("Client is required to use 'request' or 'request_uri' parameter.");
            } else if (OIDCConfigAttributes.REQUEST_OBJECT_REQUIRED_REQUEST.equals(requestObjectRequired)
                    && requestParam == null) {
                throw new RuntimeException("Client is required to use 'request' parameter.");
            } else if (OIDCConfigAttributes.REQUEST_OBJECT_REQUIRED_REQUEST_URI.equals(requestObjectRequired)
                    && requestUriParam == null) {
                throw new RuntimeException("Client is required to use 'request_uri' parameter.");
            }

            if (!ishareRequest && requestParam != null) {
                new AuthzEndpointRequestObjectParser(session, requestParam, client).parseRequest(request);
            } else if (requestParam != null) {

                Ishare ishare = new Ishare(session);

                Map<String, Object> claims = ishare.getClaimsFromClientAssertion(requestParam);

                // Verify outer params match any corresponding claims inside the signed Request Object
                ISHARE_REQUIRED_PARAMS.stream()
                        .filter(paramName -> {
                            String outerValue = requestParams.getFirst(paramName);
                            Object innerValue = claims.get(paramName);
                            return outerValue != null && innerValue != null && !outerValue.equals(String.valueOf(innerValue));
                        })
                        .findFirst()
                        .ifPresent(paramName -> {
                            throw new RuntimeException("Mismatch between outer parameter '" + paramName + "' and Request Object claim");
                        });

                // Extract all required & optional Request Object parameters
                Object clientId = claims.get(OIDCLoginProtocol.CLIENT_ID_PARAM);
                if (clientId != null) {
                    request.clientId = clientId.toString();
                }
                Object responseType = claims.get(OIDCLoginProtocol.RESPONSE_TYPE_PARAM);
                if (responseType != null) {
                    request.responseType = responseType.toString();
                }
                Object responseMode = claims.get(OIDCLoginProtocol.RESPONSE_MODE_PARAM);
                if (responseMode != null) {
                    request.responseMode = responseMode.toString();
                }
                Object scope = claims.get(OIDCLoginProtocol.SCOPE_PARAM);
                if (scope != null) {
                    request.scope = scope.toString();
                }
                Object state = claims.get(OIDCLoginProtocol.STATE_PARAM);
                if (state != null) {
                    request.state = state.toString();
                }
                Object redirectUri = claims.get(OIDCLoginProtocol.REDIRECT_URI_PARAM);
                if (redirectUri != null) {
                    request.redirectUriParam = redirectUri.toString();
                }
                Object nonce = claims.get(OIDCLoginProtocol.NONCE_PARAM);
                if (nonce != null) {
                    request.nonce = nonce.toString();
                }
                Object acrValues = claims.get(OIDCLoginProtocol.ACR_PARAM);
                if (acrValues != null) {
                    request.acr = acrValues.toString().trim();
                }
                Object prompt = claims.get(OIDCLoginProtocol.PROMPT_PARAM);
                if (prompt != null) {
                    request.prompt = prompt.toString();
                }
                Object loginHint = claims.get(OIDCLoginProtocol.LOGIN_HINT_PARAM);
                if (loginHint != null) {
                    request.loginHint = loginHint.toString();
                }
                Object uiLocales = claims.get(OIDCLoginProtocol.UI_LOCALES_PARAM);
                if (uiLocales != null) {
                    request.uiLocales = uiLocales.toString();
                }
                Object maxAge = claims.get(OIDCLoginProtocol.MAX_AGE_PARAM);
                if (maxAge != null) {
                    request.maxAge = Integer.valueOf(maxAge.toString());
                }
                Object claimsParam = claims.get(OIDCLoginProtocol.CLAIMS_PARAM);
                if (claimsParam != null) {
                    request.claims = claimsParam instanceof String
                            ? claimsParam.toString()
                            : JsonSerialization.writeValueAsString(claimsParam);
                }
                Object codeChallenge = claims.get(OIDCLoginProtocol.CODE_CHALLENGE_PARAM);
                if (codeChallenge != null) {
                    request.codeChallenge = codeChallenge.toString();
                }
                Object codeChallengeMethod = claims.get(OIDCLoginProtocol.CODE_CHALLENGE_METHOD_PARAM);
                if (codeChallengeMethod != null) {
                    request.codeChallengeMethod = codeChallengeMethod.toString();
                }
            } else if (requestUriParam != null) {
                // Define, if the request is `PAR` or usual `Request Object`.
                RequestUriType requestUriType = getRequestUriType(requestUriParam);
                if (requestUriType == RequestUriType.PAR) {
                    new AuthzEndpointParParser(session, client, requestUriParam).parseRequest(request);
                } else {
                    // Validate "requestUriParam" with allowed requestUris
                    List<String> requestUris = OIDCAdvancedConfigWrapper.fromClientModel(client).getRequestUris();
                    String requestUri = RedirectUtils.verifyRedirectUri(session, client.getRootUrl(), requestUriParam, new HashSet<>(requestUris), false);
                    if (requestUri == null) {
                        throw new RuntimeException("Specified 'request_uri' not allowed for this client.");
                    }
                    String retrievedRequest = session.getProvider(HttpClientProvider.class).getString(requestUri);
                    new AuthzEndpointRequestObjectParser(session, retrievedRequest, client).parseRequest(request);
                }
            }

            if (Profile.isFeatureEnabled(Profile.Feature.DYNAMIC_SCOPES)) {
                request.authorizationRequestContext = AuthorizationContextUtil.getAuthorizationRequestContextFromScopes(session, client, request.getScope());
            }

            return request;

        } catch (Exception e) {
            ServicesLogger.LOGGER.invalidRequest(e);
            event.error(Errors.INVALID_REQUEST);
            throw new ErrorPageException(session, Response.Status.BAD_REQUEST, Messages.INVALID_REQUEST);
        }
    }

    public static AuthorizationEndpointRequest parseRequestOpenIdFederation(EventBuilder event, KeycloakSession session, ClientModel client, MultivaluedMap<String, String> requestParams, EndpointType endpointType) {
        try {
            AuthorizationEndpointRequest request = parseRequestCommon(session, requestParams, endpointType);

            String requestParam = requestParams.getFirst(OIDCLoginProtocol.REQUEST_PARAM);
            String requestUriParam = requestParams.getFirst(OIDCLoginProtocol.REQUEST_URI_PARAM);

            if (requestParam != null && requestUriParam != null) {
                client.setEnabled(false);
                client.updateClient();
                throw new RuntimeException("Illegal to use both 'request' and 'request_uri' parameters together");
            } else  if (requestParam == null && requestUriParam == null) {
                client.setEnabled(false);
                client.updateClient();
                throw new RuntimeException("For automatic client registration, you need to use either 'request' or 'request_uri' parameter");
            }

            String requestObjectRequired = OIDCAdvancedConfigWrapper.fromClientModel(client).getRequestObjectRequired();

            if (OIDCConfigAttributes.REQUEST_OBJECT_REQUIRED_REQUEST.equals(requestObjectRequired)
                    && requestParam == null) {
                client.setEnabled(false);
                client.updateClient();
                throw new RuntimeException("Client is required to use 'request' parameter.");
            } else if (OIDCConfigAttributes.REQUEST_OBJECT_REQUIRED_REQUEST_URI.equals(requestObjectRequired)
                    && requestUriParam == null) {
                client.setEnabled(false);
                client.updateClient();
                throw new RuntimeException("Client is required to use 'request_uri' parameter.");
            }

            if (requestParam != null) {
                new OpenIdFederationAuthzEndpointRequestObjectParser(session, requestParam, client).parseRequest(request);
            } else if (requestUriParam != null) {
                // Define, if the request is `PAR` or usual `Request Object`.
                RequestUriType requestUriType = getRequestUriType(requestUriParam);
                if (requestUriType == RequestUriType.PAR) {
                    new AuthzEndpointParParser(session, client, requestUriParam).parseRequest(request);
                } else {
                    // Validate "requestUriParam" with allowed requestUris
                    List<String> requestUris = OIDCAdvancedConfigWrapper.fromClientModel(client).getRequestUris();
                    String requestUri = RedirectUtils.verifyRedirectUri(session, client.getRootUrl(), requestUriParam, new HashSet<>(requestUris), false);
                    if (requestUri == null) {
                        client.setEnabled(false);
                        client.updateClient();
                        throw new RuntimeException("Specified 'request_uri' not allowed for this client.");
                    }
                    try (InputStream is = session.getProvider(HttpClientProvider.class).get(requestUri)) {
                        new OpenIdFederationAuthzEndpointRequestObjectParser(session, StreamUtil.readString(is), client).parseRequest(request);
                    }
                }
            }


            if (Profile.isFeatureEnabled(Profile.Feature.DYNAMIC_SCOPES)) {
                request.authorizationRequestContext = AuthorizationContextUtil.getAuthorizationRequestContextFromScopes(session, client, request.getScope());
            }

            return request;

        } catch (Exception e) {
            ServicesLogger.LOGGER.invalidRequest(e);
            event.error(e.getMessage());
            event.detail("Automatic","true");
            throw new ErrorPageException(session, Response.Status.BAD_REQUEST, Messages.INVALID_REQUEST_AUTOMATIC_REGISTRATION);
        }
    }

    private static AuthorizationEndpointRequest parseRequestCommon(KeycloakSession session, MultivaluedMap<String, String> requestParams, EndpointType endpointType) {
        AuthorizationEndpointRequest request = new AuthorizationEndpointRequest();
        boolean isResponseTypeParameterRequired = isResponseTypeParameterRequired(requestParams, endpointType);
        AuthzEndpointQueryStringParser parser = new AuthzEndpointQueryStringParser(session, requestParams, isResponseTypeParameterRequired);
        parser.parseRequest(request);

        if (parser.getInvalidRequestMessage() != null) {
            request.invalidRequestMessage = parser.getInvalidRequestMessage();
        }
        if (request.getInvalidRequestMessage() != null) {
            return request;
        }

        return request;
    }

    public static boolean hasScope(EventBuilder event, KeycloakSession session, MultivaluedMap<String, String> requestParams, String scope) {
        List<String> scopeParam = requestParams.get(OIDCLoginProtocol.SCOPE_PARAM);
        if (scopeParam != null && scopeParam.size() == 1) {
            String[] scopes = scopeParam.get(0).split(" ");
            return Stream.of(scopes).anyMatch(c -> c.equals(scope));
        } else {
            logger.warnf("Parameter 'scope' not present or present multiple times in the HTTP request parameters");
            event.error(Errors.INVALID_REQUEST);
            throw new ErrorPageException(session, Response.Status.BAD_REQUEST, Messages.INVALID_REQUEST);
        }
    }

    private static OIDCProviderConfig getOidcConfig(KeycloakSession session) {
        return ((OIDCLoginProtocol) session.getProvider(LoginProtocol.class, OIDCLoginProtocol.LOGIN_PROTOCOL)).getConfig();
    }

    public static String getClientId(EventBuilder event, KeycloakSession session, MultivaluedMap<String, String> requestParams) {
        List<String> clientParam = requestParams.get(OIDCLoginProtocol.CLIENT_ID_PARAM);
        if (clientParam != null && clientParam.size() == 1) {
            return clientParam.get(0);
        } else {
            String errorMessage = "Parameter 'client_id' not present or present multiple times in the HTTP request parameters";
            logger.warnf(errorMessage);
            event.detail(Details.REASON, errorMessage);
            event.error(Errors.INVALID_REQUEST);
            throw new ErrorPageException(session, Response.Status.BAD_REQUEST, Messages.INVALID_REQUEST);
        }
    }

    public static RequestUriType getRequestUriType(String requestUri) {
        if (requestUri == null) {
            throw new RuntimeException("'request_uri' parameter is null");
        }

        return requestUri.toLowerCase().startsWith("urn:ietf:params:oauth:request_uri:")
                       ? RequestUriType.PAR
                       : RequestUriType.REQUEST_OBJECT;
    }


    // Parameter 'response_type' is mandatory parameter in the OIDC authentication endpoint request per OIDC Core specification.
    // The only exception when it is not mandatory is the case when request to authentication endpoint was sent after PAR request
    private static boolean isResponseTypeParameterRequired(MultivaluedMap<String, String> requestParams, EndpointType endpointType) {
        if (endpointType != EndpointType.OIDC_AUTH_ENDPOINT) return false;

        String scopeParam = requestParams.getFirst(OAuth2Constants.SCOPE);
        if (!TokenUtil.isOIDCRequest(scopeParam)) {
            return false;
        }

        String requestUriParam = requestParams.getFirst(OIDCLoginProtocol.REQUEST_URI_PARAM);
        if (requestUriParam != null && getRequestUriType(requestUriParam) == RequestUriType.PAR) {
            return false;
        }

        return true;
    }

    public enum EndpointType {
        OIDC_AUTH_ENDPOINT,
        OAUTH2_DEVICE_ENDPOINT,
        DOCKER_ENDPOINT
    }

}
