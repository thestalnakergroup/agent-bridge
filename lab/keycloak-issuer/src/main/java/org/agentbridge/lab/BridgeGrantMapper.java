package org.agentbridge.lab;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;
import org.keycloak.util.JsonSerialization;

/**
 * Disposable CI prototype only. No browser-supplied selector, static user
 * attributes, token minting, or cache. Keycloak supplies its own session and
 * client context after validating the code/refresh. A temporary local
 * fixture service invokes the existing authoritative Rust/PG contract.
 */
public final class BridgeGrantMapper extends AbstractOIDCProtocolMapper implements OIDCAccessTokenMapper {
    private static final HttpClient HTTP = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER).build();
    @Override public String getId() { return "bridge-lab-grant-mapper"; }
    @Override public String getDisplayType() { return "Bridge disposable lab grant"; }
    @Override public String getDisplayCategory() { return "Token mapper"; }
    @Override public String getHelpText() { return "CI-only issuer grant probe; not for production."; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }

    @Override protected void setClaim(IDToken token, ProtocolMapperModel model,
            UserSessionModel userSession, KeycloakSession session, ClientSessionContext clientContext) {
        try {
            String endpoint = System.getenv("BRIDGE_LAB_LOOKUP_URL");
            String secret = System.getenv("BRIDGE_LAB_LOOKUP_SECRET");
            URI uri = URI.create(endpoint);
            String client = clientContext.getClientSession().getClient().getClientId();
            if (!"agent-bridge-provider-probe".equals(userSession.getRealm().getName())
                || !"managed-probe-host".equals(client) || !"http".equals(uri.getScheme())
                || !"127.0.0.1".equals(uri.getHost()) || !"/lookup".equals(uri.getPath())
                || uri.getPort() < 1024 || uri.getQuery() != null || uri.getUserInfo() != null
                || secret == null || secret.length() < 32) {
                throw new IllegalStateException();
            }
            String issuer = token.getIssuer();
            String subject = userSession.getUser().getId();
            String sid = userSession.getId();
            if (issuer == null || !issuer.startsWith("https://127.0.0.1:") || subject == null || sid == null) {
                throw new IllegalStateException();
            }
            String json = JsonSerialization.writeValueAsString(Map.of(
                "issuer",issuer,"subject",subject,"client_id",client,
                "session_id",sid,"resource","https://bridge.example.invalid/mcp"));
            HttpResponse<String> response = HTTP.send(HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(8)).header("Content-Type","application/json")
                .header("Authorization","Bearer "+secret)
                .POST(HttpRequest.BodyPublishers.ofString(json)).build(), HttpResponse.BodyHandlers.ofString());
            // 204: only an initial enrollment token without selectors. The
            // managed resource rejects it. 403: revoked/mismatched; deny issue.
            if (response.statusCode() == 204) {
                if ("true".equals(System.getenv("BRIDGE_LAB_ONE_STEP"))) throw new IllegalStateException();
                return;
            }
            if (response.statusCode() != 200 || response.body().length() > 512)
                throw new IllegalStateException();
            @SuppressWarnings("unchecked")
            Map<String,String> selection = JsonSerialization.readValue(response.body(),Map.class);
            if (!selection.keySet().equals(java.util.Set.of("grant_id","connection_id")))
                throw new IllegalStateException();
            token.getOtherClaims().put("bridge_grant_id",UUID.fromString(selection.get("grant_id")).toString());
            token.getOtherClaims().put("bridge_connection_id",UUID.fromString(selection.get("connection_id")).toString());
        } catch (Exception ignored) {
            // Never include credentials, session IDs, token body or endpoint response.
            throw new IllegalStateException("Bridge lab grant unavailable");
        }
    }
}
