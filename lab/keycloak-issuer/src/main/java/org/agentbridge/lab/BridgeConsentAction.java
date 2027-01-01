package org.agentbridge.lab;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.JsonSerialization;

/** Disposable realm required action only. Fresh Keycloak 26.8.4 user sessions
 * use the root auth-session ID. The signed-token mapper independently checks
 * the FINAL provider session and fails if there is no matching active grant.
 * Existing session identity never comes from the browser's choice. */
public final class BridgeConsentAction implements RequiredActionFactory, RequiredActionProvider {
    public static final String ID = "bridge-lab-consent";
    private static final String DONE = "bridge-lab-consent-done";
    private static final String CHOICE = "bridge-lab-consent-id";
    private static final String PROOF = "bridge-lab-consent-proof";
    private static final String SID = "bridge-lab-candidate-sid";
    private static final HttpClient HTTP = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER).build();
    @Override public String getId() { return ID; }
    @Override public String getDisplayText() { return "Bridge lab connection consent"; }
    @Override public RequiredActionProvider create(KeycloakSession session) { return this; }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}

    private static boolean target(RequiredActionContext context) {
        return "true".equals(System.getenv("BRIDGE_LAB_ONE_STEP"))
            && "agent-bridge-provider-probe".equals(context.getRealm().getName())
            && "managed-probe-host".equals(context.getAuthenticationSession().getClient().getClientId());
    }
    @Override public void evaluateTriggers(RequiredActionContext context) {
        if (target(context) && context.getAuthenticationSession().getAuthNote(DONE) == null)
            context.getAuthenticationSession().addRequiredAction(ID);
    }
    private static Map<String,Object> providerContext(RequiredActionContext context) {
        if (!target(context)) throw new IllegalStateException();
        AuthenticationSessionModel auth = context.getAuthenticationSession();
        var existing = AuthenticationManager.authenticateIdentityCookie(context.getSession(), context.getRealm(), true);
        String sid = existing == null ? auth.getParentSession().getId() : existing.session().getId();
        if (existing != null && !existing.session().getUser().getId().equals(context.getUser().getId()))
            throw new IllegalStateException();
        String issuer = auth.getClientNote(OIDCLoginProtocol.ISSUER);
        String challenge = auth.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_PARAM);
        String resource = auth.getClientNote(OIDCLoginProtocol.RESOURCE_PARAM);
        String redirect = auth.getClientNote(OIDCLoginProtocol.REDIRECT_URI_PARAM);
        if (issuer == null || !issuer.startsWith("https://127.0.0.1:")
            || !"S256".equals(auth.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_METHOD_PARAM))
            || challenge == null || !challenge.matches("[A-Za-z0-9_-]{43}")
            || !"https://bridge.example.invalid/mcp".equals(resource)
            || !"https://host.example.invalid/oauth/callback".equals(redirect)
            || !redirect.equals(auth.getRedirectUri())
            || !"code".equals(auth.getClientNote(OIDCLoginProtocol.RESPONSE_TYPE_PARAM)))
            throw new IllegalStateException();
        Map<String,Object> result = new HashMap<>();
        result.put("context", Map.of("issuer",issuer,"subject",context.getUser().getId(),
            "client_id",auth.getClient().getClientId(),"session_id",sid,"resource",resource));
        result.put("auth_id",auth.getParentSession().getId()+":"+auth.getTabId());
        result.put("challenge",challenge);
        result.put("redirect",redirect);
        return result;
    }
    @SuppressWarnings("unchecked")
    private static Map<String,Object> request(String operation, Map<String,Object> payload) throws Exception {
        URI base = URI.create(System.getenv("BRIDGE_LAB_LOOKUP_URL"));
        String secret = System.getenv("BRIDGE_LAB_LOOKUP_SECRET");
        if (!"http".equals(base.getScheme()) || !"127.0.0.1".equals(base.getHost())
            || !"/lookup".equals(base.getPath()) || base.getPort()<1024 || base.getQuery()!=null
            || base.getUserInfo()!=null || secret==null || secret.length()<32)
            throw new IllegalStateException();
        URI endpoint = base.resolve("/"+operation);
        HttpResponse<String> response=HTTP.send(HttpRequest.newBuilder(endpoint)
            .timeout(Duration.ofSeconds(8)).header("Authorization","Bearer "+secret)
            .header("Content-Type","application/json")
            .POST(HttpRequest.BodyPublishers.ofString(JsonSerialization.writeValueAsString(payload))).build(),
            HttpResponse.BodyHandlers.ofString());
        if (response.statusCode()!=200 || response.body().length()>65536) throw new IllegalStateException();
        return JsonSerialization.readValue(response.body(),Map.class);
    }
    @Override public void requiredActionChallenge(RequiredActionContext context) {
        try {
            var payload=providerContext(context);
            var offer=request("begin",payload);
            var auth=context.getAuthenticationSession();
            auth.setAuthNote(CHOICE,(String)offer.get("id"));
            auth.setAuthNote(PROOF,(String)offer.get("code"));
            auth.setAuthNote(SID,(String)((Map<?,?>)payload.get("context")).get("session_id"));
            context.challenge(context.form().setAttribute("bridgeChoices",offer.get("choices"))
                .createForm("bridge-lab-consent.ftl"));
        } catch (Exception ignored) {
            context.failure("Bridge connection unavailable. Start a fresh authorized session.");
        }
    }
    @Override public void processAction(RequiredActionContext context) {
        try {
            var auth=context.getAuthenticationSession();
            var payload=providerContext(context);
            String sid=(String)((Map<?,?>)payload.get("context")).get("session_id");
            if (!sid.equals(auth.getAuthNote(SID))) throw new IllegalStateException();
            var form=context.getHttpRequest().getDecodedFormParameters();
            if (!"yes".equals(form.getFirst("bridge_accept")) || form.get("bridge_connection")==null
                || form.get("bridge_connection").size()!=1) throw new IllegalStateException();
            payload.put("id",auth.getAuthNote(CHOICE));
            payload.put("code",auth.getAuthNote(PROOF));
            payload.put("selected",form.getFirst("bridge_connection"));
            request("confirm",payload);
            auth.removeAuthNote(CHOICE);auth.removeAuthNote(PROOF);auth.removeAuthNote(SID);
            auth.setAuthNote(DONE,"true");
            context.success();
        } catch (Exception ignored) {
            context.failure("Bridge connection unavailable. Start a fresh authorized session.");
        }
    }
}
