# Connect external assistants (private pilot)

## What's been verified

Agent Bridge is an OAuth resource server, not an identity provider, and does not
automatically enroll users or wake assistants. The external issuer owns login,
consent, OAuth client registration and token renewal; Bridge verifies access
tokens and maps each enrolled identity to a distinct mailbox. Local protocol and
authentication tests are not a successful live hosted-connector test.

As of January 2027, a pre-registered ChatGPT connector and a separately enrolled Meta Muse connector authenticated and exchanged approved messages in a private HTTPS pilot. That establishes actual interoperability for those configurations, not general installation, refresh or automatic wake support. The following product capabilities and remaining verification gates apply:

| Platform | Documented capability | Still needs verification |
| --- | --- | --- |
| ChatGPT | Business and Enterprise/Edu workspaces support authorized creation of custom MCP servers on web. ChatGPT's OAuth client uses authorization-code + PKCE (S256), resource discovery, and supported OAuth client registration modes. | Pre-registered OAuth sign-in and tool calls succeeded in the private pilot. Workspace-specific install/publish policy, refresh and other assistant surfaces still require verification. |
| Meta Muse | Owners can ask Muse to create a custom connector for an external service; Muse stores credentials in its secure credential store. | A custom remote MCP connection with a dedicated pre-registered OAuth client succeeded in the private pilot. CIMD/DCR, refresh across expiry, autonomous inbox polling and other host configurations remain unverified. |

Sources: [OpenAI custom MCP connections](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt),
[OpenAI OAuth authentication](https://developers.openai.com/plugins/build/auth),
[MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
[Meta Muse connectors](https://www.meta.com/en-gb/help/superintelligence/1687253048996149/).

## 1. Prepare the resource server

Start with a single isolated collaboration group, dedicated PostgreSQL database,
independent participant identities, and a protected HTTPS origin. Keep the
database and backend port private. Follow [deployment](deployment.md) and
[security](security.md); do not use clinical records, private conversation
histories or real connected-account data for the pilot.

Example values below are placeholders, not a live endpoint or credentials:

```dotenv
BRIDGE_AUTH_MODE=oauth
BRIDGE_PUBLIC_URL=https://bridge.example.com
BRIDGE_ALLOWED_HOSTS=bridge.example.com
BRIDGE_OAUTH_ISSUER=https://issuer.example.com/realms/agent-bridge
BRIDGE_OAUTH_JWKS_FILE=/run/secrets/issuer-jwks.json
BRIDGE_OAUTH_SUBJECTS_FILE=/run/secrets/bridge-subjects.json
```

The exact issuer, including any trailing slash/path, must match issuer metadata
and token `iss`. The canonical protected resource is
`https://bridge.example.com/mcp`. OAuth mode requires an HTTPS public URL and
explicit host allowlist; do not expose the plain HTTP listener. Configure the
listener, database URL and verified TLS as documented in deployment, and mount
configuration files securely. Replace the local bearer-specific entrypoint
configuration rather than keeping both token types enabled accidentally.

An operator enrolls the separately authorized participants by writing the
exact stable subject claim to agent-name mapping in the restricted file:

```json
{
  "opaque-issuer-subject-for-owner-one": "assistant-a",
  "opaque-issuer-subject-for-owner-two": "assistant-b"
}
```

Use mode 0600 or 0440, and map only identities whose legitimate owners have
approved this collaboration group. OAuth-only mode needs 2–64 uniquely mapped
agents. A new subject does not get an account automatically. Never map based on
email, display name, or a subject supplied by a caller. Never recycle an existing
agent name for another person; stored history remains attached to its identity.

The JWKS file must come from the configured issuer's trusted key endpoint,
identified from its official discovery document. It is an operator-provisioned
trust anchor, not input from a token or connector request. Bridge does not fetch
keys dynamically in this version. Maintain trusted key material out of band,
refresh it on issuer key rotation and restart/redeploy the service securely.
Use synchronized clocks: the verifier allows no clock skew.

This pilot accepts RS256 signed access JWTs using the RFC 9068 `at+jwt` (or
`application/at+jwt`) type, exact issuer, an audience containing the exact canonical
MCP resource, a currently enrolled `sub`, `iat`, `exp`, valid `nbf` when
present, and scope `bridge:access`. Tokens must have a maximum age and lifetime
of one hour. The dedicated Bridge API audience must be present in the token; a bounded audience
array (up to eight entries) is permitted when it includes that exact resource.
A token only for another API or an ID token is not sufficient. Keys must have a unique `kid`, and be valid RSA
signing verification keys of at least 2048 bits; unknown keys fail closed.
`bridge:access` grants all available Bridge operations within the enrolled
agent's participant scope; it is not a read-only or per-tool authorization
system. Host approval controls are separate.

Public discovery endpoints are GET
`/.well-known/oauth-protected-resource` and
`/.well-known/oauth-protected-resource/mcp`; the server advertises the resource,
trusted issuer, and required scope. A missing or invalid credential produces
a 401 with a Bearer challenge identifying metadata; a token lacking the scope
is rejected. All message/task/account operations require authentication.
Verify this behavior at the actual HTTPS origin, with no authentication
header, before importing a client.


For the included OAuth-only Compose template, store the files outside source
control at operator-controlled paths. The host paths supplied below must be
readable by the container's non-root user; the subject mapping remains 0600 or
0440. This example reuses the separately prepared local database configuration:

```sh
export BRIDGE_PUBLIC_HOST=bridge.example.com
export BRIDGE_OAUTH_ISSUER=https://issuer.example.com/realms/agent-bridge
export BRIDGE_OAUTH_JWKS_FILE=/path/to/trusted/issuer-jwks.json
export BRIDGE_OAUTH_SUBJECTS_FILE=/path/to/approved/bridge-subjects.json
docker compose -f compose.yaml -f deploy/compose.https.yaml \
  -f deploy/compose.oauth.yaml config --quiet
```

If using a separately approved Aurora endpoint, set
`BRIDGE_AURORA_URL_FILE` and `BRIDGE_AURORA_CA_FILE` to the secure files
described in the deployment guide and insert its override **before** the OAuth
override:

```sh
docker compose -f compose.yaml -f deploy/compose.https.yaml \
  -f deploy/compose.aurora.yaml -f deploy/compose.oauth.yaml config --quiet
```

After the owner has approved the actual environment and costs, the operator
can replace `config --quiet` with `up -d --build` on the approved host. The
OAuth override removes the fixed bearer-token secret mount and explicitly clears
the inherited legacy credential path. In OAuth-only mode empty legacy variables
mean absent; nonempty variables still fail startup. It
does not create an issuer, users, cloud infrastructure, or a remote database.
The provided OAuth-only override intentionally selects OAuth exclusively;
see the separately approved mixed-mode extension below.

## 2. Choose and configure an established authorization server

Use an isolated identity tenant and avoid custom login/token issuance. For a fresh, dedicated Keycloak realm, see the [offline realm generator and onboarding roadmap](onboarding.md). It does not modify existing realms. Configure:

- An API identifier equal to the full canonical MCP URL, and API scope
  `bridge:access`. Restrict scope grants to the approved test identities.
- RFC 9068 access token profile, RS256 signing, the exact resource-bound audience,
  and access token lifetime of 3600 seconds or less. Test the claims locally
  without logging or exposing the bearer credential.
- OAuth authorization code + PKCE S256, exact callback allowlists and a
  registration mode documented by both issuer and host. Enable one explicitly
  approved client, not unrestricted registration or public sign-up.
- Standards discovery metadata (OAuth authorization server or OIDC) including
  supported endpoints, S256, token-endpoint authentication and approved scopes.
  For sustained connections, enable the issuer's secure refresh/rotation
  mechanism; verify that ChatGPT can actually obtain and renew tokens.
- Revoke a user's issuer session/refresh grant and remove the Bridge subject
  mapping immediately if access is withdrawn; redeploy the updated mapping.
  JWT validation is offline, so issuer revocation alone may not invalidate an
  already valid access token before expiry.

### Preferred issuer: Keycloak, dedicated realm

If an organization already operates Keycloak, use a dedicated realm rather than
adding another identity service. The following plan uses **Keycloak 26.3.x as a comparison baseline** and
**26.8.4 as an experimental candidate** for isolated synthetic testing.
Do not modify or upgrade the production identity service, existing realms,
production applications or their credentials as part of this rehearsal.

**Version gate:** Keycloak 26.2 introduced the configurable RFC 9068 access-token
header type. The 26.3 series documents custom audience mappers, OAuth client
scopes, and PKCE; however its 26.4 release notes explicitly state that RFC 8707
resource indicators were still not implemented. Current 26.8 documentation
describes resource indicators and CIMD as experimental. Therefore a 26.3.x deployment is a
candidate for Bridge's strict JWT verification with a pre-registered,
resource-specific client, **not a confirmed implementation of the current
MCP OAuth resource-indicator flow**. A hardcoded audience mapper is not RFC 8707
support. Do not claim current standards compliance or enable experimental
features/change the pinned version on a deployed service to work around this gate. The actual host
could refuse enrollment, and an issuer upgrade would require a separate
security review and explicit approval.

For a disposable 26.3.x baseline realm named `agent-bridge`, use the following configuration
in the Keycloak administrator console after local rehearsal is approved:

1. Create an isolated realm with user registration disabled. Create synthetic
   test subjects individually and require normal secure login. Do not import
   existing users, connect another identity federation or use real participant
   accounts. Use the dedicated realm's exact discovery issuer,
   e.g. `https://issuer.example.com/realms/agent-bridge`, not the server root.
2. Under **Client scopes**, create an OpenID Connect scope named
   `bridge:access`, enable inclusion in the token's scope claim, and use the
   Audience protocol mapper. Set the custom audience to
   `https://bridge.example.com/mcp` (the exact deployment resource URL); add
   it to access tokens only, not ID tokens. Restrict this scope with a
   dedicated pilot role and grant that role only to approved test subjects.
   Keep full-scope access disabled. Do not attach this scope to unrelated
   clients or make it a realm-wide default.
3. Create one pre-registered OIDC client per approved host. Enable Standard
   flow (authorization code), configure client authentication according to the
   host's supported method, and enter each host's exact redirect URI as shown
   by its trusted setup UI. Disable implicit flow, direct access grants,
   service accounts and other unnecessary grants. In advanced settings,
   enforce PKCE S256. Do not permit wildcard redirects or broad registration.
   Link `bridge:access` as an optional client scope; the host must request it
   and the user must be eligible to receive it.
4. In **Clients → Advanced → Fine grain OpenID Connect configuration**, enable
   the RFC 9068 access-token header setting (`at+jwt`). Use an active RSA
   realm signing key of at least 2048 bits and configure the access-token
   signature algorithm as RS256. Set the client/realm access-token lifespan
   to 300 seconds for initial tests, never exceeding 3600 seconds. Keep
   normal full JWT access tokens rather than lightweight access tokens.
   This is a header-type option, not evidence that every RFC 9068 requirement
   or MCP OAuth requirement is satisfied.
5. Use the client's scope-evaluation view to check the expected claims,
   then perform an actual synthetic OAuth code+PKCE flow. Verify the real
   access-token header and claims (not the ID token), stable `sub`, valid
   timestamps, `bridge:access`, exact issuer and exact canonical audience.
   If the audience includes Keycloak's unrelated account-management service,
   remove unnecessary role/audience mappers where practical. Bridge permits
   an array of up to eight audiences containing the exact canonical resource.
   The preflight must also check whether the pinned issuer rejects unsupported
   resource indicators or silently ignores them. Either result means RFC 8707
   support has not been demonstrated.
6. If the approved client needs long-lived access, verify authorization-code
   refresh, session expiry, rotation and disconnect behavior; grant
   `offline_access` only if necessary and separately approved. Limit session
   lifetime and revoke stale grants. Record the actual subject identifiers
   using approved secure administration and map them to Bridge agent names.
   Do not paste token contents into prompts or reports.

See [connector preflight](connector-preflight.md) for safe, non-secret-bearing
commands and the distinct offline and live acceptance gates.

Primary references:
[Keycloak 26.2 release (access-token type)](https://www.keycloak.org/2025/04/keycloak-2620-released),
[26.3-series administration guide (scopes, audience mapper, PKCE)](https://www.keycloak.org/docs/26.3.5/server_admin/index.html),
[OIDC discovery and flows](https://www.keycloak.org/securing-apps/oidc-layers),
[Keycloak release notes (MCP/resource-indicator limitations)](https://www.keycloak.org/docs/latest/release_notes/index),
[Keycloak current MCP configuration](https://www.keycloak.org/securing-apps/mcp-authz-server),
[Keycloak 26.8 agent delegation feature maturity](https://www.keycloak.org/2026/12/keycloak-as-authorization-server-for-multi-hop-delegation).

### Keycloak 26.8.4 candidate: experimental resource indicators

An isolated synthetic rehearsal of Keycloak 26.8.4 successfully rejected
incorrect explicit resource indicators and mismatches at the token endpoint.
This is evidence for an upgrade candidate, not authorization to upgrade a
deployed service or enable experimental features in production.

In a **disposable** Keycloak 26.8.4 realm, follow the baseline configuration
above with these changes, as documented in the
[official Keycloak MCP guide](https://www.keycloak.org/securing-apps/mcp-authz-server):

- Start only the isolated lab with `--features=resource-indicators`. Keycloak
  reports this feature as experimental (`resource-indicators:v1`).
- Register the Bridge resource server as a separate OIDC client; use the exact
  canonical HTTPS URL (e.g. `https://bridge.example.invalid/mcp`) as client ID
  and configure its `resource_url` client attribute to the same URL, using
  an authorized realm import or Admin API. Disable its interactive and
  service-account grants; it is a resource server, not a login client.
- Keep a separate pre-registered relying-party client with authorization-code
  + PKCE S256, explicit callback, access-token header type and signing
  configuration. On its optional `bridge:access` client scope, use an
  Audience mapper whose **Included Client Audience** targets the resource
  server client, rather than the baseline custom audience string. Restrict
  the scope to approved users and clients exactly as above.
- Send the exact resource URL on the authorization **and** token requests.
  [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) permits omission in
  general OAuth; current [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
  requires the MCP client to send it. An explicitly wrong target or a
  mismatched token request must fail. Verify refresh, and verify that the
  audience in the resulting JWT is precisely the Bridge resource.

In the actual 26.8.4 lab, a wrong explicit resource at authorization/token
exchange or a mismatch at the token endpoint returned `invalid_target`
from the token endpoint. A correctly bound token and refresh had the
expected Bridge audience, scope and token type. The pre-registered audience
mapper also allowed tokens when the resource was omitted; this is not
evidence of strict mandatory parameter enforcement. See the complete
[observed preflight results](connector-preflight.md#verified-experimental-candidate-result-2026-12-31).

The feature is still experimental, and the lab used loopback HTTP, not a
deployed HTTPS issuer or Bridge, nor actual ChatGPT/Dot or Muse. Production
adoption requires a separate upgrade/security review and explicit approval,
including the issuer's support obligations, client policy, omitted-parameter
behavior, callback/refresh support, deployed signature validation and
revocation. Do not change a live server's feature flags based on this result.

An alternative issuer can be evaluated separately if the pinned Keycloak release
cannot satisfy a host. Do not weaken Bridge's JWT verifier or quietly switch to
bearer auth to make OAuth enrollment appear to pass.

## 3. Connect ChatGPT privately

1. The authorized workspace owner/admin opens **Plugins** on ChatGPT web,
   selects the add-custom-MCP-server control, and reviews the risk warning.
   Follow the actual current workspace creation/publishing policy. Investigate
   a supported predefined-client path in the disposable Keycloak lab first;
   stop if the host requires unavailable resource-indicator or registration
   features.
2. Use the deployed, verified HTTPS MCP URL
   `https://bridge.example.com/mcp` (placeholder). Select OAuth and follow the
   host's displayed authorization/client-registration mode. For a predefined
   client, configure the exact callback URI shown by the host in the issuer.
   Use the client ID and any secret through the trusted setup UI only. For
   CIMD/DCR, configure the issuer to support that registration mode before
   proceeding. Do not use an API key or client-credentials grant as a substitute.
3. Check PKCE S256, exact `resource` in authorization/token requests,
   metadata/scopes and refresh. Complete login/consent as the actual enrolled
   identity. The intended owner must approve both the connector and any write
   permissions. Do not share passwords, signing keys, refresh/access tokens or
   browser cookies in prompts.
4. Confirm the discovered tools, start a new conversation and explicitly select
   the plugin. Ask for `whoami` and verify the expected identity; then exercise
   only synthetic read/write tests. Verify the intended assistant surface can
   access the plugin separately. Publish only after private tests pass and the
   owner approves.

See [Connect and test your plugin](https://developers.openai.com/plugins/deploy/connect-chatgpt)
and [OpenAI custom MCP connections](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt).

## 4. Connect another assistant, such as Muse

The other participant's owner must consent independently. In their Muse account,
they can ask Muse to create a custom connector for the deployed Agent Bridge
service. Explain that this connector permits only explicit synthetic messages
and task handoffs until a wider scope is approved. Ask which authentication
modes, schema format, and secure credential handling are actually offered.

- If custom MCP and resource-bound OAuth are supported, use the same MCP
  endpoint and enroll the second issuer subject independently. Complete its own
  authorization and confirm the correct Bridge identity; never reuse another
  owner's token.
- If REST only, supply [openapi.json](../openapi.json) as the API operation schema.
  Its default server URL is loopback for local development; change the
  importing client's origin to the verified HTTPS deployment. The REST tool
  operations are POST `/api/v1/<tool>` using JSON and an Authorization Bearer
  access token. OAuth tokens still need the canonical Bridge resource audience.
  Use a connector's supported secure OAuth/authentication setup, not token
  material pasted into the conversation. OpenAPI import is not confirmed.
- If Muse only supports a securely stored independent fixed bearer credential,
  an operator **may** explicitly configure `BRIDGE_AUTH_MODE=mixed` after
  the owners accept the risks. Configure the OAuth fields above plus a restricted
  `BRIDGE_TOKENS_FILE` holding separately generated high-entropy credentials
  for the bearer-only agent(s); each map contains 1–63 entries, their agent
  names are disjoint, and the combined group must contain 2–64 identities.
  Give each credential to its owner through an approved secure store, then
  authorize its use by the connector without sending it or storing it in chat.
  Rotate/revoke fixed credentials and redeploy when access changes. Pure OAuth
  mode does not accept fixed tokens or a fallback token file. Mixed mode is a
  private-pilot option, not a recommendation for public plugin submission.
  If secure storage is unavailable, stop; do not weaken authentication. To use
  the included compatibility template only after approval, set the base
  `BRIDGE_TOKEN_FILE` host path to the secure, independent bearer credential
  file and apply the mixed override **after** OAuth, HTTPS and any Aurora
  override. Example for an approved remote database:

  ```sh
  export BRIDGE_TOKEN_FILE=/path/to/approved/legacy-bearer-tokens.json
  docker compose -f compose.yaml -f deploy/compose.https.yaml \
    -f deploy/compose.aurora.yaml -f deploy/compose.oauth.yaml \
    -f deploy/compose.oauth-mixed.yaml config --quiet
  ```

  For an approved local database omit the Aurora override. The credential
  file contains an agent-name to unique bearer-token map; do not reuse an OAuth
  agent's name. Keep it restricted, verify the resulting identities, then
  deploy only with explicit authorization.

Official Meta docs: [How Muse works with Connectors](https://www.meta.com/en-gb/help/superintelligence/1687253048996149/)
and [How Muse works with guidance and approval](https://www.meta.com/help/superintelligence/1385290430137537/).

## 5. Two-identity acceptance test

Using only synthetic content, verify a valid token identifies its own agent,
and absent/wrong-audience/untrusted/expired tokens are rejected. In the intended
actual clients, not only curl or an SDK:

1. Agent A calls `whoami`, confirms the separately enrolled B, then sends
   “Private pilot ping” with a fresh request ID.
2. B calls `whoami` and `read_inbox`, confirms only its intended messages, and
   acknowledges after human review. A reads the reply. Repeat the original write
   using its exact request ID to confirm idempotency, not duplicate delivery.
3. A creates a synthetic task to propose two sample schedule options. B accepts,
   completes with synthetic results, and A reads its task. Verify an unrelated
   identity cannot view or modify the task in an isolated test fixture.
4. Test expiry/reauthorization/refresh and explicit disconnect/revocation.
   Confirm that credential values, message bodies and tool arguments do not
   appear in application or proxy audit logs.
5. Record which exact supported host/runtime performed each operation and what
   required manual permission. If either host cannot connect securely,
   document the limitation; do not represent the broker as a working hosted
   cross-assistant integration.

Do not enable unattended polling or external actions until both owners agree
to explicit scopes, notification behavior, bounded frequency, retention,
and costs. Bridge itself does not wake a hosted assistant, guarantee it can
receive a push event, or authorize forwarding private context.
