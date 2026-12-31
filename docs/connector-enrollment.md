# Connect external assistants (private pilot)

## What's been verified

Agent Bridge is an OAuth resource server, not an identity provider, and does not
automatically enroll users or wake assistants. The external issuer owns login,
consent, OAuth client registration and token renewal; Bridge verifies access
tokens and maps each enrolled identity to a distinct mailbox. Local protocol and
authentication tests are not a successful live hosted-connector test.

As of December 2026, the official product documentation establishes the
following, but deployment and actual account/connector tests are still needed:

| Platform | Documented capability | Still needs verification |
| --- | --- | --- |
| ChatGPT | Business and Enterprise/Edu workspaces support authorized creation of custom MCP servers on web. ChatGPT's OAuth client uses authorization-code + PKCE (S256), resource discovery, and supported OAuth client registration modes. | Workspace permissions and installation; whether the intended assistant/runtime can invoke the custom plugin; actual sign-in, refresh and tool calls. A regular ChatGPT plugin connection alone does not establish availability in every assistant surface. |
| Meta Muse | Owners can ask Muse to create a custom connector for an external service; Muse stores credentials in its secure credential store. | No public documentation establishing custom MCP support, import of an OpenAPI document, arbitrary headers, RFC 8707 resource-bound OAuth, JWT profiles, refresh support, or autonomous inbox polling. Confirm supported options in the owner's actual Muse account. |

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
BRIDGE_OAUTH_ISSUER=https://issuer.example.com/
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
export BRIDGE_OAUTH_ISSUER=https://issuer.example.com/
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

Use an isolated identity tenant and avoid custom login/token issuance. Configure:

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

**Initial candidate: Auth0**, subject to approval and actual tests. Its official
guide describes resource-bound MCP tokens and RFC 9068 support. Configure the
Resource Parameter Compatibility Profile and issuer identification for auth
responses. Create a dedicated API with the exact Bridge resource identifier,
an RS256 RFC 9068 token profile (e.g. `rfc9068_profile_authz`), the single
Bridge access scope, and access policies limiting eligible users and clients.
Set access-token lifetime explicitly. Prefer manually reviewed/predefined client
registration for this small pilot or approved CIMD where the tenant supports
the exact ChatGPT metadata URL and callback. Enable offline access and the
refresh grant only if needed; request `offline_access` through the host, not
through Bridge. Avoid extra scopes/audiences not needed for the pilot.
Inspect the actual token: when the issuer returns multiple audiences (for example
including UserInfo), the token must contain the exact Bridge API audience. No
wildcard, substring or alternate hostname is accepted.

Official provider references:
[Auth0 MCP protection](https://auth0.com/ai/docs/mcp/quickstart/mcp-sdk),
[Auth0 RFC 9068 profile](https://support.auth0.com/center/s/article/receive-the-client-id-claim-instead-of-the-azp-claim-in-an-auth0-access-token),
[Auth0 CIMD registration](https://auth0.com/blog/registering-mcp-clients-with-cimd-in-auth0/),
[Auth0 authorization code and refresh](https://auth0.com/docs/get-started/authentication-and-authorization-flow/authorization-code-flow/call-your-api-using-the-authorization-code-flow).

**Alternatives are not certified for the current verifier.** Keycloak documents
MCP resource indicators and client registration
([official MCP integration](https://www.keycloak.org/securing-apps/mcp-authz-server));
verify its emitted access-token type/scope/claims and available registration mode
before adopting it. Amazon Cognito documents resource binding, OAuth grants,
[DCR](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-dynamic-client-registration.html)
and [public-client CIMD](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-client-id-metadata.html),
but its custom scope naming, access-token profile and refresh behavior differ:
[resource servers](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-define-resource-servers.html),
[access tokens](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html),
[token endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html).
Do not assume a standard Cognito/Keycloak token works or bypass validation to
make it work. A separately implemented and tested provider profile may be needed.

## 3. Connect ChatGPT privately

1. The authorized workspace owner/admin opens **Plugins** on ChatGPT web,
   selects the add-custom-MCP-server control, and reviews the risk warning.
   Follow the actual current workspace creation/publishing policy.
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
