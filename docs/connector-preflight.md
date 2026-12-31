# Connector preflight (synthetic only)

This checklist separates offline broker tests from tests requiring an approved
issuer or hosted connector. A passing local test is not a live enrollment.
Use disposable accounts, an isolated database, and synthetic data only.

## Gate A: local broker contract

Run from the repository root in an isolated development environment with the
dependencies and disposable PostgreSQL fixture described in
[deployment](deployment.md). These tests generate their own synthetic keys.

```sh
cargo build --locked
cargo test --locked
python -m unittest discover -s tests -p 'test_oauth.py' -v
python -m unittest discover -s tests -p 'test_protocol.py' -v
python -m unittest discover -s tests -p 'test_security.py' -v
```

Record only test names/results, not token material or request bodies.

- [ ] Public resource metadata advertises the configured issuer, canonical
  resource URL and `bridge:access`; unauthenticated operations return a
  Bearer challenge.
- [ ] Valid RS256 access JWTs succeed for the mapped identity; invalid
  signature, issuer, audience, time claims, scope, unregistered subject and
  ID token are rejected.
- [ ] Mixed mode is opt-in, disjoint, and rejects a token mapped to the wrong
  identity. OAuth-only does not accept legacy tokens.
- [ ] MCP/REST tool behavior, task isolation, retry idempotency and process
  restart semantics pass.
- [ ] No token values or payloads are logged.

## Gate B: isolated Keycloak rehearsal (requires explicit authorization)

Do not change a deployed identity service for this gate. Rehearse the same
pinned version in a disposable environment with a dedicated realm, using the
configuration in [connector enrollment](connector-enrollment.md). An actual
26.3.x run and a security review of that pinned deployment are still required.

The following read-only commands are for an already approved **test** issuer
and test Bridge HTTPS endpoint, not production. Replace placeholder hostnames
only after confirming both domains are controlled by the operator. No
credentials are required for public metadata. Do not use `-k` or disable TLS
verification. Do not follow redirects to third-party origins.

```sh
export BRIDGE_PUBLIC_URL=https://bridge.example.invalid
export BRIDGE_OAUTH_ISSUER=https://issuer.example.invalid/realms/agent-bridge
curl --fail --silent --show-error --proto '=https' \
  "$BRIDGE_OAUTH_ISSUER/.well-known/openid-configuration" |
  jq -e --arg issuer "$BRIDGE_OAUTH_ISSUER" \
    'select(.issuer == $issuer) |
     {issuer, authorization_endpoint, token_endpoint, jwks_uri,
      code_challenge_methods_supported, token_endpoint_auth_methods_supported}'
curl --fail --silent --show-error --proto '=https' \
  "$BRIDGE_PUBLIC_URL/.well-known/oauth-protected-resource/mcp" |
  jq -e --arg resource "$BRIDGE_PUBLIC_URL/mcp" --arg issuer "$BRIDGE_OAUTH_ISSUER" \
    'select(.resource == $resource and
      (.authorization_servers | index($issuer)) != null and
      (.scopes_supported | index("bridge:access")) != null)'
curl --silent --show-error --proto '=https' -D - -o /dev/null \
  -H 'Content-Type: application/json' -d '{}' \
  "$BRIDGE_PUBLIC_URL/api/v1/whoami"
```

Expected: matching metadata, advertised S256, and a 401 response with
the OAuth Bearer challenge.

### JWKS file provisioning and rotation

Verify the returned `jwks_uri` independently against the configured realm's
trusted metadata and operator-approved hostname. For Keycloak's normal OIDC
realm layout, that is the following exact example endpoint. Fetch public
signing keys only; never export the realm's private keys.

Run in a dedicated operator-controlled directory outside source control:

```sh
umask 077
curl --fail --silent --show-error --proto '=https' \
  "$BRIDGE_OAUTH_ISSUER/protocol/openid-connect/certs" -o issuer-jwks.raw.json
jq -e '
  {keys: [.keys[] |
    select(.kty == "RSA" and (.alg == null or .alg == "RS256") and
           (.use == null or .use == "sig") and
           (.key_ops == null or (.key_ops | index("verify")) != null)) |
    {kty,kid,n,e,use,alg,key_ops} | with_entries(select(.value != null))]} |
  select((.keys | length) > 0 and
         ((.keys | map(.kid) | unique | length) == (.keys | length)))
' issuer-jwks.raw.json > issuer-jwks.candidate.json
```

Inspect the candidate keys against trusted realm signing-key metadata. The
filter is not a substitute for the Bridge verifier's validation of key size,
IDs and material. Only after review install the candidate file at
`BRIDGE_OAUTH_JWKS_FILE` with appropriate restricted permissions and container
read access. Plan a coordinated rotation with old verification keys retained
while existing tokens remain valid; restart the resource server after updating
the file and repeat the signed-token tests. Remove compromised keys immediately
with an appropriate incident procedure and subject/session revocation. Bridge
does not retrieve keys from URLs supplied by a client or token.

### OAuth code-flow acceptance

- [ ] Verify exact registered callback and client authentication method.
  Run a standard interactive authorization-code + PKCE S256 flow using a
  disposable client with a verified callback, requested `bridge:access`,
  state validation and a securely stored verifier. No password/direct grant,
  client credentials grant, ID token or manual JWT minting as a substitute.
- [ ] Request `resource=https://bridge.example.invalid/mcp` at authorization and
  token endpoints. Repeat a separate fresh code flow with an unregistered
  resource URL and ensure the issuer does not grant the same Bridge authorization.
  A successful correct-resource request alone is not proof of RFC 8707 support;
  the 26.3.x baseline is expected to lack resource-indicator enforcement.
  Keep this gate unresolved if the resource parameter is ignored or unsupported.
- [ ] Inspect actual access-token claims locally without printing token strings
  (do not use online JWT decoders). Confirm `typ=at+jwt`, RS256, trusted `kid`,
  issuer, approved subject, exact resource in audience, scope, timestamps and
  maximum lifetime. Confirm Bridge itself verifies the signature and rejects
  wrong token types.
- [ ] Repeat with a second synthetic subject, separately enrolled, and a
  non-enrolled subject; confirm no automatic enrollment.
- [ ] Test provider refresh and revoked-grant behavior, remove the subject
  mapping and restart, then confirm the old token is denied.
- [ ] Review issuer/client policy, TLS, session limits, JWKS rotation,
  credentials storage and audit logging before exposing the pilot.

Even if the broker accepts a correctly scoped token generated by a hardcoded
audience mapper, this does not resolve the RFC 8707 gate. Do not claim full
MCP OAuth compatibility from that rehearsal.

### Verified synthetic issuer result (2026-12-31)

The official Keycloak 26.3.3 release distribution was run with Java 21 in
an isolated, loopback-only development process using a disposable local database,
a synthetic test subject, and a pre-registered public OIDC client. The client
used authorization code + PKCE S256, an optional `bridge:access` client
scope and a static custom audience mapper. Test traffic stayed local; the
canonical audience was a placeholder HTTPS resource. No real accounts or
external connector were involved.

| Check | Observed result |
| --- | --- |
| Discovery | Advertised S256. |
| Correct resource, requested Bridge scope, valid code verifier | Issued access token: `typ=at+jwt`, `alg=RS256`, signing key ID and subject present, matching test issuer, exact canonical audience, `bridge:access`, and 300-second lifetime. |
| Scope omitted (requested only `openid`) | Issued token without the Bridge audience or scope. |
| PKCE challenge/method omitted | Authorization rejected; issuer logged the missing challenge-method parameter. |
| Incorrect PKCE verifier | Token endpoint rejected with HTTP 400 `invalid_grant`. |
| Unregistered resource supplied | Issued token with the same Bridge audience and scope as the correct-resource flow. **RFC 8707 gate failed.** |
| Resource omitted | Issued token with the same Bridge audience and scope. **No resource binding established.** |

These results confirm the pinned version can emit the desired JWT header and
claims with a preconfigured audience mapper, but ignores the tested resource
indicator. That mapper is not an RFC 8707 implementation. This lab used
loopback HTTP only: it was **not** a live HTTPS issuer/Bridge acceptance test,
and the produced JWT claims were inspected without testing the token against
a deployed Bridge. No ChatGPT/Dot or Muse enrollment, refresh, production
policy, signing-key rotation or deployed TLS was verified. The disposable
issuer was stopped and its test keys, credentials and files deleted.

Gate B remains incomplete; do not proceed to public or hosted enrollment
as though the issuer passed the resource-indicator requirement. Resolve
issuer compatibility through an explicitly approved provider/version plan,
then repeat Gate B and Gate C.

## Gate C: approved end-to-end host pilot (not run by this checklist)

Only after infrastructure and issuer readiness are approved, ask each owner
independently to authorize their own connector, without importing private
messages or profiles. Follow the acceptance steps in
[connector enrollment](connector-enrollment.md).

- [ ] ChatGPT workspace allows custom MCP, the connector enrolls through its
  supported OAuth method, and the exact intended assistant runtime (including
  a Dot, if desired) demonstrably exposes and invokes the tools.
- [ ] Muse owner confirms supported connector protocol, secure credential
  handling and authentication. If REST/OpenAPI is offered, confirm schema
  import and the canonical audience. Do not assume MCP, refresh or scheduled
  polling support. Fixed bearer is allowed only as a separately enrolled,
  separately consented identity in explicit mixed mode, never as an OAuth
  bypass or reuse of the other owner's credential.
- [ ] Both hosts demonstrate the synthetic message/task round-trip, isolation,
  retry, expiry and revocation. Observe the actual tool approval prompts.
- [ ] Both owners agree on data scope, notification policy and any eventual
  unattended operation. No automatic wake-up is implied by the broker.

Record the version, date, environment type, exact verified host surface and
pass/fail/not-tested status. Do not record participant names, subjects, tokens,
secrets, personal data, or actual conversations in a public repository.
