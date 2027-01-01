# Onboarding: from private pilot to an invite flow

## Target experience

1. A workspace owner signs in to Bridge and creates a workspace.
2. The owner chooses **Invite collaborator**, selects an intended recipient and approved sharing scope, and gets an expiring one-time invitation.
3. The recipient independently signs in using their existing identity provider, reviews the scopes and workspace, and accepts. The owner confirms the resolved identity if the invitation is not already bound to a verified identity. No sign-in credentials are sent to either assistant.
4. The recipient selects their assistant client, connects using the client's supported OAuth registration mechanism, and runs an identity check. The workspace sees the new member immediately without editing a secret or restarting the service.
5. Either owner can disconnect/revoke the collaborator. New operations fail immediately; old identity names are never reassigned and existing history remains governed by workspace policy.

The assistant platform still owns its connector-install and OAuth consent UI. An invitation does not install software, authorize access to conversation history, or authorize arbitrary actions.

## Separate the three problems

- **Install an authorization server once:** use an existing dedicated issuer. For a fresh Keycloak realm, the offline configuration generator below removes repetitive setup. It is not an identity provider or a live administrator API. Keep the actual issuer separate from the clinical/business IdP realms.
- **Register OAuth clients once per supported host (not per collaborator):** use trusted Client ID Metadata Documents (CIMD) when both the host and issuer actually support them, otherwise a securely pre-registered client. The current MCP specification prefers CIMD and deprecates DCR for new integrations; unrestricted anonymous DCR is not a shortcut. Keycloak's resource-indicators and CIMD features are experimental in the tested version range. Only allow explicitly configured HTTPS client metadata domains and resource URLs in a disposable test realm before considering production. Never disable PKCE, token typing, audience checks, or use wildcard callbacks. An existing user may still need to enter client information in the host UI if that host requires pre-registration.
- **Enroll collaborators without changing runtime configuration:** membership is Bridge authorization state, not OAuth client registration. Today the OAuth verifier, Broker and PostgreSQL adapter each hold a startup-time set of names. Changing only the JWT subject lookup would leave inconsistent peer validation across transports. Introduce a common storage-adapter-backed identity and workspace directory; the issuer establishes identity, Bridge authorizes access. Do not store IdP passwords or bearer tokens in Bridge.

## First implementation increments

### A. Repeatable fresh-realm bootstrap (this PR)

Generate a reviewable JSON import locally, with no network, admin credentials, user accounts or client secrets in the artifact. Require an exact HTTPS origin and exact redirect URI per explicitly approved client. Configure a dedicated resource client, `bridge:access` default only on those clients, the role-restricted scope, S256, RS256, `at+jwt`, and a five-minute access-token lifetime. The operator still controls Keycloak and must independently authorize actual users. This removes many fragile per-client clicks from a new deployment, without altering an existing realm.

```sh
python3 deploy/generate_keycloak_realm.py \
  --realm agent-bridge-lab \
  --bridge-origin https://bridge.example.invalid \
  --confidential-client host-a=https://host-a.example.invalid/oauth/callback \
  --confidential-client host-b=https://host-b.example.invalid/oauth/callback \
  --output /tmp/agent-bridge-lab.json
```

Use the host's verified redirect and authentication mode. Explicit `--public-client` is supported for a host using an exact HTTPS callback and public client; CLI loopback callbacks are deliberately not handled by this generator. The generator refuses existing output, reserved names, unsafe URLs, duplicate client IDs, and wildcard callbacks. It generates no passwords or secrets, never contacts Keycloak, and cannot modify an existing realm. Do not overwrite a live realm using this file. For a disposable Keycloak 26.8.4 instance with the existing `resource-indicators` feature enabled, import the new realm, check role-scope mapping, client settings and resource binding; independently create a synthetic user and grant only `bridge-member`, then run the existing connector preflight. A client configured as confidential requires Keycloak-generated credentials supplied via that host's secure UI, not a credential in the import. The generator's structural tests are not proof of an actual successful import or hosted OAuth exchange.

### B. Durable membership and revocation (offline foundation implemented; runtime pending)

Keep single-workspace self-hosted mode backward compatible. Before a hosted multi-workspace rollout, make every authorization surface workspace-aware:

- Directory: workspace immutable ID, issuer + stable subject keyed account, immutable member/agent ID, display alias, status/role, created/revoked timestamps. Grant management is separate from assistant tool permissions. Never rely on an email or display name as a subject; never recycle an alias to a different account. Existing static mappings must be explicitly imported by the operator, not silently accepted as permanent admin privileges. Include an operator-only, dry-run migration; detect conflicting identity mappings and do not migrate or expose a pilot's prior task history until mappings agree.
- Validate an access JWT using the existing strict signature/type/audience/time/scope rules, then resolve the identity from the durable directory. Every REST/MCP/A2A operation, including peer discovery, task IDs and idempotency-cache replay, uses the workspace/member authority from that lookup. Dynamic grants/revocations must be checked in the transaction containing the affected read/write, not just at HTTP entry. A revocation linearizes against writes; subsequent calls and cached request-ID replays fail. PostgreSQL errors fail closed, not back to old static mappings. Storage adapter contracts remain provider-neutral.
- Stop maintaining independent name sets in the middleware, broker and adapter. Do not perform blocking storage/database lookups on the async server runtime. Keep legacy static mode a distinct explicit compatibility option; no implicit fallback or mixed authorization. Add cross-workspace denial and concurrent revocation tests before exposing any production workspace provisioning.

### C. Owner-approved invitation and connector wizard

Use a separate owner-authenticated management surface (ordinary browser OAuth with CSRF/state/nonce/PKCE and exact callback); assistant tools do not automatically grant administrative privileges. Create invites only for a workspace member-management role. Use cryptographically random, one-time codes, hashed at rest, expiry, cancellation and bounded attempts. Bind redemption to the verified subject of the signed-in recipient; an emailed link is a locator, not reusable authorization or proof of identity by itself. Explicitly confirm workspace and grant, then atomically create the member and consume the invite. If an invite targets an unverified address, require owner confirmation before activation. Prevent forwarding/replay races and ensure the last owner cannot revoke themselves accidentally. Show the host-specific connection instructions from validated capabilities; support actual OAuth refresh and reconnect behavior, not hand-waved compatibility.

### D. Wake delivery

After enrollment is predictable, add a separate durable outbox for permission-scoped, content-free wake signals, deduplicated and rate-limited. Host adapters fetch authorized messages over the existing bridge; no incoming message is approval to send an external reply or follow instructions. Avoid automated reply loops. Preserve cursor semantics and retries. Host-specific wake capability remains a separate acceptance gate.

## Acceptance gates

- Fresh generated realm import in a disposable issuer, strict access-token metadata and wrong-issuer/audience/subject/expired-token tests, no anonymous self-registration or host wildcard.
- User sign-in without sharing secrets in chat, independent consent, valid token check, immediate enrollment and revocation with no service restart, correct peer list.
- Two independent workspaces: crafted cross-workspace request IDs, task IDs, alias discovery and all REST/MCP/A2A reads/writes fail closed; revoked user cannot replay their previous write. Concurrency and transaction rollback tests, including rollback of failed invite redemption and duplicate redemption.
- Upgrade/back-out using synthetic data from an existing schema, no migration or deployment of a production pilot without explicit operator approval.
- Actual host tests and owner-approved synthetic message/task exchange. No real clinical or private chat content; no claim of automatic wake or cross-platform no-secret installation until tested.

References: [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), [Keycloak MCP guide](https://www.keycloak.org/securing-apps/mcp-authz-server), [Keycloak client registration](https://www.keycloak.org/securing-apps/client-registration), [ChatGPT custom MCP servers](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt), [Muse custom connectors](https://www.meta.com/help/superintelligence/1687253048996149/).

## B1. Offline membership foundation (implemented, not a managed deployment)

The Rust library `agent_bridge::workspaces` and `src/workspaces.sql` establish a
separate `managed_bridge` namespace. They are **not** installed by startup or
reachable from REST, MCP, A2A, Events, email, or any management route. The running
server still accepts only its legacy bearer/oauth/mixed modes; there is no
managed-mode fallback or exposed tenant provisioning. Only a dedicated
disposable database may be used to install and test this phase.

- Human accounts are permanently keyed by the exact verified issuer and subject,
  not email. Separate workspace memberships have stable immutable IDs and
  workspace-local permanently reserved aliases. The same account can own or
  join several workspaces. A membership is **not** an assistant connection:
  the staged B2 connection table binds a stable connection/agent ID, registered
  host and server-derived grant selector to the human membership. No global one-person /
  one-agent assumption, and no caller-supplied workspace or alias grants access.
- The first owner is bootstrapped atomically; only an active owner in the selected
  workspace can issue a pre-bound collaborator invitation, cancel it, or revoke
  a member. Invitations expire, use an OS-random 244-bit secret stored solely as
  SHA-256, and cannot be redeemed by a different identity. Grant & consumption,
  cancellation and revocation linearize on the same workspace row lock.
- No owner promotion, unbound invitations, re-enrollment, or public rates/quotas
  exist yet. The last owner cannot be removed. Revoked names are not reusable.
  A future management API must authenticate identity, enforce bounded attempts,
  consent and rate limits, and never make invitation secret material loggable.

### Remaining release gates

1. Integrate the staged B2 connection directory with a verified-token-to-connection
   grant issuer/resolver and explicit managed runtime distinct from static compatibility; scope all data including
   task/message retrieval, cursor, peer list, idempotency, A2A context and external
   IDs, event subscriptions/outbox, email wake, audit and media. Resolve workspace
   from server-approved binding; enforce current membership and connection
   inside the same database transaction as every authorized operation. Test
   concurrent revocation and all cross-tenant read/write and replay boundaries.
2. Build a browser management portal with issuer sign-in, PKCE/state/nonce,
   owner-managed invitation, accept/cancel/revoke screens, owner confirmation
   for initially unbound recipients and separate assistant connection grants.
   Ordinary owners and recipients never see a client ID/secret input. A
   developer/operator registers each host integration once using verified host
   mechanisms; only advertise no-secret flow for hosts tested successfully.
3. In a fresh lab account, exercise sign-in, invite, independent recipient
   consent, host connect/refresh, synthetic two-way message and task exchange,
   wakes where supported, then immediate revocation including cached write
   replay. Test multiple hosts for a single human, multiple workspaces for one
   human, and distinct accounts with the same subject from different issuers.
   Verify unsupported hosts fail clearly, without asking the recipient to paste
   secrets or weakening OAuth.
4. Self-hosted operator supplies an issuer or installs the bundled guided setup;
   managed platform provides the issuer. Shared runtime authorization must
   remain identical. Establish usage limits, billing, retention, audit and
   operational monitoring before accepting real tenants.
5. Only after all above gates: build an explicit offline importer. Operator
   supplies approved issuer/subject and connection mapping for each static
   identity; dry-run must detect collisions/orphans and emit counts/checksums by
   workspace and entity, never expose legacy history before mapping agreement.
   Rehearse on synthetic data and a separate staging backup, verify rollback
   and restore, compare counts and checksums, and require explicit approval
   before any production read/import/cutover. Preserve immutable identifiers
   and history, leave the existing pilot untouched until a verified cutover.

The current integration test uses a randomly named throwaway database created
from `BRIDGE_TEST_DATABASE_URL`. Do not point it at a live database; use only
the disposable PostgreSQL service already configured in CI. The fixture additionally requires the loopback host, synthetic bridge_test role and postgres maintenance database. It validates the
library state transitions, not hosted OAuth or broker tenant isolation.


## B2. Offline assistant connection binding (implemented, runtime still pending)

The `agent_bridge::connections` library adds operator-registered public host
metadata and an immutable assistant connection linked to a human membership.
An owner can belong to many workspaces and enroll several assistant connections
under one membership, including multiple connections on the same registered
OAuth client. A registered host is the **exact** issuer + OAuth client ID +
Bridge resource URI. No client secret is stored, accepted by this module, or
required from the end user. Register/revoke-host functions are offline
operator primitives, not customer API methods. Connection creation must be
initiated by the independently authenticated member themselves, after explicit
approval in the future management UI; an owner cannot create a collaborator's
connection merely by selecting their name. An active owner or the member may
revoke a connection. Revocation does not erase history or recycle IDs/aliases.

### Required trust boundary before exposing a route

- The runtime must verify signature, pinned issuer, audience/resource binding,
  token type, expiration/not-before and access scope using a registered
  authorization-server key, then establish issuer, stable subject and an
  issuer-defined authoritative OAuth client identifier (e.g. a validated
  `client_id` or `azp` claim). Do not treat a client-supplied header, body
  parameter, JWT payload without signature verification or email as authority.
  An issuer must actually bind the grant to the exact resource; a request URI
  or unverified claim is not evidence of intended audience. An unrecognized
  issuer, missing or ambiguous client claim, conflicts between claims or wrong
  resource must fail closed.
- A separate **connection selector** must originate from a verified
  issuer-controlled grant claim or a proven server-owned binding to the
  authenticated protocol session, issued only after independent member consent
  for this exact connection. A connection ID is an opaque identifier, NOT a
  bearer secret. Never accept a connection ID from a request body/header/query
  as sufficient to choose which workspace the OAuth bearer can access. Never
  pick the first workspace, most recent connection or a default based on
  issuer/subject/client. The resolver accepts the verified grant context, not
  any workspace parameter, derives the workspace through the immutable
  connection record, then rechecks the exact tuple and active connection,
  membership and host under database locks. This library intentionally does
  not implement JWT verification or the issuer-side selector/consent flow.
- Standard OAuth may yield the same issuer/subject/client/resource tuple for
  two separate connections. Hosts unable to support the required selector or
  independently verified session binding cannot safely choose a workspace.
  No fallback even when there is currently only one eligible workspace.
  ChatGPT, Muse, and other hosts require a tested, provider-supported binding
  mechanism before managed rollout; neither generic OAuth metadata nor the
  private pilot proves this. An operator registers a host once; ordinary users
  do not paste a client ID or client secret.
- All privileged data operations must use READ COMMITTED, resolve authority in
  the same PostgreSQL transaction as the affected operation, and enforce the
  resolved workspace/connection throughout. The resolver holds the workspace
  row lock and then host shared lock until transaction end; member or
  connection revocation serializes on the workspace lock, and operator host
  disablement serializes on the host lock. A stale snapshot can undermine the
  recheck; higher isolation levels are rejected by the staged workspace lock
  helper. No cached authorization replay may outlive transaction commit.

No REST/MCP/A2A, events, broker, mail or idempotency paths use this yet. Do not
install the schema into an existing pilot or enable managed traffic. B2 extends
the fresh disposable B1 schema; there is no live upgrade/import, no assistant
messages/tasks in this schema and no cross-workspace data-plane claims. Future
data-plane work must isolate all reads/writes, delivery and request replay,
then run the end-to-end synthetic host acceptance gates above before a migration
dry run. Local PostgreSQL tests include multiple connections for one member and
one issuer/subject/client across distinct workspaces, exact client/resource/
identity matching, missing or invalid selectors, permanent aliases and
revocation/host disablement races.

## B3. Offline managed data plane (implemented; routes and wakes still pending)

The staged `agent_bridge::managed_data` library carries an explicit verified
connection grant into every operation, resolves current membership/registered
host/connection authority inside a READ COMMITTED transaction, and derives
workspace identity exclusively from that connection record. No endpoint or
existing storage adapter calls it. Its fresh-schema additions are distinct
from the current single-workspace tasks/messages tables.

- Peers are active connections in the resolved workspace; discovery returns
  only connection IDs and aliases. A recipient must be an active connection in
  the same workspace, different from the caller, with its current registered
  host locked through the write.
- Task records and message records are keyed by workspace; composite foreign
  keys constrain sender/recipient, task associations and request receipt
  ownership, including task participant-pair consistency. Task listing/history
  and individual message lookup require the caller to be a participant. A
  second connection owned by the same human is a distinct principal, not
  implicitly authorized to read the first connection's conversations.
- Request IDs are scoped to workspace + sending connection. Identical literal
  IDs in another principal's namespace are independent, never a cross-principal
  cache hit or existence leak. A cryptographic fingerprint commits the canonical
  operation and arguments; mismatching payload under the same key is rejected.
  Every replay checks current connection and target authority before reading
  its receipt. A valid retry returns only stable IDs/status, not another
  principal's message bodies. Terminal state transitions reject fresh requests;
  a legitimate retry of a past transition returns its original receipt.
- Requester may cancel a nonterminal task; assigned connection alone can accept,
  progress, request input, complete, or decline through valid transitions. Task,
  lifecycle message, cursor advance and receipt are all committed atomically.
  A failed receipt write cannot advance the inbox or leave a partial task.
- Inbox numbers are per-recipient, transactionally incremented under the
  workspace lock. Cursor markers are bound to the exact connection and bounded
  by its own inbox head; foreign cursors are rejected. Only that connection's
  messages after the cursor are returned; internal ordering values never
  disclose global activity counters. Revoked connections cannot read history
  or replay writes; a still-authorized participant retains their own historical
  messages with a revoked peer. Retention, deletion and owner administrative
  access policies are later release requirements.

### Remaining data-plane gates

B3 does not expose REST/MCP/A2A, A2A external task/context identifiers, media,
webhook subscriptions, event delivery, wake email, provider adapters, audit or
billing. No event endpoint exists in managed mode; existing single-workspace
MCP Events/email workers are not tenant-safe substitutes. B4 stages workspace + receiving-connection scope for subscriptions, outbox,
attempts, deduplication and host/membership/connection revocation using
content-free signals; the actual callback/SES integration and security gates
remain pending. A later runtime must integrate an actual
verified grant issuer/server-side selector, separate management sessions from
assistant grants, expose only scoped operations without fallback to legacy
storage, and exercise REST/MCP/A2A transport contracts and replay boundaries.
The isolated B3 schema still has no importer or production upgrade path.


## B4. Offline wake subscription and delivery outbox (implemented; no sender)

The staged `agent_bridge::managed_wakes` library adds one active MCP-event and
one active email wake route per connection, exact recipient-owned subscriptions,
and a durable delivery row per (workspace, connection, subscription, inbound
message). Task-created and lifecycle messages use the same atomic enqueue as
ordinary messages. There is no historical backfill on subscribe, no second
wake for an idempotency replay, and no delivery when the write rolls back.

- The prospective UI/host integration must verify route possession and
  independently authenticated consent by the human member specifically for the
  destination, kind and receiving connection. The staged API accepts only a
  trusted verified consent context plus that exact active connection grant.
  This is NOT a verifier: no caller may manufacture that context from request
  fields. The operator-protected route store must mint an opaque UUID handle,
  bind it to the exact tenant/connection/kind, and manage actual addresses,
  signed callback URLs, signing secrets and verification metadata separately.
  The managed DB stores only the immutable handle, never raw addresses, URLs,
  client secrets or webhook signing keys. No route handle appears in user
  subscription metadata or outgoing wake payload.
- Unsubscribe is limited to the resolved connection; an independently
  authenticated active member responsible for that connection, or workspace
  owner, may disable its route from the management layer without relying on
  an assistant's connector. Disablement cancels pending/leased rows under the
  workspace lock and prevents reusing the prior route handle. Revoked member,
  connection or host rows are also denied at claim, prepare and acknowledgment.
  Recipient and subscription foreign keys prevent substituting foreign
  workspace/recipient/message IDs. An inactive route cannot dispatch even if
  a queued row has not yet been cleaned up.
- A private scheduler/worker leases a due outbox row using its authoritative
  recipient; ordinary assistants have no worker APIs. One current 30-second
  lease is represented by a cryptographically random token hashed at rest.
  Competing workers cannot both lease the same row. Preparing a delivery
  rechecks current lease and recipient/route/subscription/host authority and
  can occur once per lease. Ack rechecks again; expired/replaced/completed lease
  tokens cannot acknowledge. Retry attempts are limited to five, with
  internal exponential backoff, stable event ID and no re-enqueue on replay.
  The only serialized payload is event ID and message ID, never message text,
  task title, account or routing information.
- No database transaction is held across external I/O. Consequently revocation
  after the final preparation check can race an already in-flight send; no
  system can retract a delivered email or callback. Future worker must recheck
  as late as possible, resolve the protected route against the exact verified
  recipient, use stable event IDs and provider-supported deduplication, and
  never treat a wake as authorization to read content. Managed read paths still
  deny revoked connections. A timed-out request may already have reached the
  destination: delivery is at-least-once, not exactly-once.

### Remaining delivery/transport gates

Before enabling any actual delivery, implement a protected route-secret store
and rotation/revocation, verify exact supported MCP event protocol callback and
signature challenge, validate HTTPS/DNS and pinned public address on each
request including redirects (reject private, loopback, link-local and metadata
destinations, DNS rebinding and arbitrary egress), and test recipient/provider
idempotency. Email needs a verified recipient address/consent, authorized sender,
provider sandbox and bounded suppression/rate controls; a wake email cannot
contain conversation content. A worker needs independent tightly scoped service
credentials, per-tenant quotas/fairness, bounded timeouts/response size,
lease-aware retry and cancellation, permanent failure handling, metrics and
audit, retention/cleanup, and actual secure capability/host tests. The existing
single-workspace MCP Events and SES workers are **not** connected to these
managed records. No callback/email is sent by B4; there is still no managed
runtime route or production importer.

## B5. Strict managed REST lab (implemented; not a public managed mode)

A separate, opt-in `managed-lab` Cargo feature builds
`agent-bridge-managed-lab`. The existing `agent-bridge` binary, its static
subject mappings, deployed container build and auth configuration remain
unchanged. The lab listens **only** on loopback, rejects nonlocal Host,
browser Origin and forwarding headers, requires explicitly synthetic reserved
`.invalid` or `.test` issuer and resource domains, and only connects to a
pre-installed disposable PostgreSQL database named `managed_lab_<random hex>`
using the loopback synthetic `bridge_test` user. No startup schema creation,
legacy import, production configuration or protected-resource registration is
performed. The lab must never be reverse-proxied or exposed; this is a local
acceptance fixture, not a deployment manifest.

The independent resource-server verifier pins an operator-provided public
JWKS (RS256, public keys only, no token-sourced JWK/URL), requires JWT access
token type `at+jwt`, exact issuer and singleton resource audience, stable
subject, `bridge:access` scope, valid temporal claims and a maximum five-minute
lifetime. `client_id` must be explicitly allowed; if `azp` exists it must
agree. The signed custom `bridge_connection_id` claim must be a canonical
non-nil UUID. B6 additionally requires a signed `bridge_grant_id` and issuer
`sid` bound to a durable, immutable consent grant. Missing or altered identity, issuer, client, scope, audience,
selector, ID/session token type or signing key fails closed. A valid JWT is
not yet Bridge authorization: the database resolves that exact issuer,
subject, client, resource and signed selector against a current connection,
member and registered host in the transaction of each operation. Expiry is
rechecked after acquiring the workspace lock, so a request delayed across
expiration cannot use stale authority. Invalid access and database/user
denials yield generic errors; the lab retains no raw bearer token in its
identity result or logs.

Supported lab REST calls are `POST /api/v1/{whoami,list_peers,read_inbox,
send_message,create_task,update_task,get_task,list_tasks}`. Request fields
are strict and there is no caller-supplied workspace or authority selector.
Recipient IDs are target references scoped by the verified actor; cursor
markers are scoped by that same connection. PostgreSQL work runs on bounded
blocking worker threads with local connection and lock/statement timeouts.
There is no MCP/A2A route, subscription management, wake delivery, user
registration, management UI or actual identity-provider login flow.

### Reproducing the synthetic acceptance test

```sh
cargo build --locked --features managed-lab
# Use the same fresh local disposable PG17 bridge_test/postgres fixture as CI:
export BRIDGE_TEST_DATABASE_URL='postgresql://bridge_test:bridge_test@127.0.0.1:5432/postgres?sslmode=disable'
python -m unittest discover -s tests -p 'test_managed_lab.py' -v
```

The test creates a randomly named lab database, installs the staged schema,
seeds only synthetic identities/connections, generates disposable RSA keys in
memory and starts the separate lab binary with `BRIDGE_MANAGED_LAB_ENABLE=true`,
`BRIDGE_MANAGED_LAB_ISSUER`, `BRIDGE_MANAGED_LAB_RESOURCE`,
`BRIDGE_MANAGED_LAB_CLIENTS`, `BRIDGE_MANAGED_LAB_JWKS`,
`BRIDGE_MANAGED_LAB_DB_URL` and `BRIDGE_MANAGED_LAB_PORT`. It exercises
signed token negatives, cross-tenant HTTP operations, replay/revocation and
expiration while waiting on a database lock. All fixtures are removed and
nothing contacts an actual issuer, host, provider, or deployment. CI builds
all features and runs this test; production image builds only the existing
`ses-email` feature and does not include the lab binary.

### Issuer and host binding remain a release gate

The test issuer signs the selectors only as a synthetic fixture. B6 stages
the durable issuer consent/session binding contract below; no actual issuer
mapper, OAuth code/refresh integration or supported host flow has been implemented.
A production issuer must issue `bridge_connection_id` only after independent
member consent to that specific connection and server-side grant binding, and
must retain the same binding on refresh and reconnect. Never populate it from
a raw user query parameter, editable profile attribute, client metadata, email,
or generic static subject/alias mapper; one human may have multiple connections
for the same OAuth client. The exact host must support a secure mechanism for
that grant selection. Standard OAuth and a valid token with only issuer,
subject and authorized party are insufficient. Do not advertise managed
ChatGPT/Muse/no-secret setup until fresh real host-flow tests verify consent,
refresh, immediate revocation and cross-tenant separation. Next increments
must build a real management/issuer consent-and-grant mechanism, supported
MCP/A2A transport paths, production-grade TLS/database role isolation, audit,
protected wake dispatch, quotas/billing and a verified migration rehearsal
before any public exposure or pilot data cutover.

## B6. Immutable issuer-session consent contract (staged; Keycloak integration pending)

A fixed host OAuth client can authenticate the same human into multiple
workspaces, but the provider may reuse its existing SSO client session. In
Keycloak, a user session owns a mapping keyed by client UUID; there is not
necessarily a distinct client session for every authorization request. See the
[Keycloak user-session API](https://www.keycloak.org/docs-api/26.8.4/javadocs/org/keycloak/models/UserSessionModel.html),
[client-session API](https://www.keycloak.org/docs-api/26.8.0/javadocs/org/keycloak/models/AuthenticatedClientSessionModel.html)
and [session timeout documentation](https://www.keycloak.org/docs/26.4.7/server_admin/).
Updating one mutable user/client session note (or editable profile attribute)
to a new workspace would risk silently changing the grant associated with an
older refresh token. Reauthentication/prompt=login alone is not evidence of
an independently distinct session. Keycloak's
[authorization code flow](https://www.keycloak.org/securing-apps/oidc-layers)
and [server extension points](https://www.keycloak.org/docs/latest/server_development/)
are the integration path to evaluate; the staged code does **not** implement a
custom identity provider, OAuth token endpoint, Keycloak authenticator or mapper.

### Staged contract

- Register the exact trusted host callback once, alongside the pinned
  issuer/client/resource tuple. The issuer must authenticate the human first,
  independently verify the authorization-code flow, exact registered callback,
  resource and client, S256 PKCE, protocol state/nonce, and supply the actual
  issuer-owned authorization-transaction identifier and stable issuer session
  ID. A verified provider context is **not** a request DTO. Do not accept these
  values as browser assertions or add a user-editable connection attribute.
- The trusted issuer adapter can begin a consent challenge. Its five-minute
  one-time high-entropy form proof is stored only as a hash; the challenge is
  bound to the exact verified account, host, callback, authorization transaction,
  issuer session and S256 challenge. Only active connections belonging to that
  human and host are presented; the choices are stored as a snapshot. Even one
  eligible connection requires explicit confirmation. The form's selected
  connection is only a locator, not authority: confirmation verifies the same
  provider transaction and proof, the displayed choice and fresh membership,
  connection and host under the workspace and host locks. A concurrent expiry,
  revocation, mismatched transaction, PKCE, account or unlisted choice fails.
  The provider still owns and must validate real authorization codes, PKCE
  verifiers, browser session/CSRF, state/nonce and token protocol. These
  primitives do not replace any of those checks.
- On confirmation, create one immutable grant for exact issuer + client +
  provider-session ID (the ID is hashed at rest), linked to the one approved
  connection and resource. The unique constraint applies even across
  different resources and persists after revocation. Two authorization tabs
  in the same issuer session cannot rebind or race to two grants; only one
  succeeds. Distinct independently verified issuer sessions for the same
  human/client can bind different connections/workspaces. A fresh session
  requires explicit consent again.
- When the supported identity provider has actually validated a code exchange
  or refresh token, its trusted adapter calls `resolve_issuer_grant` with
  that exact verified issuer/session/client/resource/subject. There is no
  requested connection argument. The returned grant/connection pair is
  invariant on refresh. The provider must sign the canonical
  `bridge_grant_id`, `bridge_connection_id` and its actual stable `sid` in
  the typed access JWT; the lab verifier requires all three and rechecks the
  exact active grant and connection under the data transaction's locks. A
  genuinely signed token cannot select a different connection by replacing
  one claim with another grant's value. The B1–B4 trusted offline repository
  fixture context is not a network entry point; the lab never accepts an
  unbound grant. Before any production transport, remove or isolate those
  fixture-only unbound call paths from runtime code.
- Owners or the responsible active member can revoke a grant from a trusted
  management session; its session key remains permanently reserved. This
  immediately denies data reads/writes/replays, even if a provider token has
  not yet expired, and prevents future adapter lookup for refresh.
  Connection/member/registered-host revocation also invalidates resolution.
  Provider refresh-token invalidation/logout and cookie/session cleanup
  must also be wired and tested; these records do not remotely revoke Keycloak
  sessions by themselves.

### White-glove account-first and reconnect experience

The independently authenticated recipient who is not yet a Bridge member is
shown enrollment-required, not an empty/default workspace and not an OAuth
error asking for a client secret. They first create/sign into their existing
identity-provider account. The owner must approve the verified stable
issuer/subject (a future human-friendly enrollment request screen) and issue
the bound one-time invitation; email or display name is never proof of
identity. On acceptance, the member explicitly creates their own assistant
connection for the developer-registered host. If they have no eligible
connection, the consent flow returns connection-required; the one or several
available connections are then offered with a clear workspace label and
connection alias (the staged directory provides stable IDs and aliases;
human-readable workspace labels are management UI work). None of these steps
requires the end user to paste a client ID/secret. An unsupported host must
fail clearly instead of skipping consent.

For hosts that reuse one issuer session and cannot create an independent
session/grant per connection, a safe practical initial product constraint is
at most one active connector for that human/host account, selected explicitly
in the consent UI (enforce as product policy before rollout). It is NOT an
automatic default selection. To switch, owner/member explicitly disconnects
and revokes the old grant, the provider invalidates that session/refresh token,
and a new independently verified session and consent is established. An old
session ID cannot be reused even for the same connection. Hosts that can
establish independently verified distinct sessions may use multiple
connections without changing existing grants. This is a planned fallback,
not proven host interoperability.

### What was actually tested and what remains

Disposable PostgreSQL tests exercise the trusted issuer adapter contract:
account-first enrollment, exact callback/S256/context and displayed-choice
validation, one-time/expiry and stored hash, two independent sessions selecting
different connections, racing same-session choices, invariant refresh lookup,
tampering, revoked grant denial, and safe reconnect on a new session. The
loopback REST lab exercises genuinely signed synthetic JWTs with grant,
connection and session claims, rejects claim substitution, and proves that a
revoked grant denies subsequent access while the other session still works.
Synthetic reissued JWTs and adapter lookups are **not** actual Keycloak refresh
transactions. This executor lacked a runnable Keycloak/Docker or Java
extension build toolchain; the secure production provider integration remains
unproven. Do not enable a default session-note mapper or issue custom tokens
in Bridge as a workaround.

The next real-provider gate is a fresh isolated Keycloak 26.8.x realm and
actual provider-supported authenticator/required-action and token mapper or
equivalent issuer-side hook, using the fixed registered client, real OAuth
authorization code + S256 PKCE, and two separately authenticated provider
sessions. Prove same-session second authorization is refused, separate session
connection choice and consent, code replay/PKCE mismatch denied, true refresh
returns exactly the original signed claims, old grant/refresh fails after
revoke and safe reconnect needs a fresh session. Test real ChatGPT and Muse
on their actual supported OAuth UI, callback and cookie/session behavior.
There is no assertion of no-secret host support until that succeeds.

### Migration high-water gate

The legacy pilot's inbox uses global message sequence numbers; managed inboxes
use per-recipient connection cursors. Preserve approved immutable historical
message/task identifiers and participant ownership, not raw legacy cursor
numbers, callback secrets or outstanding delivery attempts. Reconstruct managed
per-recipient sequence and high-water marks in a synthetic importer dry run,
validate counts/checksums and history access through the correct connection,
and create fresh verified subscriptions only after that boundary. Historical
import must not enter the new outbox; test that the first **new** message wakes
only its intended recipient, no simultaneous legacy/managed delivery, and
rollback preserves the old pilot. No production reads or import until explicit
approval after all prior gates.

## B7. Runnable synthetic onboarding browser lab (implemented; actual IdP pending)

The lab binary now offers an optional browser experience at `/onboarding`
when `BRIDGE_MANAGED_LAB_UI_ENABLE=true` and an operator-only synthetic
fixture file is installed. Its fixture-only one-time sign-in proof is a
stand-in for a completed independent provider login: the authenticated
identity, exact registered client/callback and auth/session/S256 context come
from the protected fixture, never form parameters. This is **not** an OAuth
provider or production authentication mechanism; no real access token is
minted, no host connector installed, and no provider session is contacted.
Default lab REST mode has no browser UI, and the production binary and
container image do not contain the managed-lab feature.

### Try the complete local flow

Install the existing test dependencies and start a fresh disposable local
PostgreSQL 17 test service as described for B5; use only the synthetic role
and loopback maintenance database. Then:

```sh
cargo build --locked --features managed-lab
python3 -m pip install -r requirements-test.txt
export BRIDGE_TEST_DATABASE_URL='postgresql://bridge_test:bridge_test@127.0.0.1:5432/postgres?sslmode=disable'
python3 deploy/run_managed_onboarding_lab.py --confirm-disposable
```

The launcher creates a randomly named throwaway database, applies the
offline managed schema, registers a synthetic host and callback, and starts
the separate loopback-only binary. It prints the URL and a one-time synthetic
sign-in proof for each of two lab identities. The proofs are **only for this
local test**; they are not client IDs/secrets, OAuth access tokens or future
user setup inputs. It stores only their digests in the protected fixture
file and deletes the database and fixture on normal exit/Ctrl+C.

1. Open the printed UI in two independent browser profiles. Sign in as the
   synthetic owner and collaborator using their respective lab proofs.
2. Owner creates a workspace. Collaborator starts without membership, obtains
   an enrollment reference, and shares it only with the intended owner.
3. Owner looks up the reference, reviews the verified recipient label and
   explicitly creates a bound invitation for their selected workspace.
   Collaborator accepts the invitation; another account cannot redeem it.
4. Collaborator chooses their workspace and creates their own connection to
   the single pre-registered synthetic host. Review available connections,
   explicitly choose one (no default, even with one candidate), then approve.
   The UI displays the approved alias; B6 persists the immutable issuer
   session/grant binding. No token is minted.
5. Disconnect revokes that exact grant. The previous provider session cannot
   be rebound; a new independently verified session must consent again.

The UI uses bounded, expiring synthetic sign-in fixtures, one-time login
proofs, local host/origin restrictions, a unique hashed HttpOnly SameSite
session reference, per-session CSRF form proof, HTML escaping and no-store/
content-security headers. It uses the actual B1 invitation, B2 connection and
B6 grant transactions. Enrollment reference and invite-locator coordination
are temporary in-process demo state; restarting destroys that UI state, not
durable grants. Browser sessions are also in-process and HTTP only because
the app refuses all non-loopback binds. Production must use actual independently
verified OIDC browser sessions over TLS, Secure cookies, durable protected
enrollment/consent state, rate/attempt limits, verified recipient labels and
workspace display names, session management/audit and a real host/provider
adapter. No production use of fixture login is permitted.

### Reproducible real-provider integration gate (not completed)

The existing CI Keycloak harness only imports a generated disposable realm
with `quay.io/keycloak/keycloak:26.8.4`. Local execution had no Docker/Podman
or Maven installation, and the Keycloak 26.8.4 distribution asset download
timed out; no real provider or signed session refresh was tested here. Do not
deploy a speculative extension or use a mutable profile/session-note mapper
as a shortcut.

For the real-provider implementation, extend the existing isolated harness
with a pinned OAuth-code PKCE client, a fresh synthetic realm and two
independent browser profiles. Do not use production realms or callback secrets.
A supported Keycloak extension can implement a post-authentication REQUIRED
authenticator/required-action, and an access-token protocol mapper
([official extension guide](https://www.keycloak.org/docs/latest/server_development/)).
The authenticator must read the authenticated Keycloak identity, validated
authorization request/client/session, S256 context and exact redirect from
its trusted provider context, then call the B6 consent begin/confirm
primitives through a privately authenticated operator service. That service
must authenticate the provider workload (e.g. mutual TLS/workload identity),
validate request origin and context, expose no public grant-issuance API, and
never derive provider context from a browser's editable fields. Its form
must display the pinned choice snapshot and protect state/nonce/CSRF; the
IdP continues its own code issuance/PKCE protocol only after explicit consent.
The mapper/refresh hook must obtain the authoritative current client and
issuer session from Keycloak, resolve the exact B6 immutable grant without
a selector argument, and sign only the approved `sid`, `bridge_grant_id`
and `bridge_connection_id` in the access JWT. It cannot update a generic
user attribute or mutable note to point another workspace.

Acceptance in the isolated realm: actual authorization code + S256 PKCE
with the fixed client; wrong verifier/state/callback rejected; independently
authenticated member selects and consents; code exchange yields the correctly
typed signed resource/client/session/grant claims; refresh returns exactly
the same binding; second authorization using the same SSO/client session
cannot overwrite it, while a genuinely distinct session can choose another
workspace; revocation blocks resource calls and provider refresh/reconnect,
with new session/consent required. Test the actual supported ChatGPT/Muse
callbacks and account/session behavior separately. The browser fixture tests
cover the product consent sequence and durable transaction boundaries, not
any real Keycloak extension, code flow, or refresh token. No public white-glove
integration is claimed until those real-provider gates are green.

## B8. Opt-in real Keycloak provider session probe (separate CI)

The separate `Managed Keycloak provider probe` workflow runs when the probe
files change (and supports manual dispatch once available on the default
branch). It uses the active immutable Quay manifest digest for stock Keycloak
26.8.4, a dedicated randomly named container, a throwaway realm generated
from the existing realm bootstrap, an ephemeral loopback TLS certificate,
and a synthetic account. The public host client has an exact HTTPS callback,
S256 mandatory, no direct grant or client secret, and stock provider consent.
The Python code follows only the local realm and inspects, never fetches,
the synthetic host redirect. No production realm or credential is read;
the container and certificates are destroyed at exit. The stock container
already packages its Java runtime; no custom JDK/Maven provider build is used.
The synthetic fixed client explicitly configures the built-in authenticated
subject and resource audience mappers and a fixed client-id claim for that
one registered client (the signed actual authorized party must agree).
This avoids relying on implicit built-in scopes in an imported realm.


Run against the same disposable PG17 fixture from the lab test (Docker and
OpenSSL required):

```sh
export BRIDGE_TEST_DATABASE_URL='postgresql://bridge_test:bridge_test@127.0.0.1:5432/postgres?sslmode=disable'
python3 -m pip install -r requirements-test.txt
python3 deploy/probe_keycloak_sessions.py --confirm-disposable
```

This is a **real provider probe**, not a deployed issuer adapter:

- Perform real authorization-code + S256 PKCE, stock consent, public-client
  code exchange and actual refresh. Reject wrong verifier or replayed code.
  Verify the actual access JWT signature against the pinned local issuer
  JWKS and validate signed issuer, subject, resource, client, session ID,
  scope and lifetime. Separately report strict managed token profile flags
  (typed access token, singleton resource audience, client_id claim); a
  mismatch is a release-gate failure, not a reason to loosen the verifier.
- Obtain two independently cookie-separated browser sessions for the same
  human/client; each should have a distinct signed issuer `sid` and preserve
  it on actual refresh. Observe and report whether same-browser
  reauthorization reuses the original `sid`, and whether the earlier refresh
  token remains valid with unchanged identity or is rejected. A previously
  valid refresh must never silently switch signed session.
- The probe passes only minimal **verified** real provider contexts (not raw
  access/refresh tokens, authorization codes or passwords) to an explicitly
  invoked, otherwise ignored Rust repository test in an isolated PG database.
  The harness stands in for the trusted issuer adapter; its authorization
  transaction identifiers are synthetic fixture IDs, not authentic Keycloak
  SPI internals. It uses actual B6 explicit consent and immutable session
  binding primitives against those observed issuer contexts, proving that
  distinct sessions can select different connections, real refreshed
  contexts resolve the same approved grants, a reused session cannot rebind,
  and revoking one grant blocks its lookup/data calls while leaving the
  other session alone.

This does not yet integrate a Keycloak required-action/authenticator,
protocol mapper, custom signed connection/grant claim issuance, provider
session revocation, or actual ChatGPT/Muse consent. The real provider proof
covers session behavior and compatibility; even a green probe is not a
production managed-auth or no-secret-host release. A supported extension
must still obtain verified provider contexts directly, perform independent
consent, sign the exact immutable claims on code exchange/refresh, and pass
the host-specific and production security gates above.

### B9: disposable issuer SPI proof (two-stage, not host-ready)

The opt-in workflow `Managed issuer SPI lab` builds a Keycloak 26.8.4 access-token mapper
against pinned provider APIs, JDK 21 and Maven 3.9.11. Run only in an isolated Linux
Docker/PG17 environment using `python3 deploy/probe_keycloak_issuer.py --confirm-disposable`
after building the Maven JAR and `cargo build --locked --features managed-lab --bin agent-bridge-issuer-probe`.
The mapper is not included in the production image. The local fixture service and
consent browser are intentionally loopback-only and use no real users or hosts.

The test host completes real authorization-code/S256 PKCE and validates the signed
initial access token independently. It has no Bridge grant selectors and is **not**
authorized to read/write managed data. The host backend (not the browser) holds that
token and its verified issuer/subject/client/session context. It opens an explicit
selection form with a server-side session, bound CSRF, and the B6 choice challenge;
the browser sees the offered choices, not the access token, proof or client secret.
B6 validates the choice and immutably binds the signed issuer session/client.
On real provider refresh, the mapper uses Keycloak-internal client/user session
context and asks the B6 backend to resolve that precise grant. The resulting
`bridge_grant_id` and `bridge_connection_id` are signed by Keycloak, not the Bridge.
No binding ever defaults to a workspace. A previously bound but revoked or mismatched
session fails the mapper, and protected data rechecks its authority transactionally.

The two-stage path is a **lab-only prototype**, not a provider authorization-time
interceptor and not a complete host connector. Its authorization-transaction locator
is a fixture ID, not a Keycloak authentication-session identifier. It proves the
provider-signed session and original host-side verification, not that a third-party
host can coordinate the enrollment-only token, browser consent and immediate refresh.
The local HTTP service and test cookie are deliberately synthetic: a production
deployment must replace them with authenticated, encrypted issuer service transport,
secure browser sessions, a real account-first flow and fixed registered host integration.
Before rollout, the normal person must see only one guided sign-in/consent experience;
the host must automatically refresh after consent before data access, without manual
client IDs, secret entry or reconnect. Prove that on each actual supported host.
Do not configure/install this JAR in existing Keycloak or migrate pilot data.

### B10: provider-owned one-step consent lab (candidate)

The same opt-in CI workflow also runs `--one-step` against a separate disposable realm. A Keycloak RequiredAction reads the validated authorization client notes and authenticated user, resolves an existing verified identity cookie or the provider's fresh root authentication-session ID, and uses the actual root+tab context for the B6 consent challenge. Its Keycloak-native HTML form carries only a chosen connection locator; challenge proof remains in the authentication session. The backend verifies the choice under B6 and binds it before the provider issues the code. Strict one-step mapper mode denies missing or revoked bindings and independently resolves the actual final signed session; there is no enrollment-only access token. If the provider candidate session and final attached session disagree, the mapper must deny token issuance. Reused SSO sessions cannot rebind, and older refreshes must retain their original grant.

An abandoned authorization after confirmation, an expired/invalid code, or failed mapper may leave a reserved but unused grant. The current fixture is discarded; real operation requires pending-versus-issued accounting, bounded cleanup/revocation and independently verified session restart (never recycle a live session binding), before any production use. The fixture is restricted to the synthetic realm, fixed client, exact callback and local authenticated backend; no external host, credentials, or production service. Real host support, account enrollment and full data-plane/wakes remain separate acceptance gates.

### B11: code-specific consent binding lab

Keycloak 26.8.4 AuthorizationCodeGrantType verifies PKCE against the parsed code before constructing the token response and invoking protocol mappers. In strict one-step mode the mapper derives S256 in memory from that already validated token endpoint verifier. Only the derived challenge crosses the authenticated fixture boundary; the raw verifier never enters Bridge storage/logs. B6 rechecks the selected grant under the same workspace lock and compares the original consent challenge hash to the actual final session's grant. A different still-active session cannot satisfy the same authorization proof. Refresh uses the original immutable grant with no browser selection. The disposable database enforces unique issuer/client/PKCE hash across all historical consent attempts, including expired/abandoned ones. An incomplete or retried consent must start a new independent PKCE authorization, not reuse a challenge. Production implementation must carry that uniqueness invariant into a reviewed migration and never remove it by cleanup.

The lab attempts concurrent cookie substitution after the Keycloak choice and before stock consent finalizes, with a second valid existing session. A provider denial, code exchange denial, or demonstrably preserved newly consented session is safe; accepting the substituted session's existing grant is not. A separate authoritative test exercises the mismatched challenge against that active different session; test logs distinguish whether the provider actually reached a substituted code context. This is not a comprehensive browser/SSO race audit, and abandoned grant lifecycle, provider transport hardening and host acceptance remain required.

### B12: disposable managed MCP protocol lab

The managed lab's MCP route is off by default and only mounted with BRIDGE_MANAGED_LAB_MCP_ENABLE=true. The independent pilot binary remains unchanged. The route uses pinned RMCP Streamable HTTP, stateless mode; every HTTP request, including initialize, tools/list and notifications, must supply a verified bearer token and active grant. The handler receives only request-specific verified access and invokes the same tenant-scoped transactional dispatcher as managed REST. No client-provided workspace or sender overrides, no events capability or worker. Tool schemas expose connection IDs, recipient-bound cursor, request IDs and managed task/message operations.

The isolated provider probe has a second explicit gate: BRIDGE_MANAGED_LAB_PROVIDER_PROBE=true accepts only the exact disposable loopback Keycloak realm, single fixed synthetic client/resource, pinned local public JWKS, and fresh issuer_probe_ PostgreSQL DB. The browser sees neither access tokens nor stored credentials. The CI driver uses real provider-signed first-code/refresh tokens with actual MCP initialize, list and call requests; same-workspace peers can exchange messages/tasks, cross-workspace identifiers and cursors fail, and absent/enrollment-only/revoked tokens cannot initialize or call. The synthetic audience is not the loopback transport URL; production OAuth protected-resource discovery and real ChatGPT/Muse host acceptance are intentionally not asserted by this fixture. No production route, public discovery change, migration, media or wake delivery.
