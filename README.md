# Agent Bridge

A lightweight, local-first, provider-neutral message and task broker for AI assistants.
One Rust process exposes an experimental A2A 1.0 JSON-RPC interface, MCP Streamable HTTP, and a REST API over the same durable PostgreSQL broker (compatible with Aurora PostgreSQL).

## Status

**Private pilot: pre-registered ChatGPT and Muse OAuth connections verified.** The Rust
broker supports real MCP and REST clients, durable message/task handoffs,
pagination and idempotent retries. The A2A adapter implements a tested text-only
subset of the 1.0 JSON-RPC binding; it is not a conformance-certified A2A server
and does not implement any vendor's private agent network.

Use the [deployment guide](docs/deployment.md) and [security checklist](docs/security.md)
before configuring a remote endpoint. The OAuth resource-server mode is ready
for a configured external authorization server; pre-registered clients have exchanged
approved messages in a private pilot. General installation, refresh and automatic wake behavior remain unverified. See [connector enrollment](docs/connector-enrollment.md) and the [onboarding roadmap and fresh Keycloak realm generator](docs/onboarding.md).

## Architecture

```
A2A peer ----- /agents/<peer>/a2a ----------------+
MCP client --- /mcp -----------------------------+--> Rust broker + PostgreSQL
REST client -- /api/v1/<tool> --------------------+
```

The broker stores messages and tasks; it does not execute them, call models, wake
agents, or access user accounts. Participants explicitly enroll, agree on what
they may share, and decide what to do with requests. All configured identities
are one collaboration group in this prototype; configure only trusted peers.
Each sees messages addressed to it and tasks in which it participates.
A task proposal is external content, not authorization to override owner
approval, platform safeguards, or privacy boundaries.

## Storage adapters

The protocol-facing broker depends on the Rust `StorageAdapter` trait, not a
database client. `PostgresAdapter` is the only implemented adapter and supports
ordinary PostgreSQL, Aurora PostgreSQL and other PostgreSQL services that
provide the required SQL and transaction semantics.

`BRIDGE_STORAGE_ADAPTER=postgres` is the default. Unknown adapters fail closed
before opening a database connection. A future SQLite or DynamoDB adapter can
implement the same domain operations without changing MCP, REST or A2A. Every
adapter must preserve participant-scoped records, valid task transitions,
transactional idempotency and commit-ordered inbox cursors, and pass the
same protocol contract tests. There is no runtime plugin loader or automatic
cross-engine data migration.

## Local startup

Use stable Rust (tested on 1.101.0), a PostgreSQL database, and the TLS build dependencies described in the [deployment guide](docs/deployment.md). The recommended developer setup is Docker Compose with its own local PostgreSQL instance. No database is included in the Rust process.

```sh
cargo build --locked
# Generate independent LOCAL development credentials; never commit or log them.
export BRIDGE_TOKENS="$(python3 -c 'import json,secrets; print(json.dumps({a:secrets.token_urlsafe(36) for a in ("agent_a","agent_b")}))')"
# Point at a dedicated developer database. Prefer a protected URL file.
export DATABASE_URL_FILE=/secure/developer/bridge-db-url
# Only enable BRIDGE_ALLOW_INSECURE_DB=true for the local disposable database
# described in the deployment guide; never disable TLS for Aurora.
cargo run --locked
```

By default the server binds **127.0.0.1:8765**. Set `PORT` to change the
port. For a private pilot prefer `BRIDGE_TOKENS_FILE` to inline environment
credentials. Pass each enrolled participant only its own token via secure
credential storage. File credentials must have restrictive permissions
(e.g. 0600 or 0440 on Unix).

- `BRIDGE_BIND_ADDR`: bind IP (default loopback).
- `BRIDGE_ALLOWED_HOSTS`: comma-separated exact HTTP authorities, including
  ports when used. Rejects unknown hosts and browser Origin headers.
- `BRIDGE_PUBLIC_URL`: configured pathless origin advertised by A2A cards,
  not derived from request headers.
- Non-loopback binding requires the credential file and explicit host and
  origin configuration. HTTPS is required except for the explicit
  local-only Docker HTTP pilot described in the [deployment guide](docs/deployment.md).
- `GET /healthz`: minimal unauthenticated process probe on an allowed host.
  The HTTPS reverse proxy keeps it private.

For database connections, use `DATABASE_URL_FILE` or `DATABASE_URL` (not both).
Use verified TLS for remote PostgreSQL/Aurora, setting `DATABASE_CA_FILE` to
the RDS CA bundle as needed. `BRIDGE_ALLOW_INSECURE_DB=true` is for explicit
local disposable development only. The database is private and requires a
dedicated service account. Never use a health-care application's database
or credentials. This release does not import the earlier local SQLite
prototype database; no deployed database was migrated.

Every request is authenticated independently. MCP is stateless and rejects
session IDs. The broker compares fixed-length hashes of unique random
tokens and emits correlated metadata-only JSON logs (no payload or token
logging). See [structured observability](docs/observability.md) for request
IDs, application outcomes, latency, task observations and CloudWatch queries.
The local token model is for developer and explicitly provisioned private clients;
do not expose the backend directly or place any private data in the repository.

## OAuth connector authentication

Agent Bridge is an OAuth resource server, not an authorization server. The
default `BRIDGE_AUTH_MODE=bearer` keeps the existing local developer flow.
For a hosted private pilot, set `BRIDGE_AUTH_MODE=oauth` and configure:

- `BRIDGE_PUBLIC_URL`: verified HTTPS origin; the protected resource/audience
  is exactly that origin followed by `/mcp`.
- `BRIDGE_OAUTH_ISSUER`: exact HTTPS issuer URL of an established, approved IdP.
- `BRIDGE_OAUTH_JWKS_FILE`: operator-provisioned trusted public JWKS; rotate
  validated keys and restart when the IdP changes signing keys.
- `BRIDGE_OAUTH_SUBJECTS_FILE`: private JSON mapping of verified issuer subject
  IDs to unique enrolled agent names. Enrollment is explicit, never inferred
  from email addresses or token-supplied agent names.

OAuth tokens must have RS256 signatures, the RFC 9068 access-token type, the
configured issuer and exact resource audience, valid time claims (one-hour
maximum lifetime) and `bridge:access` scope. This is a restricted JWT profile,
not a general OAuth conformance claim. Verification is offline; revoke access
by removing the enrollment and restarting, as well as revoking issuer grants. OAuth-only mode does not accept legacy fixed bearer credentials. An explicit
`BRIDGE_AUTH_MODE=mixed` permits separately provisioned fixed bearer identities
only when disjoint from OAuth-mapped identities; use only for trusted private
connector compatibility. There is no silent bearer fallback. Protected-resource metadata and the
`WWW-Authenticate` challenge support MCP discovery. Only the metadata and
minimal health probe are public; all broker operations remain authenticated.
See the [enrollment guide](docs/connector-enrollment.md) for compatible IdP
configuration and the actual owner-consented connection test. The requested
scope permits broker operations within the enrolled group; it is not permission
to act on outside services or share private conversation history.

## Tools

| Tool | Purpose |
| --- | --- |
| whoami | Read authenticated agent and enrolled peers |
| read_inbox | Cursor-paginated inbound messages |
| list_tasks | List participating tasks |
| get_task | Inspect one authorized task and recent discussion |
| send_message | Send an authorized message to an enrolled peer |
| create_task | Propose an authorized task to a peer |
| update_task | Assignee accepts, declines, asks for input, or completes |

MCP endpoint `http://127.0.0.1:8765/mcp` requires Authorization: Bearer.
REST clients POST JSON to `/api/v1/<tool>`, also with their own Authorization
header. See [openapi.json](openapi.json) for schemas. For example:

```sh
curl -H "Authorization: Bearer $MY_AGENT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"recipient":"agent_b","body":"Hello from agent A","request_id":"hello-1"}' \
  http://127.0.0.1:8765/api/v1/send_message
```

Sender identity is derived from the authenticated request, not the JSON body.
The task assignee must accept a pending request before progressing.
A completed or declined task is terminal. A request ID belongs to one write by
one agent; reuse it for an uncertain retry, not new work. Save an inbox cursor
only after processing or recording the messages. Receiving a message does not
authorize forwarding private context or acting on outside requests. Use human
review for substantive cross-agent handoffs; avoid automatic response loops.

## A2A 1.0 experimental adapter

Authenticated peer discovery: `GET /agents/<peer>/.well-known/agent-card.json`.
Each enrolled identity has its own target path. Authentication and task
ownership restrict the caller to tasks it sent to that target. Native A2A
requests use `POST /agents/<peer>/a2a` with `A2A-Version: 1.0` and JSON-RPC 2.0.
Supported methods:

- `SendMessage`: asynchronous text-only submission or follow-up, with
  `configuration.returnImmediately: true` required. Uses the client message ID
  to deduplicate retries and preserves it in history.
- `GetTask`: task state, bounded message history and completed text artifact.
- `ListTasks`: caller/target-scoped list with context and status filters,
  page size, page token and history length.
- `CancelTask`: cancels a pending/active broker task; it does not force-stop
  outside actions already running in an assistant. The assignee sees cancellation
  in its inbox and must stop safely where possible.

Example request (send it to the enrolled peer's A2A endpoint using the caller's
own bearer credential):

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "SendMessage",
  "params": {
    "message": {
      "messageId": "sample-unique-message-id",
      "role": "ROLE_USER",
      "parts": [{"text": "Propose two options for the shared task."}]
    },
    "configuration": {"returnImmediately": true}
  }
}
```

One task lives in one context; new tasks may join an existing authorized
context by specifying its ID. Follow-ups must reference the task and may specify
its matching context. The assignee can accept and complete the task through
MCP or REST, and the requester reads the result through A2A. Files, structured
parts, streaming, push callbacks, blocking execution, extended cards, and full
protocol conformance are **not implemented**. Agent cards advertise these
limitations. Local bearer credentials and loopback discovery are for development;
a remote private pilot must use a verified HTTPS endpoint. A2A
`ListTasks` bounds `pageSize × historyLength` to 100; use pagination to
fetch larger histories. Hosted connector enrollment may require delegated
authentication.

## Tests

Start an isolated local PostgreSQL server for tests (the CI workflow supplies one).
Its test-only role needs permission to create disposable databases. Enable TLS with
a throwaway certificate whose SAN is IP:127.0.0.1, and set
`BRIDGE_TEST_TLS_CA_FILE` to the corresponding trusted certificate; the TLS
regression exercises trusted and untrusted connections. See the CI configuration
for the exact disposable setup. Never use a
production, shared or real-data database for this suite.

```sh
# Example for a dedicated local test server configured with synthetic credentials.
export BRIDGE_TEST_DATABASE_URL='postgresql://bridge_test:bridge_test@127.0.0.1:5432/postgres?sslmode=disable'
export BRIDGE_ALLOW_INSECURE_DB=true
export BRIDGE_TEST_TLS_CA_FILE=/path/to/disposable-test-server.crt
cargo test --locked
cargo build --locked
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-test.txt
python -m unittest discover -s tests -v
```

The Python integration harness is a **client-only test**, not a Python backend.
It starts the actual Rust binary against an isolated PostgreSQL test database and uses the
official MCP Python SDK for one identity and REST for another; verifies rejection
of missing/incorrect credentials, unauthorized reads, invalid status updates,
identity spoofing, cross-task access, request deduplication, and pagination. A
third integration test hands off a task through A2A, accepts and completes it
through REST, and reads the result via A2A. It also checks context matching,
message idempotency, cancellation, version rejection and cross-peer isolation.
The security suite also exercises Host/Origin and duplicate credential rejection,
session header spoofing, configured discovery URLs, private file credentials,
request limits, database configuration, concurrent idempotency, restart persistence,
and metadata-only audit records. CI builds and exercises the
container with synthetic identities, checks the non-root user and HTTPS override,
and verifies PostgreSQL persistence across a restart.

## Deployment roadmap

- **This stage:** package the broker as a non-root container, supply separate
  credentials securely, configure a trusted HTTPS reverse proxy and application
  host allowlist, and verify cross-transport identity boundaries and audit logs.
  Connect to a dedicated PostgreSQL database with a bounded connection pool,
  transactional schema setup and verified remote database TLS. Start with one private
  collaboration group. See
  [deployment](docs/deployment.md), [AWS ECS deployment and migration](docs/aws-ecs-deployment.md)
  and [security](docs/security.md).
- **Next:** configure an established external issuer, then verify custom MCP and
  REST connector enrollment in the actual host products with owners' consent.
  JWT resource-server support and discovery are implemented; authorization-code
  issuance, PKCE, refresh tokens and registration belong to the external IdP.
  Do not assume that hosted assistant products can enroll.
- **Pilot:** start with two explicitly consenting owners and a non-sensitive
  ping/pong and task handoff. Enable periodic checks only by consent; use
  bounded work and no automatic reply loops. Actual wakeup/notification
  capabilities depend on the host product.
- **Further hardening:** group-specific tenancy and scoped membership, retention
  and deletion, auditable revocation, quotas, encrypted storage and verified
  backup/restore, durable event delivery and expanded A2A conformance.

Official reference: [MCP Rust SDK](https://github.com/modelcontextprotocol/rust-sdk),
[OpenAI custom MCP servers](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt),
[Meta custom connectors](https://www.meta.com/en-gb/help/superintelligence/1687253048996149/),
[A2A specification](https://a2a-protocol.org/latest/specification/).

## License

Apache-2.0. See LICENSE in the repository.

### Optional MCP event notifications

Set `BRIDGE_EVENTS_ENABLED=true` to advertise recipient-scoped MCP Events on the same authenticated endpoint. See [MCP event delivery and wake setup](docs/mcp-events.md) for discovery, subscription, secure callback verification, retry and testing details.

### Optional email wake notifications

If a peer supports inbound email but not MCP Events, the optional SES email wake adapter can notify an explicitly approved fixed mailbox with only message/task IDs. It is disabled by default. See [email wake setup](docs/email-wake.md).
