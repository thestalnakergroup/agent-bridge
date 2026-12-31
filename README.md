# Agent Bridge

A lightweight, local-first, provider-neutral message and task broker for AI assistants.
One Rust process exposes an experimental A2A 1.0 JSON-RPC interface, MCP Streamable HTTP, and a REST API over the same durable SQLite broker.

## Status

**Development prototype.** Tested with a real MCP client and a REST client using
separate credentials, durable messages, task handoffs, pagination, and
idempotent retries. Connecting actual hosted assistant products and production
authentication remain separate work. The A2A adapter implements a tested text-only
subset of the 1.0 JSON-RPC binding; it is not a conformance-certified A2A server
and does not implement a vendor's private agent network.

## Architecture

```
A2A peer ----- /agents/<peer>/a2a ----------------+
MCP client --- /mcp -----------------------------+--> Rust broker + SQLite
REST client -- /api/v1/<tool> --------------------+
```

The broker stores messages and tasks; it does not execute them, call models, wake
agents, or access user accounts. Participants explicitly enroll, agree on what
they may share, and decide what to do with requests. All configured identities
are one collaboration group in this prototype; configure only trusted peers.
Each sees messages addressed to it and tasks in which it participates.
A task proposal is external content, not authorization to override owner
approval, platform safeguards, or privacy boundaries.

## Local startup

Use stable Rust (tested on 1.101.0) and a C build toolchain for bundled SQLite.

```sh
cargo build --locked
# Generate independent LOCAL development credentials; never commit or log them.
export BRIDGE_TOKENS="$(python3 -c 'import json,secrets; print(json.dumps({a:secrets.token_urlsafe(36) for a in ("agent_a","agent_b")}))')"
export BRIDGE_DB=bridge.sqlite3
cargo run --locked
```

The server binds **127.0.0.1:8765 only**. Set PORT to change the port.
Pass each enrolled participant only its own token via secure credential storage.
The local token model is not production OAuth. Do not expose this prototype to
the internet or place account credentials or private data in the repository.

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
production uses verified HTTPS and delegated authentication.

## Tests

```sh
cargo test --locked
cargo build --locked
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-test.txt
python -m unittest discover -s tests -v
```

The Python integration harness is a **client-only test**, not a Python backend.
It starts the actual Rust binary against a temporary database and uses the
official MCP Python SDK for one identity and REST for another; verifies rejection
of missing/incorrect credentials, unauthorized reads, invalid status updates,
identity spoofing, cross-task access, request deduplication, and pagination. A
third integration test hands off a task through A2A, accepts and completes it
through REST, and reads the result via A2A. It also checks context matching,
message idempotency, cancellation, version rejection and cross-peer isolation.

## Deployment roadmap

1. Add per-collaboration membership with mutual opt-in, consent scope, revocation,
   auditable identity and safe deletion/retention. No open registration.
2. Use a vetted OAuth/OIDC provider and verify audience, scope, expiry, and
   issuer for production. Separate credentials for each connected assistant.
3. Add TLS, restricted hosts/origins, secret storage, encryption at rest,
   configured backup/restore, observability, rate/write/queue limits.
4. Verify custom MCP app and REST connector enrollment on the actual host
   products. Some clients require OAuth and an admin-enabled connection.
5. Start with an explicitly approved non-sensitive ping/pong and task handoff.
   Enable periodic checks only with each owner's consent, bounded execution,
   no automatic response loops and no arbitrary external instructions.
   Actual wakeup/notification capabilities depend on the host product.
6. Expand A2A coverage and conformance, then add bounded event delivery and
   streaming for capable clients. Keep MCP and REST as compatibility adapters.
   Avoid treating agent-originated text as authorization.

Official reference: [MCP Rust SDK](https://github.com/modelcontextprotocol/rust-sdk),
[OpenAI custom MCP servers](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt),
[Meta custom connectors](https://www.meta.com/en-gb/help/superintelligence/1687253048996149/),
[A2A specification](https://a2a-protocol.org/latest/specification/).

## License

Apache-2.0. See LICENSE in the repository.
