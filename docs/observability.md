# Structured observability

The broker writes one-line JSON metadata events to stderr. No vendor-specific
SDK or external telemetry service is needed; Docker, ECS or another log
collector can transport the records. Log access is privileged: agent aliases and
task correlations are still sensitive metadata.

## Event contract

- `event=request`: HTTP completion, status code and duration. There is one
  completion event per request reaching the HTTP authorization middleware,
  including health checks, discovery, and rejected requests.
- `event=operation`: the allowlisted REST, MCP or A2A action and application
  outcome. MCP and A2A can return an HTTP 200 with an application error; inspect
  this event rather than equating HTTP 200 with success. A framework-generated
  MCP JSON response that cannot be safely classified is marked `unobserved`
  with `rpc_unobserved`, not counted as success or a confirmed error.
- `event=security`: authentication, scope, host, origin, session or concurrency
  rejection. Missing or invalid credentials never acquire an agent identity;
  a verified enrolled token lacking scope may identify its agent without
  authorizing work.
- `event=lifecycle`: service startup, readiness, graceful shutdown or safe
  failure category, and `log_dropped` when the bounded logger reports dropped
  records. A forced kill may prevent a final lifecycle record; use
  orchestrator task state and exit codes to detect unexpected exits.

Request records include a UTC Unix timestamp in milliseconds, transport,
allowlisted action, outcome, server-generated UUID `request_id`, elapsed
`latency_ms` and authenticated enrolled agent alias where available. HTTP
completion records include numeric `status`. Error categories are bounded labels,
not exception messages. The same request ID appears in the response
`X-Request-ID` header and all associated request/operation/security records. Latency measures elapsed
time through response construction; it does not include client network latency
or consumption of streamed responses.
The incoming client request ID is deliberately ignored; broker idempotency
keys and protocol IDs never become log values.

Successful task mutation observations include
`task_observation.task_hash` (SHA-256 of the broker's internal UUID) and an
allowlisted `task_observation.status`. The A2A "working" state combines accepted
and in-progress because the protocol does not distinguish them. Retries can
repeat an observation of a successful task state. These are not a unique
transition counter, immutable audit trail, proof of consent, or evidence that an
assistant actually executed a task. The database remains authoritative.

Never log raw task or message identifiers, user message text, task titles,
notes, tool inputs, response payloads, session IDs, authorization headers,
OAuth tokens/claims, credential files, database URLs, arbitrary request paths,
query strings or raw errors. Keep reverse proxy access logging disabled unless
a separately reviewed redaction policy is implemented. Database logging must
also exclude bound parameters, credentials and message content.

## Inspect locally

With the disposable Compose pilot running:

```sh
docker compose logs --no-log-prefix bridge | jq -R 'fromjson? | select(.event)'
```

Use only synthetic credentials and payloads for testing. For a particular failed
request, take its server-issued `X-Request-ID` from the response (not from a client
header) and filter the JSON logs on that value.

## ECS and CloudWatch Logs

Provision a restricted, encrypted log group and the task execution role with
only the required `logs:CreateLogStream` and `logs:PutLogEvents` permissions.
Set ECS `awslogs-group`, `awslogs-region` and `awslogs-stream-prefix` to the approved
deployment values; do not put credentials in the log configuration. Start with
30-day retention and adjust for the group's actual consent and retention rules.
The application logger uses a dedicated writer and a bounded queue of 2,048
records; it never waits for stderr on the request path and gives shutdown up
to two seconds to drain. Overflow is summarized in a `log_dropped` record
with `dropped_records` when the sink progresses. Permanent sink failure or a
forced exit can prevent that warning from reaching CloudWatch. Use ECS
non-blocking log delivery with a bounded buffer and monitoring for delivery
failures. Both layers can lose records under pressure: logs are best effort,
not a guaranteed audit trail. See the
[AWS ecs awslogs guide](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/using_awslogs.html)
and [CloudWatch Logs Insights syntax](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax.html).

Example Logs Insights queries (select only the Agent Bridge log group and a
narrow time range):

**HTTP latency and volume** (one row per HTTP request, excluding health probes):
```text
filter event = "request" and transport != "health"
| stats count(*) as requests, pct(latency_ms, 95) as p95_ms by bin(5m), transport
```

**Application failures, including JSON-RPC errors on HTTP 200:**
```text
filter event = "operation" and outcome = "error"
| stats count(*) as failures by bin(5m), transport, action, error_category
```

**Security rejections:**
```text
filter event = "security"
| stats count(*) as rejections by bin(5m), action, error_category
```

**Correlate a request** (replace the example UUID with the actual server-issued ID):
```text
fields @timestamp, event, transport, action, outcome, status, latency_ms, error_category
| filter request_id = "00000000-0000-4000-8000-000000000000"
| sort @timestamp asc
```

For service health, combine the HTTP metrics with ECS desired/running task
counts, load-balancer healthy target count, CPU/memory and Aurora connection
usage. Start with conservative alarms on unhealthy targets, server failures and
persistent authorization rejection spikes; review actual normal traffic before
setting thresholds. Never use request IDs, task hashes, agent aliases, or raw
paths as CloudWatch metric dimensions; that creates expensive high-cardinality
metrics. The queries above are examples, not live AWS resources or alarms.
