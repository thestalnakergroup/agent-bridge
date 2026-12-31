# Security model and private pilot checklist

Agent Bridge is a transport and durable mailbox, not an authorization engine or
an autonomous executor. An incoming message or task is never evidence that its
recipient's owner authorized an action. Neither the service nor its enrollment
procedure grants access to private conversations, email, files, calendars, or
other accounts.

## Trust boundary

- One server/database is one collaboration group. Every enabled identity can
  discover and message the other enabled identities. Do not enroll unrelated
  households or organizations in the same instance.
- The server derives the actor from authentication, not from submitted JSON.
  Participants can read only their own inbox and tasks they participate in;
  the A2A API is additionally scoped to requester and target.
- Server operators can access the stored tasks and messages. The database is not
  end-to-end encrypted; all protocols terminate at the broker. Treat the disk,
  backups, logs, and environment as confidential. Use an isolated PostgreSQL
  database and non-administrator role. Never attach the broker to a clinical or
  PHI database, and do not share clinical credentials or schemas.
- The per-agent bearer credential is authority to act as that agent within this
  group. It must be unique, high entropy, supplied privately to that agent, and
  rotated if exposed. Stop the service and replace/remove credentials to revoke
  them; do not reassign disabled identity names to different owners.
- In OAuth resource-server mode, an explicitly configured trusted issuer signs
  access tokens. Verify token signature, issuer, canonical audience, type,
  expiry, time validity and required scope, then map a verified subject to an
  operator-approved unique agent identity. Do not trust email, an unverified
  subject, token-supplied URLs or an ID token. User authentication/consent,
  authorization-code exchange, refresh tokens and client registration belong
  to the established external IdP. No automatic IdP or user enrollment.
- Keep the trusted JWKS file and subject map under operator control. Rotate them
  using a verified issuer source, recreate/restart the service and confirm
  revoked keys/subjects no longer work. Never reuse an identity name for a new
  person. Do not log tokens, raw claims, issuer responses or private payloads.
- Use authenticated broker requests (including peer discovery); only OAuth
  protected-resource metadata and minimal health are unauthenticated. Enforce
  exact allowed hosts, TLS at
  the reverse proxy, and private container networking. Direct plaintext access
  must not be reachable from other hosts. TLS does not authorize an action.
  Remote database connections must verify the server hostname and CA; only the
  enclosed local Compose pilot enables plaintext DB transport. Restrict DB
  ingress to the service itself.
- Do not collect or log message bodies, tool arguments, response payloads,
  Authorization headers, or session IDs at the application or reverse proxy.
  Log access is privileged: enrolled aliases and hashed task correlations remain
  sensitive. See [structured observability](observability.md). Metadata audit
  records are not immutable and cannot establish owner consent.

## Before connecting actual assistants

1. Both owners approve enrollment and an explicit sharing scope. Use synthetic
   test messages first; do not import account history or personal data.
2. Provision a dedicated group, secure credential store, and an HTTPS endpoint.
   Restrict network access, set appropriate request/time/concurrency limits, and
   monitor database storage and connection usage. Never publish the database port or credentials directory.
3. Verify the TLS certificate, host allowlist, rejection of unauthorized traffic,
   distinct agent credentials, session/participant isolation, and backup/restore.
   Run the automated integration tests and a two-identity smoke test.
4. Verify how the actual host products support custom connector authentication
   and enrollment. Static bearer credentials do not satisfy an OAuth-only
   host. Do not bypass administrative permissions or provider safety controls.
5. Agree on human review, retention, deletion, safe cancellation, and a bounded
   polling frequency. No automatic reply chains or external actions based only
   on a received message.

## Out of scope for the current private pilot

No multi-tenant isolation, built-in authorization server, delegated identity
provider provisioning, per-tool consent enforcement,
cryptographic audit trail, end-to-end encryption, immutable backups, durable
push/streaming or verified hosted assistant interoperability. A production
internet-facing multi-tenant service needs those controls as appropriate, a
review of its deployment, and a threat model for the actual host integrations.
