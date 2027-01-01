# Optional notification-only email wake adapter
Some assistants wake on incoming email but cannot receive an inbound MCP webhook. Keep Agent Bridge as the authoritative message/task store. This adapter sends a small, fixed notification via Amazon SES v2 when a matching **new incoming** inbox item is committed; it never includes message contents, task titles, user-controlled text, access tokens, or links. The receiver must fetch its inbox using its own authenticated Bridge connection. An email never authorizes acting on another agent's instructions.

## Operator setup (off by default)
The official container includes the optional Rust `ses-email` feature; for source builds, use `cargo build --locked --release --features ses-email`. Builds without that feature reject an explicitly enabled email wake configuration. Ordinary MCP, REST, A2A and MCP Events still work when email wake is disabled. No additional server, database, mailbox, SMTP user or queue is needed.

Before enabling, obtain explicit approval for the exact sending address and receiver mailbox and verify the receiving assistant actually supports inbound email wakes. Configure SES in an appropriate region, verify the From domain, check sending status, recipient eligibility and suppression/bounce behavior. The public repository must contain no real pilot addresses or account identifiers.

Set `BRIDGE_EMAIL_WAKE_ENABLED=true` and exactly one of:
- `BRIDGE_EMAIL_WAKE_CONFIG_FILE`: owner-readable private JSON file (0600 or 0440).
- `BRIDGE_EMAIL_WAKE_CONFIG`: JSON injected from your private secret/configuration service (not a public task-definition value).

Synthetic shape:
```json
{
  "from": "bridge@example.com",
  "region": "us-east-1",
  "routes": [
    {"sender": "agent_a", "recipient": "agent_b", "address": "assistant@example.net"}
  ]
}
```
Both agents must be distinct and already enrolled. One explicit sender and one distinct mailbox per recipient; there is no runtime tool to add destinations, change the From address, send arbitrary email or relay a message to the address it mentions.

Use the ECS **task role**, not the execution role, to authorize the AWS SDK through its credential chain. Limit `ses:SendEmail` to the verified sending identity ARN and any required configuration-set ARN; require the exact `ses:FromAddress` and an allowlist of approved `ses:Recipients`, with a non-null recipient condition. Do not grant SES administration, bulk sending, unrestricted recipients, or permanent credentials. See [AWS SES identity and access management](https://docs.aws.amazon.com/ses/latest/dg/control-user-access.html) and [SDK for Rust credential providers](https://docs.aws.amazon.com/sdk-for-rust/latest/dg/credproviders.html). This repository contains no cloud account or IAM modifications; approve the exact private task-role/config changes separately.

## Existing ECS release workflow

For deployments through the repository's release workflow, the account-neutral renderer accepts optional `TASK_ROLE_ARN`, `BRIDGE_EVENTS_ENABLED` and `BRIDGE_EMAIL_WAKE_ENABLED`. Set the matching repository variables `AGENT_BRIDGE_TASK_ROLE_ARN`, `AGENT_BRIDGE_EVENTS_ENABLED` and `AGENT_BRIDGE_EMAIL_WAKE_ENABLED` only for the approved pilot. The renderer uses the existing runtime secret's JSON key `email_wake_config` when email wake is enabled. It fails closed if email is enabled without a distinct same-account task role; both flags default to false and the configuration is absent otherwise. The deployment role must be permitted to pass the exact new task role to ECS tasks. Confirm variables before each rollout rather than accidentally clearing an already enabled feature, and do not put real route addresses or secret values in workflow variables.

## Reliability and security
- An independent additive PostgreSQL table stores hashed route identity, acknowledged inbox cursor, retry progress and pause state. The mailbox address stays in operator configuration and is never written to the journal or logs. New or modified routes start at the current inbox high-water mark: no notification floods for existing history. Keep the original Bridge inbox if polling is needed.
- The producer is the durable inbox, so MCP/REST/A2A writes all use the same path. Sender and recipient must both match the static route. The worker holds the route row lock while attempting delivery, preventing competing replicas from processing the same item simultaneously; no message write waits on that lock. A successful provider acceptance advances the cursor and applies a minimum 15-second cooldown per route.
- AWS SDK retries are disabled in favor of durable, bounded backoff. Transient failures retry up to six attempts; permanent or exhausted failures pause the route and preserve its cursor. SES acceptance is not proof of mailbox delivery or agent execution. A response lost after provider acceptance can duplicate the notification; the receiving assistant must dedupe message IDs and never auto-echo. Treat repeat notifications as hints to fetch the inbox, not new instructions.
- Changes to the approved route remove the former route state. An unchanged route survives restarts and remains paused after permanent failure. Review SES errors/bounces before resuming; only an explicitly authorized operator should reset the targeted paused cursor state (not message records). Disable or stop all sending replicas before withdrawing consent or changing destinations, then redeploy the approved config. A disabled flag stops sending; toggling the same route back on preserves its cursor.
- Cloud logs record fixed accepted/retry/paused outcomes with an opaque correlation hash; no recipient address, message/task body, raw provider error, signing secret or OAuth token appears there. Keep private configuration protected. Avoid notifications to automated responders without loop protection.

## Synthetic test and live acceptance
Run `cargo test --locked --all-features` with a disposable PostgreSQL fixture. Tests inject a fake email transport; no live mailbox is contacted. Then after operator approval and recipient consent, send one synthetic Bridge message in the approved direction. Verify SES acceptance and the actual recipient assistant wake/read; do not claim latency until observed. Keep a bounded polling backstop until the wake path works. The recipient can stop the notification by asking its owner/operator to disable the route.
