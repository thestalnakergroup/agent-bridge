//! Offline managed wake staging; intentionally no networking or live worker.
//!
//! A future trusted management boundary must verify route possession, host
//! support, consent and protected vault binding independently of caller fields.
//! A route reference is an opaque handle, never an endpoint, email address or
//! secret. Existing single-workspace delivery workers do not read these tables.
use crate::{
    connections::{VerifiedConnectionGrant, resolve_connection},
    workspaces::{VerifiedIdentity, id, lock_workspace, resolve_active_membership},
};
use anyhow::{Result, bail, ensure};
use postgres::{Client, Transaction};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeKind {
    McpEvent,
    Email,
}
impl WakeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::McpEvent => "mcp_event",
            Self::Email => "email",
        }
    }
    fn from_db(value: &str) -> Result<Self> {
        match value {
            "mcp_event" => Ok(Self::McpEvent),
            "email" => Ok(Self::Email),
            _ => bail!("invalid wake kind"),
        }
    }
}

/// Trusted independently verified browser consent + route proof. Not a wire
/// type; an assistant request must never be deserialized into this structure.
#[derive(Clone, Copy)]
pub struct VerifiedRouteConsent<'a> {
    pub member: VerifiedIdentity<'a>,
    pub recipient_connection_id: &'a str,
    pub route_ref: &'a str,
    pub kind: WakeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub id: String,
    pub kind: WakeKind,
}

/// Internal worker claim. An expiring opaque token is returned once and
/// stored only as SHA-256. Deliberately no Debug/Serialize.
pub struct DeliveryClaim {
    event_id: String,
    token: String,
}

impl DeliveryClaim {
    pub fn event_id(&self) -> &str {
        &self.event_id
    }
}

/// Internal dispatch metadata only. Neither a secret nor an email/callback URL
/// is included. Do not serialize this entire object to a recipient.
pub struct PreparedDelivery {
    pub route_ref: String,
    pub kind: WakeKind,
    pub recipient: String,
    pub subscription_id: String,
    pub signal: WakeSignal,
}

/// The only content allowed in a notification payload. A provider adapter may
/// add the protocol event type, but never a body, title, email or route handle.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WakeSignal {
    pub event_id: String,
    pub message_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    Retry,
    PermanentFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckState {
    Delivered,
    RetryScheduled,
    Failed,
    Canceled,
}

/// Subscribe only after the independently signed-in member approved the exact
/// verified route and connection. One active route per connection/kind is
/// permitted. Replacing a revoked route requires fresh consent and vault handle.
pub fn subscribe(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    consent: VerifiedRouteConsent<'_>,
) -> Result<Subscription> {
    ensure!(
        consent.member.issuer == grant.identity.issuer
            && consent.member.subject == grant.identity.subject
            && consent.recipient_connection_id == grant.connection_id
            && Uuid::parse_str(consent.route_ref)
                .is_ok_and(|u| u.to_string() == consent.route_ref && !u.is_nil()),
        "verified route consent required"
    );
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let route = id();
    let subscription = id();
    tx.execute(
        "INSERT INTO managed_bridge.wake_routes(workspace_id,recipient,id,kind,route_ref)
         VALUES($1,$2,$3,$4,$5)",
        &[
            &actor.workspace_id,
            &actor.connection_id,
            &route,
            &consent.kind.as_str(),
            &consent.route_ref,
        ],
    )?;
    tx.execute(
        "INSERT INTO managed_bridge.wake_subscriptions(workspace_id,recipient,id,route_id)
         VALUES($1,$2,$3,$4)",
        &[
            &actor.workspace_id,
            &actor.connection_id,
            &subscription,
            &route,
        ],
    )?;
    tx.commit()?;
    Ok(Subscription {
        id: subscription,
        kind: consent.kind,
    })
}

/// Assistant-visible subscription metadata contains no route references.
pub fn list_subscriptions(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
) -> Result<Vec<Subscription>> {
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    let subscriptions=tx.query(
        "SELECT s.id,r.kind FROM managed_bridge.wake_subscriptions s
         JOIN managed_bridge.wake_routes r ON (r.workspace_id,r.recipient,r.id)=(s.workspace_id,s.recipient,s.route_id)
         WHERE s.workspace_id=$1 AND s.recipient=$2 AND s.revoked_at IS NULL AND r.revoked_at IS NULL ORDER BY r.kind",
        &[&actor.workspace_id,&actor.connection_id],
    )?.iter().map(|row| Ok(Subscription{id:row.get(0),kind:WakeKind::from_db(row.get::<_,&str>(1))?})).collect::<Result<Vec<_>>>()?;
    tx.commit()?;
    Ok(subscriptions)
}

/// Only the bound active connection may unsubscribe, and the operation cancels
/// any pending or leased delivery for that exact subscription transactionally.
pub fn unsubscribe(
    client: &mut Client,
    grant: VerifiedConnectionGrant<'_>,
    subscription_id: &str,
) -> Result<()> {
    let mut tx = client.transaction()?;
    let actor = resolve_connection(&mut tx, grant)?;
    cancel_subscription(
        &mut tx,
        &actor.workspace_id,
        &actor.connection_id,
        subscription_id,
    )?;
    tx.commit()?;
    Ok(())
}

/// Offline browser-management revocation. An active owner or the human member
/// responsible for the connection can disable its subscription without an
/// assistant token or reconnect step. No ability to approve somebody else's route.
pub fn revoke_subscription_management(
    client: &mut Client,
    workspace: &str,
    actor: VerifiedIdentity<'_>,
    subscription_id: &str,
) -> Result<()> {
    let mut tx = client.transaction()?;
    let member = resolve_active_membership(&mut tx, workspace, actor)?;
    let row = tx.query_opt(
        "SELECT s.recipient FROM managed_bridge.wake_subscriptions s
         JOIN managed_bridge.connections c ON (c.workspace_id,c.id)=(s.workspace_id,s.recipient)
         JOIN managed_bridge.members a ON a.workspace_id=s.workspace_id AND a.id=$3
         WHERE s.workspace_id=$1 AND s.id=$2 AND s.revoked_at IS NULL AND
         (c.member_id=a.id OR a.role='owner')",
        &[&workspace, &subscription_id, &member.member_id],
    )?;
    let Some(row) = row else {
        bail!("subscription unavailable");
    };
    let recipient: String = row.get(0);
    cancel_subscription(&mut tx, workspace, &recipient, subscription_id)?;
    tx.commit()?;
    Ok(())
}

fn cancel_subscription(
    tx: &mut Transaction<'_>,
    workspace: &str,
    recipient: &str,
    subscription_id: &str,
) -> Result<()> {
    let row=tx.query_opt(
        "UPDATE managed_bridge.wake_subscriptions SET revoked_at=clock_timestamp()
         WHERE workspace_id=$1 AND recipient=$2 AND id=$3 AND revoked_at IS NULL RETURNING route_id",
        &[&workspace,&recipient,&subscription_id],
    )?;
    let Some(row) = row else {
        bail!("subscription unavailable");
    };
    let route: String = row.get(0);
    tx.execute(
        "UPDATE managed_bridge.wake_routes SET revoked_at=clock_timestamp()
         WHERE workspace_id=$1 AND recipient=$2 AND id=$3 AND revoked_at IS NULL",
        &[&workspace, &recipient, &route],
    )?;
    tx.execute("UPDATE managed_bridge.wake_outbox
        SET status='canceled',finished_at=clock_timestamp(),lease_hash=NULL,lease_expires_at=NULL,prepared_at=NULL
        WHERE workspace_id=$1 AND recipient=$2 AND subscription_id=$3 AND status IN ('pending','claimed')",
        &[&workspace,&recipient,&subscription_id])?;
    Ok(())
}

/// Called only while the writing transaction holds workspace and recipient host
/// authority. Messages, inbox sequence, wakes, task status and idempotency
/// receipt therefore commit or roll back together. A replay never enqueues.
pub(crate) fn enqueue_for_message(
    tx: &mut Transaction<'_>,
    workspace: &str,
    recipient: &str,
    message_id: &str,
) -> Result<()> {
    let subscriptions=tx.query(
        "SELECT s.id FROM managed_bridge.wake_subscriptions s
         JOIN managed_bridge.wake_routes r ON (r.workspace_id,r.recipient,r.id)=(s.workspace_id,s.recipient,s.route_id)
         WHERE s.workspace_id=$1 AND s.recipient=$2 AND s.revoked_at IS NULL AND r.revoked_at IS NULL",
        &[&workspace,&recipient],
    )?;
    for row in subscriptions {
        let subscription: String = row.get(0);
        tx.execute("INSERT INTO managed_bridge.wake_outbox(id,workspace_id,recipient,subscription_id,message_id)
            VALUES($1,$2,$3,$4,$5) ON CONFLICT(workspace_id,recipient,subscription_id,message_id) DO NOTHING",
            &[&id(),&workspace,&recipient,&subscription,&message_id])?;
    }
    Ok(())
}

/// Workspace lock must be taken first. The active recipient's registered host
/// is share-locked during this recheck; member/connection/route/subscription
/// changes are serialized by the workspace lock. No delivery payload is read.
fn active_route(
    tx: &mut Transaction<'_>,
    workspace: &str,
    event: &str,
) -> Result<Option<PreparedDelivery>> {
    let row=tx.query_opt(
        "SELECT r.route_ref,r.kind,o.recipient,o.subscription_id,o.message_id
         FROM managed_bridge.wake_outbox o
         JOIN managed_bridge.wake_subscriptions s ON (s.workspace_id,s.recipient,s.id)=(o.workspace_id,o.recipient,o.subscription_id)
         JOIN managed_bridge.wake_routes r ON (r.workspace_id,r.recipient,r.id)=(s.workspace_id,s.recipient,s.route_id)
         JOIN managed_bridge.connections c ON (c.workspace_id,c.id)=(o.workspace_id,o.recipient)
         JOIN managed_bridge.members m ON (m.workspace_id,m.id)=(c.workspace_id,c.member_id)
         JOIN managed_bridge.host_clients h ON h.id=c.host_id
         WHERE o.workspace_id=$1 AND o.id=$2 AND s.revoked_at IS NULL AND r.revoked_at IS NULL
           AND c.revoked_at IS NULL AND m.revoked_at IS NULL AND h.revoked_at IS NULL FOR SHARE OF h",
        &[&workspace,&event],
    )?;
    row.map(|r| {
        Ok(PreparedDelivery {
            route_ref: r.get(0),
            kind: WakeKind::from_db(r.get::<_, &str>(1))?,
            recipient: r.get(2),
            subscription_id: r.get(3),
            signal: WakeSignal {
                event_id: event.to_owned(),
                message_id: r.get(4),
            },
        })
    })
    .transpose()
}

fn terminal(tx: &mut Transaction<'_>, workspace: &str, event: &str, status: &str) -> Result<()> {
    tx.execute("UPDATE managed_bridge.wake_outbox SET status=$3,finished_at=clock_timestamp(),lease_hash=NULL,lease_expires_at=NULL,prepared_at=NULL
        WHERE workspace_id=$1 AND id=$2 AND status IN ('pending','claimed')",&[&workspace,&event,&status])?;
    Ok(())
}

/// Offline trusted scheduler/worker only. No caller can request a workspace
/// or recipient. Selection derives scope from the durable queued row. An
/// expired lease can be reclaimed with a fresh token, at most five attempts.
pub fn claim_next(client: &mut Client) -> Result<Option<DeliveryClaim>> {
    let mut tx = client.transaction()?;
    let candidate = tx.query_opt(
        "SELECT workspace_id,id FROM managed_bridge.wake_outbox
         WHERE (status='pending' AND available_at<=clock_timestamp())
            OR (status='claimed' AND lease_expires_at<=clock_timestamp())
         ORDER BY available_at,id LIMIT 1",
        &[],
    )?;
    let Some(candidate) = candidate else {
        tx.commit()?;
        return Ok(None);
    };
    let workspace: String = candidate.get(0);
    let event: String = candidate.get(1);
    lock_workspace(&mut tx, &workspace)?;
    let current=tx.query_opt(
        "SELECT attempts FROM managed_bridge.wake_outbox WHERE workspace_id=$1 AND id=$2
         AND ((status='pending' AND available_at<=clock_timestamp()) OR (status='claimed' AND lease_expires_at<=clock_timestamp()))",
        &[&workspace,&event],
    )?;
    let Some(current) = current else {
        tx.commit()?;
        return Ok(None);
    };
    if active_route(&mut tx, &workspace, &event)?.is_none() {
        terminal(&mut tx, &workspace, &event, "canceled")?;
        tx.commit()?;
        return Ok(None);
    }
    if current.get::<_, i32>(0) >= 5 {
        terminal(&mut tx, &workspace, &event, "failed")?;
        tx.commit()?;
        return Ok(None);
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    tx.execute(
        "UPDATE managed_bridge.wake_outbox SET status='claimed',attempts=attempts+1,
        lease_hash=$3,lease_expires_at=clock_timestamp()+interval '30 seconds',prepared_at=NULL
        WHERE workspace_id=$1 AND id=$2",
        &[&workspace, &event, &hash],
    )?;
    tx.commit()?;
    Ok(Some(DeliveryClaim {
        event_id: event,
        token,
    }))
}

fn validate_lease(tx: &mut Transaction<'_>, claim: &DeliveryClaim) -> Result<(String, i32, bool)> {
    let candidate = tx.query_opt(
        "SELECT workspace_id FROM managed_bridge.wake_outbox WHERE id=$1",
        &[&claim.event_id],
    )?;
    let Some(candidate) = candidate else {
        bail!("claim unavailable");
    };
    let workspace: String = candidate.get(0);
    lock_workspace(tx, &workspace)?;
    let hash = Sha256::digest(claim.token.as_bytes()).to_vec();
    let row = tx.query_opt(
        "SELECT attempts,prepared_at IS NOT NULL FROM managed_bridge.wake_outbox WHERE workspace_id=$1 AND id=$2
        AND status='claimed' AND lease_hash=$3 AND lease_expires_at>clock_timestamp()",
        &[&workspace, &claim.event_id, &hash],
    )?;
    let Some(row) = row else {
        bail!("claim unavailable");
    };
    Ok((workspace, row.get(0), row.get(1)))
}

/// Recheck lease and live recipient authority immediately before the future
/// worker resolves its protected route and sends. Once this transaction ends,
/// revocation can race an in-flight network call; no external send exists here.
pub fn prepare_delivery(client: &mut Client, claim: &DeliveryClaim) -> Result<PreparedDelivery> {
    let mut tx = client.transaction()?;
    let (workspace, _, already_prepared) = validate_lease(&mut tx, claim)?;
    ensure!(!already_prepared, "claim already prepared");
    let prepared = active_route(&mut tx, &workspace, &claim.event_id)?;
    if prepared.is_none() {
        terminal(&mut tx, &workspace, &claim.event_id, "canceled")?;
    } else {
        tx.execute("UPDATE managed_bridge.wake_outbox SET prepared_at=clock_timestamp() WHERE workspace_id=$1 AND id=$2",
            &[&workspace,&claim.event_id])?;
    }
    tx.commit()?;
    prepared.ok_or_else(|| anyhow::anyhow!("claim unavailable"))
}

/// Acknowledge only the current unexpired lease. Revocation cancels rather than
/// retries. Retry schedule is bounded and generated internally, with a stable
/// event ID across attempts for recipient/provider deduplication.
pub fn ack_delivery(
    client: &mut Client,
    claim: &DeliveryClaim,
    outcome: DeliveryOutcome,
) -> Result<AckState> {
    let mut tx = client.transaction()?;
    let (workspace, attempts, prepared) = validate_lease(&mut tx, claim)?;
    let state = if active_route(&mut tx, &workspace, &claim.event_id)?.is_none() {
        terminal(&mut tx, &workspace, &claim.event_id, "canceled")?;
        AckState::Canceled
    } else {
        match outcome {
            DeliveryOutcome::Delivered => {
                ensure!(prepared, "claim not prepared");
                terminal(&mut tx, &workspace, &claim.event_id, "delivered")?;
                AckState::Delivered
            }
            DeliveryOutcome::PermanentFailure => {
                terminal(&mut tx, &workspace, &claim.event_id, "failed")?;
                AckState::Failed
            }
            DeliveryOutcome::Retry if attempts >= 5 => {
                terminal(&mut tx, &workspace, &claim.event_id, "failed")?;
                AckState::Failed
            }
            DeliveryOutcome::Retry => {
                let seconds = 5_i32.saturating_mul(2_i32.pow(attempts as u32 - 1));
                tx.execute("UPDATE managed_bridge.wake_outbox SET status='pending',lease_hash=NULL,lease_expires_at=NULL,prepared_at=NULL,
                    available_at=clock_timestamp()+($3::integer*interval '1 second') WHERE workspace_id=$1 AND id=$2",
                    &[&workspace,&claim.event_id,&seconds])?;
                AckState::RetryScheduled
            }
        }
    };
    tx.commit()?;
    Ok(state)
}
