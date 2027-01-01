//! Offline, staged membership primitives for managed Bridge.
//!
//! Inputs identifying a person must come exclusively from a trusted, verified
//! issuer/subject binding, never request fields. No HTTP routes, static-pilot import, token verification, or managed
//! data-plane authorization exist yet.
//! All mutating methods serialize on the workspace row. Future operations that
//! access workspace data MUST obtain the same lock, validate the current member
//! and connection, and execute in that transaction; this module alone does not
//! authorize any broker operation.
use anyhow::{Result, bail, ensure};
use postgres::{Client, Transaction};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const SCHEMA: &str = include_str!("workspaces.sql");

/// Identity asserted by a trusted verifier, not an OAuth email or display name.
/// This is an internal application boundary, not a token verifier.
#[derive(Clone, Copy)]
pub struct VerifiedIdentity<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
}

/// An immutable workspace/member reference, not a bearer credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub workspace_id: String,
    pub member_id: String,
}

/// Single-use secret, intentionally not Debug/Serialize.
pub struct Invitation {
    pub id: String,
    pub code: String,
}

/// Explicit offline install. Not idempotent: an existing schema causes failure.
/// The DDL is transactional; the running legacy server never invokes this.
pub fn install_schema(client: &mut Client) -> Result<()> {
    let mut tx = client.transaction()?;
    tx.batch_execute(SCHEMA)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn id() -> String {
    Uuid::new_v4().to_string()
}

pub(crate) fn validate_identity(identity: VerifiedIdentity<'_>) -> Result<()> {
    ensure!(
        identity.issuer.starts_with("https://")
            && identity.issuer.len() <= 2048
            && !identity
                .issuer
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            && !identity.subject.is_empty()
            && identity.subject.len() <= 255
            && !identity.subject.chars().any(char::is_control),
        "invalid verified identity"
    );
    Ok(())
}

pub(crate) fn validate_alias(alias: &str) -> Result<()> {
    ensure!(
        !alias.is_empty()
            && alias.len() <= 64
            && alias
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'),
        "invalid alias"
    );
    Ok(())
}

fn account(tx: &mut Transaction<'_>, identity: VerifiedIdentity<'_>) -> Result<String> {
    validate_identity(identity)?;
    // Conflict safe even if the same person enrolls in independent workspaces concurrently.
    let candidate = id();
    tx.execute(
        "INSERT INTO managed_bridge.accounts (id, issuer, subject) VALUES ($1, $2, $3)
         ON CONFLICT (issuer, subject) DO NOTHING",
        &[&candidate, &identity.issuer, &identity.subject],
    )?;
    Ok(tx
        .query_one(
            "SELECT id FROM managed_bridge.accounts WHERE issuer = $1 AND subject = $2",
            &[&identity.issuer, &identity.subject],
        )?
        .get(0))
}

pub(crate) fn lock_workspace(tx: &mut Transaction<'_>, workspace_id: &str) -> Result<()> {
    // A stale snapshot after waiting for the row lock could otherwise admit
    // revoked authority. All callers, including future data operations, must
    // use READ COMMITTED and re-read authority after taking the lock.
    let isolation: String = tx.query_one("SHOW transaction_isolation", &[])?.get(0);
    ensure!(
        isolation == "read committed",
        "managed authority requires READ COMMITTED"
    );
    ensure!(
        tx.query_opt(
            "SELECT id FROM managed_bridge.workspaces WHERE id = $1 FOR UPDATE",
            &[&workspace_id],
        )?
        .is_some(),
        "workspace unavailable"
    );
    Ok(())
}

/// Resolve a verified human membership and hold the same workspace lock until
/// the transaction completes. A successful lookup is not sufficient for an
/// assistant call: a future runtime must additionally verify its connection and
/// scope each data operation inside this transaction.
pub fn resolve_active_membership(
    tx: &mut Transaction<'_>,
    workspace_id: &str,
    identity: VerifiedIdentity<'_>,
) -> Result<Membership> {
    validate_identity(identity)?;
    lock_workspace(tx, workspace_id)?;
    let row = tx.query_opt(
        "SELECT m.id FROM managed_bridge.members m JOIN managed_bridge.accounts a ON a.id = m.account_id
         WHERE m.workspace_id = $1 AND a.issuer = $2 AND a.subject = $3 AND m.revoked_at IS NULL",
        &[&workspace_id, &identity.issuer, &identity.subject],
    )?;
    let Some(row) = row else {
        bail!("membership unavailable");
    };
    Ok(Membership {
        workspace_id: workspace_id.to_owned(),
        member_id: row.get(0),
    })
}

/// Deliberately checks issuer/subject and membership in this transaction, rather
/// than accepting an untrusted alias or an owner flag from a caller.
fn require_owner(
    tx: &mut Transaction<'_>,
    workspace_id: &str,
    identity: VerifiedIdentity<'_>,
) -> Result<String> {
    validate_identity(identity)?;
    let row = tx.query_opt(
        "SELECT m.id FROM managed_bridge.members m JOIN managed_bridge.accounts a ON a.id = m.account_id
         WHERE m.workspace_id = $1 AND a.issuer = $2 AND a.subject = $3 AND m.role = 'owner' AND m.revoked_at IS NULL",
        &[&workspace_id, &identity.issuer, &identity.subject],
    )?;
    match row {
        Some(row) => Ok(row.get(0)),
        None => bail!("workspace owner required"),
    }
}

/// Create an isolated workspace and its first owner. No human account creation
/// or identity-provider changes occur here. Only an authenticated management
/// surface may eventually call this.
pub fn create_workspace(
    client: &mut Client,
    owner: VerifiedIdentity<'_>,
    alias: &str,
) -> Result<Membership> {
    validate_alias(alias)?;
    let mut tx = client.transaction()?;
    let account_id = account(&mut tx, owner)?;
    let workspace_id = id();
    let member_id = id();
    tx.execute(
        "INSERT INTO managed_bridge.workspaces (id) VALUES ($1)",
        &[&workspace_id],
    )?;
    tx.execute(
        "INSERT INTO managed_bridge.members (workspace_id, id, account_id, alias, role)
        VALUES ($1, $2, $3, $4, 'owner')",
        &[&workspace_id, &member_id, &account_id, &alias],
    )?;
    tx.commit()?;
    Ok(Membership {
        workspace_id,
        member_id,
    })
}

/// Issue a bound, one-time collaborator invitation. Only a pre-verified
/// intended account is supported; email-only and unbound invitations require a
/// future owner-confirmation workflow. Collaborator grants cannot create owners.
pub fn issue_invite(
    client: &mut Client,
    workspace_id: &str,
    owner: VerifiedIdentity<'_>,
    target: VerifiedIdentity<'_>,
    alias: &str,
    ttl_seconds: i32,
) -> Result<Invitation> {
    validate_alias(alias)?;
    ensure!((1..=604800).contains(&ttl_seconds), "invalid expiry");
    let mut tx = client.transaction()?;
    lock_workspace(&mut tx, workspace_id)?;
    let issued_by = require_owner(&mut tx, workspace_id, owner)?;
    let target_account_id = account(&mut tx, target)?;
    ensure!(!tx.query_one("SELECT EXISTS (SELECT 1 FROM managed_bridge.members WHERE workspace_id = $1 AND (account_id = $2 OR alias = $3))",
        &[&workspace_id, &target_account_id, &alias])?.get::<_, bool>(0), "membership or alias already reserved");
    // Two independent OS-random UUIDv4 values provide 244 random bits.
    // Only the SHA-256 digest is persisted, never the returned code.
    let code = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let hash = Sha256::digest(code.as_bytes()).to_vec();
    let invite_id = id();
    tx.execute("INSERT INTO managed_bridge.invites (workspace_id,id,target_account_id,alias,issued_by,token_hash,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,clock_timestamp() + ($7::integer * interval '1 second'))",
        &[&workspace_id,&invite_id,&target_account_id,&alias,&issued_by,&hash,&ttl_seconds])?;
    tx.commit()?;
    Ok(Invitation {
        id: invite_id,
        code,
    })
}

/// Redeem only for the exact pre-verified identity and selected workspace.
/// The caller must additionally enforce rate limits and an explicit recipient
/// consent screen before enabling this in any network surface.
pub fn redeem_invite(
    client: &mut Client,
    workspace_id: &str,
    recipient: VerifiedIdentity<'_>,
    code: &str,
) -> Result<Membership> {
    validate_identity(recipient)?;
    ensure!(
        code.len() == 64 && code.bytes().all(|b| b.is_ascii_hexdigit()),
        "invitation unavailable"
    );
    let hash = Sha256::digest(code.as_bytes()).to_vec();
    let mut tx = client.transaction()?;
    lock_workspace(&mut tx, workspace_id)?;
    let row = tx.query_opt(
        "SELECT i.id, i.target_account_id, i.alias
        FROM managed_bridge.invites i
        JOIN managed_bridge.accounts a ON a.id = i.target_account_id
        JOIN managed_bridge.members m ON m.workspace_id = i.workspace_id AND m.id = i.issued_by
        WHERE i.workspace_id = $1 AND i.token_hash = $2 AND a.issuer = $3 AND a.subject = $4
        AND i.expires_at > clock_timestamp() AND i.consumed_at IS NULL AND i.canceled_at IS NULL
        AND m.role = 'owner' AND m.revoked_at IS NULL",
        &[&workspace_id, &hash, &recipient.issuer, &recipient.subject],
    )?;
    let Some(row) = row else {
        bail!("invitation unavailable");
    };
    let invite_id: String = row.get(0);
    let account_id: String = row.get(1);
    let alias: String = row.get(2);
    let member_id = id();
    tx.execute(
        "INSERT INTO managed_bridge.members (workspace_id,id,account_id,alias,role)
        VALUES ($1,$2,$3,$4,'member')",
        &[&workspace_id, &member_id, &account_id, &alias],
    )?;
    tx.execute("UPDATE managed_bridge.invites SET consumed_at = clock_timestamp() WHERE workspace_id = $1 AND id = $2",
        &[&workspace_id,&invite_id])?;
    tx.commit()?;
    Ok(Membership {
        workspace_id: workspace_id.to_owned(),
        member_id,
    })
}

/// Cancel an unconsumed invitation in the owner's own workspace.
pub fn cancel_invite(
    client: &mut Client,
    workspace_id: &str,
    owner: VerifiedIdentity<'_>,
    invite_id: &str,
) -> Result<()> {
    let mut tx = client.transaction()?;
    lock_workspace(&mut tx, workspace_id)?;
    require_owner(&mut tx, workspace_id, owner)?;
    ensure!(
        tx.execute(
            "UPDATE managed_bridge.invites SET canceled_at = clock_timestamp()
        WHERE workspace_id = $1 AND id = $2 AND consumed_at IS NULL AND canceled_at IS NULL",
            &[&workspace_id, &invite_id]
        )? == 1,
        "invitation unavailable"
    );
    tx.commit()?;
    Ok(())
}

/// Revocation is permanent in this foundation: no alias or member-ID recycling.
/// Re-enrollment and owner promotion are deliberately unsupported.
pub fn revoke_member(
    client: &mut Client,
    workspace_id: &str,
    owner: VerifiedIdentity<'_>,
    member_id: &str,
) -> Result<()> {
    let mut tx = client.transaction()?;
    lock_workspace(&mut tx, workspace_id)?;
    require_owner(&mut tx, workspace_id, owner)?;
    let row = tx.query_opt("SELECT role FROM managed_bridge.members WHERE workspace_id = $1 AND id = $2 AND revoked_at IS NULL",
        &[&workspace_id,&member_id])?;
    let Some(row) = row else {
        bail!("member unavailable");
    };
    if row.get::<_, String>(0) == "owner" {
        let owners: i64 = tx.query_one("SELECT count(*) FROM managed_bridge.members WHERE workspace_id = $1 AND role = 'owner' AND revoked_at IS NULL", &[&workspace_id])?.get(0);
        ensure!(owners > 1, "cannot revoke last owner");
    }
    tx.execute("UPDATE managed_bridge.members SET revoked_at = clock_timestamp() WHERE workspace_id = $1 AND id = $2", &[&workspace_id,&member_id])?;
    tx.commit()?;
    Ok(())
}
