//! Offline assistant connection directory. No routes or token verifier invoke it.
//!
//! The trusted auth boundary must verify issuer, subject, OAuth client and exact
//! Bridge resource, and provide an explicit connection selector from a
//! cryptographically verified grant or proven server-side session binding.
//! A request-supplied connection ID, workspace, alias or host claim is never
//! authorization. Existing OAuth tokens without this binding cannot use this API
//! simply by adding a request field. No issuer/subject fallback or default workspace.
use crate::workspaces::{
    VerifiedIdentity, id, lock_workspace, resolve_active_membership, validate_alias,
    validate_identity,
};
use anyhow::{Result, bail, ensure};
use postgres::{Client, Transaction};
use reqwest::Url;

/// Verified authorization context (trusted application code only). This type
/// intentionally has no serde deserialization; it is not a wire/API contract.
#[derive(Clone, Copy)]
pub struct VerifiedConnectionGrant<'a> {
    pub identity: VerifiedIdentity<'a>,
    pub oauth_client_id: &'a str,
    pub resource: &'a str,
    pub connection_id: &'a str,
    pub expires_at: u64,
    /// None exists only for trusted offline repository fixtures. The managed
    /// lab verifier always supplies a signed provider binding.
    pub provider_binding: Option<ProviderBinding<'a>>,
}

/// Verified signed grant and issuer-session claims (never a request field).
#[derive(Clone, Copy)]
pub struct ProviderBinding<'a> {
    pub grant_id: &'a str,
    pub session_id: &'a str,
}

/// Stable internal authority; a mere reference is not a credential. The
/// successful resolver holds the workspace and host locks until transaction end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub connection_id: String,
    pub workspace_id: String,
    pub member_id: String,
    pub alias: String,
}

fn valid_https_url(value: &str) -> bool {
    value.len() <= 2048
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
        && Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
}

fn validate_client(issuer: &str, client_id: &str, resource: &str) -> Result<()> {
    ensure!(
        valid_https_url(issuer)
            && valid_https_url(resource)
            && !client_id.is_empty()
            && client_id.len() <= 255
            && !client_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
        "invalid host registration"
    );
    Ok(())
}

/// Offline operator-only registration. This does not register anything with an
/// IdP, issue a token, or accept client credentials. The portal must never call
/// it with values from an ordinary user's input.
pub fn register_host(
    client: &mut Client,
    issuer: &str,
    oauth_client_id: &str,
    resource: &str,
) -> Result<String> {
    validate_client(issuer, oauth_client_id, resource)?;
    let host = id();
    client.execute(
        "INSERT INTO managed_bridge.host_clients (id,issuer,client_id,resource)
         VALUES ($1,$2,$3,$4)",
        &[&host, &issuer, &oauth_client_id, &resource],
    )?;
    Ok(host)
}

/// Permanently disable a registered host (offline operator only). The update
/// waits for transactions holding that host's shared lock. No new authority is
/// resolved after commit; existing bindings retain history, never recycle.
pub fn revoke_host(client: &mut Client, host_id: &str) -> Result<()> {
    ensure!(
        client.execute(
            "UPDATE managed_bridge.host_clients SET revoked_at = clock_timestamp()
             WHERE id = $1 AND revoked_at IS NULL",
            &[&host_id],
        )? == 1,
        "host unavailable"
    );
    Ok(())
}

/// Create a connection only for the signed-in human's own active membership.
/// Future management code must independently authenticate browser identity,
/// user consent, and select an operator-registered host. This is an offline
/// primitive, not permission to issue OAuth tokens or bind arbitrary sessions.
pub fn create_connection(
    client: &mut Client,
    workspace_id: &str,
    identity: VerifiedIdentity<'_>,
    host_id: &str,
    alias: &str,
) -> Result<Connection> {
    validate_alias(alias)?;
    let mut tx = client.transaction()?;
    let member = resolve_active_membership(&mut tx, workspace_id, identity)?;
    // Workspace is locked first; host lock is always acquired second.
    ensure!(
        tx.query_opt(
            "SELECT id FROM managed_bridge.host_clients
             WHERE id = $1 AND issuer = $2 AND revoked_at IS NULL FOR SHARE",
            &[&host_id, &identity.issuer],
        )?
        .is_some(),
        "host unavailable"
    );
    let connection_id = id();
    tx.execute(
        "INSERT INTO managed_bridge.connections (id,workspace_id,member_id,host_id,alias)
         VALUES ($1,$2,$3,$4,$5)",
        &[
            &connection_id,
            &workspace_id,
            &member.member_id,
            &host_id,
            &alias,
        ],
    )?;
    tx.commit()?;
    Ok(Connection {
        connection_id,
        workspace_id: workspace_id.to_owned(),
        member_id: member.member_id,
        alias: alias.to_owned(),
    })
}

/// Resolve a connection without accepting any workspace argument. Transaction
/// must remain open through the affected data action and enforce its workspace
/// and member/connection scope. Revalidate all authority AFTER workspace lock;
/// host shared lock additionally linearizes with operator host disablement.
pub fn resolve_connection(
    tx: &mut Transaction<'_>,
    grant: VerifiedConnectionGrant<'_>,
) -> Result<Connection> {
    let check_time = || -> Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        ensure!(grant.expires_at > now, "connection unavailable");
        Ok(())
    };
    check_time()?;
    validate_identity(grant.identity)?;
    validate_client(grant.identity.issuer, grant.oauth_client_id, grant.resource)?;
    ensure!(
        uuid::Uuid::parse_str(grant.connection_id).is_ok(),
        "connection unavailable"
    );
    // Preliminary lookup derives immutable workspace solely from the verified
    // selector and avoids locking another workspace for a mismatching person.
    let candidate = tx.query_opt(
        "SELECT c.workspace_id FROM managed_bridge.connections c
         JOIN managed_bridge.members m ON m.workspace_id = c.workspace_id AND m.id = c.member_id
         JOIN managed_bridge.accounts a ON a.id = m.account_id
         JOIN managed_bridge.host_clients h ON h.id = c.host_id
         WHERE c.id=$1 AND a.issuer=$2 AND a.subject=$3
         AND h.issuer=$2 AND h.client_id=$4 AND h.resource=$5",
        &[
            &grant.connection_id,
            &grant.identity.issuer,
            &grant.identity.subject,
            &grant.oauth_client_id,
            &grant.resource,
        ],
    )?;
    let Some(candidate) = candidate else {
        bail!("connection unavailable");
    };
    let workspace_id: String = candidate.get(0);
    lock_workspace(tx, &workspace_id)?;
    check_time()?;
    let row = tx.query_opt(
        "SELECT c.member_id,c.alias FROM managed_bridge.connections c
         JOIN managed_bridge.members m ON m.workspace_id = c.workspace_id AND m.id = c.member_id
         JOIN managed_bridge.accounts a ON a.id = m.account_id
         JOIN managed_bridge.host_clients h ON h.id = c.host_id
         WHERE c.id=$1 AND c.workspace_id=$6 AND a.issuer=$2 AND a.subject=$3
         AND h.issuer=$2 AND h.client_id=$4 AND h.resource=$5
         AND c.revoked_at IS NULL AND m.revoked_at IS NULL AND h.revoked_at IS NULL
         FOR SHARE OF h",
        &[
            &grant.connection_id,
            &grant.identity.issuer,
            &grant.identity.subject,
            &grant.oauth_client_id,
            &grant.resource,
            &workspace_id,
        ],
    )?;
    let Some(row) = row else {
        bail!("connection unavailable");
    };
    if let Some(binding) = grant.provider_binding {
        crate::issuer_consent::check_provider_binding(tx, &workspace_id, grant, binding)?;
    }
    check_time()?;
    Ok(Connection {
        connection_id: grant.connection_id.to_owned(),
        workspace_id,
        member_id: row.get(0),
        alias: row.get(1),
    })
}

/// Revoke a connection from an active human management session: its owning
/// member or an active workspace owner may revoke. Authorization is checked
/// while holding the same workspace lock used by every connection resolution.
pub fn revoke_connection(
    client: &mut Client,
    workspace_id: &str,
    actor: VerifiedIdentity<'_>,
    connection_id: &str,
) -> Result<()> {
    let mut tx = client.transaction()?;
    let member = resolve_active_membership(&mut tx, workspace_id, actor)?;
    let role: String = tx
        .query_one(
            "SELECT role FROM managed_bridge.members WHERE workspace_id=$1 AND id=$2",
            &[&workspace_id, &member.member_id],
        )?
        .get(0);
    ensure!(
        tx.execute(
            "UPDATE managed_bridge.connections SET revoked_at=clock_timestamp()
             WHERE workspace_id=$1 AND id=$2 AND revoked_at IS NULL
             AND (member_id=$3 OR $4='owner')",
            &[&workspace_id, &connection_id, &member.member_id, &role],
        )? == 1,
        "connection unavailable"
    );
    tx.commit()?;
    Ok(())
}
