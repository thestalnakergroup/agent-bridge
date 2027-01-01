//! Offline trusted IdP adapter contract. This is not an OAuth authorization
//! server, authenticator, token signer, refresh-token store, or HTTP endpoint.
//! A future supported provider must independently authenticate the user and
//! verify its own authorization transaction, exact client/callback/resource,
//! S256 PKCE, state/nonce, and consent form/session CSRF before invoking it.
use crate::{
    connections::{ProviderBinding, VerifiedConnectionGrant},
    workspaces::{
        VerifiedIdentity, id, lock_workspace, resolve_active_membership, validate_identity,
    },
};
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use postgres::{Client, Transaction};
use reqwest::Url;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// All fields must come from the provider's authenticated internal context,
/// never client/browser query fields. Session ID is the provider's stable
/// signed issuer-session identifier (e.g. sid), not an arbitrary state value.
#[derive(Clone, Copy)]
pub struct VerifiedIssuerSession<'a> {
    pub identity: VerifiedIdentity<'a>,
    pub client_id: &'a str,
    pub resource: &'a str,
    pub session_id: &'a str,
}

/// Trusted authorization-code flow context after provider auth and request
/// validation. Authorization session ID must uniquely identify this one flow;
/// provider must prove the final issuer session is the same one at token issue.
#[derive(Clone, Copy)]
pub struct VerifiedAuthorization<'a> {
    pub session: VerifiedIssuerSession<'a>,
    pub authorization_session_id: &'a str,
    pub redirect_uri: &'a str,
    pub pkce_s256_challenge: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionChoice {
    pub connection_id: String,
    pub workspace_id: String,
    pub alias: String,
}

/// One-time consent form proof; not an OAuth credential. No Debug/Serialize.
pub struct ConsentChallenge {
    pub id: String,
    pub code: String,
    pub choices: Vec<ConnectionChoice>,
}

pub enum ConsentOffer {
    NeedsMembership,
    NeedsConnection,
    Choose(ConsentChallenge),
}

/// The only connection/grant identifiers the trusted issuer adapter may put
/// into a signed access token. No token or signing key handled here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSelection {
    pub grant_id: String,
    pub connection_id: String,
}

fn hash(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}
fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}
fn valid_callback(s: &str) -> bool {
    !s.contains('*')
        && s.len() <= 2048
        && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        && Url::parse(s).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some()
                && !u.host_str().unwrap_or("").contains('*')
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        })
}
fn validate_session(s: VerifiedIssuerSession<'_>) -> Result<()> {
    validate_identity(s.identity)?;
    ensure!(
        valid_id(s.client_id) && valid_id(s.session_id) && s.resource.len() <= 2048,
        "invalid provider context"
    );
    Ok(())
}
fn validate_authorization(ctx: VerifiedAuthorization<'_>) -> Result<()> {
    validate_session(ctx.session)?;
    ensure!(
        valid_id(ctx.authorization_session_id)
            && valid_callback(ctx.redirect_uri)
            && ctx.pkce_s256_challenge.len() == 43
            && URL_SAFE_NO_PAD.decode(ctx.pkce_s256_challenge).is_ok_and(
                |b| b.len() == 32 && URL_SAFE_NO_PAD.encode(b) == ctx.pkce_s256_challenge
            ),
        "invalid provider context"
    );
    Ok(())
}

/// Offline operator only: register the exact provider-supported HTTPS callback
/// once per host. Ordinary users never enter a client ID, secret or callback URI.
pub fn register_callback(client: &mut Client, host_id: &str, redirect_uri: &str) -> Result<()> {
    ensure!(valid_callback(redirect_uri), "invalid callback");
    ensure!(
        client.execute(
            "INSERT INTO managed_bridge.host_callbacks(host_id,redirect_uri)
        SELECT id,$2 FROM managed_bridge.host_clients WHERE id=$1 AND revoked_at IS NULL",
            &[&host_id, &redirect_uri]
        )? == 1,
        "host unavailable"
    );
    Ok(())
}

fn active_host(tx: &mut Transaction<'_>, ctx: VerifiedAuthorization<'_>) -> Result<String> {
    let s = ctx.session;
    let row=tx.query_opt("SELECT h.id FROM managed_bridge.host_clients h JOIN managed_bridge.host_callbacks cb ON cb.host_id=h.id
        WHERE h.issuer=$1 AND h.client_id=$2 AND h.resource=$3 AND h.revoked_at IS NULL AND cb.redirect_uri=$4",
        &[&s.identity.issuer,&s.client_id,&s.resource,&ctx.redirect_uri])?;
    row.map(|r| r.get(0))
        .ok_or_else(|| anyhow::anyhow!("authorization unavailable"))
}

/// Prospective display only; final selection is rechecked after the workspace
/// lock. Never auto-select even if one option, nor create an account or grant
/// because a host supplied a name/email.
pub fn begin_consent(client: &mut Client, ctx: VerifiedAuthorization<'_>) -> Result<ConsentOffer> {
    validate_authorization(ctx)?;
    let mut tx = client.transaction()?;
    let host = active_host(&mut tx, ctx)?;
    let s = ctx.session;
    let session_hash = hash(s.session_id);
    ensure!(!tx.query_one("SELECT EXISTS(SELECT 1 FROM managed_bridge.issuer_grants WHERE issuer=$1 AND client_id=$2 AND session_hash=$3)",
        &[&s.identity.issuer,&s.client_id,&session_hash])?.get::<_,bool>(0),"issuer session already bound");
    let account = tx.query_opt(
        "SELECT id FROM managed_bridge.accounts WHERE issuer=$1 AND subject=$2",
        &[&s.identity.issuer, &s.identity.subject],
    )?;
    let Some(account) = account else {
        tx.commit()?;
        return Ok(ConsentOffer::NeedsMembership);
    };
    let account_id: String = account.get(0);
    if !tx.query_one("SELECT EXISTS(SELECT 1 FROM managed_bridge.members WHERE account_id=$1 AND revoked_at IS NULL)",&[&account_id])?.get::<_,bool>(0){
        tx.commit()?;return Ok(ConsentOffer::NeedsMembership);
    }
    let choices:Vec<ConnectionChoice>=tx.query(
        "SELECT c.id,c.workspace_id,c.alias FROM managed_bridge.connections c JOIN managed_bridge.members m ON (m.workspace_id,m.id)=(c.workspace_id,c.member_id)
         WHERE m.account_id=$1 AND c.host_id=$2 AND m.revoked_at IS NULL AND c.revoked_at IS NULL ORDER BY c.workspace_id,c.alias",
        &[&account_id,&host],
    )?.iter().map(|r|ConnectionChoice{connection_id:r.get(0),workspace_id:r.get(1),alias:r.get(2)}).collect();
    if choices.is_empty() {
        tx.commit()?;
        return Ok(ConsentOffer::NeedsConnection);
    }
    let choice_id = id();
    let code = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    tx.execute("INSERT INTO managed_bridge.authorization_choices(id,account_id,host_id,issuer,client_id,resource,redirect_uri,
        authorization_hash,session_hash,pkce_hash,consent_hash,expires_at)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,clock_timestamp()+interval '5 minutes')",
        &[&choice_id,&account_id,&host,&s.identity.issuer,&s.client_id,&s.resource,&ctx.redirect_uri,
          &hash(ctx.authorization_session_id),&session_hash,&hash(ctx.pkce_s256_challenge),&hash(&code)])?;
    for option in &choices {
        tx.execute("INSERT INTO managed_bridge.authorization_choice_options(choice_id,connection_id) VALUES($1,$2)",
            &[&choice_id,&option.connection_id])?;
    }
    tx.commit()?;
    Ok(ConsentOffer::Choose(ConsentChallenge {
        id: choice_id,
        code,
        choices,
    }))
}

/// The browser selection is only a locator. Provider identity and exact flow
/// context, one-time form secret, active membership, registered host and chosen
/// connection are all independently checked before a grant can be inserted.
/// A provider session can never be rebound, even after revocation.
pub fn confirm_consent(
    client: &mut Client,
    ctx: VerifiedAuthorization<'_>,
    challenge_id: &str,
    code: &str,
    selected: &str,
) -> Result<GrantSelection> {
    validate_authorization(ctx)?;
    ensure!(
        code.len() == 64 && code.bytes().all(|b| b.is_ascii_hexdigit()),
        "consent unavailable"
    );
    let mut tx = client.transaction()?;
    let s = ctx.session;
    let host = active_host(&mut tx, ctx)?;
    let choice=tx.query_opt("SELECT ch.account_id FROM managed_bridge.authorization_choices ch
        JOIN managed_bridge.accounts a ON a.id=ch.account_id WHERE ch.id=$1 AND ch.host_id=$2
        AND a.issuer=$3 AND a.subject=$4 AND ch.redirect_uri=$5
        AND ch.authorization_hash=$6 AND ch.session_hash=$7 AND ch.pkce_hash=$8 AND ch.consent_hash=$9
        AND ch.consumed_at IS NULL AND ch.expires_at>clock_timestamp() FOR UPDATE OF ch",
        &[&challenge_id,&host,&s.identity.issuer,&s.identity.subject,&ctx.redirect_uri,
          &hash(ctx.authorization_session_id),&hash(s.session_id),&hash(ctx.pkce_s256_challenge),&hash(code)])?;
    let Some(choice) = choice else {
        bail!("consent unavailable");
    };
    let account_id: String = choice.get(0);
    let candidate=tx.query_opt("SELECT c.workspace_id FROM managed_bridge.connections c JOIN managed_bridge.members m
        ON (m.workspace_id,m.id)=(c.workspace_id,c.member_id) JOIN managed_bridge.authorization_choice_options opt ON opt.connection_id=c.id
        WHERE c.id=$1 AND c.host_id=$2 AND m.account_id=$3 AND opt.choice_id=$4",
        &[&selected,&host,&account_id,&challenge_id])?;
    let Some(candidate) = candidate else {
        bail!("consent unavailable");
    };
    let workspace: String = candidate.get(0);
    lock_workspace(&mut tx, &workspace)?;
    ensure!(tx.query_opt("SELECT c.id FROM managed_bridge.connections c JOIN managed_bridge.members m
        ON (m.workspace_id,m.id)=(c.workspace_id,c.member_id) JOIN managed_bridge.host_clients h ON h.id=c.host_id
        WHERE c.workspace_id=$1 AND c.id=$2 AND h.id=$3 AND m.account_id=$4
          AND c.revoked_at IS NULL AND m.revoked_at IS NULL AND h.revoked_at IS NULL FOR SHARE OF h",
        &[&workspace,&selected,&host,&account_id])?.is_some(),"consent unavailable");
    // Time may have expired while waiting for workspace/host locks.
    ensure!(tx.query_one("SELECT expires_at>clock_timestamp() FROM managed_bridge.authorization_choices WHERE id=$1",&[&challenge_id])?.get::<_,bool>(0),"consent unavailable");
    let grant = id();
    ensure!(tx.execute("INSERT INTO managed_bridge.issuer_grants(id,workspace_id,connection_id,host_id,issuer,client_id,resource,session_hash,choice_id)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(issuer,client_id,session_hash) DO NOTHING",
        &[&grant,&workspace,&selected,&host,&s.identity.issuer,&s.client_id,&s.resource,&hash(s.session_id),&challenge_id])?==1,"issuer session already bound");
    tx.execute(
        "UPDATE managed_bridge.authorization_choices SET consumed_at=clock_timestamp() WHERE id=$1",
        &[&challenge_id],
    )?;
    tx.commit()?;
    Ok(GrantSelection {
        grant_id: grant,
        connection_id: selected.to_owned(),
    })
}

/// Trusted issuer-side lookup at token issue/refresh, only after the provider
/// validated its authorization code or refresh token and exact client/session.
/// There is no requested selector argument and no ability to rebind.
pub fn resolve_issuer_grant(
    client: &mut Client,
    s: VerifiedIssuerSession<'_>,
) -> Result<GrantSelection> {
    resolve_issuer_grant_inner(client, s, None)
}

/// Code exchange only: provider already validated S256 against the parsed
/// authorization code. The challenge must be unique per issuer/client across
/// consent attempts (the disposable provider lab installs this invariant).
/// Verify that the actual final provider session is also the session whose
/// consent was tied to this code's challenge. Refresh uses the normal lookup.
pub fn resolve_issuer_grant_for_code(
    client: &mut Client,
    s: VerifiedIssuerSession<'_>,
    pkce_s256_challenge: &str,
) -> Result<GrantSelection> {
    ensure!(
        pkce_s256_challenge.len() == 43
            && URL_SAFE_NO_PAD
                .decode(pkce_s256_challenge)
                .is_ok_and(|b| b.len() == 32 && URL_SAFE_NO_PAD.encode(b) == pkce_s256_challenge),
        "invalid provider code context"
    );
    resolve_issuer_grant_inner(client, s, Some(pkce_s256_challenge))
}

fn resolve_issuer_grant_inner(
    client: &mut Client,
    s: VerifiedIssuerSession<'_>,
    code_challenge: Option<&str>,
) -> Result<GrantSelection> {
    validate_session(s)?;
    let mut tx = client.transaction()?;
    let session_hash = hash(s.session_id);
    let candidate=tx.query_opt("SELECT g.workspace_id,g.id,g.connection_id FROM managed_bridge.issuer_grants g
        JOIN managed_bridge.connections c ON (c.workspace_id,c.id)=(g.workspace_id,g.connection_id)
        JOIN managed_bridge.members m ON (m.workspace_id,m.id)=(c.workspace_id,c.member_id)
        JOIN managed_bridge.accounts a ON a.id=m.account_id
        WHERE g.issuer=$1 AND g.client_id=$2 AND g.resource=$3 AND g.session_hash=$4 AND a.issuer=$1 AND a.subject=$5",
        &[&s.identity.issuer,&s.client_id,&s.resource,&session_hash,&s.identity.subject])?;
    let Some(candidate) = candidate else {
        bail!("grant unavailable");
    };
    let workspace: String = candidate.get(0);
    let selection = GrantSelection {
        grant_id: candidate.get(1),
        connection_id: candidate.get(2),
    };
    lock_workspace(&mut tx, &workspace)?;
    check_active(&mut tx, &workspace, s, &selection)?;
    if let Some(challenge) = code_challenge {
        ensure!(
            tx.query_one(
                "SELECT EXISTS(SELECT 1 FROM managed_bridge.issuer_grants g
                 JOIN managed_bridge.authorization_choices ch ON ch.id=g.choice_id
                 WHERE g.id=$1 AND g.workspace_id=$2 AND ch.pkce_hash=$3)",
                &[&selection.grant_id, &workspace, &hash(challenge)],
            )?
            .get::<_, bool>(0),
            "grant unavailable"
        );
    }
    tx.commit()?;
    Ok(selection)
}

fn check_active(
    tx: &mut Transaction<'_>,
    workspace: &str,
    s: VerifiedIssuerSession<'_>,
    selection: &GrantSelection,
) -> Result<()> {
    ensure!(tx.query_opt("SELECT g.id FROM managed_bridge.issuer_grants g JOIN managed_bridge.connections c
        ON (c.workspace_id,c.id,c.host_id)=(g.workspace_id,g.connection_id,g.host_id)
        JOIN managed_bridge.members m ON (m.workspace_id,m.id)=(c.workspace_id,c.member_id)
        JOIN managed_bridge.accounts a ON a.id=m.account_id JOIN managed_bridge.host_clients h ON h.id=g.host_id
        JOIN managed_bridge.authorization_choices ch ON ch.id=g.choice_id
        WHERE ch.consumed_at IS NOT NULL AND ch.account_id=m.account_id AND g.workspace_id=$1 AND g.id=$2 AND g.connection_id=$3 AND g.issuer=$4 AND a.issuer=$4 AND a.subject=$5
          AND g.client_id=$6 AND g.resource=$7 AND g.session_hash=$8 AND g.revoked_at IS NULL AND c.revoked_at IS NULL
          AND m.revoked_at IS NULL AND h.revoked_at IS NULL FOR SHARE OF h",
        &[&workspace,&selection.grant_id,&selection.connection_id,&s.identity.issuer,&s.identity.subject,&s.client_id,&s.resource,&hash(s.session_id)])?.is_some(),"grant unavailable");
    Ok(())
}

/// Resource-server transaction recheck for the genuinely signed selector and
/// provider binding. The caller already holds the workspace and host locks.
pub(crate) fn check_provider_binding(
    tx: &mut Transaction<'_>,
    workspace: &str,
    grant: VerifiedConnectionGrant<'_>,
    binding: ProviderBinding<'_>,
) -> Result<()> {
    let s = VerifiedIssuerSession {
        identity: grant.identity,
        client_id: grant.oauth_client_id,
        resource: grant.resource,
        session_id: binding.session_id,
    };
    validate_session(s)?;
    check_active(
        tx,
        workspace,
        s,
        &GrantSelection {
            grant_id: binding.grant_id.to_owned(),
            connection_id: grant.connection_id.to_owned(),
        },
    )
}

/// Independent browser management revocation by the active member or owner.
/// A revoked issuer-session key remains reserved forever; never issue another
/// grant for it. A fresh reconnect must use a new independently verified session.
pub fn revoke_issuer_grant(
    client: &mut Client,
    workspace: &str,
    actor: VerifiedIdentity<'_>,
    grant_id: &str,
) -> Result<()> {
    let mut tx = client.transaction()?;
    let membership = resolve_active_membership(&mut tx, workspace, actor)?;
    ensure!(
        tx.execute(
            "UPDATE managed_bridge.issuer_grants g SET revoked_at=clock_timestamp()
        FROM managed_bridge.connections c,managed_bridge.members a
        WHERE g.workspace_id=$1 AND g.id=$2 AND g.revoked_at IS NULL AND
          (c.workspace_id,c.id)=(g.workspace_id,g.connection_id)
          AND a.workspace_id=g.workspace_id AND a.id=$3
          AND (c.member_id=a.id OR a.role='owner')",
            &[&workspace, &grant_id, &membership.member_id]
        )? == 1,
        "grant unavailable"
    );
    tx.commit()?;
    Ok(())
}
