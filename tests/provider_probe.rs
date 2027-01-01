//! Only the opt-in real provider CI probe may run this test. Context file is
//! written by Python AFTER verifying actual Keycloak JWT signatures and
//! performing real code+S256/refresh. The harness stands in for issuer SPI;
//! it does not mint a token or prove real host consent integration.
use agent_bridge::{
    connections::{ProviderBinding, VerifiedConnectionGrant, create_connection, register_host},
    issuer_consent::{
        ConsentOffer, VerifiedAuthorization, VerifiedIssuerSession, begin_consent, confirm_consent,
        register_callback, resolve_issuer_grant, revoke_issuer_grant,
    },
    managed_data::list_peers,
    workspaces::{VerifiedIdentity, create_workspace, install_schema},
};
use anyhow::{Result, ensure};
use postgres::{Config, NoTls};
use serde::Deserialize;
use std::{
    env, fs,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Session {
    issuer: String,
    subject: String,
    client_id: String,
    resource: String,
    session_id: String,
}
impl Session {
    fn identity(&self) -> VerifiedIdentity<'_> {
        VerifiedIdentity {
            issuer: &self.issuer,
            subject: &self.subject,
        }
    }
    fn verified(&self) -> VerifiedIssuerSession<'_> {
        VerifiedIssuerSession {
            identity: self.identity(),
            client_id: &self.client_id,
            resource: &self.resource,
            session_id: &self.session_id,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    first: Session,
    first_refresh: Session,
    second: Session,
    second_refresh: Session,
    same_browser: Session,
    first_pkce_challenge: String,
    second_pkce_challenge: String,
    first_authorization_fixture: String,
    second_authorization_fixture: String,
    callback: String,
}

#[test]
#[ignore = "requires opt-in real Keycloak provider probe"]
fn real_verified_provider_session_contract() -> Result<()> {
    let file = env::var("BRIDGE_PROVIDER_PROBE_CONTEXT_FILE")?;
    let evidence: Evidence = serde_json::from_slice(&fs::read(file)?)?;
    ensure!(
        evidence.first == evidence.first_refresh && evidence.second == evidence.second_refresh,
        "provider refresh changed identity context"
    );
    ensure!(
        evidence.first.subject == evidence.second.subject
            && evidence.first.issuer == evidence.second.issuer
            && evidence.first.client_id == evidence.second.client_id
            && evidence.first.resource == evidence.second.resource
            && evidence.first.session_id != evidence.second.session_id,
        "provider sessions not distinct"
    );
    ensure!(
        evidence.first.issuer.starts_with("https://127.0.0.1:"),
        "disposable loopback provider required"
    );
    let mut config: Config = env::var("BRIDGE_TEST_DATABASE_URL")?.parse()?;
    ensure!(
        config.get_user() == Some("bridge_test")
            && config.get_dbname() == Some("postgres")
            && config.get_hosts().len() == 1
            && matches!(&config.get_hosts()[0],postgres::config::Host::Tcp(host) if host=="127.0.0.1"),
        "disposable loopback PostgreSQL required"
    );
    let mut admin = config.connect(NoTls)?;
    let name = format!("provider_probe_{}", Uuid::new_v4().simple());
    admin.batch_execute(&format!("CREATE DATABASE \"{name}\""))?;
    config.dbname(&name);
    let result = run(config, evidence);
    admin.batch_execute(&format!("DROP DATABASE \"{name}\" WITH (FORCE)"))?;
    result
}

fn run(config: Config, e: Evidence) -> Result<()> {
    let mut db = config.connect(NoTls)?;
    install_schema(&mut db)?;
    let owner = e.first.identity();
    let first = create_workspace(&mut db, owner, "owner")?;
    let second = create_workspace(&mut db, owner, "owner")?;
    let host = register_host(
        &mut db,
        &e.first.issuer,
        &e.first.client_id,
        &e.first.resource,
    )?;
    register_callback(&mut db, &host, &e.callback)?;
    let a = create_connection(&mut db, &first.workspace_id, owner, &host, "assistant")?;
    let b = create_connection(&mut db, &second.workspace_id, owner, &host, "assistant")?;
    // The probe verified the real provider token and PKCE exchange. These
    // transaction IDs are synthetic harness contexts, not provider SPI state.
    let auth_a = VerifiedAuthorization {
        session: e.first.verified(),
        authorization_session_id: &e.first_authorization_fixture,
        redirect_uri: &e.callback,
        pkce_s256_challenge: &e.first_pkce_challenge,
    };
    let auth_b = VerifiedAuthorization {
        session: e.second.verified(),
        authorization_session_id: &e.second_authorization_fixture,
        redirect_uri: &e.callback,
        pkce_s256_challenge: &e.second_pkce_challenge,
    };
    let ConsentOffer::Choose(offer_a) = begin_consent(&mut db, auth_a)? else {
        anyhow::bail!("first explicit consent missing");
    };
    let ConsentOffer::Choose(offer_b) = begin_consent(&mut db, auth_b)? else {
        anyhow::bail!("second explicit consent missing");
    };
    ensure!(
        offer_a.choices.len() == 2 && offer_b.choices.len() == 2,
        "wrong independent connection choices"
    );
    let grant_a = confirm_consent(
        &mut db,
        auth_a,
        &offer_a.id,
        &offer_a.code,
        &a.connection_id,
    )?;
    let grant_b = confirm_consent(
        &mut db,
        auth_b,
        &offer_b.id,
        &offer_b.code,
        &b.connection_id,
    )?;
    ensure!(
        resolve_issuer_grant(&mut db, e.first_refresh.verified())? == grant_a,
        "actual first refresh switched selection"
    );
    ensure!(
        resolve_issuer_grant(&mut db, e.second_refresh.verified())? == grant_b,
        "actual second refresh switched selection"
    );
    let again = VerifiedAuthorization {
        session: e.same_browser.verified(),
        authorization_session_id: "synthetic-new-authorization",
        ..auth_a
    };
    if e.same_browser.session_id == e.first.session_id {
        ensure!(
            begin_consent(&mut db, again).is_err(),
            "reused real issuer session allowed rebinding"
        );
        ensure!(
            resolve_issuer_grant(&mut db, e.same_browser.verified())? == grant_a,
            "reused real issuer session changed selection"
        );
    } else {
        ensure!(
            resolve_issuer_grant(&mut db, e.same_browser.verified()).is_err(),
            "fresh session implicitly selected a connection"
        );
    }
    let expires_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 120;
    let bound = VerifiedConnectionGrant {
        identity: e.first_refresh.identity(),
        oauth_client_id: &e.first_refresh.client_id,
        resource: &e.first_refresh.resource,
        connection_id: &a.connection_id,
        expires_at,
        provider_binding: Some(ProviderBinding {
            grant_id: &grant_a.grant_id,
            session_id: &e.first_refresh.session_id,
        }),
    };
    // This is a trusted contract call, not a claim that Keycloak signed the
    // custom bridge_grant_id/bridge_connection_id yet.
    list_peers(&mut db, bound, 100)?;
    ensure!(
        list_peers(
            &mut db,
            VerifiedConnectionGrant {
                connection_id: &b.connection_id,
                ..bound
            },
            100
        )
        .is_err(),
        "foreign connection accepted"
    );
    revoke_issuer_grant(&mut db, &first.workspace_id, owner, &grant_a.grant_id)?;
    ensure!(
        resolve_issuer_grant(&mut db, e.first_refresh.verified()).is_err(),
        "revoked session refreshed grant"
    );
    ensure!(
        list_peers(&mut db, bound, 100).is_err(),
        "revoked grant accepted"
    );
    ensure!(
        resolve_issuer_grant(&mut db, e.second_refresh.verified())? == grant_b,
        "unrelated session was disturbed"
    );
    println!(
        "Provider-context contract preserves separate staged grants; rebinding and revoked grants denied"
    );
    Ok(())
}
