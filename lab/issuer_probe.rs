//! CI-only subprocess adapter. It never accepts OAuth bearer tokens or network
//! requests. The fixture host verifies provider context before calling this.
//! The production image and pilot do not build/run it.
use agent_bridge::{
    connections::{ProviderBinding, VerifiedConnectionGrant, create_connection, register_host},
    issuer_consent::{
        ConsentOffer, VerifiedAuthorization, VerifiedIssuerSession, begin_consent, confirm_consent,
        register_callback, resolve_issuer_grant, resolve_issuer_grant_for_code,
        revoke_issuer_grant,
    },
    managed_data::list_peers,
    workspaces::{VerifiedIdentity, create_workspace, install_schema},
};
use anyhow::{Result, bail, ensure};
use postgres::{Config, NoTls};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    io::{self, Read},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    issuer: String,
    subject: String,
    client_id: String,
    resource: String,
    session_id: String,
}
impl Context {
    fn identity(&self) -> VerifiedIdentity<'_> {
        VerifiedIdentity {
            issuer: &self.issuer,
            subject: &self.subject,
        }
    }
    fn session(&self) -> VerifiedIssuerSession<'_> {
        VerifiedIssuerSession {
            identity: self.identity(),
            client_id: &self.client_id,
            resource: &self.resource,
            session_id: &self.session_id,
        }
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.issuer.starts_with("https://127.0.0.1:")
                && self.issuer.ends_with("/realms/agent-bridge-provider-probe")
                && self.client_id == "managed-probe-host"
                && self.resource == "https://bridge.example.invalid/mcp",
            "disposable provider only"
        );
        Ok(())
    }
}
#[derive(Deserialize)]
struct Request {
    op: String,
    context: Context,
    auth_id: Option<String>,
    challenge: Option<String>,
    id: Option<String>,
    code: Option<String>,
    selected: Option<String>,
    workspace: Option<String>,
    grant: Option<String>,
}
fn selection(s: agent_bridge::issuer_consent::GrantSelection) -> Value {
    json!({"grant_id":s.grant_id,"connection_id":s.connection_id})
}
fn run() -> Result<Value> {
    ensure!(
        env::var("BRIDGE_ISSUER_PROBE_CONFIRM").as_deref() == Ok("disposable"),
        "disposable confirmation required"
    );
    let mut config: Config = env::var("BRIDGE_TEST_DATABASE_URL")?.parse()?;
    ensure!(
        config.get_user() == Some("bridge_test")
            && config.get_dbname() == Some("postgres")
            && config.get_hosts().len() == 1
            && matches!(&config.get_hosts()[0],postgres::config::Host::Tcp(host) if host=="127.0.0.1"),
        "disposable PostgreSQL only"
    );
    let name = env::var("BRIDGE_ISSUER_PROBE_DB")?;
    ensure!(
        name.strip_prefix("issuer_probe_")
            .is_some_and(|x| x.len() == 32 && x.bytes().all(|b| b.is_ascii_hexdigit())),
        "disposable database only"
    );
    let mut input = String::new();
    io::stdin().take(32768).read_to_string(&mut input)?;
    let r: Request = serde_json::from_str(&input)?;
    r.context.validate()?;
    if r.op == "create" || r.op == "drop" {
        let mut admin = config.connect(NoTls)?;
        if r.op == "create" {
            admin.batch_execute(&format!("CREATE DATABASE \"{name}\""))?;
        } else {
            admin.batch_execute(&format!("DROP DATABASE \"{name}\" WITH (FORCE)"))?;
            return Ok(json!({}));
        }
    }
    config.dbname(&name);
    let mut db = config.connect(NoTls)?;
    let c = &r.context;
    let owner = c.identity();
    let callback = "https://host.example.invalid/oauth/callback";
    let auth = || -> Result<VerifiedAuthorization<'_>> {
        Ok(VerifiedAuthorization {
            session: c.session(),
            authorization_session_id: r
                .auth_id
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing context"))?,
            redirect_uri: callback,
            pkce_s256_challenge: r
                .challenge
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing context"))?,
        })
    };
    match r.op.as_str() {
        "create" => {
            install_schema(&mut db)?;
            // Fixture-only invariant: a code challenge can identify at most
            // one consent attempt for this issuer/client, even after revoke.
            db.batch_execute("CREATE UNIQUE INDEX issuer_probe_unique_pkce ON managed_bridge.authorization_choices(issuer,client_id,pkce_hash)")?;
            let host = register_host(&mut db, &c.issuer, &c.client_id, &c.resource)?;
            register_callback(&mut db, &host, callback)?;
            let mut options = vec![];
            for label in ["first", "second"] {
                let w = create_workspace(&mut db, owner, "owner")?;
                let con = create_connection(&mut db, &w.workspace_id, owner, &host, label)?;
                options.push(json!({"workspace":w.workspace_id,"connection":con.connection_id}));
            }
            let first_workspace = options[0]["workspace"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("fixture unavailable"))?
                .to_owned();
            let peer = create_connection(&mut db, &first_workspace, owner, &host, "peer")?;
            options.push(json!({"workspace":first_workspace,"connection":peer.connection_id}));
            Ok(json!(options))
        }
        "lookup" => {
            // No historical binding permits an enrollment-only token.
            // Any existing binding (even revoked/wrong subject/resource) must
            // resolve through B6 or fail, never fall back to enrollment.
            let hash = Sha256::digest(c.session_id.as_bytes()).to_vec();
            let exists:bool=db.query_one("SELECT EXISTS(SELECT 1 FROM managed_bridge.issuer_grants WHERE issuer=$1 AND client_id=$2 AND session_hash=$3)",&[&c.issuer,&c.client_id,&hash])?.get(0);
            if !exists {
                return Ok(Value::Null);
            }
            let resolved = if let Some(challenge) = r.challenge.as_deref() {
                resolve_issuer_grant_for_code(&mut db, c.session(), challenge)?
            } else {
                resolve_issuer_grant(&mut db, c.session())?
            };
            Ok(selection(resolved))
        }
        "begin" => {
            let ConsentOffer::Choose(o) = begin_consent(&mut db, auth()?)? else {
                bail!("no choice")
            };
            Ok(
                json!({"id":o.id,"code":o.code,"choices":o.choices.into_iter().map(|x|json!({"connection":x.connection_id,"workspace":x.workspace_id,"alias":x.alias})).collect::<Vec<_>>() }),
            )
        }
        "confirm" => Ok(selection(confirm_consent(
            &mut db,
            auth()?,
            r.id.as_deref().unwrap_or(""),
            r.code.as_deref().unwrap_or(""),
            r.selected.as_deref().unwrap_or(""),
        )?)),
        "revoke" => {
            revoke_issuer_grant(
                &mut db,
                r.workspace.as_deref().unwrap_or(""),
                owner,
                r.grant.as_deref().unwrap_or(""),
            )?;
            Ok(json!({}))
        }
        "read" => {
            let grant = VerifiedConnectionGrant {
                identity: owner,
                oauth_client_id: &c.client_id,
                resource: &c.resource,
                connection_id: r.selected.as_deref().unwrap_or(""),
                expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 60,
                provider_binding: Some(ProviderBinding {
                    grant_id: r.grant.as_deref().unwrap_or(""),
                    session_id: &c.session_id,
                }),
            };
            list_peers(&mut db, grant, 100)?;
            Ok(json!({}))
        }
        _ => bail!("unknown operation"),
    }
}
fn main() {
    match run() {
        Ok(value) => println!("{value}"),
        Err(_) => {
            eprintln!("issuer probe denied");
            std::process::exit(1)
        }
    }
}
