//! Local synthetic onboarding UX only. Fixture sessions stand in for an
//! independently authenticated issuer; they are not OAuth credentials and this
//! module cannot issue OAuth tokens or expose production login routes.
use crate::{
    connections::create_connection,
    issuer_consent::{
        ConsentChallenge, ConsentOffer, VerifiedAuthorization, VerifiedIssuerSession,
        begin_consent, confirm_consent, resolve_issuer_grant, revoke_issuer_grant,
    },
    workspaces::{VerifiedIdentity, create_workspace, issue_invite, redeem_invite},
};
use anyhow::{Result, anyhow, ensure};
use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use postgres::{Client, Config, NoTls};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

type DigestKey = [u8; 32];
fn random() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}
fn digest(value: &str) -> DigestKey {
    Sha256::digest(value.as_bytes()).into()
}
fn parse_hash(value: &str) -> Result<DigestKey> {
    ensure!(
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid fixture digest"
    );
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    code_hash: String,
    subject: String,
    display_name: String,
    client_id: String,
    redirect_uri: String,
    authorization_session_id: String,
    provider_session_id: String,
    pkce_s256_challenge: String,
}
impl Fixture {
    fn identity<'a>(&'a self, config: &'a UiConfig) -> VerifiedIdentity<'a> {
        VerifiedIdentity {
            issuer: &config.issuer,
            subject: &self.subject,
        }
    }
    fn authorization<'a>(&'a self, config: &'a UiConfig) -> VerifiedAuthorization<'a> {
        VerifiedAuthorization {
            session: VerifiedIssuerSession {
                identity: self.identity(config),
                client_id: &self.client_id,
                resource: &config.resource,
                session_id: &self.provider_session_id,
            },
            authorization_session_id: &self.authorization_session_id,
            redirect_uri: &self.redirect_uri,
            pkce_s256_challenge: &self.pkce_s256_challenge,
        }
    }
}

pub(crate) struct UiConfig {
    issuer: String,
    resource: String,
    fixtures: HashMap<DigestKey, Fixture>,
}
impl UiConfig {
    pub(crate) fn load(
        bytes: &[u8],
        issuer: &str,
        resource: &str,
        clients: &[String],
    ) -> Result<Self> {
        let list: Vec<Fixture> =
            serde_json::from_slice(bytes).map_err(|_| anyhow!("invalid synthetic UI fixtures"))?;
        ensure!((1..=16).contains(&list.len()), "invalid fixture count");
        let mut fixtures = HashMap::new();
        let mut sessions = std::collections::BTreeSet::new();
        for f in list {
            ensure!(
                clients.contains(&f.client_id)
                    && f.subject.len() <= 255
                    && !f.subject.is_empty()
                    && f.display_name.len() <= 100
                    && !f.display_name.is_empty()
                    && sessions.insert((f.client_id.clone(), f.provider_session_id.clone())),
                "invalid synthetic fixture"
            );
            let key = parse_hash(&f.code_hash)?;
            ensure!(fixtures.insert(key, f).is_none(), "duplicate fixture");
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            resource: resource.to_owned(),
            fixtures,
        })
    }
}

struct BrowserSession {
    fixture: Fixture,
    csrf: String,
    until: Instant,
    flash: Option<String>,
    pending: Option<DigestKey>,
    consent: Option<ConsentChallenge>,
    disconnected: bool,
}
struct Enrollment {
    subject: String,
    label: String,
    until: Instant,
}
struct InviteLocator {
    workspace: String,
    until: Instant,
}
struct Store {
    config: UiConfig,
    sessions: HashMap<DigestKey, BrowserSession>,
    enrollment: HashMap<DigestKey, Enrollment>,
    invites: HashMap<DigestKey, InviteLocator>,
}
impl Store {
    fn cleanup(&mut self) {
        let now = Instant::now();
        self.sessions.retain(|_, s| s.until > now);
        self.enrollment.retain(|_, r| r.until > now);
        self.invites.retain(|_, r| r.until > now);
    }
}

#[derive(Clone)]
struct UiState {
    db: Config,
    host: String,
    store: Arc<Mutex<Store>>,
    slots: Arc<tokio::sync::Semaphore>,
}
pub(crate) fn router(config: UiConfig, db: Config, host: String) -> Router {
    let state = UiState {
        db,
        host,
        store: Arc::new(Mutex::new(Store {
            config,
            sessions: HashMap::new(),
            enrollment: HashMap::new(),
            invites: HashMap::new(),
        })),
        slots: Arc::new(tokio::sync::Semaphore::new(4)),
    };
    Router::new()
        .route("/onboarding", get(page))
        .route("/onboarding/{action}", post(action))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
}

fn valid_headers(h: &HeaderMap, host: &str, post: bool) -> bool {
    let mut hosts = h.get_all(header::HOST).iter();
    let host_ok =
        hosts.next().and_then(|x| x.to_str().ok()) == Some(host) && hosts.next().is_none();
    let origin = format!("http://{host}");
    let mut origins = h.get_all(header::ORIGIN).iter();
    let origin_ok = match origins.next() {
        Some(v) => v.to_str().ok() == Some(origin.as_str()) && origins.next().is_none(),
        None => !post,
    };
    host_ok
        && origin_ok
        && ![
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ]
        .iter()
        .any(|x| h.contains_key(*x))
}
fn cookie(h: &HeaderMap) -> Option<DigestKey> {
    let mut headers = h.get_all(header::COOKIE).iter();
    let value = headers.next()?.to_str().ok()?;
    if headers.next().is_some() {
        return None;
    }
    let mut tokens = value
        .split(';')
        .filter_map(|v| v.trim().strip_prefix("bridge_lab_ui="));
    let token = tokens.next()?;
    if tokens.next().is_some() || token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(digest(token))
}
fn safe(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn html(status: StatusCode, body: String) -> Response {
    let doc = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Agent Bridge onboarding lab</title>
    <style>body{{background:#eef1f8;color:#1e2330;font:16px system-ui;margin:0;padding:24px}}main{{max-width:760px;margin:auto}}section{{background:white;padding:20px;border-radius:14px;margin:16px 0;box-shadow:0 3px 10px #26334a11}}label{{display:block;margin:12px 0 4px}}input,select,button{{font:inherit;padding:10px;margin:5px 0;max-width:100%;box-sizing:border-box}}button{{background:#4841a6;color:white;border:0;border-radius:8px;cursor:pointer}}code{{overflow-wrap:anywhere}}small{{color:#555}}.notice{{background:#fef3c7;padding:12px;border-radius:8px}}</style>
    <main><h1>Connect your assistant</h1><p class="notice"><strong>Synthetic onboarding lab.</strong> Loopback only. A fixture stands in for verified provider sign-in; no real OAuth token, external notification, or connector install occurs.</p>{body}</main></html>"#
    );
    let mut response = (status, Html(doc)).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY,header::HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}
fn failure(status: StatusCode) -> Response {
    html(
        status,
        "<section>Request unavailable. Return to <a href='/onboarding'>the lab</a>.</section>"
            .to_owned(),
    )
}
fn redirect(session: Option<&str>, logout: bool) -> Response {
    let mut response = Redirect::to("/onboarding").into_response();
    if let Some(token) = session {
        response.headers_mut().insert(
            header::SET_COOKIE,
            format!(
                "bridge_lab_ui={token}; Path=/onboarding; HttpOnly; SameSite=Strict; Max-Age=900"
            )
            .parse()
            .expect("hex cookie"),
        );
    }
    if logout {
        response.headers_mut().insert(
            header::SET_COOKIE,
            header::HeaderValue::from_static(
                "bridge_lab_ui=; Path=/onboarding; HttpOnly; SameSite=Strict; Max-Age=0",
            ),
        );
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}
fn form(action: &str, csrf: &str, fields: &str, label: &str) -> String {
    format!(
        r#"<form action="/onboarding/{action}" method="post"><input type="hidden" name="csrf" value="{}">{fields}<button type="submit">{label}</button></form>"#,
        safe(csrf)
    )
}
fn field(name: &str, label: &str) -> String {
    format!(r#"<label>{label}<input name="{name}" required maxlength="128"></label>"#)
}
fn login_page() -> Response {
    html(
        StatusCode::OK,
        format!(
            r#"<section><h2>1. Sign in</h2><p>This fixture-only proof stands in for a completed independent provider login. It is not a client ID, client secret or OAuth token.</p><form action="/onboarding/sign-in" method="post">{}<button type="submit">Sign in to lab</button></form></section>"#,
            field("code", "One-time synthetic sign-in proof")
        ),
    )
}

async fn page(State(state): State<UiState>, headers: HeaderMap) -> Response {
    if !valid_headers(&headers, &state.host, false) {
        return failure(StatusCode::FORBIDDEN);
    }
    let Some(key) = cookie(&headers) else {
        return login_page();
    };
    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let Ok(mut store) = state.store.lock() else {
            return failure(StatusCode::SERVICE_UNAVAILABLE);
        };
        store.cleanup();
        let Some(mut session) = store.sessions.remove(&key) else {
            return login_page();
        };
        let view = state
            .db
            .connect(NoTls)
            .map_err(anyhow::Error::from)
            .and_then(|mut db| {
                db.batch_execute("SET statement_timeout='5s'; SET lock_timeout='4s'")?;
                render(&mut db, &store, &mut session)
            });
        store.sessions.insert(key, session);
        match view {
            Ok(body) => html(StatusCode::OK, body),
            Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE),
        }
    })
    .await
    .unwrap_or_else(|_| failure(StatusCode::SERVICE_UNAVAILABLE))
}

async fn action(
    State(state): State<UiState>,
    Path(action): Path<String>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response {
    if !valid_headers(&headers, &state.host, true) {
        return failure(StatusCode::FORBIDDEN);
    }
    let key = cookie(&headers);
    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    tokio::task::spawn_blocking(move||{
        let _slot=slot;
        let Ok(mut store)=state.store.lock()else{return failure(StatusCode::SERVICE_UNAVAILABLE);};
        store.cleanup();
        if action=="sign-in"{
            if fields.len()!=1{return failure(StatusCode::BAD_REQUEST);}
            let Some(code)=fields.get("code")else{return failure(StatusCode::BAD_REQUEST);};
            if code.len()!=64{return failure(StatusCode::UNAUTHORIZED);}
            let Some(fixture)=store.config.fixtures.remove(&digest(code))else{return failure(StatusCode::UNAUTHORIZED);};
            if let Some(key)=key{store.sessions.remove(&key);}
            let token=random();
            store.sessions.insert(digest(&token),BrowserSession{fixture,csrf:random(),until:Instant::now()+Duration::from_secs(900),flash:None,pending:None,consent:None,disconnected:false});
            return redirect(Some(&token),false);
        }
        let Some(key)=key else{return failure(StatusCode::UNAUTHORIZED);};
        let Some(mut session)=store.sessions.remove(&key)else{return failure(StatusCode::UNAUTHORIZED);};
        if !fields.get("csrf").is_some_and(|v|bool::from(v.as_bytes().ct_eq(session.csrf.as_bytes()))){
            store.sessions.insert(key,session);return failure(StatusCode::FORBIDDEN);
        }
        if action=="sign-out"&&fields.len()==1{return redirect(None,true);}
        let result=state.db.connect(NoTls).map_err(anyhow::Error::from).and_then(|mut db|{
            db.batch_execute("SET statement_timeout='5s'; SET lock_timeout='4s'")?;
            perform(&mut db,&mut store,&mut session,&action,&fields)
        });
        session.csrf=random();
        if result.is_err(){session.flash=Some("That action was unavailable. Check your current membership, connection and consent; a new provider session may be needed.".to_owned());}
        store.sessions.insert(key,session);
        redirect(None,false)
    }).await.unwrap_or_else(|_|failure(StatusCode::SERVICE_UNAVAILABLE))
}

fn workspaces(
    db: &mut Client,
    identity: VerifiedIdentity<'_>,
) -> Result<Vec<(String, String, String)>> {
    Ok(db.query("SELECT m.workspace_id,m.alias,m.role FROM managed_bridge.members m JOIN managed_bridge.accounts a ON a.id=m.account_id
        WHERE a.issuer=$1 AND a.subject=$2 AND m.revoked_at IS NULL ORDER BY m.workspace_id LIMIT 100",
        &[&identity.issuer,&identity.subject])?.iter().map(|r|(r.get(0),r.get(1),r.get(2))).collect())
}
fn workspace_select(rows: &[(String, String, String)], owners: bool) -> String {
    let mut out = String::from("<label>Workspace<select name='workspace' required>");
    out.push_str("<option value=''>Choose a workspace</option>");
    for (id, alias, role) in rows {
        if !owners || role == "owner" {
            out.push_str(&format!(
                "<option value='{}'>{} · {}</option>",
                safe(id),
                safe(alias),
                safe(&id[..id.len().min(8)])
            ));
        }
    }
    out.push_str("</select></label>");
    out
}
fn render(db: &mut Client, store: &Store, session: &mut BrowserSession) -> Result<String> {
    let identity = session.fixture.identity(&store.config);
    let rows = workspaces(db, identity)?;
    let csrf = &session.csrf;
    let mut body = format!(
        "<section>Signed in as <strong>{}</strong> (synthetic fixture).{}</section>",
        safe(&session.fixture.display_name),
        form("sign-out", csrf, "", "Sign out")
    );
    if let Some(flash) = session.flash.take() {
        body.push_str(&format!(
            "<section role='status'>{}</section>",
            safe(&flash)
        ));
    }
    body.push_str("<section><h2>2. Join or create a workspace</h2>");
    if rows.is_empty() {
        body.push_str("<p>No workspace yet. Ask an owner to approve your independently verified enrollment reference, then accept the bound invitation.</p>");
    } else {
        body.push_str("<p>Your active memberships:</p><ul>");
        for (id, alias, role) in &rows {
            body.push_str(&format!(
                "<li>{} · {} ({})</li>",
                safe(alias),
                safe(&id[..id.len().min(8)]),
                safe(role)
            ));
        }
        body.push_str("</ul>");
    }
    body.push_str(&form("enrollment", csrf, "", "Get enrollment reference"));
    body.push_str(&form(
        "accept-invite",
        csrf,
        &field("invite", "Invitation code"),
        "Accept invitation",
    ));
    body.push_str(&form(
        "create-workspace",
        csrf,
        &field("alias", "Workspace alias"),
        "Create workspace",
    ));
    if rows.iter().any(|(_, _, r)| r == "owner") {
        body.push_str("<h3>Invite someone</h3>");
        body.push_str(&form(
            "lookup-enrollment",
            csrf,
            &field("reference", "Verified enrollment reference"),
            "Review intended recipient",
        ));
        if let Some(target) = session.pending.and_then(|k| store.enrollment.get(&k)) {
            body.push_str(&format!(
                "<p>Review recipient: <strong>{}</strong></p>",
                safe(&target.label)
            ));
            body.push_str(&form(
                "issue-invite",
                csrf,
                &format!(
                    "{}{}",
                    workspace_select(&rows, true),
                    field("alias", "New member alias")
                ),
                "Confirm and create invitation",
            ));
        }
    }
    body.push_str("</section><section><h2>3. Add an assistant connection</h2><p>The synthetic host has been registered by an operator; there are no client credential fields.</p>");
    if !rows.is_empty() {
        body.push_str(&form(
            "create-connection",
            csrf,
            &format!(
                "{}{}",
                workspace_select(&rows, false),
                field("alias", "Connection name")
            ),
            "Create connection",
        ));
    }
    body.push_str("</section><section><h2>4. Approve the connection</h2>");
    if let Ok(grant) =
        resolve_issuer_grant(db, session.fixture.authorization(&store.config).session)
    {
        let name: String = db
            .query_one(
                "SELECT alias FROM managed_bridge.connections WHERE id=$1",
                &[&grant.connection_id],
            )?
            .get(0);
        body.push_str(&format!("<p><strong>Approved:</strong> {}. This synthetic grant is bound to this independently verified provider session. No OAuth token was issued.</p>",safe(&name)));
        body.push_str(&form(
            "disconnect",
            csrf,
            "",
            "Disconnect approved connection",
        ));
    } else if session.disconnected {
        body.push_str("<p>Disconnected. To reconnect, use a fresh independently verified provider session. This session cannot be rebound.</p>");
    } else if let Some(challenge) = &session.consent {
        let mut options = String::from(
            "<label>Connection<select name='connection' required><option value=''>Choose a connection</option>",
        );
        for c in &challenge.choices {
            options.push_str(&format!(
                "<option value='{}'>{} · workspace {}</option>",
                safe(&c.connection_id),
                safe(&c.alias),
                safe(&c.workspace_id[..c.workspace_id.len().min(8)])
            ));
        }
        options.push_str("</select></label>");
        body.push_str("<p>Review the connection and workspace before confirming. Nothing is selected by default.</p>");
        body.push_str(&form(
            "approve",
            csrf,
            &options,
            "Approve selected connection",
        ));
    } else {
        body.push_str(&form(
            "begin-consent",
            csrf,
            "",
            "Review available connections",
        ));
    }
    body.push_str("</section>");
    Ok(body)
}

fn required<'a>(fields: &'a HashMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .ok_or_else(|| anyhow!("field unavailable"))
}
fn perform(
    db: &mut Client,
    store: &mut Store,
    session: &mut BrowserSession,
    action: &str,
    fields: &HashMap<String, String>,
) -> Result<()> {
    let allowed: &[&str] = match action {
        "enrollment" | "begin-consent" | "disconnect" => &["csrf"],
        "create-workspace" => &["csrf", "alias"],
        "lookup-enrollment" => &["csrf", "reference"],
        "issue-invite" | "create-connection" => &["csrf", "workspace", "alias"],
        "accept-invite" => &["csrf", "invite"],
        "approve" => &["csrf", "connection"],
        _ => anyhow::bail!("action unavailable"),
    };
    ensure!(
        fields.keys().all(|k| allowed.contains(&k.as_str())),
        "unknown field"
    );
    let identity = session.fixture.identity(&store.config);
    match action {
        "enrollment" => {
            ensure!(store.enrollment.len() < 64, "lab reference capacity");
            let reference = random();
            store.enrollment.insert(
                digest(&reference),
                Enrollment {
                    subject: identity.subject.to_owned(),
                    label: session.fixture.display_name.clone(),
                    until: Instant::now() + Duration::from_secs(600),
                },
            );
            session.flash = Some(format!(
                "Enrollment reference: {reference}. Share only with the intended workspace owner."
            ));
        }
        "create-workspace" => {
            create_workspace(db, identity, required(fields, "alias")?)?;
            session.flash = Some("Workspace created.".into());
        }
        "lookup-enrollment" => {
            ensure!(
                workspaces(db, identity)?
                    .iter()
                    .any(|(_, _, role)| role == "owner"),
                "owner required"
            );
            let key = digest(required(fields, "reference")?);
            ensure!(store.enrollment.contains_key(&key), "reference unavailable");
            session.pending = Some(key);
        }
        "issue-invite" => {
            ensure!(store.invites.len() < 64, "lab invitation capacity");
            let key = session
                .pending
                .ok_or_else(|| anyhow!("review recipient first"))?;
            let target = store
                .enrollment
                .get(&key)
                .ok_or_else(|| anyhow!("reference unavailable"))?;
            let workspace = required(fields, "workspace")?;
            let invite = issue_invite(
                db,
                workspace,
                identity,
                VerifiedIdentity {
                    issuer: &store.config.issuer,
                    subject: &target.subject,
                },
                required(fields, "alias")?,
                600,
            )?;
            store.invites.insert(
                digest(&invite.code),
                InviteLocator {
                    workspace: workspace.to_owned(),
                    until: Instant::now() + Duration::from_secs(600),
                },
            );
            store.enrollment.remove(&key);
            session.pending = None;
            session.flash = Some(format!(
                "Invitation code: {}. Share only with the reviewed recipient.",
                invite.code
            ));
        }
        "accept-invite" => {
            let code = required(fields, "invite")?;
            let key = digest(code);
            let invite = store
                .invites
                .get(&key)
                .ok_or_else(|| anyhow!("invitation unavailable"))?;
            redeem_invite(db, &invite.workspace, identity, code)?;
            store.invites.remove(&key);
            session.flash = Some("Invitation accepted.".into());
        }
        "create-connection" => {
            let row=db.query_opt("SELECT id FROM managed_bridge.host_clients WHERE issuer=$1 AND client_id=$2 AND resource=$3 AND revoked_at IS NULL",
                &[&store.config.issuer,&session.fixture.client_id,&store.config.resource])?.ok_or_else(||anyhow!("host unavailable"))?;
            let host: String = row.get(0);
            create_connection(
                db,
                required(fields, "workspace")?,
                identity,
                &host,
                required(fields, "alias")?,
            )?;
            session.flash =
                Some("Assistant connection created. Review and approve it explicitly.".into());
        }
        "begin-consent" => {
            ensure!(
                !session.disconnected && session.consent.is_none(),
                "new provider session required"
            );
            match begin_consent(db, session.fixture.authorization(&store.config))? {
                ConsentOffer::Choose(challenge) => session.consent = Some(challenge),
                ConsentOffer::NeedsMembership => {
                    session.flash = Some("Join a workspace before connecting.".into())
                }
                ConsentOffer::NeedsConnection => {
                    session.flash = Some("Create your own connection before approving.".into())
                }
            }
        }
        "approve" => {
            let challenge = session
                .consent
                .as_ref()
                .ok_or_else(|| anyhow!("review connection first"))?;
            confirm_consent(
                db,
                session.fixture.authorization(&store.config),
                &challenge.id,
                &challenge.code,
                required(fields, "connection")?,
            )?;
            session.consent = None;
            session.flash = Some("Connection approval recorded.".into());
        }
        "disconnect" => {
            let grant =
                resolve_issuer_grant(db, session.fixture.authorization(&store.config).session)?;
            let workspace: String = db
                .query_one(
                    "SELECT workspace_id FROM managed_bridge.connections WHERE id=$1",
                    &[&grant.connection_id],
                )?
                .get(0);
            revoke_issuer_grant(db, &workspace, identity, &grant.grant_id)?;
            session.disconnected = true;
            session.flash = Some("Connection grant revoked.".into());
        }
        _ => unreachable!(),
    }
    Ok(())
}
