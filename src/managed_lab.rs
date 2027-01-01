//! Private loopback-only REST lab. This module is feature-gated and not used by
//! the existing production binary. No schema installation or external network.
use crate::{
    connections::resolve_connection,
    managed_auth::{ManagedVerifier, VerifiedAccess},
    managed_data::{
        self, CreateTask, InboxCursor, Message, SendMessage, Task, UpdateTask, WriteReceipt,
    },
};
use anyhow::{Result, anyhow, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use postgres::{Client, Config, NoTls};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{env, fs::File, io::Read, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

mod mcp;

pub struct LabConfig {
    verifier: ManagedVerifier,
    database: Config,
    port: u16,
    ui: Option<crate::managed_ui::UiConfig>,
    mcp_enabled: bool,
}

fn setting(name: &str) -> Result<String> {
    env::var(name).map_err(|_| anyhow!("lab configuration unavailable"))
}

fn read_jwks(path: &str) -> Result<Vec<u8>> {
    let initial = std::fs::metadata(path).map_err(|_| anyhow!("lab JWKS unavailable"))?;
    ensure!(initial.is_file(), "lab JWKS must be a regular file");
    let file = File::open(path).map_err(|_| anyhow!("lab JWKS unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| anyhow!("lab JWKS unavailable"))?;
    ensure!(metadata.is_file(), "lab JWKS must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o133 == 0,
            "lab JWKS permissions"
        );
    }
    let mut bytes = Vec::new();
    file.take(128 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("lab JWKS unavailable"))?;
    ensure!(bytes.len() <= 128 * 1024, "lab JWKS too large");
    Ok(bytes)
}

fn database_config(raw: &str, provider_probe: bool) -> Result<Config> {
    let url = Url::parse(raw).map_err(|_| anyhow!("disposable lab database required"))?;
    let prefix = if provider_probe {
        "/issuer_probe_"
    } else {
        "/managed_lab_"
    };
    let db = url.path().strip_prefix(prefix).unwrap_or("");
    ensure!(
        url.scheme() == "postgresql"
            && url.host_str() == Some("127.0.0.1")
            && url.port().is_some()
            && url.username() == "bridge_test"
            && url.query() == Some("sslmode=disable")
            && url.fragment().is_none()
            && (16..=32).contains(&db.len())
            && db.bytes().all(|b| b.is_ascii_hexdigit()),
        "disposable lab database required"
    );
    let mut config: Config = raw
        .parse()
        .map_err(|_| anyhow!("disposable lab database required"))?;
    config.connect_timeout(Duration::from_secs(3));
    Ok(config)
}

impl LabConfig {
    pub fn load() -> Result<Self> {
        ensure!(
            setting("BRIDGE_MANAGED_LAB_ENABLE")? == "true",
            "managed lab disabled"
        );
        let issuer = setting("BRIDGE_MANAGED_LAB_ISSUER")?;
        let resource = setting("BRIDGE_MANAGED_LAB_RESOURCE")?;
        let clients = setting("BRIDGE_MANAGED_LAB_CLIENTS")?
            .split(',')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let provider_probe = match env::var("BRIDGE_MANAGED_LAB_PROVIDER_PROBE").as_deref() {
            Ok("true") => true,
            Ok("false") | Err(_) => false,
            _ => anyhow::bail!("invalid lab provider setting"),
        };
        let mcp_enabled = match env::var("BRIDGE_MANAGED_LAB_MCP_ENABLE").as_deref() {
            Ok("true") => true,
            Ok("false") | Err(_) => false,
            _ => anyhow::bail!("invalid lab MCP setting"),
        };
        let jwks = read_jwks(&setting("BRIDGE_MANAGED_LAB_JWKS")?)?;
        let verifier = if provider_probe {
            ManagedVerifier::new_disposable_provider(&issuer, &resource, &clients, &jwks)?
        } else {
            ManagedVerifier::new(&issuer, &resource, &clients, &jwks)?
        };
        let ui = match env::var("BRIDGE_MANAGED_LAB_UI_ENABLE").as_deref() {
            Ok("true") => Some(crate::managed_ui::UiConfig::load(
                &read_jwks(&setting("BRIDGE_MANAGED_LAB_UI_FIXTURES")?)?,
                &issuer,
                &resource,
                &clients,
            )?),
            Ok("false") | Err(_) => None,
            _ => anyhow::bail!("invalid lab UI setting"),
        };
        ensure!(
            !provider_probe || (mcp_enabled && ui.is_none()),
            "disposable provider requires isolated MCP and no UI"
        );
        let database = database_config(&setting("BRIDGE_MANAGED_LAB_DB_URL")?, provider_probe)?;
        let port = setting("BRIDGE_MANAGED_LAB_PORT")?
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid lab port"))?;
        ensure!(port >= 1024, "invalid lab port");
        // Read-only startup check: never create or import a schema here.
        let mut client = database
            .connect(NoTls)
            .map_err(|_| anyhow!("lab DB unavailable"))?;
        let ready:bool=client.query_one("SELECT to_regclass('managed_bridge.connections') IS NOT NULL
            AND to_regclass('managed_bridge.requests') IS NOT NULL AND to_regclass('managed_bridge.wake_outbox') IS NOT NULL
            AND to_regclass('managed_bridge.issuer_grants') IS NOT NULL AND to_regclass('managed_bridge.authorization_choices') IS NOT NULL
            AND to_regclass('public.agent_bridge_schema_migrations') IS NULL",&[])
            .map_err(|_|anyhow!("lab DB unavailable"))?.get(0);
        ensure!(ready, "isolated staged schema required");
        Ok(Self {
            verifier,
            database,
            port,
            ui,
            mcp_enabled,
        })
    }

    /// Loopback is fixed, not operator-configurable; no production reverse proxy
    /// or deployment manifest is provided. Stop the process to disable ingress.
    pub async fn serve(self) -> Result<()> {
        let address = SocketAddr::from(([127, 0, 0, 1], self.port));
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .map_err(|_| anyhow!("lab listener unavailable"))?;
        let ui = self.ui.map(|config| {
            crate::managed_ui::router(config, self.database.clone(), address.to_string())
        });
        let state = LabState {
            verifier: self.verifier,
            database: self.database,
            expected_host: address.to_string(),
            slots: Arc::new(Semaphore::new(8)),
        };
        let app = Router::new()
            .route("/healthz", get(health))
            .route("/api/v1/{action}", post(action))
            .layer(DefaultBodyLimit::max(32 * 1024))
            .with_state(state.clone());
        let app = if self.mcp_enabled {
            app.merge(mcp::router(state)?)
        } else {
            app
        };
        let app = if let Some(ui) = ui {
            app.merge(ui)
        } else {
            app
        };
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|_| anyhow!("lab server unavailable"))
    }
}

#[derive(Clone)]
struct LabState {
    verifier: ManagedVerifier,
    database: Config,
    expected_host: String,
    slots: Arc<Semaphore>,
}

fn local_headers(headers: &HeaderMap, expected: &str) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    hosts.next().and_then(|h| h.to_str().ok()) == Some(expected)
        && hosts.next().is_none()
        && !headers.contains_key(header::ORIGIN)
        && !headers.contains_key("forwarded")
        && !headers.contains_key("x-forwarded-for")
        && !headers.contains_key("x-forwarded-host")
        && !headers.contains_key("x-forwarded-proto")
}

fn denied(code: StatusCode) -> Response {
    (code, Json(json!({"error":"lab request unavailable"}))).into_response()
}

async fn health(State(state): State<LabState>, headers: HeaderMap) -> Response {
    if !local_headers(&headers, &state.expected_host) {
        return denied(StatusCode::FORBIDDEN);
    }
    Json(json!({"ok":true,"mode":"managed-lab"})).into_response()
}

async fn action(
    State(state): State<LabState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: std::result::Result<Json<Value>, JsonRejection>,
) -> Response {
    if !local_headers(&headers, &state.expected_host) {
        return denied(StatusCode::FORBIDDEN);
    }
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return denied(StatusCode::UNAUTHORIZED);
    };
    if values.next().is_some() {
        return denied(StatusCode::UNAUTHORIZED);
    }
    let Some((scheme, token)) = value.split_once(' ') else {
        return denied(StatusCode::UNAUTHORIZED);
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return denied(StatusCode::UNAUTHORIZED);
    }
    let Ok(Json(body)) = body else {
        return denied(StatusCode::BAD_REQUEST);
    };
    let token = token.to_owned();
    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
        return denied(StatusCode::SERVICE_UNAVAILABLE);
    };
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let access = state
            .verifier
            .verify(&token)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        // PostgreSQL's sync client and its internal runtime are created and
        // dropped on this worker thread, never on the async request runtime.
        let mut client = state
            .database
            .connect(NoTls)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        client
            .batch_execute("SET statement_timeout='5s'; SET lock_timeout='4s'")
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        dispatch(&mut client, &access, &name, body)
    })
    .await;
    match result {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(code)) => denied(code),
        Err(_) => denied(StatusCode::SERVICE_UNAVAILABLE),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    limit: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    recipient: String,
    seq: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxRequest {
    after: Option<Cursor>,
    limit: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageRequest {
    recipient: String,
    body: String,
    task_id: Option<String>,
    request_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRequest {
    recipient: String,
    title: String,
    details: String,
    request_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskUpdate {
    task_id: String,
    status: String,
    note: String,
    request_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRead {
    task_id: String,
    limit: Option<i64>,
}

fn parse<T: serde::de::DeserializeOwned>(body: Value) -> std::result::Result<T, StatusCode> {
    serde_json::from_value(body).map_err(|_| StatusCode::BAD_REQUEST)
}
fn authorized<T>(result: Result<T>) -> std::result::Result<T, StatusCode> {
    result.map_err(|_| StatusCode::FORBIDDEN)
}
fn message(m: Message) -> Value {
    json!({"id":m.id,"sender":m.sender,"recipient":m.recipient,"task_id":m.task_id,"kind":m.kind,"body":m.body})
}
fn task(t: Task) -> Value {
    json!({"id":t.id,"sender":t.sender,"recipient":t.recipient,"title":t.title,"details":t.details,"status":t.status})
}
fn receipt(r: WriteReceipt) -> Value {
    json!({"message_id":r.message_id,"task_id":r.task_id,"status":r.status})
}

fn dispatch(
    client: &mut Client,
    access: &VerifiedAccess,
    name: &str,
    body: Value,
) -> std::result::Result<Value, StatusCode> {
    let grant = access.grant();
    match name {
        "whoami" => {
            let _: Empty = parse(body)?;
            let mut tx = client
                .transaction()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let connection = authorized(resolve_connection(&mut tx, grant))?;
            tx.commit().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            Ok(json!({"connection_id":connection.connection_id,"alias":connection.alias}))
        }
        "list_peers" => {
            let input: Limit = parse(body)?;
            let peers = authorized(managed_data::list_peers(
                client,
                grant,
                input.limit.unwrap_or(50),
            ))?;
            Ok(
                json!({"peers":peers.into_iter().map(|p|json!({"connection_id":p.connection_id,"alias":p.alias})).collect::<Vec<_>>()}),
            )
        }
        "read_inbox" => {
            let input: InboxRequest = parse(body)?;
            let after = input.after.map(|c| InboxCursor {
                recipient: c.recipient,
                seq: c.seq,
            });
            let inbox = authorized(managed_data::read_inbox(
                client,
                grant,
                after.as_ref(),
                input.limit.unwrap_or(50),
            ))?;
            Ok(
                json!({"messages":inbox.messages.into_iter().map(message).collect::<Vec<_>>(),"cursor":{"recipient":inbox.cursor.recipient,"seq":inbox.cursor.seq}}),
            )
        }
        "send_message" => {
            let input: MessageRequest = parse(body)?;
            let result = authorized(managed_data::send_message(
                client,
                grant,
                SendMessage {
                    recipient: &input.recipient,
                    body: &input.body,
                    task_id: input.task_id.as_deref(),
                    request_id: &input.request_id,
                },
            ))?;
            Ok(receipt(result))
        }
        "create_task" => {
            let input: TaskRequest = parse(body)?;
            let result = authorized(managed_data::create_task(
                client,
                grant,
                CreateTask {
                    recipient: &input.recipient,
                    title: &input.title,
                    details: &input.details,
                    request_id: &input.request_id,
                },
            ))?;
            Ok(receipt(result))
        }
        "update_task" => {
            let input: TaskUpdate = parse(body)?;
            let result = authorized(managed_data::update_task(
                client,
                grant,
                UpdateTask {
                    task_id: &input.task_id,
                    status: &input.status,
                    note: &input.note,
                    request_id: &input.request_id,
                },
            ))?;
            Ok(receipt(result))
        }
        "get_task" => {
            let input: TaskRead = parse(body)?;
            let result = authorized(managed_data::get_task(
                client,
                grant,
                &input.task_id,
                input.limit.unwrap_or(50),
            ))?;
            Ok(
                json!({"task":task(result.task),"messages":result.messages.into_iter().map(message).collect::<Vec<_>>()}),
            )
        }
        "list_tasks" => {
            let input: Limit = parse(body)?;
            let result = authorized(managed_data::list_tasks(
                client,
                grant,
                input.limit.unwrap_or(50),
            ))?;
            Ok(json!({"tasks":result.into_iter().map(task).collect::<Vec<_>>()}))
        }
        _ => Err(StatusCode::NOT_FOUND),
    }
}
