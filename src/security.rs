use crate::oauth::{OAuth, OAuthResult, UniqueStringMap, read_config_file};
use anyhow::{Result, bail, ensure};
use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, Uri, header, uri::Authority},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

#[derive(Clone)]
pub struct Principal(pub String);
#[derive(Clone)]
pub struct PublicOrigin(pub String);

#[derive(Clone)]
pub struct Security {
    tokens: Arc<BTreeMap<String, [u8; 32]>>,
    oauth: Option<Arc<OAuth>>,
    hosts: Arc<BTreeSet<String>>,
    pub public_origin: PublicOrigin,
    pub addr: SocketAddr,
    concurrency: Arc<Semaphore>,
}

const MAX_TOKEN_FILE: u64 = 128 * 1024;
const MAX_AGENTS: usize = 64;
const MAX_TOKEN_LEN: usize = 256;

fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}
fn valid_token(s: &str) -> bool {
    (32..=MAX_TOKEN_LEN).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
        })
}
pub(crate) fn valid_agent(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
pub(crate) fn authority(s: &str) -> Option<String> {
    if s.is_empty() || s.contains('@') {
        return None;
    }
    let a: Authority = s.parse().ok()?;
    let host = a.host();
    // Permit DNS names and IP literals only, no wildcard authorities.
    let ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok();
    if !ip
        && (!host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            || host
                .split('.')
                .any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-')))
    {
        return None;
    }
    if a.port().is_some() && a.port_u16().is_none_or(|p| p == 0) {
        return None;
    }
    Some(a.as_str().to_ascii_lowercase())
}
fn is_loopback_host(host: &str) -> bool {
    let Ok(a) = host.parse::<Authority>() else {
        return false;
    };
    let hostname = a.host().trim_start_matches('[').trim_end_matches(']');
    hostname.eq_ignore_ascii_case("localhost")
        || hostname.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}
fn validate_public_origin(
    s: &str,
    hosts: &BTreeSet<String>,
    local_http: bool,
) -> Result<PublicOrigin> {
    let u: Uri = s
        .parse()
        .map_err(|_| anyhow::anyhow!("BRIDGE_PUBLIC_URL must be a valid origin"))?;
    let scheme = u.scheme_str().unwrap_or("");
    let host = u
        .authority()
        .and_then(|a| authority(a.as_str()))
        .ok_or_else(|| anyhow::anyhow!("Invalid BRIDGE_PUBLIC_URL authority"))?;
    ensure!(
        u.path() == "/" && u.query().is_none(),
        "BRIDGE_PUBLIC_URL must be an origin without path or query"
    );
    ensure!(
        hosts.contains(&host),
        "BRIDGE_PUBLIC_URL authority must be in BRIDGE_ALLOWED_HOSTS"
    );
    ensure!(
        scheme == "https"
            || (local_http && scheme == "http" && hosts.iter().all(|h| is_loopback_host(h))),
        "BRIDGE_PUBLIC_URL must use HTTPS (HTTP only for explicit local-only mode)"
    );
    Ok(PublicOrigin(format!("{scheme}://{host}")))
}

impl Security {
    pub fn load() -> Result<Self> {
        let file = env::var("BRIDGE_TOKENS_FILE").ok();
        let inline = env::var("BRIDGE_TOKENS").ok();
        let bind: IpAddr = env::var("BRIDGE_BIND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1".into())
            .parse()
            .map_err(|_| anyhow::anyhow!("BRIDGE_BIND_ADDR must be an IP address"))?;
        let port: u16 = env::var("PORT").unwrap_or_else(|_| "8765".into()).parse()?;
        ensure!(port != 0, "PORT must be nonzero");
        let explicit_hosts = env::var("BRIDGE_ALLOWED_HOSTS").ok();
        let public_url = env::var("BRIDGE_PUBLIC_URL").ok();
        let insecure_http = match env::var("BRIDGE_ALLOW_INSECURE_LOCAL_HTTP").as_deref() {
            Ok("true") => true,
            Ok("false") | Err(env::VarError::NotPresent) => false,
            _ => bail!("BRIDGE_ALLOW_INSECURE_LOCAL_HTTP must be true or false"),
        };
        let mode = match env::var("BRIDGE_AUTH_MODE").as_deref() {
            Ok("bearer") | Err(env::VarError::NotPresent) => "bearer",
            Ok("oauth") => "oauth",
            Ok("mixed") => "mixed",
            _ => bail!("BRIDGE_AUTH_MODE must be bearer, oauth, or mixed"),
        };
        let oauth_enabled = mode != "bearer";
        let bearer_enabled = mode != "oauth";
        if !oauth_enabled {
            ensure!(
                [
                    "BRIDGE_OAUTH_ISSUER",
                    "BRIDGE_OAUTH_JWKS_FILE",
                    "BRIDGE_OAUTH_SUBJECTS_FILE"
                ]
                .iter()
                .all(|name| env::var_os(name).is_none()),
                "Set BRIDGE_AUTH_MODE=oauth or mixed to enable OAuth configuration"
            );
        }
        if oauth_enabled {
            ensure!(
                explicit_hosts.is_some() && public_url.is_some() && !insecure_http,
                "OAuth requires explicit allowed hosts and a public HTTPS URL"
            );
        }
        if bearer_enabled {
            ensure!(
                file.is_some() != inline.is_some(),
                "Configure exactly one of BRIDGE_TOKENS_FILE or BRIDGE_TOKENS"
            );
            if mode == "mixed" {
                ensure!(file.is_some(), "Mixed mode requires BRIDGE_TOKENS_FILE");
            }
        } else {
            ensure!(
                env::var_os("BRIDGE_TOKENS_FILE").is_none_or(|value| value.is_empty())
                    && env::var_os("BRIDGE_TOKENS").is_none_or(|value| value.is_empty()),
                "OAuth-only mode does not accept fixed bearer credentials"
            );
        }
        if !bind.is_loopback() {
            ensure!(
                (!bearer_enabled || file.is_some())
                    && explicit_hosts.is_some()
                    && public_url.is_some(),
                "Non-loopback bind requires a credential file, explicit allowed hosts and public URL"
            );
        }
        let tokens = if bearer_enabled {
            let bytes = if let Some(path) = file {
                read_config_file(&path, "BRIDGE_TOKENS_FILE", true)?
            } else {
                let value =
                    inline.ok_or_else(|| anyhow::anyhow!("Configure fixed bearer credentials"))?;
                ensure!(
                    value.len() as u64 <= MAX_TOKEN_FILE,
                    "BRIDGE_TOKENS too large"
                );
                value.into_bytes()
            };
            let UniqueStringMap(tokens) = serde_json::from_slice(&bytes).map_err(|_| {
                anyhow::anyhow!("Invalid token configuration: expected unique agent-to-token map")
            })?;
            ensure!(
                (1..=MAX_AGENTS).contains(&tokens.len())
                    && tokens.values().all(|s| valid_token(s))
                    && tokens.values().collect::<BTreeSet<_>>().len() == tokens.len(),
                "Configure 1–64 unique random bearer tokens of 32–256 characters"
            );
            ensure!(tokens.keys().all(|s| valid_agent(s)), "Invalid agent name");
            tokens
        } else {
            BTreeMap::new()
        };
        let hosts = if let Some(hosts) = explicit_hosts {
            let values = hosts
                .split(',')
                .map(|h| {
                    authority(h.trim())
                        .ok_or_else(|| anyhow::anyhow!("Invalid BRIDGE_ALLOWED_HOSTS authority"))
                })
                .collect::<Result<BTreeSet<_>>>()?;
            ensure!(
                !values.is_empty() && values.len() <= 32,
                "BRIDGE_ALLOWED_HOSTS requires 1–32 authorities"
            );
            values
        } else {
            BTreeSet::from([
                "127.0.0.1".into(),
                "localhost".into(),
                "[::1]".into(),
                format!("127.0.0.1:{port}"),
                format!("localhost:{port}"),
                format!("[::1]:{port}"),
            ])
        };
        ensure!(
            !insecure_http || hosts.iter().all(|h| is_loopback_host(h)),
            "Insecure local-only HTTP requires loopback hosts only"
        );
        let public_origin = if let Some(url) = public_url {
            validate_public_origin(&url, &hosts, insecure_http || bind.is_loopback())?
        } else {
            let local_url = format!("http://{}", SocketAddr::new(bind, port));
            // The default origin is based on the configured listener, never request headers.
            validate_public_origin(&local_url, &hosts, true)?
        };
        let oauth = if oauth_enabled {
            Some(Arc::new(OAuth::load(&public_origin.0)?))
        } else {
            None
        };
        let oauth_agents = oauth
            .as_ref()
            .map_or_else(BTreeSet::new, |auth| auth.agents());
        ensure!(
            tokens.keys().all(|name| !oauth_agents.contains(name)),
            "Fixed bearer and OAuth agent identities must be disjoint"
        );
        ensure!(
            (2..=MAX_AGENTS).contains(&(tokens.len() + oauth_agents.len())),
            "Configure 2–64 distinct enrolled agents"
        );
        Ok(Self {
            tokens: Arc::new(
                tokens
                    .into_iter()
                    .map(|(id, secret)| (id, token_digest(&secret)))
                    .collect(),
            ),
            oauth,
            hosts: Arc::new(hosts),
            public_origin,
            addr: SocketAddr::new(bind, port),
            concurrency: Arc::new(Semaphore::new(32)),
        })
    }
    pub fn agents(&self) -> BTreeSet<String> {
        let mut agents: BTreeSet<String> = self.tokens.keys().cloned().collect();
        if let Some(oauth) = &self.oauth {
            agents.extend(oauth.agents());
        }
        agents
    }
    pub fn hosts(&self) -> Vec<String> {
        self.hosts.iter().cloned().collect()
    }
    pub fn oauth_enabled(&self) -> bool {
        self.oauth.is_some()
    }
    fn authenticate(&self, headers: &HeaderMap) -> OAuthResult {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some((scheme, provided)) = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
        else {
            return OAuthResult::Invalid;
        };
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
            return OAuthResult::Invalid;
        }
        if valid_token(provided) && !self.tokens.is_empty() {
            let provided = token_digest(provided);
            // Compare all fixed-length digests; do not short-circuit by principal position.
            let mut agent = None;
            for (name, token) in self.tokens.iter() {
                if bool::from(token.ct_eq(&provided)) {
                    agent = Some(name.clone());
                }
            }
            if let Some(agent) = agent {
                return OAuthResult::Authenticated(agent);
            }
        }
        self.oauth
            .as_ref()
            .map_or(OAuthResult::Invalid, |auth| auth.authenticate(provided))
    }
    fn auth_challenge(&self, error: Option<&str>) -> String {
        self.oauth
            .as_ref()
            .map_or_else(|| "Bearer".to_owned(), |auth| auth.challenge(error))
    }
    fn valid_host(&self, req: &Request) -> bool {
        let mut values = req.headers().get_all(header::HOST).iter();
        let explicit = values.next();
        if values.next().is_some() {
            return false;
        }
        let from_uri = req.uri().authority().and_then(|a| authority(a.as_str()));
        let h = match explicit {
            Some(value) => {
                let Some(host) = value.to_str().ok().and_then(authority) else {
                    return false;
                };
                if from_uri.as_ref().is_some_and(|a| a != &host) {
                    return false;
                }
                host
            }
            None => match from_uri {
                Some(host) => host,
                None => return false,
            },
        };
        self.hosts.contains(&h)
    }
}

pub fn audit(
    agent: Option<&str>,
    transport: &'static str,
    action: &'static str,
    outcome: &'static str,
) {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    eprintln!(
        "{}",
        json!({"timestamp": timestamp,"event":"request","agent":agent,"transport":transport,"action":action,"outcome":outcome})
    );
}
pub fn tool_action(name: &str) -> &'static str {
    match name {
        "whoami" => "whoami",
        "read_inbox" => "read_inbox",
        "list_tasks" => "list_tasks",
        "get_task" => "get_task",
        "send_message" => "send_message",
        "create_task" => "create_task",
        "update_task" => "update_task",
        _ => "unknown",
    }
}
pub async fn authorize(State(security): State<Security>, mut req: Request, next: Next) -> Response {
    let transport = match req.uri().path() {
        "/healthz" => "health",
        "/.well-known/oauth-protected-resource" | "/.well-known/oauth-protected-resource/mcp" => {
            "oauth_metadata"
        }
        "/mcp" => "mcp",
        path if path.starts_with("/api/v1/") => "rest",
        path if path.starts_with("/agents/") => "a2a",
        _ => "unknown",
    };
    let denied = |status: StatusCode, action, message| {
        audit(None, transport, action, "rejected");
        (status, Json(json!({"error":message}))).into_response()
    };
    if req.headers().contains_key(header::ORIGIN) {
        return denied(StatusCode::FORBIDDEN, "origin", "Origin not allowed");
    }
    if !security.valid_host(&req) {
        return denied(StatusCode::FORBIDDEN, "host", "Host not allowed");
    }
    if transport == "health" && req.method() == axum::http::Method::GET {
        return StatusCode::OK.into_response();
    }
    if transport == "oauth_metadata" {
        let Some(oauth) = &security.oauth else {
            return denied(StatusCode::NOT_FOUND, "discovery", "OAuth is disabled");
        };
        if req.method() != axum::http::Method::GET {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET")],
                Json(json!({"error":"Method not allowed"})),
            )
                .into_response();
        }
        return Json(oauth.metadata()).into_response();
    }
    // Bound verification (including RSA signatures) as part of the request
    // concurrency limit before processing untrusted JWTs.
    let Ok(_permit) = security.concurrency.clone().try_acquire_owned() else {
        audit(None, transport, "limit", "rejected");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "1")],
            Json(json!({"error":"Server busy"})),
        )
            .into_response();
    };
    let agent = match security.authenticate(req.headers()) {
        OAuthResult::Authenticated(agent) => agent,
        OAuthResult::Invalid => {
            audit(None, transport, "authenticate", "rejected");
            let error = req
                .headers()
                .contains_key(header::AUTHORIZATION)
                .then_some("invalid_token");
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, security.auth_challenge(error))],
                Json(json!({"error":"Unauthorized"})),
            )
                .into_response();
        }
        OAuthResult::InsufficientScope => {
            audit(None, transport, "authenticate", "rejected");
            return (
                StatusCode::FORBIDDEN,
                [(
                    header::WWW_AUTHENTICATE,
                    security.auth_challenge(Some("insufficient_scope")),
                )],
                Json(json!({"error":"Insufficient scope"})),
            )
                .into_response();
        }
    };
    if transport == "mcp" && req.headers().contains_key("mcp-session-id") {
        audit(Some(&agent), transport, "session", "rejected");
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"MCP is stateless; session IDs are not accepted"})),
        )
            .into_response();
    }
    req.extensions_mut().insert(Principal(agent.clone()));
    req.extensions_mut().insert(security.public_origin.clone());
    let response = next.run(req).await;
    // Handler-level audit records application outcomes, including RPC errors on HTTP 200.
    audit(
        Some(&agent),
        transport,
        "http",
        if response.status().is_success() {
            "ok"
        } else {
            "error"
        },
    );
    response
}
