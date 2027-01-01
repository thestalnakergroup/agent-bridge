//! Optional MCP Events delivery. The recipient's durable inbox is the journal;
//! a delivery never includes the actual body, title, details, or credentials.
use crate::{
    database::{DbPool, WRITE_LOCK},
    observability::{event_delivery, lifecycle},
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use postgres::Transaction;
use reqwest::{Url, redirect::Policy};
use rmcp::{ErrorData, model::ErrorCode};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const MESSAGE: &str = "bridge.message.received";
const TASK: &str = "bridge.task.changed";
const MAX_TTL_MS: i64 = 3_600_000;
const MAX_SUBSCRIPTIONS: i64 = 8;
const MAX_ATTEMPTS: i32 = 8;
const EVENT_SCHEMA_LOCK: i64 = 0x4167_656e_7442_4556;

#[derive(Clone)]
pub struct EventService {
    pool: DbPool,
    agents: BTreeSet<String>,
    transport: Arc<dyn CallbackTransport>,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Filters {
    sender: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    mode: String,
    url: String,
    secret: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SubscriptionRequest {
    name: String,
    #[serde(default)]
    arguments: Filters,
    delivery: Delivery,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    ttl_ms: Option<i64>,
}
struct Callback {
    id: String,
    url: Url,
    key: Vec<u8>,
    previous_key: Option<Vec<u8>>,
}
struct CallbackResponse {
    status: u16,
    body: Vec<u8>,
}
trait CallbackTransport: Send + Sync {
    fn send(
        &self,
        callback: &Callback,
        id: &str,
        body: &[u8],
        verification: bool,
    ) -> Result<CallbackResponse>;
}
struct HttpsTransport;
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
fn timestamp(ms: i64) -> Result<String> {
    Ok(DateTime::<Utc>::from_timestamp_millis(ms)
        .ok_or_else(|| anyhow!("Invalid timestamp"))?
        .to_rfc3339())
}
fn schema() -> Value {
    let filters = json!({"type":"object","properties":{"sender":{"type":"string","description":"Only events from this enrolled peer; omit for all enrolled peers."}},"additionalProperties":false});
    let payload = json!({"type":"object","properties":{
        "messageId":{"type":"string"},"sequence":{"type":"integer"},"taskId":{"type":["string","null"]}
    },"required":["messageId","sequence","taskId"],"additionalProperties":false});
    json!({"events":[
        {"name":MESSAGE,"description":"A new message addressed to this authenticated agent. Read the inbox to retrieve its contents.","delivery":["webhook"],"inputSchema":filters,"payloadSchema":payload},
        {"name":TASK,"description":"A task request or lifecycle update addressed to this authenticated agent. Fetch the task through the authenticated tool.","delivery":["webhook"],"inputSchema":filters,"payloadSchema":payload}
    ]})
}
fn callback_url(raw: &str) -> Result<Url> {
    ensure!(raw.len() <= 4096, "Invalid callback URL");
    let url = Url::parse(raw)?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.port_or_known_default() == Some(443),
        "Callback requires HTTPS on port 443 without credentials or fragments"
    );
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("Missing callback host"))?;
    ensure!(
        host.contains('.')
            && !host.ends_with('.')
            && host.parse::<IpAddr>().is_err()
            && !host.contains(':')
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-'),
        "Callback requires a DNS hostname"
    );
    Ok(url)
}
fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}
fn public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, _, _, _, _, _, _] = ip.segments();
    // Public global unicast only; exclude transition, documentation and special ranges.
    (0x2000..0x4000).contains(&a)
        && a != 0x2002
        && a != 0x3fff
        && !(a == 0x2001 && (b <= 0x1ff || b == 0xdb8))
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => public_v6(ip),
    }
}
fn signing_key(secret: &str) -> Result<Vec<u8>> {
    let key = STANDARD.decode(
        secret
            .strip_prefix("whsec_")
            .ok_or_else(|| anyhow!("Invalid signing secret"))?,
    )?;
    ensure!((24..=64).contains(&key.len()), "Invalid signing secret");
    Ok(key)
}
fn signature(key: &[u8], id: &str, ts: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC supports any key length");
    mac.update(format!("{id}.{ts}.").as_bytes());
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}
fn digest_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn subscription_id(owner: &str, url: &Url, name: &str, sender: &Option<String>) -> String {
    let identity = json!([owner, url.as_str(), name, sender]).to_string();
    format!("sub_{}", digest_hex(identity.as_bytes()))
}
impl CallbackTransport for HttpsTransport {
    fn send(
        &self,
        callback: &Callback,
        id: &str,
        body: &[u8],
        verification: bool,
    ) -> Result<CallbackResponse> {
        ensure!(body.len() <= 256 * 1024, "Event payload too large");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(async {
            let host = callback
                .url
                .host_str()
                .ok_or_else(|| anyhow!("Invalid callback host"))?;
            let addresses =
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host, 443)))
                    .await??
                    .collect::<Vec<_>>();
            ensure!(
                !addresses.is_empty() && addresses.iter().all(|address| public_ip(address.ip())),
                "Callback resolved to prohibited address"
            );
            // Pin the checked addresses in a new client for each delivery. No environment
            // proxies, redirect or DNS rebinding path; normal TLS hostname validation.
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(7))
                .resolve_to_addrs(host, &addresses)
                .build()?;
            let ts = now_ms() / 1000;
            let mut signatures = signature(&callback.key, id, ts, body);
            if let Some(previous) = &callback.previous_key {
                signatures.push(' ');
                signatures.push_str(&signature(previous, id, ts, body));
            }
            let mut response = client
                .post(callback.url.clone())
                .header("content-type", "application/json")
                .header("webhook-id", id)
                .header("webhook-timestamp", ts.to_string())
                .header("webhook-signature", signatures)
                .header("x-mcp-subscription-id", &callback.id)
                .body(body.to_vec())
                .send()
                .await?;
            let status = response.status().as_u16();
            let mut bytes = Vec::new();
            if verification && (200..300).contains(&status) {
                while let Some(chunk) = response.chunk().await? {
                    ensure!(
                        bytes.len() + chunk.len() <= 4096,
                        "Callback response too large"
                    );
                    bytes.extend_from_slice(&chunk);
                }
            }
            Ok(CallbackResponse {
                status,
                body: bytes,
            })
        });
        runtime.shutdown_timeout(Duration::from_millis(100));
        result
    }
}
impl EventService {
    pub fn enabled() -> Result<bool> {
        match std::env::var("BRIDGE_EVENTS_ENABLED").as_deref() {
            Ok("true") => Ok(true),
            Ok("false") | Err(std::env::VarError::NotPresent) => Ok(false),
            _ => anyhow::bail!("Invalid BRIDGE_EVENTS_ENABLED"),
        }
    }
    pub fn new(pool: DbPool, agents: BTreeSet<String>) -> Result<Self> {
        Self::with_transport(pool, agents, Arc::new(HttpsTransport))
    }
    fn with_transport(
        pool: DbPool,
        agents: BTreeSet<String>,
        transport: Arc<dyn CallbackTransport>,
    ) -> Result<Self> {
        let mut db = pool.get()?;
        let mut tx = db.transaction()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&EVENT_SCHEMA_LOCK])?;
        tx.batch_execute(include_str!("events.sql"))?;
        tx.commit()?;
        Ok(Self {
            pool,
            agents,
            transport,
        })
    }
    fn parse(&self, owner: &str, params: Value) -> Result<(SubscriptionRequest, Url, String)> {
        let req: SubscriptionRequest = serde_json::from_value(params)?;
        ensure!(
            self.agents.contains(owner) && matches!(req.name.as_str(), MESSAGE | TASK),
            "Unknown event"
        );
        ensure!(
            req.arguments
                .sender
                .as_ref()
                .is_none_or(|s| s != owner && self.agents.contains(s)),
            "Invalid sender filter"
        );
        ensure!(
            req.delivery.mode == "webhook",
            "Only webhook delivery supported"
        );
        let url = callback_url(&req.delivery.url)?;
        let id = subscription_id(owner, &url, &req.name, &req.arguments.sender);
        Ok((req, url, id))
    }
    pub fn call(
        &self,
        owner: &str,
        method: &str,
        params: Value,
    ) -> std::result::Result<Value, ErrorData> {
        let invalid = || ErrorData::invalid_params("Invalid event subscription parameters", None);
        let internal = || ErrorData::internal_error("Event store operation failed", None);
        if method == "events/list" {
            if !self.agents.contains(owner)
                || !(params.is_null() || params == json!({}) || params == json!({"cursor":null}))
            {
                return Err(invalid());
            }
            return Ok(schema());
        }
        if !matches!(method, "events/subscribe" | "events/unsubscribe") {
            return Err(ErrorData::new(
                ErrorCode::METHOD_NOT_FOUND,
                "Method not found",
                None,
            ));
        }
        let (req, url, id) = self.parse(owner, params).map_err(|_| invalid())?;
        if method == "events/unsubscribe" {
            let mut db = self.pool.get().map_err(|_| internal())?;
            db.execute(
                "DELETE FROM mcp_event_subscriptions WHERE id=$1 AND owner=$2",
                &[&id, &owner],
            )
            .map_err(|_| internal())?;
            return Ok(json!({}));
        }
        let key = signing_key(req.delivery.secret.as_deref().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let requested_cursor = req
            .cursor
            .as_ref()
            .map(|c| c.parse::<i64>())
            .transpose()
            .map_err(|_| invalid())?;
        if requested_cursor.is_some_and(|c| c < 0) || req.ttl_ms.is_some_and(|t| t <= 0) {
            return Err(invalid());
        }
        let ttl = req.ttl_ms.unwrap_or(MAX_TTL_MS).clamp(1000, MAX_TTL_MS);
        // Verify before sending application data. Failure does not replace a valid subscription.
        let callback = Callback {
            id: id.clone(),
            url,
            key,
            previous_key: None,
        };
        let challenge = Uuid::new_v4().simple().to_string();
        let verify_id = format!("verify_{}", Uuid::new_v4().simple());
        let body = json!({"type":"verification","challenge":challenge}).to_string();
        let verified = self
            .transport
            .send(&callback, &verify_id, body.as_bytes(), true)
            .ok()
            .is_some_and(|r| {
                (200..300).contains(&r.status)
                    && serde_json::from_slice::<Value>(&r.body)
                        .ok()
                        .and_then(|v| v["challenge"].as_str().map(str::to_owned))
                        .is_some_and(|c| bool::from(c.as_bytes().ct_eq(challenge.as_bytes())))
            });
        if !verified {
            return Err(ErrorData::new(
                ErrorCode(-32015),
                "Callback verification failed",
                Some(json!({"reason":"challenge_failed"})),
            ));
        }
        self.save(owner, req, callback, requested_cursor, ttl)
            .map_err(|_| internal())
    }
    fn save(
        &self,
        owner: &str,
        req: SubscriptionRequest,
        callback: Callback,
        requested: Option<i64>,
        ttl: i64,
    ) -> Result<Value> {
        let mut db = self.pool.get()?;
        let mut tx = db.transaction()?;
        // Serialize subscription creation with the inbox journal so the initial
        // cursor cannot miss a concurrently committed write.
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&EVENT_SCHEMA_LOCK])?;
        let now = now_ms();
        let existing = tx.query_opt("SELECT cursor, signing_key, expires_at, previous_key, previous_key_until FROM mcp_event_subscriptions WHERE id=$1 AND owner=$2 FOR UPDATE", &[&callback.id,&owner])?;
        let count: i64 = tx
            .query_one(
                "SELECT count(*) FROM mcp_event_subscriptions WHERE owner=$1 AND expires_at>$2",
                &[&owner, &now],
            )?
            .get(0);
        ensure!(
            existing
                .as_ref()
                .is_some_and(|row| row.get::<_, i64>(2) > now)
                || count < MAX_SUBSCRIPTIONS,
            "Subscription limit"
        );
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&WRITE_LOCK])?;
        let latest: i64 = tx
            .query_one(
                "SELECT COALESCE(max(seq),0) FROM messages WHERE recipient=$1",
                &[&owner],
            )?
            .get(0);
        ensure!(
            requested.is_none_or(|cursor| cursor <= latest),
            "Invalid cursor"
        );
        let (cursor, previous, previous_until): (i64, Option<Vec<u8>>, Option<i64>) = match existing
        {
            Some(row) => {
                let saved: i64 = row.get(0);
                let prior: Vec<u8> = row.get(1);
                let (previous, until) = if prior != callback.key {
                    (Some(prior), Some(now + 300_000))
                } else {
                    let until: Option<i64> = row.get(4);
                    (
                        row.get::<_, Option<Vec<u8>>>(3)
                            .filter(|_| until.is_some_and(|t| t > now)),
                        until.filter(|t| *t > now),
                    )
                };
                (requested.map_or(saved, |r| r.min(saved)), previous, until)
            }
            None => (requested.unwrap_or(latest), None, None),
        };
        let expiry = now + ttl;
        tx.execute("INSERT INTO mcp_event_subscriptions(id,owner,event_name,sender,callback,signing_key,previous_key,previous_key_until,expires_at,cursor,attempts,next_attempt,disabled)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,0,0,FALSE)
          ON CONFLICT(id) DO UPDATE SET signing_key=EXCLUDED.signing_key,previous_key=EXCLUDED.previous_key,previous_key_until=EXCLUDED.previous_key_until,expires_at=EXCLUDED.expires_at,cursor=EXCLUDED.cursor,attempts=0,next_attempt=0,disabled=FALSE",
          &[&callback.id,&owner,&req.name,&req.arguments.sender,&callback.url.as_str(),&callback.key,&previous,&previous_until,&expiry,&cursor])?;
        tx.commit()?;
        Ok(
            json!({"id":callback.id,"refreshBefore":timestamp(expiry)?,"cursor":cursor.to_string(),"truncated":false}),
        )
    }
    fn prune(&self, tx: &mut Transaction<'_>, now: i64, agents: &[String]) -> Result<()> {
        tx.execute("DELETE FROM mcp_event_subscriptions WHERE id IN (SELECT id FROM mcp_event_subscriptions WHERE expires_at <= $1 OR NOT(owner=ANY($2)) OR (sender IS NOT NULL AND NOT(sender=ANY($2))) FOR UPDATE SKIP LOCKED)", &[&now,&agents])?;
        tx.execute("UPDATE mcp_event_subscriptions SET previous_key=NULL,previous_key_until=NULL WHERE id IN (SELECT id FROM mcp_event_subscriptions WHERE previous_key_until<=$1 FOR UPDATE SKIP LOCKED)", &[&now])?;
        Ok(())
    }
    // A single matching inbox item is read under a subscription row lock.
    // No message write needs this lock. It serializes delivery across replicas
    // and makes unsubscribe complete only after any in-flight delivery ends.
    fn deliver_one(&self) -> Result<bool> {
        let mut db = self.pool.get()?;
        let mut tx = db.transaction()?;
        let now = now_ms();
        let agents: Vec<String> = self.agents.iter().cloned().collect();
        self.prune(&mut tx, now, &agents)?;
        let row = tx.query_opt("SELECT s.id,s.event_name,s.callback,s.signing_key,s.previous_key,s.previous_key_until,s.attempts,
            m.seq,m.id,m.task_id,m.created
          FROM mcp_event_subscriptions s CROSS JOIN LATERAL (
            SELECT seq,id,task_id,created FROM messages
            WHERE recipient=s.owner AND seq>s.cursor AND sender=ANY($2)
              AND (s.sender IS NULL OR sender=s.sender)
              AND ((s.event_name='bridge.message.received' AND kind='message') OR
                   (s.event_name='bridge.task.changed' AND kind IN ('task_requested','task_accepted','task_declined','task_in_progress','task_needs_input','task_completed','task_canceled')))
            ORDER BY seq LIMIT 1
          ) m WHERE s.expires_at>$1 AND s.next_attempt<=$1 AND NOT s.disabled AND s.owner=ANY($2)
          ORDER BY s.next_attempt,m.seq,s.id LIMIT 1 FOR UPDATE OF s SKIP LOCKED", &[&now,&agents])?;
        let Some(r) = row else {
            tx.commit()?;
            return Ok(false);
        };
        let id: String = r.get(0);
        let name: String = r.get(1);
        let url: String = r.get(2);
        let key: Vec<u8> = r.get(3);
        let previous: Option<Vec<u8>> = r.get(4);
        let previous_until: Option<i64> = r.get(5);
        let attempts: i32 = r.get(6);
        let seq: i64 = r.get(7);
        let message: String = r.get(8);
        let task: Option<String> = r.get(9);
        let created: f64 = r.get(10);
        let event_id = format!("evt_{}", digest_hex(format!("{id}:{message}").as_bytes()));
        let payload =
            json!({"eventId":event_id,"name":name,"timestamp":timestamp((created*1000.0) as i64)?,
            "data":{"messageId":message,"sequence":seq,"taskId":task},"cursor":seq.to_string()})
            .to_string();
        let callback = Callback {
            id: id.clone(),
            url: callback_url(&url)?,
            key,
            previous_key: previous.filter(|_| previous_until.is_some_and(|t| t > now)),
        };
        let delivery_started = std::time::Instant::now();
        let status = self
            .transport
            .send(&callback, &event_id, payload.as_bytes(), false)
            .ok()
            .map(|r| r.status);
        let action = match status {
            Some(200..=299) => {
                tx.execute("UPDATE mcp_event_subscriptions SET cursor=GREATEST(cursor,$1),attempts=0,next_attempt=0 WHERE id=$2", &[&seq,&id])?;
                ("event_delivered", "ok", None)
            }
            Some(410) => {
                tx.execute("DELETE FROM mcp_event_subscriptions WHERE id=$1", &[&id])?;
                ("event_unsubscribed", "ok", None)
            }
            None | Some(408 | 429 | 500..=599) if attempts + 1 < MAX_ATTEMPTS => {
                let due = now_ms() + (1000_i64 << attempts).min(300_000);
                tx.execute("UPDATE mcp_event_subscriptions SET attempts=attempts+1,next_attempt=$1 WHERE id=$2", &[&due,&id])?;
                ("event_retry", "error", Some("transient_callback"))
            }
            _ => {
                // Do not skip an unacknowledged message. Refresh can explicitly
                // resume from the saved cursor after correcting the endpoint.
                tx.execute(
                    "UPDATE mcp_event_subscriptions SET disabled=TRUE WHERE id=$1",
                    &[&id],
                )?;
                (
                    "event_paused",
                    "error",
                    Some("callback_rejected_or_exhausted"),
                )
            }
        };
        tx.commit()?;
        event_delivery(
            action.0,
            action.1,
            action.2,
            &event_id,
            status,
            attempts + 1,
            delivery_started.elapsed(),
        );
        Ok(true)
    }
    pub fn start_worker(&self) {
        let service = self.clone();
        tokio::spawn(async move {
            loop {
                let s = service.clone();
                match tokio::task::spawn_blocking(move || s.deliver_one()).await {
                    Ok(Ok(true)) => continue,
                    Ok(Ok(false)) => {}
                    _ => lifecycle("event_worker", "error", Some("event_store")),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgres_adapter::{PostgresAdapter, tests::Fixture};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    };
    #[derive(Default)]
    struct TestTransport {
        delivered: Mutex<Vec<(String, Value)>>,
        codes: Mutex<Vec<u16>>,
        reject_challenge: AtomicBool,
    }
    impl CallbackTransport for TestTransport {
        fn send(
            &self,
            callback: &Callback,
            id: &str,
            body: &[u8],
            verification: bool,
        ) -> Result<CallbackResponse> {
            let value: Value = serde_json::from_slice(body)?;
            if verification {
                let body = if self.reject_challenge.load(Ordering::Relaxed) {
                    b"{}".to_vec()
                } else {
                    json!({"challenge":value["challenge"]})
                        .to_string()
                        .into_bytes()
                };
                return Ok(CallbackResponse { status: 200, body });
            }
            assert_eq!(value["eventId"], id);
            assert!(
                value["data"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .all(|k| matches!(k.as_str(), "messageId" | "sequence" | "taskId"))
            );
            self.delivered
                .lock()
                .unwrap()
                .push((callback.id.clone(), value));
            let mut codes = self.codes.lock().unwrap();
            Ok(CallbackResponse {
                status: if codes.is_empty() {
                    200
                } else {
                    codes.remove(0)
                },
                body: vec![],
            })
        }
    }
    fn params(event: &str, sender: &str, cursor: Option<&str>) -> Value {
        json!({"name":event,"arguments":{"sender":sender},"delivery":{"mode":"webhook","url":"https://callback.example.com/wake","secret":format!("whsec_{}",STANDARD.encode([7;32]))},"cursor":cursor,"ttlMs":600000})
    }
    #[test]
    fn callback_validation_and_signatures() -> Result<()> {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.1.1.1",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
            "3fff::1",
        ] {
            assert!(!public_ip(ip.parse()?), "unsafe {ip}");
        }
        assert!(public_ip("8.8.8.8".parse()?));
        assert!(public_ip("2606:4700:4700::1111".parse()?));
        for url in [
            "http://callback.example.com",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://[::1]",
            "https://localhost",
            "https://user:pass@callback.example.com",
            "https://callback.example.com:8443",
            "https://callback.example.com/#fragment",
        ] {
            assert!(callback_url(url).is_err(), "unsafe {url}");
        }
        assert!(callback_url("https://callback.example.com/path?opaque=1").is_ok());
        assert!(signing_key("whsec_abc").is_err());
        assert_eq!(
            signing_key(&format!("whsec_{}", STANDARD.encode([7; 32])))?,
            vec![7; 32]
        );
        assert_eq!(
            signature(&[7; 32], "evt_test", 1234567890, b"{}"),
            "v1,vNiCRUho3ZKarxQuqrrEdm57bkWaMh22uSBqnQgB5bk="
        );
        Ok(())
    }
    #[test]
    fn recipient_scope_retries_resume_unsubscribe_and_revocation() -> Result<()> {
        let fixture = Fixture::new()?;
        let pool = fixture.pool()?;
        let agents = BTreeSet::from(["alice".to_owned(), "bob".to_owned(), "carol".to_owned()]);
        let transport = Arc::new(TestTransport::default());
        let service =
            EventService::with_transport(pool.clone(), agents.clone(), transport.clone())?;
        let adapter = PostgresAdapter::new(pool.clone(), agents.clone())?;
        adapter.call(
            "alice",
            "send_message",
            json!({"recipient":"bob","body":"historical","request_id":"old"}),
        )?;
        transport.reject_challenge.store(true, Ordering::Relaxed);
        assert_eq!(
            service
                .call("bob", "events/subscribe", params(MESSAGE, "alice", None))
                .unwrap_err()
                .code,
            ErrorCode(-32015)
        );
        transport.reject_challenge.store(false, Ordering::Relaxed);
        let sub = service.call("bob", "events/subscribe", params(MESSAGE, "alice", None))?;
        assert_eq!(sub["cursor"], "1");
        assert_eq!(
            sub["id"],
            service.call("bob", "events/subscribe", params(MESSAGE, "alice", None))?["id"]
        );
        assert!(
            service
                .call("bob", "events/subscribe", params(MESSAGE, "unknown", None))
                .is_err()
        );
        let task_sub = service.call("bob", "events/subscribe", params(TASK, "alice", None))?;
        assert_ne!(sub["id"], task_sub["id"]);
        // A third party cannot remove Bob's subscription, even with the same callback and filter.
        assert!(
            service
                .call(
                    "carol",
                    "events/unsubscribe",
                    params(MESSAGE, "alice", None)
                )
                .is_ok()
        );
        let msg = adapter.call(
            "alice",
            "send_message",
            json!({"recipient":"bob","body":"private synthetic text","request_id":"m1"}),
        )?;
        assert_eq!(
            msg,
            adapter.call(
                "alice",
                "send_message",
                json!({"recipient":"bob","body":"private synthetic text","request_id":"m1"})
            )?
        );
        adapter.call(
            "alice",
            "send_message",
            json!({"recipient":"carol","body":"other recipient","request_id":"m2"}),
        )?;
        adapter.call(
            "carol",
            "send_message",
            json!({"recipient":"bob","body":"filtered peer","request_id":"m3"}),
        )?;
        adapter.call("alice","create_task",json!({"recipient":"bob","title":"private title","details":"private details","request_id":"t1"}))?;
        transport.codes.lock().unwrap().push(503);
        assert!(service.deliver_one()?); // First message retries, without moving cursor.
        assert!(service.deliver_one()?); // Task is independent of the retry.
        // Simulate restart and retry eligibility without sleeping.
        let restarted =
            EventService::with_transport(fixture.pool()?, agents.clone(), transport.clone())?;
        pool.get()?
            .execute("UPDATE mcp_event_subscriptions SET next_attempt=0", &[])?;
        assert!(restarted.deliver_one()?);
        assert!(!restarted.deliver_one()?);
        let sent = transport.delivered.lock().unwrap().clone();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0], sent[2]); // Stable event ID/body across retry and restart.
        assert_eq!(sent[0].1["data"]["messageId"], msg["message_id"]);
        assert_eq!(sent[1].1["name"], TASK);
        assert!(!serde_json::to_string(&sent)?.contains("private"));
        let replay = restarted.call(
            "bob",
            "events/subscribe",
            params(MESSAGE, "alice", Some("1")),
        )?;
        assert_eq!(replay["id"], sub["id"]);
        assert!(restarted.deliver_one()?);
        assert_eq!(transport.delivered.lock().unwrap()[3], sent[0]);
        restarted.call("bob", "events/unsubscribe", params(MESSAGE, "alice", None))?;
        restarted.call("bob", "events/unsubscribe", params(TASK, "alice", None))?;
        adapter.call(
            "alice",
            "send_message",
            json!({"recipient":"bob","body":"after unsubscribe","request_id":"m4"}),
        )?;
        assert!(!restarted.deliver_one()?);
        service.call("bob", "events/subscribe", params(MESSAGE, "alice", None))?;
        adapter.call(
            "alice",
            "send_message",
            json!({"recipient":"bob","body":"after revocation","request_id":"m5"}),
        )?;
        let revoked = EventService::with_transport(
            pool,
            BTreeSet::from(["alice".to_owned(), "carol".to_owned()]),
            transport,
        )?;
        assert!(!revoked.deliver_one()?);
        Ok(())
    }

    #[test]
    fn terminal_responses_and_expiration() -> Result<()> {
        let fixture = Fixture::new()?;
        let pool = fixture.pool()?;
        let agents = BTreeSet::from(["alice".to_owned(), "bob".to_owned()]);
        let transport = Arc::new(TestTransport::default());
        let service =
            EventService::with_transport(pool.clone(), agents.clone(), transport.clone())?;
        let adapter = PostgresAdapter::new(pool.clone(), agents)?;
        let sub = service.call("bob", "events/subscribe", params(MESSAGE, "alice", None))?;
        adapter.call(
            "alice",
            "send_message",
            json!({"recipient":"bob","body":"synthetic","request_id":"first"}),
        )?;
        transport.codes.lock().unwrap().push(413);
        assert!(service.deliver_one()?);
        assert!(!service.deliver_one()?);
        let saved = pool.get()?.query_one(
            "SELECT cursor,disabled FROM mcp_event_subscriptions WHERE id=$1",
            &[&sub["id"].as_str()],
        )?;
        assert_eq!(saved.get::<_, i64>(0), 0);
        assert!(saved.get::<_, bool>(1));
        service.call("bob", "events/subscribe", params(MESSAGE, "alice", None))?;
        transport.codes.lock().unwrap().push(410);
        assert!(service.deliver_one()?);
        assert!(!service.deliver_one()?);
        assert!(
            pool.get()?
                .query_opt(
                    "SELECT id FROM mcp_event_subscriptions WHERE id=$1",
                    &[&sub["id"].as_str()]
                )?
                .is_none()
        );
        service.call("bob", "events/subscribe", params(MESSAGE, "alice", None))?;
        pool.get()?
            .execute("UPDATE mcp_event_subscriptions SET expires_at=0", &[])?;
        adapter.call(
            "alice",
            "send_message",
            json!({"recipient":"bob","body":"expired","request_id":"second"}),
        )?;
        assert!(!service.deliver_one()?);
        assert_eq!(
            pool.get()?
                .query_one("SELECT count(*) FROM mcp_event_subscriptions", &[])?
                .get::<_, i64>(0),
            0
        );
        Ok(())
    }
}
