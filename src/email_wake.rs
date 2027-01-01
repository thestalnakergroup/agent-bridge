//! Notification-only email adapter. Destinations are operator-configured; there
//! is no tool, external request or message content that can choose an address.
use crate::{
    database::{DbPool, WRITE_LOCK},
    oauth::read_config_file,
    observability::{event_delivery, lifecycle},
};
use anyhow::{Result, anyhow, ensure};
use aws_sdk_sesv2::{
    Client,
    config::{Region, retry::RetryConfig, timeout::TimeoutConfig},
    types::{Body, Content, Destination, EmailContent, Message},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const ROUTE_LOCK: i64 = 0x4167_656e_7442_454d;
const MAX_ATTEMPTS: i32 = 6;
const COOLDOWN_MS: i64 = 15_000;
pub const SUBJECT: &str = "Agent Bridge: new shared message";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    from: String,
    region: String,
    routes: Vec<Route>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    sender: String,
    recipient: String,
    address: String,
}
#[derive(Clone)]
struct DestinationRoute {
    id: String,
    route: Route,
}
#[derive(Clone)]
pub struct EmailWake {
    pool: DbPool,
    from: String,
    routes: Vec<DestinationRoute>,
    transport: Arc<dyn EmailTransport>,
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SendOutcome {
    Accepted,
    Retry,
    Pause,
}
pub(crate) trait EmailTransport: Send + Sync {
    fn send(&self, from: &str, to: &str, subject: &str, body: &str) -> SendOutcome;
}
struct SesTransport {
    client: Client,
    runtime: tokio::runtime::Handle,
}
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
fn valid_address(address: &str) -> bool {
    if address.len() > 254 || !address.is_ascii() {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'_' | b'-'))
        && domain.contains('.')
        && domain.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
impl Config {
    pub fn load(agents: &BTreeSet<String>) -> Result<Option<Self>> {
        match std::env::var("BRIDGE_EMAIL_WAKE_ENABLED").as_deref() {
            Ok("false") | Err(std::env::VarError::NotPresent) => return Ok(None),
            Ok("true") => {}
            _ => anyhow::bail!("Invalid BRIDGE_EMAIL_WAKE_ENABLED"),
        }
        let file = std::env::var("BRIDGE_EMAIL_WAKE_CONFIG_FILE").ok();
        let inline = std::env::var("BRIDGE_EMAIL_WAKE_CONFIG").ok();
        ensure!(
            file.is_some() != inline.is_some(),
            "Configure exactly one email wake configuration source"
        );
        let raw = if let Some(path) = file {
            read_config_file(&path, "BRIDGE_EMAIL_WAKE_CONFIG_FILE", true)?
        } else {
            inline.unwrap().into_bytes()
        };
        ensure!(raw.len() <= 16384, "Email wake configuration too large");
        let config: Self = serde_json::from_slice(&raw)
            .map_err(|_| anyhow!("Invalid email wake configuration"))?;
        config.validate(agents)?;
        Ok(Some(config))
    }
    fn validate(&self, agents: &BTreeSet<String>) -> Result<()> {
        ensure!(
            valid_address(&self.from),
            "Invalid notification From address"
        );
        // A normal AWS region identifier, not a custom endpoint or URL.
        ensure!(
            (6..=32).contains(&self.region.len())
                && self
                    .region
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && self.region.split('-').count() >= 3
                && self.region.split('-').all(|part| !part.is_empty())
                && self
                    .region
                    .rsplit('-')
                    .next()
                    .is_some_and(|part| part.bytes().all(|b| b.is_ascii_digit())),
            "Invalid SES region"
        );
        ensure!(
            (1..=32).contains(&self.routes.len()),
            "Configure 1–32 approved email routes"
        );
        let mut recipients = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for route in &self.routes {
            ensure!(
                route.sender != route.recipient
                    && agents.contains(&route.sender)
                    && agents.contains(&route.recipient),
                "Email route requires two distinct enrolled agents"
            );
            ensure!(
                valid_address(&route.address) && !route.address.eq_ignore_ascii_case(&self.from),
                "Invalid notification destination"
            );
            ensure!(
                recipients.insert(&route.recipient)
                    && addresses.insert(route.address.to_ascii_lowercase()),
                "Use one approved route per recipient and mailbox"
            );
        }
        Ok(())
    }
    pub async fn transport(&self) -> Arc<dyn EmailTransport> {
        // ECS uses its scoped task role through the standard SDK credential
        // provider chain. The SDK does not require or persist SMTP credentials.
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(Region::new(self.region.clone()))
            .retry_config(RetryConfig::standard().with_max_attempts(1))
            .timeout_config(
                TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(8))
                    .operation_attempt_timeout(Duration::from_secs(7))
                    .build(),
            )
            .load()
            .await;
        Arc::new(SesTransport {
            client: Client::new(&config),
            runtime: tokio::runtime::Handle::current(),
        })
    }
}
impl EmailTransport for SesTransport {
    fn send(&self, from: &str, to: &str, subject: &str, body: &str) -> SendOutcome {
        let Ok(subject) = Content::builder().data(subject).charset("UTF-8").build() else {
            return SendOutcome::Pause;
        };
        let Ok(text) = Content::builder().data(body).charset("UTF-8").build() else {
            return SendOutcome::Pause;
        };
        let message = Message::builder()
            .subject(subject)
            .body(Body::builder().text(text).build())
            .build();
        let result = self.runtime.block_on(
            self.client
                .send_email()
                .from_email_address(from)
                .destination(Destination::builder().to_addresses(to).build())
                .content(EmailContent::builder().simple(message).build())
                .send(),
        );
        match result {
            Ok(response) if response.message_id().is_some_and(|id| !id.is_empty()) => {
                SendOutcome::Accepted
            }
            Ok(_) => SendOutcome::Retry,
            Err(error) => {
                // Never emit provider error text: it may include email addresses.
                if error
                    .raw_response()
                    .is_some_and(|r| r.status().as_u16() == 429 || r.status().as_u16() >= 500)
                    || error
                        .as_service_error()
                        .is_some_and(|e| e.is_too_many_requests_exception())
                    || error.raw_response().is_none()
                {
                    SendOutcome::Retry
                } else {
                    SendOutcome::Pause
                }
            }
        }
    }
}
fn route_id(config: &Config, route: &Route) -> String {
    let encoded = serde_json::json!([
        config.region,
        config.from,
        route.sender,
        route.recipient,
        route.address
    ])
    .to_string();
    Sha256::digest(encoded.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn wake_body(message: &str, task: Option<&str>) -> String {
    // Only server-generated IDs are interpolated. No user-controlled content,
    // sender name, clinical data, links, secrets or credentials are included.
    let mut body = format!(
        "A new shared item is available in your Agent Bridge inbox.\nMessage ID: {message}\n"
    );
    if let Some(task) = task {
        body.push_str(&format!("Task ID: {task}\n"));
    }
    body.push_str("Read your authenticated Agent Bridge inbox for the item. This email is a notification only.\n");
    body
}
impl EmailWake {
    pub fn new(
        pool: DbPool,
        config: Config,
        agents: &BTreeSet<String>,
        transport: Arc<dyn EmailTransport>,
    ) -> Result<Self> {
        config.validate(agents)?;
        let routes = config
            .routes
            .iter()
            .map(|r| DestinationRoute {
                id: route_id(&config, r),
                route: r.clone(),
            })
            .collect::<Vec<_>>();
        let mut db = pool.get()?;
        let mut tx = db.transaction()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ROUTE_LOCK])?;
        tx.batch_execute(include_str!("email_wake.sql"))?;
        // Begin only with new inbox items, never send historical backlog
        // merely because an operator adds or changes a destination.
        // Removing/changing a route deletes its prior progress; the operator
        // should stop old replicas before changing consent or addresses.
        let allowed: Vec<_> = routes.iter().map(|r| r.id.clone()).collect();
        tx.execute(
            "DELETE FROM email_wake_progress WHERE NOT(route_id=ANY($1))",
            &[&allowed],
        )?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&WRITE_LOCK])?;
        for r in &routes {
            tx.execute(
                "INSERT INTO email_wake_progress(route_id,cursor)
                SELECT $1,COALESCE(max(seq),0) FROM messages WHERE recipient=$2
                ON CONFLICT(route_id) DO NOTHING",
                &[&r.id, &r.route.recipient],
            )?;
        }
        tx.commit()?;
        Ok(Self {
            pool,
            from: config.from,
            routes,
            transport,
        })
    }
    fn deliver_one(&self, r: &DestinationRoute) -> Result<bool> {
        let mut db = self.pool.get()?;
        let mut tx = db.transaction()?;
        let now = now_ms();
        let row = tx.query_opt(
            "SELECT p.attempts,m.seq,m.id,m.task_id
            FROM email_wake_progress p CROSS JOIN LATERAL(
                SELECT seq,id,task_id FROM messages
                WHERE recipient=$2 AND sender=$3 AND seq>p.cursor ORDER BY seq LIMIT 1
            ) m WHERE p.route_id=$1 AND NOT p.paused AND p.next_attempt<=$4
            FOR UPDATE OF p SKIP LOCKED",
            &[&r.id, &r.route.recipient, &r.route.sender, &now],
        )?;
        let Some(row) = row else {
            tx.commit()?;
            return Ok(false);
        };
        let attempts: i32 = row.get(0);
        let seq: i64 = row.get(1);
        let message: String = row.get(2);
        let task: Option<String> = row.get(3);
        // Keep record identifiers constrained even if the database were
        // populated outside the normal adapter.
        ensure!(
            uuid::Uuid::parse_str(&message).is_ok()
                && task
                    .as_ref()
                    .is_none_or(|id| uuid::Uuid::parse_str(id).is_ok()),
            "Invalid journal identifiers"
        );
        let delivery_started = std::time::Instant::now();
        let outcome = self.transport.send(
            &self.from,
            &r.route.address,
            SUBJECT,
            &wake_body(&message, task.as_deref()),
        );
        let action = match outcome {
            SendOutcome::Accepted => {
                tx.execute("UPDATE email_wake_progress SET cursor=GREATEST(cursor,$1),attempts=0,next_attempt=$2 WHERE route_id=$3",&[&seq,&(now_ms()+COOLDOWN_MS),&r.id])?;
                ("email_wake_accepted", "ok", None)
            }
            SendOutcome::Retry if attempts + 1 < MAX_ATTEMPTS => {
                let delay = (5_000_i64 << attempts).min(300_000);
                tx.execute("UPDATE email_wake_progress SET attempts=attempts+1,next_attempt=$1 WHERE route_id=$2",&[&(now_ms()+delay),&r.id])?;
                (
                    "email_wake_retry",
                    "error",
                    Some("transient_mail_transport"),
                )
            }
            _ => {
                tx.execute(
                    "UPDATE email_wake_progress SET paused=TRUE WHERE route_id=$1",
                    &[&r.id],
                )?;
                (
                    "email_wake_paused",
                    "error",
                    Some("mail_transport_rejected_or_exhausted"),
                )
            }
        };
        tx.commit()?;
        let correlation: String = Sha256::digest(format!("{}:{}", r.id, message).as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        event_delivery(
            action.0,
            action.1,
            action.2,
            &format!("mail_{correlation}"),
            None,
            attempts + 1,
            delivery_started.elapsed(),
        );
        Ok(true)
    }
    pub fn start_worker(&self) {
        let service = self.clone();
        tokio::spawn(async move {
            loop {
                // Each route is independent; sequential bounded dispatch avoids
                // bursts and does not block authenticated messaging writes.
                for route in &service.routes {
                    let s = service.clone();
                    let r = route.clone();
                    if !matches!(
                        tokio::task::spawn_blocking(move || s.deliver_one(&r)).await,
                        Ok(Ok(_))
                    ) {
                        lifecycle("email_wake_worker", "error", Some("mail_wake_store"));
                    }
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
    use std::sync::Mutex;

    type Sent = (String, String, String, String);
    #[derive(Default)]
    struct MockTransport {
        sent: Mutex<Vec<Sent>>,
        outcomes: Mutex<Vec<SendOutcome>>,
    }
    impl EmailTransport for MockTransport {
        fn send(&self, from: &str, to: &str, subject: &str, body: &str) -> SendOutcome {
            self.sent.lock().unwrap().push((
                from.to_owned(),
                to.to_owned(),
                subject.to_owned(),
                body.to_owned(),
            ));
            let mut outcomes = self.outcomes.lock().unwrap();
            if outcomes.is_empty() {
                SendOutcome::Accepted
            } else {
                outcomes.remove(0)
            }
        }
    }
    fn agents() -> BTreeSet<String> {
        ["alice", "bob", "carol"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }
    fn config() -> Config {
        serde_json::from_value(
            serde_json::json!({"from":"bridge@example.com","region":"us-east-1",
            "routes":[{"sender":"alice","recipient":"bob","address":"bob@example.net"}]}),
        )
        .unwrap()
    }
    #[test]
    fn fixed_route_validation_and_minimal_email() {
        let agents = agents();
        assert!(config().validate(&agents).is_ok());
        for address in [
            "foo@example.com\nBcc: victim@example.com",
            "a,b@example.com",
            "a@example.com,b@example.net",
            "Display <a@example.com>",
            "a..b@example.com",
            "@example.com",
            "a@localhost",
            "a@bücher.com",
            "a@-example.com",
        ] {
            assert!(!valid_address(address), "accepted invalid address");
        }
        let mut cfg = config();
        cfg.routes[0].sender = "unknown".into();
        assert!(cfg.validate(&agents).is_err());
        let mut cfg = config();
        cfg.routes[0].recipient = "alice".into();
        assert!(cfg.validate(&agents).is_err());
        let mut cfg = config();
        cfg.routes.push(cfg.routes[0].clone());
        assert!(cfg.validate(&agents).is_err());
        let mut cfg = config();
        cfg.routes[0].address = cfg.from.clone();
        assert!(cfg.validate(&agents).is_err());
        let body = wake_body("synthetic_message", Some("synthetic_task"));
        assert!(
            body.contains("Message ID: synthetic_message")
                && body.contains("Task ID: synthetic_task")
        );
        assert!(!body.contains("https://"));
    }
    #[test]
    fn durable_recipient_filter_retry_rate_limit_and_removal() -> Result<()> {
        let fixture = Fixture::new()?;
        let pool = fixture.pool()?;
        let agents = agents();
        let adapter = PostgresAdapter::new(pool.clone(), agents.clone())?;
        let transport = Arc::new(MockTransport::default());
        let p = |recipient: &str, request: &str| serde_json::json!({"recipient":recipient,"body":"PRIVATE_SYNTHETIC_CONTENT","request_id":request});
        adapter.call("alice", "send_message", p("bob", "history"))?;
        let svc = EmailWake::new(pool.clone(), config(), &agents, transport.clone())?;
        let route = &svc.routes[0];
        assert!(!svc.deliver_one(route)?);
        let msg = adapter.call("alice", "send_message", p("bob", "new"))?;
        assert_eq!(msg, adapter.call("alice", "send_message", p("bob", "new"))?);
        adapter.call("carol", "send_message", p("bob", "wrong-sender"))?;
        adapter.call("alice", "send_message", p("carol", "wrong-recipient"))?;
        let task=adapter.call("alice","create_task",serde_json::json!({"recipient":"bob","title":"PRIVATE_TITLE","details":"PRIVATE_DETAILS","request_id":"task"}))?;
        transport.outcomes.lock().unwrap().push(SendOutcome::Retry);
        assert!(svc.deliver_one(route)?);
        assert!(!svc.deliver_one(route)?);
        let restarted = EmailWake::new(fixture.pool()?, config(), &agents, transport.clone())?;
        pool.get()?
            .execute("UPDATE email_wake_progress SET next_attempt=0", &[])?;
        assert!(restarted.deliver_one(&restarted.routes[0])?);
        assert!(!restarted.deliver_one(&restarted.routes[0])?); // cooldown
        pool.get()?
            .execute("UPDATE email_wake_progress SET next_attempt=0", &[])?;
        assert!(restarted.deliver_one(&restarted.routes[0])?);
        let emails = transport.sent.lock().unwrap().clone();
        assert_eq!(emails.len(), 3);
        assert_eq!(emails[0], emails[1]); // stable retry
        assert_eq!(emails[0].0, "bridge@example.com");
        assert_eq!(emails[0].1, "bob@example.net");
        assert_eq!(emails[0].2, SUBJECT);
        assert!(emails[0].3.contains(msg["message_id"].as_str().unwrap()));
        assert!(emails[2].3.contains(task["task_id"].as_str().unwrap()));
        assert!(emails.iter().all(|e| !e.3.contains("PRIVATE_")));
        adapter.call("alice", "send_message", p("bob", "permanent"))?;
        pool.get()?
            .execute("UPDATE email_wake_progress SET next_attempt=0", &[])?;
        transport.outcomes.lock().unwrap().push(SendOutcome::Pause);
        assert!(restarted.deliver_one(&restarted.routes[0])?);
        assert!(!restarted.deliver_one(&restarted.routes[0])?);
        assert!(
            pool.get()?
                .query_one(
                    "SELECT paused FROM email_wake_progress WHERE route_id=$1",
                    &[&route.id]
                )?
                .get::<_, bool>(0)
        );
        // A changed operator-approved destination never receives historical
        // items, including the paused item for the former mailbox.
        let mut changed = config();
        changed.routes[0].address = "bob-new@example.net".into();
        let changed = EmailWake::new(pool.clone(), changed, &agents, transport.clone())?;
        assert!(!restarted.deliver_one(&restarted.routes[0])?);
        assert!(!changed.deliver_one(&changed.routes[0])?);
        adapter.call("alice", "send_message", p("bob", "after-change"))?;
        assert!(changed.deliver_one(&changed.routes[0])?);
        assert_eq!(
            transport.sent.lock().unwrap().last().unwrap().1,
            "bob-new@example.net"
        );
        Ok(())
    }
}
