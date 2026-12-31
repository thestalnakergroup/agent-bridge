use anyhow::{Result, anyhow, bail, ensure};
use native_tls::{Certificate, TlsConnector};
use postgres::{
    Client, Config,
    config::{Host, SslMode},
};
use postgres_native_tls::MakeTlsConnector;
use r2d2::{Pool, PooledConnection};
use r2d2_postgres::PostgresConnectionManager;
use std::{
    env,
    fs::File,
    io::{BufReader, Read},
    net::IpAddr,
    time::Duration,
};

type Manager = PostgresConnectionManager<MakeTlsConnector>;
pub type DbPool = Pool<Manager>;
pub type DbConnection = PooledConnection<Manager>;

const MAX_URL_BYTES: u64 = 8192;
const MIGRATION_LOCK: i64 = 0x4167_656e_7442_4d47;
pub const WRITE_LOCK: i64 = 0x4167_656e_7442_5752;

#[derive(Debug)]
pub struct DatabaseError;
impl std::fmt::Display for DatabaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Database operation failed")
    }
}
impl std::error::Error for DatabaseError {}

fn optional_env(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(x) => Ok(Some(x)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => bail!("Invalid {name}"),
    }
}
fn load_url() -> Result<String> {
    let inline = optional_env("DATABASE_URL")?;
    let file = optional_env("DATABASE_URL_FILE")?;
    ensure!(
        inline.is_some() != file.is_some(),
        "Configure exactly one of DATABASE_URL or DATABASE_URL_FILE"
    );
    let value = if let Some(path) = file {
        let f = File::open(path).map_err(|_| anyhow!("Cannot open DATABASE_URL_FILE"))?;
        let metadata = f
            .metadata()
            .map_err(|_| anyhow!("Cannot inspect DATABASE_URL_FILE"))?;
        ensure!(metadata.is_file(), "DATABASE_URL_FILE must be regular file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o137 == 0,
                "DATABASE_URL_FILE permissions must disallow execute, group write and all other access (e.g. 0600 or 0440)"
            );
        }
        let mut bytes = Vec::new();
        f.take(MAX_URL_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| anyhow!("Cannot read DATABASE_URL_FILE"))?;
        ensure!(
            bytes.len() as u64 <= MAX_URL_BYTES,
            "DATABASE_URL_FILE too large"
        );
        String::from_utf8(bytes).map_err(|_| anyhow!("DATABASE_URL_FILE must be UTF-8"))?
    } else {
        inline.unwrap()
    };
    validate_url(&value)?;
    Ok(value.trim().to_owned())
}

fn validate_url(url: &str) -> Result<()> {
    let url = url.trim();
    ensure!(
        url.len() as u64 <= MAX_URL_BYTES
            && !url.is_empty()
            && (url.starts_with("postgres://") || url.starts_with("postgresql://")),
        "DATABASE_URL must be a PostgreSQL URL no longer than 8192 bytes"
    );
    Ok(())
}

pub fn connect() -> Result<DbPool> {
    let url = load_url()?;
    let insecure = match optional_env("BRIDGE_ALLOW_INSECURE_DB")?.as_deref() {
        Some("true") => true,
        Some("false") | None => false,
        _ => bail!("BRIDGE_ALLOW_INSECURE_DB must be true or false"),
    };
    let pool_size = match optional_env("DB_POOL_SIZE")? {
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| anyhow!("Invalid DB_POOL_SIZE"))?,
        None => 8,
    };
    let ca = optional_env("DATABASE_CA_FILE")?;
    connect_url(&url, insecure, pool_size, ca.as_deref())
}

pub fn connect_url(
    url: &str,
    insecure: bool,
    pool_size: u32,
    ca_path: Option<&str>,
) -> Result<DbPool> {
    validate_url(url)?;
    // postgres uses sslmode=require for TLS transport. The native TLS connector
    // validates both the certificate chain and host name. Also accept the standard
    // verify-full spelling used by libpq in the URL, without weakening verification.
    let normalized = if let Some((base, query)) = url.trim().split_once('?') {
        let query = query
            .split('&')
            .map(|p| {
                if p == "sslmode=verify-full" {
                    "sslmode=require"
                } else {
                    p
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        format!("{base}?{query}")
    } else {
        url.trim().to_owned()
    };
    let config: Config = normalized
        .parse()
        .map_err(|_| anyhow!("Invalid PostgreSQL DATABASE_URL"))?;
    connect_config(config, insecure, pool_size, ca_path)
}

pub(crate) fn connect_config(
    mut config: Config,
    insecure: bool,
    pool_size: u32,
    ca_path: Option<&str>,
) -> Result<DbPool> {
    ensure!((1..=32).contains(&pool_size), "DB_POOL_SIZE must be 1–32");
    ensure!(
        config.get_hosts().len() == 1 && config.get_hostaddrs().is_empty(),
        "DATABASE_URL must specify one host without alternate host addresses"
    );
    let host = match &config.get_hosts()[0] {
        Host::Tcp(host) => host.as_str(),
        #[cfg(unix)]
        Host::Unix(_) => bail!("Use TCP for PostgreSQL"),
    };
    ensure!(
        config.get_user().is_some() && config.get_dbname().is_some(),
        "DATABASE_URL must specify user and database"
    );
    if config.get_ssl_mode() == SslMode::Disable {
        let local = host.eq_ignore_ascii_case("localhost")
            || host == "db"
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        ensure!(
            insecure && local,
            "Unencrypted database connections require explicit opt-in and a local development host"
        );
    } else {
        // Never permit sslmode=prefer's plaintext fallback.
        config.ssl_mode(SslMode::Require);
    }
    config.connect_timeout(Duration::from_secs(5))
        .application_name("agent-bridge")
        .options("-c statement_timeout=15000 -c lock_timeout=10000 -c idle_in_transaction_session_timeout=30000 -c search_path=public,pg_catalog");
    let mut tls = TlsConnector::builder();
    if let Some(path) = ca_path {
        let file = File::open(path).map_err(|_| anyhow!("Cannot open DATABASE_CA_FILE"))?;
        let mut buf = BufReader::new(file.take(16 * 1024 * 1024));
        let certs = rustls_pemfile::certs(&mut buf)
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|_| anyhow!("Invalid DATABASE_CA_FILE PEM certificate bundle"))?;
        ensure!(
            !certs.is_empty(),
            "DATABASE_CA_FILE must contain certificates"
        );
        for cert in certs {
            tls.add_root_certificate(
                Certificate::from_der(cert.as_ref())
                    .map_err(|_| anyhow!("Invalid CA certificate"))?,
            );
        }
    }
    let connector = MakeTlsConnector::new(
        tls.build()
            .map_err(|_| anyhow!("Could not initialize database TLS"))?,
    );
    let pool = Pool::builder()
        .max_size(pool_size)
        .min_idle(Some(0))
        .connection_timeout(Duration::from_secs(5))
        .idle_timeout(Some(Duration::from_secs(300)))
        .build(PostgresConnectionManager::new(config, connector))
        .map_err(|_| DatabaseError)?;
    {
        let mut connection = pool.get().map_err(|_| anyhow!("Could not connect to PostgreSQL (verify endpoint, credentials, and TLS configuration)"))?;
        initialize(&mut connection).map_err(|_| anyhow!("Could not initialize Agent Bridge schema (verify dedicated database, schema version, and role permissions)"))?;
    }
    Ok(pool)
}

fn initialize(client: &mut Client) -> Result<()> {
    let mut tx = client.transaction()?;
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])?;
    tx.batch_execute(
        "CREATE TABLE IF NOT EXISTS agent_bridge_schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
    )?;
    let versions = tx.query(
        "SELECT version FROM agent_bridge_schema_migrations ORDER BY version",
        &[],
    )?;
    match versions
        .iter()
        .map(|r| r.get::<_, i32>(0))
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => {
            tx.batch_execute(include_str!("schema.sql"))?;
            tx.execute(
                "INSERT INTO agent_bridge_schema_migrations(version) VALUES (1)",
                &[],
            )?;
        }
        [1] => {}
        _ => bail!("Unsupported Agent Bridge database schema"),
    }
    tx.commit()?;
    Ok(())
}
