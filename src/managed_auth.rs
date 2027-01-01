//! Strict isolated lab verifier. No static subject-to-alias mapping, discovery,
//! untrusted key retrieval or fallback to legacy bearer/authentication exists.
use crate::{
    connections::{ProviderBinding, VerifiedConnectionGrant},
    workspaces::VerifiedIdentity,
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const SCOPE: &str = "bridge:access";
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_TTL: u64 = 300;
const MAX_JWKS_BYTES: usize = 128 * 1024;
const MAX_JWKS_KEYS: usize = 32;

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}
#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    #[serde(default, flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
impl Audience {
    fn exact(&self, expected: &str) -> bool {
        match self {
            Self::One(a) => a == expected,
            Self::Many(a) => a.len() == 1 && a[0] == expected,
        }
    }
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    iat: u64,
    exp: u64,
    nbf: Option<u64>,
    scope: String,
    client_id: String,
    azp: Option<String>,
    token_use: Option<String>,
    bridge_connection_id: String,
    bridge_grant_id: String,
    sid: String,
}

/// Successful verification owns only the minimum identity context. No token
/// retained, no Debug, no serde deserialization. Private fields prevent a
/// normal REST caller from constructing or changing the signed connection ID.
pub struct VerifiedAccess {
    issuer: String,
    subject: String,
    client_id: String,
    resource: String,
    connection_id: String,
    expires_at: u64,
    grant_id: String,
    session_id: String,
}
impl VerifiedAccess {
    pub fn grant(&self) -> VerifiedConnectionGrant<'_> {
        VerifiedConnectionGrant {
            identity: VerifiedIdentity {
                issuer: &self.issuer,
                subject: &self.subject,
            },
            oauth_client_id: &self.client_id,
            resource: &self.resource,
            connection_id: &self.connection_id,
            expires_at: self.expires_at,
            provider_binding: Some(ProviderBinding {
                grant_id: &self.grant_id,
                session_id: &self.session_id,
            }),
        }
    }
}

#[derive(Clone)]
pub struct ManagedVerifier {
    issuer: String,
    resource: String,
    clients: BTreeSet<String>,
    keys: BTreeMap<String, DecodingKey>,
    validation: Validation,
}

/// Only reserved non-public synthetic domains are supported by the lab.
/// No production identity provider or resource may be configured.
pub(crate) fn synthetic_https_url(value: &str) -> bool {
    value.len() <= 512
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
        && Url::parse(value).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str()
                    .is_some_and(|h| h.ends_with(".invalid") || h.ends_with(".test"))
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        })
}
fn valid_client(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn load_keys(bytes: &[u8]) -> Result<BTreeMap<String, DecodingKey>> {
    ensure!(bytes.len() <= MAX_JWKS_BYTES, "invalid lab JWKS");
    let jwks: Jwks = serde_json::from_slice(bytes).map_err(|_| anyhow!("invalid lab JWKS"))?;
    ensure!(
        (1..=MAX_JWKS_KEYS).contains(&jwks.keys.len()),
        "invalid lab JWKS"
    );
    let mut seen = BTreeSet::new();
    let mut keys = BTreeMap::new();
    for key in jwks.keys {
        ensure!(
            !key.other.keys().any(|k| matches!(
                k.as_str(),
                "d" | "p" | "q" | "dp" | "dq" | "qi" | "oth" | "k"
            )),
            "public JWKS only"
        );
        if let Some(kid) = key.kid.as_ref() {
            ensure!(
                !kid.is_empty()
                    && kid.len() <= 256
                    && !kid.chars().any(char::is_control)
                    && seen.insert(kid.clone()),
                "invalid lab key ID"
            );
        }
        if key.kty != "RSA"
            || key.alg.as_deref().is_some_and(|a| a != "RS256")
            || key.usage.as_deref().is_some_and(|u| u != "sig")
            || key
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.as_slice() != ["verify"])
        {
            continue;
        }
        let kid = key.kid.ok_or_else(|| anyhow!("invalid lab JWKS"))?;
        let n = key.n.ok_or_else(|| anyhow!("invalid lab JWKS"))?;
        let e = key.e.ok_or_else(|| anyhow!("invalid lab JWKS"))?;
        let modulus = URL_SAFE_NO_PAD
            .decode(n)
            .map_err(|_| anyhow!("invalid lab JWKS"))?;
        let exponent = URL_SAFE_NO_PAD
            .decode(e)
            .map_err(|_| anyhow!("invalid lab JWKS"))?;
        let bits = modulus
            .len()
            .saturating_mul(8)
            .saturating_sub(modulus.first().map_or(8, |n| n.leading_zeros() as usize));
        ensure!(
            (2048..=4096).contains(&bits)
                && modulus.first().is_some_and(|b| *b != 0)
                && modulus.last().is_some_and(|b| *b & 1 == 1),
            "invalid lab RSA modulus"
        );
        ensure!(
            (1..=4).contains(&exponent.len()) && exponent.first().is_some_and(|b| *b != 0),
            "invalid lab RSA exponent"
        );
        let exp = exponent
            .iter()
            .fold(0u32, |acc, b| (acc << 8) | u32::from(*b));
        ensure!(exp >= 3 && exp % 2 == 1, "invalid lab RSA exponent");
        keys.insert(
            kid,
            DecodingKey::from_rsa_raw_components(&modulus, &exponent),
        );
    }
    ensure!(!keys.is_empty(), "invalid lab JWKS");
    Ok(keys)
}

impl ManagedVerifier {
    pub fn new(issuer: &str, resource: &str, clients: &[String], jwks: &[u8]) -> Result<Self> {
        ensure!(
            synthetic_https_url(issuer)
                && synthetic_https_url(resource)
                && Url::parse(resource).is_ok_and(|u| u.path().ends_with("/mcp")),
            "synthetic lab issuer and resource required"
        );
        Self::new_verified_configuration(issuer, resource, clients, jwks)
    }

    /// Only the separate disposable real-provider lab may use this. The
    /// pinned public JWKS is supplied out of band; no network discovery.
    pub(crate) fn new_disposable_provider(
        issuer: &str,
        resource: &str,
        clients: &[String],
        jwks: &[u8],
    ) -> Result<Self> {
        ensure!(
            Url::parse(issuer).is_ok_and(|u| {
                u.scheme() == "https"
                    && u.host_str() == Some("127.0.0.1")
                    && u.port().is_some_and(|p| p >= 1024)
                    && u.path() == "/realms/agent-bridge-provider-probe"
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.query().is_none()
                    && u.fragment().is_none()
                    && u.as_str() == issuer
            }) && resource == "https://bridge.example.invalid/mcp"
                && clients == ["managed-probe-host"],
            "disposable real provider required"
        );
        Self::new_verified_configuration(issuer, resource, clients, jwks)
    }

    fn new_verified_configuration(
        issuer: &str,
        resource: &str,
        clients: &[String],
        jwks: &[u8],
    ) -> Result<Self> {
        ensure!(
            (1..=32).contains(&clients.len()) && clients.iter().all(|c| valid_client(c)),
            "invalid lab clients"
        );
        let allowed = clients.iter().cloned().collect::<BTreeSet<_>>();
        ensure!(allowed.len() == clients.len(), "duplicate lab client");
        ensure!(
            jsonwebtoken::crypto::CryptoProvider::try_get_default().is_some(),
            "JWT verifier unavailable"
        );
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[resource]);
        validation.set_required_spec_claims(&["iss", "sub", "exp", "aud"]);
        validation.leeway = 0;
        validation.validate_nbf = true;
        Ok(Self {
            issuer: issuer.to_owned(),
            resource: resource.to_owned(),
            clients: allowed,
            keys: load_keys(jwks)?,
            validation,
        })
    }

    /// Invalid claims, token types, signature, or selector all fail identically;
    /// return no diagnostic containing raw values or untrusted token fields.
    pub fn verify(&self, token: &str) -> Result<VerifiedAccess> {
        let invalid = || anyhow!("invalid access");
        ensure!(
            !token.is_empty()
                && token.len() <= MAX_TOKEN_BYTES
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "invalid access"
        );
        let header = decode_header(token).map_err(|_| invalid())?;
        ensure!(
            header.alg == Algorithm::RS256
                && header
                    .typ
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")
                        || t.eq_ignore_ascii_case("application/at+jwt"))
                && header.jku.is_none()
                && header.jwk.is_none()
                && header.x5u.is_none()
                && header.x5c.is_none()
                && header.crit.is_none()
                && header.cty.is_none()
                && header.enc.is_none()
                && header.zip.is_none(),
            "invalid access"
        );
        let key = header
            .kid
            .as_ref()
            .and_then(|kid| self.keys.get(kid))
            .ok_or_else(invalid)?;
        let claims = decode::<Claims>(token, key, &self.validation)
            .map_err(|_| invalid())?
            .claims;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs();
        ensure!(
            claims.iss == self.issuer
                && claims.aud.exact(&self.resource)
                && !claims.sub.is_empty()
                && claims.sub.len() <= 255
                && !claims.sub.chars().any(char::is_control)
                && claims.iat <= now
                && claims.exp > now
                && claims.exp > claims.iat
                && now.saturating_sub(claims.iat) <= MAX_TTL
                && claims.exp.saturating_sub(claims.iat) <= MAX_TTL
                && !claims.nbf.is_some_and(|n| n > now || n >= claims.exp)
                && !claims.token_use.as_deref().is_some_and(|t| t != "access")
                && claims.scope.split(' ').any(|s| s == SCOPE)
                && self.clients.contains(&claims.client_id)
                && !claims
                    .azp
                    .as_deref()
                    .is_some_and(|azp| azp != claims.client_id)
                && Uuid::parse_str(&claims.bridge_connection_id)
                    .is_ok_and(|u| u.to_string() == claims.bridge_connection_id && !u.is_nil())
                && Uuid::parse_str(&claims.bridge_grant_id)
                    .is_ok_and(|u| u.to_string() == claims.bridge_grant_id && !u.is_nil())
                && valid_client(&claims.sid),
            "invalid access"
        );
        Ok(VerifiedAccess {
            issuer: claims.iss,
            subject: claims.sub,
            client_id: claims.client_id,
            resource: self.resource.clone(),
            connection_id: claims.bridge_connection_id,
            expires_at: claims.exp,
            grant_id: claims.bridge_grant_id,
            session_id: claims.sid,
        })
    }
}
