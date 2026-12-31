//! Resource-server only OAuth access-token verification. The operator pins the
//! issuer and provisions its trusted public JWKS; token fields never trigger
//! network requests or select a different issuer.
use anyhow::{Result, anyhow, ensure};
use axum::http::Uri;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fmt,
    fs::{self, File},
    io::Read,
    time::{SystemTime, UNIX_EPOCH},
};

pub const SCOPE: &str = "bridge:access";
const MAX_CONFIG_BYTES: u64 = 128 * 1024;
const MAX_JWKS_KEYS: usize = 32;
const MAX_SUBJECTS: usize = 64;
pub const MAX_JWT_BYTES: usize = 16 * 1024;
const MAX_TTL_SECONDS: u64 = 3600;

/// Duplicate keys in credential/enrollment files must fail closed, rather
/// than silently authorizing the last duplicate in a JSON object.
pub struct UniqueStringMap(pub BTreeMap<String, String>);
impl<'de> Deserialize<'de> for UniqueStringMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UniqueStringMap;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object with unique string keys and string values")
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                let mut values = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, String>()? {
                    if values.insert(k, v).is_some() {
                        return Err(de::Error::custom("Duplicate configuration key"));
                    }
                }
                Ok(UniqueStringMap(values))
            }
        }
        deserializer.deserialize_map(V)
    }
}

/// All errors are deliberately value-free: file contents, subjects, paths and
/// keys are deployment data and must never leak in startup diagnostics.
pub fn read_config_file(path: &str, label: &str, private: bool) -> Result<Vec<u8>> {
    let initial = fs::metadata(path).map_err(|_| anyhow!("Cannot inspect {label}"))?;
    ensure!(initial.is_file(), "{label} must be a regular file");
    let f = File::open(path).map_err(|_| anyhow!("Cannot open {label}"))?;
    let metadata = f
        .metadata()
        .map_err(|_| anyhow!("Cannot inspect {label}"))?;
    ensure!(metadata.is_file(), "{label} must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mask = if private { 0o137 } else { 0o133 };
        ensure!(
            metadata.permissions().mode() & mask == 0,
            "{label} has insecure permissions (private files should use 0600 or 0440)"
        );
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut buf = Vec::new();
    f.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| anyhow!("Cannot read {label}"))?;
    ensure!(buf.len() as u64 <= MAX_CONFIG_BYTES, "{label} too large");
    Ok(buf)
}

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
    // Never accept private/symmetric key material in a validation-only JWKS.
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
    fn matches(&self, canonical: &str) -> bool {
        match self {
            Self::One(aud) => aud == canonical,
            Self::Many(aud) => (1..=8).contains(&aud.len()) && aud.iter().any(|a| a == canonical),
        }
    }
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
    scope: Option<String>,
    token_use: Option<String>,
}
pub enum OAuthResult {
    Authenticated(String),
    InsufficientScope(String),
    Invalid,
}

#[derive(Clone)]
pub struct OAuth {
    issuer: String,
    resource: String,
    origin: String,
    keys: BTreeMap<String, DecodingKey>,
    subjects: BTreeMap<String, String>,
    validation: Validation,
}
fn load_keys(path: &str) -> Result<BTreeMap<String, DecodingKey>> {
    let jwks: Jwks =
        serde_json::from_slice(&read_config_file(path, "BRIDGE_OAUTH_JWKS_FILE", false)?)
            .map_err(|_| anyhow!("Invalid OAuth JWKS"))?;
    ensure!(
        (1..=MAX_JWKS_KEYS).contains(&jwks.keys.len()),
        "OAuth JWKS requires 1–32 keys"
    );
    let mut seen = BTreeSet::new();
    let mut keys = BTreeMap::new();
    for key in jwks.keys {
        ensure!(
            !key.other.keys().any(|k| matches!(
                k.as_str(),
                "d" | "p" | "q" | "dp" | "dq" | "qi" | "oth" | "k"
            )),
            "OAuth JWKS must contain public keys only"
        );
        if let Some(kid) = key.kid.as_ref() {
            ensure!(
                !kid.is_empty()
                    && kid.len() <= 256
                    && !kid.chars().any(char::is_control)
                    && seen.insert(kid.clone()),
                "OAuth JWKS key IDs must be unique and nonempty"
            );
        }
        // Other signing algorithms and encryption keys may coexist in the
        // operator-provisioned issuer JWKS, but can never validate a token.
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
        let kid = key
            .kid
            .ok_or_else(|| anyhow!("OAuth RSA signing key requires kid"))?;
        let n = key
            .n
            .as_deref()
            .ok_or_else(|| anyhow!("OAuth RSA signing key requires modulus"))?;
        let e = key
            .e
            .as_deref()
            .ok_or_else(|| anyhow!("OAuth RSA signing key requires exponent"))?;
        let modulus = URL_SAFE_NO_PAD
            .decode(n)
            .map_err(|_| anyhow!("Invalid OAuth RSA modulus"))?;
        let exponent = URL_SAFE_NO_PAD
            .decode(e)
            .map_err(|_| anyhow!("Invalid OAuth RSA exponent"))?;
        let bits = modulus
            .len()
            .saturating_mul(8)
            .saturating_sub(modulus.first().map_or(8, |n| n.leading_zeros() as usize));
        ensure!(
            (2048..=4096).contains(&bits)
                && modulus.first().is_some_and(|b| *b != 0)
                && modulus.last().is_some_and(|b| *b & 1 == 1),
            "OAuth RSA modulus must be 2048–4096 bits"
        );
        ensure!(
            (1..=4).contains(&exponent.len()) && exponent.first().is_some_and(|b| *b != 0),
            "Invalid OAuth RSA public exponent"
        );
        let exponent_value = exponent
            .iter()
            .fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte));
        ensure!(
            exponent_value >= 3 && exponent_value % 2 == 1,
            "Invalid OAuth RSA public exponent"
        );
        keys.insert(
            kid,
            DecodingKey::from_rsa_raw_components(&modulus, &exponent),
        );
    }
    ensure!(
        !keys.is_empty(),
        "OAuth JWKS has no eligible RS256 signing key"
    );
    Ok(keys)
}
impl OAuth {
    pub fn load(origin: &str) -> Result<Self> {
        ensure!(
            origin.starts_with("https://"),
            "OAuth requires an explicit HTTPS BRIDGE_PUBLIC_URL"
        );
        let issuer = env::var("BRIDGE_OAUTH_ISSUER")
            .map_err(|_| anyhow!("Configure BRIDGE_OAUTH_ISSUER"))?;
        let uri: Uri = issuer
            .parse()
            .map_err(|_| anyhow!("Invalid OAuth issuer URI"))?;
        ensure!(
            issuer.len() <= 512
                && !issuer.contains('#')
                && uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .and_then(|a| crate::security::authority(a.as_str()))
                    .is_some()
                && uri.query().is_none(),
            "OAuth issuer must be an HTTPS URI without query or fragment"
        );
        let key_path = env::var("BRIDGE_OAUTH_JWKS_FILE")
            .map_err(|_| anyhow!("Configure BRIDGE_OAUTH_JWKS_FILE"))?;
        let subjects_path = env::var("BRIDGE_OAUTH_SUBJECTS_FILE")
            .map_err(|_| anyhow!("Configure BRIDGE_OAUTH_SUBJECTS_FILE"))?;
        let UniqueStringMap(subjects) = serde_json::from_slice(&read_config_file(
            &subjects_path,
            "BRIDGE_OAUTH_SUBJECTS_FILE",
            true,
        )?)
        .map_err(|_| {
            anyhow!("Invalid OAuth enrollment (expected unique subject-to-agent mappings)")
        })?;
        ensure!(
            (1..=MAX_SUBJECTS).contains(&subjects.len())
                && subjects
                    .keys()
                    .all(|s| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control))
                && subjects.values().all(|a| crate::security::valid_agent(a))
                && subjects.values().collect::<BTreeSet<_>>().len() == subjects.len(),
            "OAuth enrollment must contain 1–64 subjects with distinct valid agent names"
        );
        ensure!(
            jsonwebtoken::crypto::CryptoProvider::try_get_default().is_some(),
            "JWT verification provider unavailable"
        );
        let resource = format!("{origin}/mcp");
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&issuer]);
        validation.set_audience(&[&resource]);
        validation.set_required_spec_claims(&["iss", "sub", "exp", "aud"]);
        validation.leeway = 0;
        validation.validate_nbf = true;
        Ok(Self {
            issuer,
            resource,
            origin: origin.to_owned(),
            keys: load_keys(&key_path)?,
            subjects,
            validation,
        })
    }
    pub fn agents(&self) -> BTreeSet<String> {
        self.subjects.values().cloned().collect()
    }
    pub fn metadata(&self) -> Value {
        json!({
            "resource":self.resource,
            "authorization_servers":[self.issuer],
            "scopes_supported":[SCOPE],
            "bearer_methods_supported":["header"]
        })
    }
    pub fn challenge(&self, error: Option<&str>) -> String {
        let metadata = format!("{}/.well-known/oauth-protected-resource/mcp", self.origin);
        let mut challenge = format!("Bearer resource_metadata=\"{metadata}\", scope=\"{SCOPE}\"");
        if let Some(error) = error {
            challenge.push_str(&format!(", error=\"{error}\""));
        }
        challenge
    }
    pub fn authenticate(&self, token: &str) -> OAuthResult {
        let invalid = || OAuthResult::Invalid;
        if token.is_empty()
            || token.len() > MAX_JWT_BYTES
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return invalid();
        }
        let Ok(header) = decode_header(token) else {
            return invalid();
        };
        // Enforce JWT access-token typing, not arbitrary ID/session tokens.
        if header.alg != Algorithm::RS256
            || !header.typ.as_deref().is_some_and(|t| {
                t.eq_ignore_ascii_case("at+jwt") || t.eq_ignore_ascii_case("application/at+jwt")
            })
            || header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
            || header.x5c.is_some()
            || header.crit.is_some()
            || header.cty.is_some()
            || header.enc.is_some()
            || header.zip.is_some()
        {
            return invalid();
        }
        let Some(key) = header.kid.as_ref().and_then(|kid| self.keys.get(kid)) else {
            return invalid();
        };
        let Ok(data) = decode::<Claims>(token, key, &self.validation) else {
            return invalid();
        };
        let claims = data.claims;
        let Ok(now) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
        else {
            return invalid();
        };
        if claims.iss != self.issuer
            || !claims.aud.matches(&self.resource)
            || claims.iat > now
            || claims.exp <= now
            || claims.exp <= claims.iat
            || now.saturating_sub(claims.iat) > MAX_TTL_SECONDS
            || claims.exp.saturating_sub(claims.iat) > MAX_TTL_SECONDS
            || claims.nbf.is_some_and(|nbf| nbf > now || nbf >= claims.exp)
            || claims.token_use.as_deref().is_some_and(|t| t != "access")
        {
            return invalid();
        }
        let Some(agent) = self.subjects.get(&claims.sub) else {
            return invalid();
        };
        if !claims
            .scope
            .as_deref()
            .is_some_and(|scope| scope.split(' ').any(|s| s == SCOPE))
        {
            return OAuthResult::InsufficientScope(agent.clone());
        }
        OAuthResult::Authenticated(agent.clone())
    }
}
