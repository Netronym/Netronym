//! Single sign-on with an OpenID Connect provider: the authorization code
//! flow with PKCE (RFC 7636), a state bound to the browser by a cookie, and an ID token checked
//! here (issuer, audience, expiry, nonce and its signature against the provider's JWKS).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use netronym_server::config::OidcConfig;
use serde_json::Value;

use super::store::{ExternalIdentity, ExternalPolicy, UserSource};

/// How long a sign-in may take at the provider.
const PENDING_TTL: Duration = Duration::from_secs(600);
/// Pending sign-ins kept at most (each is small; this bounds memory under abuse).
const PENDING_MAX: usize = 1000;
/// The discovery document and keys are fetched again after this long.
const CACHE_TTL: Duration = Duration::from_secs(3600);
/// Clock difference allowed with the provider.
const SKEW_SECS: i64 = 120;

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("the sign-in expired or was not started here; start it again")]
    UnknownState,
    #[error("the identity provider: {0}")]
    Provider(String),
    #[error("the ID token: {0}")]
    Token(String),
}

fn provider(e: impl std::fmt::Display) -> OidcError {
    OidcError::Provider(e.to_string())
}

fn token(e: impl std::fmt::Display) -> OidcError {
    OidcError::Token(e.to_string())
}

#[derive(Debug, Clone)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

struct Pending {
    nonce: String,
    verifier: String,
    redirect_uri: String,
    return_to: String,
    started: Instant,
}

/// What a finished sign-in gives.
pub struct SignedIn {
    pub identity: ExternalIdentity,
    /// Where the user was going (a path in the UI).
    pub return_to: String,
}

pub struct Oidc {
    pub config: OidcConfig,
    http: netronym_client::http::HttpSettings,
    discovery: Mutex<Option<(Instant, Discovery)>>,
    jwks: Mutex<Option<(Instant, Value)>>,
    pending: Mutex<HashMap<String, Pending>>,
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    crate::random(&mut b);
    data_encoding::BASE64URL_NOPAD.encode(&b)
}

fn b64(s: &str) -> Result<Vec<u8>, OidcError> {
    data_encoding::BASE64URL_NOPAD
        .decode(s.trim_end_matches('=').as_bytes())
        .map_err(token)
}

fn now_secs() -> i64 {
    jiff::Timestamp::now().as_second()
}

impl Oidc {
    pub fn new(config: OidcConfig, mut http: netronym_client::http::HttpSettings) -> Oidc {
        if let Some(ca) = &config.ca_file {
            match std::fs::read(ca)
                .map_err(|e| e.to_string())
                .and_then(|pem| {
                    netronym_client::TlsSettings::system_with_pem(&pem).map_err(|e| e.to_string())
                }) {
                Ok(tls) => http.tls = std::sync::Arc::new(tls),
                Err(e) => {
                    tracing::warn!(file = %ca.display(), error = %e, "[http.oidc] ca_file not used")
                }
            }
        }
        Oidc {
            config,
            http,
            discovery: Mutex::new(None),
            jwks: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn policy(&self) -> ExternalPolicy {
        ExternalPolicy {
            allow_signup: self.config.allow_signup,
            signup_only_mapped: self.config.signup_only_mapped,
            group_map: self.config.group_map.clone(),
        }
    }

    async fn get_json(&self, url: &str) -> Result<Value, OidcError> {
        match netronym_client::http::download(url, &Default::default(), &self.http)
            .await
            .map_err(provider)?
        {
            netronym_client::http::Download::Body { body, .. } => {
                serde_json::from_slice(&body).map_err(|e| provider(format!("{url}: {e}")))
            }
            netronym_client::http::Download::NotModified => {
                Err(provider(format!("{url}: unexpected 304")))
            }
        }
    }

    async fn discovery(&self) -> Result<Discovery, OidcError> {
        if let Some((at, d)) = &*self.discovery.lock().unwrap_or_else(|e| e.into_inner())
            && at.elapsed() < CACHE_TTL
        {
            return Ok(d.clone());
        }
        let url = match &self.config.metadata_url {
            Some(u) => u.clone(),
            None => format!(
                "{}/.well-known/openid-configuration",
                self.config.issuer.trim_end_matches('/')
            ),
        };
        let v = self.get_json(&url).await?;
        let field = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| provider(format!("the discovery document has no {k}")))
        };
        let d = Discovery {
            issuer: field("issuer")?,
            authorization_endpoint: field("authorization_endpoint")?,
            token_endpoint: field("token_endpoint")?,
            jwks_uri: field("jwks_uri")?,
        };
        if d.issuer.trim_end_matches('/') != self.config.issuer.trim_end_matches('/') {
            return Err(provider(format!(
                "the discovery document names issuer {}, not {}",
                d.issuer, self.config.issuer
            )));
        }
        *self.discovery.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), d.clone()));
        Ok(d)
    }

    async fn jwks(&self, uri: &str, refresh: bool) -> Result<Value, OidcError> {
        if !refresh
            && let Some((at, k)) = &*self.jwks.lock().unwrap_or_else(|e| e.into_inner())
            && at.elapsed() < CACHE_TTL
        {
            return Ok(k.clone());
        }
        let k = self.get_json(uri).await?;
        *self.jwks.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), k.clone()));
        Ok(k)
    }

    /// Starts a sign-in: returns the provider's URL to send the browser to, and the state to
    /// bind to the browser (as a cookie).
    pub async fn begin(
        &self,
        redirect_uri: &str,
        return_to: &str,
    ) -> Result<(String, String), OidcError> {
        let d = self.discovery().await?;
        let state = random_token();
        let nonce = random_token();
        let verifier = random_token();
        let challenge = data_encoding::BASE64URL_NOPAD
            .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
        let mut url = url::Url::parse(&d.authorization_endpoint).map_err(provider)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &self.config.scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, v| v.started.elapsed() < PENDING_TTL);
        if p.len() >= PENDING_MAX {
            return Err(provider("too many sign-ins in progress; try again shortly"));
        }
        p.insert(
            state.clone(),
            Pending {
                nonce,
                verifier,
                redirect_uri: redirect_uri.to_string(),
                return_to: return_to.to_string(),
                started: Instant::now(),
            },
        );
        Ok((url.to_string(), state))
    }

    /// Finishes a sign-in with the provider's `code` for `state`.
    pub async fn finish(&self, state: &str, code: &str) -> Result<SignedIn, OidcError> {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(state)
            .filter(|p| p.started.elapsed() < PENDING_TTL)
            .ok_or(OidcError::UnknownState)?;
        let d = self.discovery().await?;
        let secret = self.config.client_secret().map_err(provider)?;
        let form = {
            let mut f = url::form_urlencoded::Serializer::new(String::new());
            f.append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("redirect_uri", &pending.redirect_uri)
                .append_pair("client_id", &self.config.client_id)
                .append_pair("code_verifier", &pending.verifier);
            if !secret.is_empty() {
                f.append_pair("client_secret", &secret);
            }
            f.finish()
        };
        let (status, body) = netronym_client::http::post_for_body(
            &d.token_endpoint,
            "application/x-www-form-urlencoded",
            form.into_bytes(),
            &[("Accept".into(), "application/json".into())],
            &self.http,
        )
        .await
        .map_err(provider)?;
        let reply: Value = serde_json::from_slice(&body)
            .map_err(|e| provider(format!("the token endpoint answered {status}: {e}")))?;
        if !(200..300).contains(&status) {
            let why = reply
                .get("error_description")
                .or_else(|| reply.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("no reason given");
            return Err(provider(format!(
                "the token request failed ({status}): {why}"
            )));
        }
        let id_token = reply
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| provider("the token endpoint gave no id_token"))?;
        let claims = self.verify(id_token, &d).await?;
        if claims.get("nonce").and_then(Value::as_str) != Some(pending.nonce.as_str()) {
            return Err(token("the nonce does not match"));
        }
        Ok(SignedIn {
            identity: identity(&self.config, &claims)?,
            return_to: pending.return_to,
        })
    }

    /// Checks the ID token's signature and claims; returns the claims.
    async fn verify(&self, jwt: &str, d: &Discovery) -> Result<Value, OidcError> {
        let parts: Vec<&str> = jwt.split('.').collect();
        let [h, p, s] = parts[..] else {
            return Err(token("not a signed JWT"));
        };
        let header: Value = serde_json::from_slice(&b64(h)?).map_err(token)?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let kid = header.get("kid").and_then(Value::as_str);
        let signed = format!("{h}.{p}");
        let sig = b64(s)?;
        let mut keys = self.jwks(&d.jwks_uri, false).await?;
        if find_key(&keys, kid, alg).is_none() {
            // The provider may have rotated its keys.
            keys = self.jwks(&d.jwks_uri, true).await?;
        }
        let jwk = find_key(&keys, kid, alg).ok_or_else(|| token("signed with an unknown key"))?;
        check_signature(alg, jwk, signed.as_bytes(), &sig)?;
        let claims: Value = serde_json::from_slice(&b64(p)?).map_err(token)?;
        check_claims(&claims, &d.issuer, &self.config.client_id, now_secs())?;
        Ok(claims)
    }
}

/// The JWK for `kid` (or the only one fit for `alg` when the token names none).
fn find_key<'a>(keys: &'a Value, kid: Option<&str>, alg: &str) -> Option<&'a Value> {
    let list = keys.get("keys")?.as_array()?;
    let fits = |k: &&Value| {
        let kty = k.get("kty").and_then(Value::as_str).unwrap_or_default();
        let use_ok = k
            .get("use")
            .and_then(Value::as_str)
            .is_none_or(|u| u == "sig");
        let kty_ok = match alg {
            a if a.starts_with("RS") || a.starts_with("PS") => kty == "RSA",
            a if a.starts_with("ES") => kty == "EC",
            "EdDSA" => kty == "OKP",
            _ => false,
        };
        use_ok && kty_ok
    };
    match kid {
        Some(id) => list
            .iter()
            .filter(fits)
            .find(|k| k.get("kid").and_then(Value::as_str) == Some(id)),
        None => {
            let mut fit = list.iter().filter(fits);
            match (fit.next(), fit.next()) {
                (Some(k), None) => Some(k),
                _ => None,
            }
        }
    }
}

fn check_signature(alg: &str, jwk: &Value, msg: &[u8], sig: &[u8]) -> Result<(), OidcError> {
    use ring::signature as sg;
    let part = |k: &str| {
        jwk.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| token(format!("the key has no {k}")))
            .and_then(b64)
    };
    let ok = match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            let params: &sg::RsaParameters = match alg {
                "RS256" => &sg::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &sg::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &sg::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &sg::RSA_PSS_2048_8192_SHA256,
                "PS384" => &sg::RSA_PSS_2048_8192_SHA384,
                _ => &sg::RSA_PSS_2048_8192_SHA512,
            };
            sg::RsaPublicKeyComponents {
                n: part("n")?,
                e: part("e")?,
            }
            .verify(params, msg, sig)
            .is_ok()
        }
        "ES256" | "ES384" => {
            let (algorithm, crv): (&sg::EcdsaVerificationAlgorithm, &str) = if alg == "ES256" {
                (&sg::ECDSA_P256_SHA256_FIXED, "P-256")
            } else {
                (&sg::ECDSA_P384_SHA384_FIXED, "P-384")
            };
            if jwk.get("crv").and_then(Value::as_str) != Some(crv) {
                return Err(token("the key's curve does not match"));
            }
            let mut point = vec![0x04];
            point.extend(part("x")?);
            point.extend(part("y")?);
            sg::UnparsedPublicKey::new(algorithm, point)
                .verify(msg, sig)
                .is_ok()
        }
        "EdDSA" if jwk.get("crv").and_then(Value::as_str) == Some("Ed25519") => {
            sg::UnparsedPublicKey::new(&sg::ED25519, part("x")?)
                .verify(msg, sig)
                .is_ok()
        }
        a => return Err(token(format!("unsupported algorithm {a:?}"))),
    };
    if ok {
        Ok(())
    } else {
        Err(token("the signature does not verify"))
    }
}

fn check_claims(c: &Value, issuer: &str, client_id: &str, now: i64) -> Result<(), OidcError> {
    if c.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(token("issued by another provider"));
    }
    let auds: Vec<&str> = match c.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !auds.contains(&client_id) {
        return Err(token("issued for another client"));
    }
    if auds.len() > 1
        && let Some(azp) = c.get("azp").and_then(Value::as_str)
        && azp != client_id
    {
        return Err(token("authorized for another client"));
    }
    let exp = c
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| token("no expiry"))?;
    if exp + SKEW_SECS < now {
        return Err(token("expired"));
    }
    if c.get("iat")
        .and_then(Value::as_i64)
        .is_some_and(|iat| iat > now + SKEW_SECS)
    {
        return Err(token("issued in the future"));
    }
    Ok(())
}

/// The user the claims name, with their groups.
fn identity(cfg: &OidcConfig, c: &Value) -> Result<ExternalIdentity, OidcError> {
    let username = c
        .get(&cfg.username_claim)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| token(format!("no {} claim", cfg.username_claim)))?;
    let groups = match c.get(&cfg.groups_claim) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|g| g.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };
    Ok(ExternalIdentity {
        source: UserSource::Oidc,
        username: username.trim().to_lowercase(),
        display_name: c.get("name").and_then(Value::as_str).map(str::to_string),
        groups,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn claims() {
        let ok = json!({"iss": "https://id.example", "aud": "netronym", "exp": 1000, "iat": 900});
        assert!(check_claims(&ok, "https://id.example", "netronym", 950).is_ok());
        let bad = |c: Value| check_claims(&c, "https://id.example", "netronym", 950).is_err();
        assert!(bad(
            json!({"iss": "https://evil.example", "aud": "netronym", "exp": 1000})
        ));
        assert!(bad(
            json!({"iss": "https://id.example", "aud": "other", "exp": 1000})
        ));
        assert!(bad(
            json!({"iss": "https://id.example", "aud": "netronym", "exp": 100})
        ));
        assert!(bad(json!({"iss": "https://id.example", "aud": "netronym"})));
        assert!(bad(
            json!({"iss": "https://id.example", "aud": ["netronym", "x"], "azp": "x", "exp": 1000})
        ));
        assert!(!bad(
            json!({"iss": "https://id.example", "aud": ["x", "netronym"], "azp": "netronym", "exp": 1000})
        ));
        assert!(bad(
            json!({"iss": "https://id.example", "aud": "netronym", "exp": 9000, "iat": 5000})
        ));
    }

    #[test]
    fn identities() {
        let cfg = OidcConfig::default();
        let id = identity(&cfg, &json!({"preferred_username": "Alice", "name": "Alice A", "groups": ["dns-admins", "x"]})).unwrap();
        assert_eq!((id.username.as_str(), id.groups.len()), ("alice", 2));
        assert!(identity(&cfg, &json!({"sub": "123"})).is_err());
    }

    #[test]
    fn es256_signatures() {
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let point = pair.public_key().as_ref();
        let enc = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
        let jwk =
            json!({"kty": "EC", "crv": "P-256", "x": enc(&point[1..33]), "y": enc(&point[33..])});
        let sig = pair.sign(&rng, b"msg").unwrap();
        assert!(check_signature("ES256", &jwk, b"msg", sig.as_ref()).is_ok());
        assert!(check_signature("ES256", &jwk, b"other", sig.as_ref()).is_err());
        assert!(check_signature("none", &jwk, b"msg", b"").is_err());
        let keys = json!({"keys": [jwk.clone()]});
        assert!(find_key(&keys, None, "ES256").is_some());
        assert!(find_key(&keys, Some("k1"), "ES256").is_none());
        assert!(find_key(&keys, None, "RS256").is_none());
    }
}
