//! Token validation for one issuer: its signing keys (the JWKS named by its
//! discovery document), kept fresh, and the checks of `jsonwebtoken`.
//!
//! - The keys are fetched at startup; an issuer that can't be reached then is
//!   a configuration error.
//! - They are fetched again when they are older than the JWKS response's
//!   `Cache-Control: max-age` (5 minutes without one, between 1 minute and a
//!   day), and when a token names a key ID that isn't known. Never more than
//!   once every 10 seconds, so neither made-up key IDs nor an IdP that is
//!   down make this service hammer it.
//! - When fetching fails, the keys already known stay in use for up to a day
//!   past their expiry: tokens of a key the IdP still had stay valid during a
//!   short outage of its JWKS endpoint.
//! - A key without `alg` (Microsoft Entra ID publishes those) is used with the
//!   token's algorithm, if that fits the key type. Shared secrets (`HS*`) are
//!   never accepted.

use std::time::{Duration, Instant};

use jsonwebtoken::{
    jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse},
    Algorithm, DecodingKey, TokenData, Validation,
};
use serde::{de::DeserializeOwned, Deserialize};
use tokio::sync::{Mutex, RwLock};

const DEFAULT_MAX_AGE: Duration = Duration::from_secs(300);
const MIN_MAX_AGE: Duration = Duration::from_secs(60);
const MAX_MAX_AGE: Duration = Duration::from_secs(86_400);
/// How long known keys stay in use while fetching new ones fails.
const STALE_LIMIT: Duration = Duration::from_secs(86_400);
/// Fetch at most this often.
const MIN_INTERVAL: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Allowed clock difference for `exp` and `nbf`.
const LEEWAY: u64 = 60;

/// Signature algorithms accepted from tokens.
const ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

struct Key {
    kid: Option<String>,
    /// The key's own `alg`, if it has one.
    alg: Option<Algorithm>,
    key: DecodingKey,
}

impl Key {
    fn fits(&self, alg: Algorithm) -> bool {
        self.alg.is_none_or(|own| own == alg) && self.key.family() == alg.family()
    }
}

struct Keys {
    keys: Vec<Key>,
    /// When they were fetched, and how long they are fresh.
    fetched: Instant,
    max_age: Duration,
}

pub(crate) struct Validator {
    issuer: String,
    audience: Vec<String>,
    http: reqwest::Client,
    keys: RwLock<Keys>,
    /// Held while fetching, so concurrent requests fetch once; with the time
    /// the last attempt ended.
    fetching: Mutex<Instant>,
}

#[derive(Deserialize)]
struct Discovery {
    jwks_uri: String,
}

impl Validator {
    /// Fetches the issuer's keys; fails if it can't.
    pub(crate) async fn new(issuer: &str, audience: &[String]) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|err| err.to_string())?;
        let keys = fetch(&http, issuer)
            .await
            .map_err(|err| format!("OpenID Connect provider {issuer}: {err}"))?;
        Ok(Self {
            issuer: issuer.to_string(),
            audience: audience.to_vec(),
            http,
            keys: RwLock::new(keys),
            fetching: Mutex::new(Instant::now()),
        })
    }

    /// Checks the signature, `exp`, `nbf`, `iss` and `aud`, and returns the claims.
    pub(crate) async fn validate<T: DeserializeOwned>(&self, token: &str) -> Result<T, String> {
        let header = jsonwebtoken::decode_header(token).map_err(|err| err.to_string())?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(format!("algorithm {:?} is not accepted", header.alg));
        }
        let kid = header.kid.as_deref();

        let expired = {
            let keys = self.keys.read().await;
            keys.fetched.elapsed() > keys.max_age
        };
        if expired {
            self.refresh().await;
        }
        let mut result = self.try_keys(token, header.alg, kid).await;
        if result.is_none() && kid.is_some() {
            // A key ID that isn't known (yet): the IdP may have added a key.
            self.refresh().await;
            result = self.try_keys(token, header.alg, kid).await;
        }
        result.unwrap_or_else(|| {
            Err(match kid {
                Some(kid) => format!("no {:?} key with ID {kid}", header.alg),
                None => format!("no {:?} key", header.alg),
            })
        })
    }

    /// Validates with the known keys that fit; `None` if there are none (or
    /// they are too stale to use).
    async fn try_keys<T: DeserializeOwned>(
        &self,
        token: &str,
        alg: Algorithm,
        kid: Option<&str>,
    ) -> Option<Result<T, String>> {
        let keys = self.keys.read().await;
        if keys.fetched.elapsed() > keys.max_age + STALE_LIMIT {
            return Some(Err(format!(
                "the signing keys of {} could not be fetched for too long",
                self.issuer
            )));
        }
        let mut validation = Validation::new(alg);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&self.audience);
        // Without being required, `iss` and `aud` are only checked when the
        // token happens to contain them.
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = LEEWAY;

        let mut result = None;
        for key in keys
            .keys
            .iter()
            .filter(|key| key.fits(alg) && (kid.is_none() || key.kid.as_deref() == kid))
        {
            match jsonwebtoken::decode::<T>(token, &key.key, &validation) {
                Ok(TokenData { claims, .. }) => return Some(Ok(claims)),
                Err(err) => result = Some(Err(err.to_string())),
            }
        }
        result
    }

    /// Fetches the keys again, unless the last attempt ended less than
    /// [`MIN_INTERVAL`] ago (which includes another request fetching while
    /// this one waited). Failures are logged; the known keys stay.
    async fn refresh(&self) {
        let mut last_attempt = self.fetching.lock().await;
        if last_attempt.elapsed() < MIN_INTERVAL {
            return;
        }
        match fetch(&self.http, &self.issuer).await {
            Ok(keys) => *self.keys.write().await = keys,
            Err(err) => tracing::warn!(
                "can't fetch the signing keys of {}, keeping the known ones: {err}",
                self.issuer
            ),
        }
        *last_attempt = Instant::now();
    }
}

/// The issuer's keys, from the JWKS its discovery document names.
async fn fetch(http: &reqwest::Client, issuer: &str) -> Result<Keys, String> {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let discovery: Discovery = http
        .get(&discovery_url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|err| format!("{discovery_url}: {err}"))?
        .json()
        .await
        .map_err(|err| format!("{discovery_url}: {err}"))?;
    let response = http
        .get(&discovery.jwks_uri)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|err| format!("{}: {err}", discovery.jwks_uri))?;
    let max_age = response
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .and_then(max_age)
        .unwrap_or(DEFAULT_MAX_AGE)
        .clamp(MIN_MAX_AGE, MAX_MAX_AGE);
    let set: JwkSet = response
        .json()
        .await
        .map_err(|err| format!("{}: {err}", discovery.jwks_uri))?;
    let keys: Vec<Key> = set.keys.iter().filter_map(usable_key).collect();
    if keys.is_empty() {
        return Err(format!("{}: no usable signing keys", discovery.jwks_uri));
    }
    Ok(Keys {
        keys,
        fetched: Instant::now(),
        max_age,
    })
}

/// A JWK for verifying signatures, or `None` (encryption keys, shared secrets,
/// algorithms not accepted, keys that don't parse).
fn usable_key(jwk: &Jwk) -> Option<Key> {
    if matches!(
        jwk.common.public_key_use,
        Some(PublicKeyUse::Encryption | PublicKeyUse::Other(_))
    ) || matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_))
    {
        return None;
    }
    let alg = match jwk.common.key_algorithm {
        None => None,
        Some(alg) => {
            let alg = signature_algorithm(alg)?;
            ALGORITHMS.contains(&alg).then_some(alg)?;
            Some(alg)
        }
    };
    let key = DecodingKey::from_jwk(jwk).ok()?;
    Some(Key {
        kid: jwk.common.key_id.clone(),
        alg,
        key,
    })
}

fn signature_algorithm(alg: KeyAlgorithm) -> Option<Algorithm> {
    Some(match alg {
        KeyAlgorithm::RS256 => Algorithm::RS256,
        KeyAlgorithm::RS384 => Algorithm::RS384,
        KeyAlgorithm::RS512 => Algorithm::RS512,
        KeyAlgorithm::PS256 => Algorithm::PS256,
        KeyAlgorithm::PS384 => Algorithm::PS384,
        KeyAlgorithm::PS512 => Algorithm::PS512,
        KeyAlgorithm::ES256 => Algorithm::ES256,
        KeyAlgorithm::ES384 => Algorithm::ES384,
        KeyAlgorithm::EdDSA => Algorithm::EdDSA,
        _ => return None,
    })
}

/// `max-age` of a `Cache-Control` header value (`no-cache`/`no-store` count as 0).
fn max_age(value: &str) -> Option<Duration> {
    let mut result = None;
    for directive in value.split(',').map(str::trim) {
        let (name, argument) = directive.split_once('=').unwrap_or((directive, ""));
        match name.trim().to_ascii_lowercase().as_str() {
            "no-cache" | "no-store" => return Some(Duration::ZERO),
            "max-age" => {
                result = argument
                    .trim()
                    .trim_matches('"')
                    .parse()
                    .ok()
                    .map(Duration::from_secs)
            }
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_control() {
        assert_eq!(
            max_age("public, max-age=3600"),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(
            max_age("max-age=\"20\", must-revalidate"),
            Some(Duration::from_secs(20))
        );
        assert_eq!(max_age("no-store"), Some(Duration::ZERO));
        assert_eq!(max_age("private"), None);
        assert_eq!(max_age("max-age=soon"), None);
    }

    fn jwk(json: serde_json::Value) -> Jwk {
        serde_json::from_value(json).unwrap()
    }

    // A 2048-bit modulus; its value doesn't matter for these tests.
    const N: &str = "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw";

    #[test]
    fn keys_from_a_jwks() {
        // Entra ID style: no alg; fits RS256 and PS256, not ES256.
        let key = usable_key(&jwk(serde_json::json!({
            "kty": "RSA", "use": "sig", "kid": "a", "n": N, "e": "AQAB"
        })))
        .unwrap();
        assert!(key.fits(Algorithm::RS256) && key.fits(Algorithm::PS256));
        assert!(!key.fits(Algorithm::ES256));
        // With alg: only that algorithm.
        let key = usable_key(&jwk(serde_json::json!({
            "kty": "RSA", "kid": "b", "alg": "RS256", "n": N, "e": "AQAB"
        })))
        .unwrap();
        assert!(key.fits(Algorithm::RS256) && !key.fits(Algorithm::RS512));
        // Encryption keys and shared secrets are never used.
        assert!(usable_key(&jwk(serde_json::json!({
            "kty": "RSA", "use": "enc", "kid": "c", "n": N, "e": "AQAB"
        })))
        .is_none());
        assert!(usable_key(&jwk(serde_json::json!({
            "kty": "oct", "kid": "d", "k": "c2VjcmV0"
        })))
        .is_none());
    }
}
