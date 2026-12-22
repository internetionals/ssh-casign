//! Health endpoints.
//!
//! - `GET /healthz`: liveness. The process serves requests; checks nothing
//!   else, so a slow IdP or KMS never gets the service restarted.
//! - `GET /readyz`: readiness. Every trusted issuer's discovery document is
//!   reachable, every authority's backend signs, and the store (if any)
//!   answers. Results are kept for [`CACHE_FOR`], so frequent probes don't
//!   turn into a stream of KMS calls, and concurrent probes share one run.
//!
//! The response names each check with `ok` or `failed`; the reason is only
//! logged, since the endpoint is unauthenticated and backend errors can name
//! accounts, key ARNs or buckets.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::Serialize;
use tokio::sync::Mutex;

use super::state::AppState;

/// How long a readiness result is reused.
const CACHE_FOR: Duration = Duration::from_secs(30);

/// Time limit of one check.
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// SSHSIG namespace of the backend probe. The signature never leaves the
/// service, and the namespace keeps it from passing for anything else.
const PROBE_NAMESPACE: &str = "ssh-casign-readiness@internetionals.nl";

/// Store key the probe reads; it doesn't need to exist.
const PROBE_KEY: &str = "health/probe";

#[derive(Clone, Serialize)]
pub(super) struct Report {
    status: &'static str,
    checks: BTreeMap<String, &'static str>,
}

impl Report {
    fn ready(&self) -> bool {
        self.status == "ready"
    }
}

/// The last readiness result and when it was taken.
#[derive(Default)]
pub(super) struct Readiness(Mutex<Option<(Instant, Report)>>);

/// `GET /healthz`
pub(super) async fn healthz() -> impl IntoResponse {
    "ok\n"
}

/// `GET /readyz`
pub(super) async fn readyz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let report = {
        // Held while checking: a concurrent probe waits and reuses the result.
        let mut cached = state.readiness.0.lock().await;
        match &*cached {
            Some((taken, report)) if taken.elapsed() < CACHE_FOR => report.clone(),
            _ => {
                let report = check(&state).await;
                *cached = Some((Instant::now(), report.clone()));
                report
            }
        }
    };
    let status = if report.ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(report))
}

/// Run every check concurrently.
async fn check(state: &AppState) -> Report {
    let mut checks = tokio::task::JoinSet::new();

    let http = reqwest::Client::builder()
        .timeout(CHECK_TIMEOUT)
        .build()
        .map_err(|err| err.to_string());
    for (name, issuer) in state.issuers.names_and_urls() {
        let (name, issuer, http) = (name.to_string(), issuer.to_string(), http.clone());
        checks.spawn(async move {
            let url = format!(
                "{}/.well-known/openid-configuration",
                issuer.trim_end_matches('/')
            );
            let result = match http {
                Ok(http) => match http.get(&url).send().await {
                    Ok(response) => response
                        .error_for_status()
                        .map(drop)
                        .map_err(|err| err.to_string()),
                    Err(err) => Err(err.to_string()),
                },
                Err(err) => Err(err),
            };
            (format!("issuer:{name}"), result)
        });
    }

    for (name, authority) in &state.authorities {
        let (name, authority) = (name.to_string(), authority.clone());
        checks.spawn(async move {
            let result = tokio::time::timeout(
                CHECK_TIMEOUT,
                authority.sign_sshsig(PROBE_NAMESPACE, b"probe"),
            )
            .await
            .map_err(|_| "timed out".to_string())
            .and_then(|signed| signed.map(drop).map_err(|err| err.to_string()));
            (format!("authority:{name}"), result)
        });
    }

    if let Some(store) = &state.store {
        let store = store.clone();
        checks.spawn(async move {
            let result = tokio::time::timeout(CHECK_TIMEOUT, store.get(PROBE_KEY))
                .await
                .map_err(|_| "timed out".to_string())
                .and_then(|got| got.map(drop).map_err(|err| err.to_string()));
            ("store".to_string(), result)
        });
    }

    let mut results = BTreeMap::new();
    while let Some(joined) = checks.join_next().await {
        let (name, result) = match joined {
            Ok(done) => done,
            Err(err) => (
                "internal".to_string(),
                Err(format!("readiness check failed: {err}")),
            ),
        };
        let outcome = match result {
            Ok(()) => "ok",
            Err(err) => {
                tracing::warn!("readiness check {name} failed: {err}");
                "failed"
            }
        };
        results.insert(name, outcome);
    }
    let ready = results.values().all(|outcome| *outcome == "ok");
    Report {
        status: if ready { "ready" } else { "not ready" },
        checks: results,
    }
}
