//! Health check routes
//!
//! Provides health and readiness endpoints for the gateway.

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use redis::AsyncCommands;
use std::{sync::Arc, time::Duration};

use crate::config::AppState;
use crate::models::HealthResponse;

/// Longest a single dependency probe may take, so that a reconnecting
/// `ConnectionManager` cannot hold a probe past the caller's own timeout.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether Redis answers a read within [`PROBE_TIMEOUT`].
async fn redis_reachable(state: &AppState, key: &str) -> bool {
    let mut redis = state.redis.clone();
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, redis.get::<&str, Option<String>>(key)).await,
        Ok(Ok(_))
    )
}

/// Health check endpoint
///
/// GET /health
///
/// Returns the health status of the gateway including Redis connectivity:
/// 200 `healthy` when Redis answers, 503 `degraded` when it does not.
pub async fn health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let redis_connected = redis_reachable(&state, "__health_check__").await;

    let (code, status) = if redis_connected {
        (StatusCode::OK, "healthy")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "degraded")
    };

    (
        code,
        Json(HealthResponse {
            status: status.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            redis_connected,
        }),
    )
}

/// Readiness check endpoint
///
/// GET /ready
///
/// Returns 200 if the service is ready to accept traffic: Redis answers, the
/// push database (when configured) answers, and the session index is reconciled.
pub async fn readiness_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if !redis_reachable(&state, "__ready_check__").await {
        return (StatusCode::SERVICE_UNAVAILABLE, "redis not ready");
    }
    if let Some(pool) = &state.push_db {
        let probe = sqlx::query("SELECT 1").execute(pool);
        if !matches!(tokio::time::timeout(PROBE_TIMEOUT, probe).await, Ok(Ok(_))) {
            return (StatusCode::SERVICE_UNAVAILABLE, "push database not ready");
        }
    }
    if !state.is_session_index_ready() {
        return (StatusCode::SERVICE_UNAVAILABLE, "session index reconciling");
    }

    (StatusCode::OK, "ready")
}

/// Liveness check endpoint
///
/// GET /live
///
/// Simple liveness probe - returns 200 if the process is running.
pub async fn liveness_check() -> impl IntoResponse {
    (axum::http::StatusCode::OK, "alive")
}
