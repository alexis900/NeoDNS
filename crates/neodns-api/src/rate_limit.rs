//! In-process request rate limiting.
//!
//! The limiter uses a fixed window of one minute per client address and scope.
//! It is intentionally local to the process: the documented deployment runs a
//! single NeoDNS instance behind a TLS proxy. A multi-instance deployment needs
//! a shared store instead of this module.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::error::Problem;
use crate::state::AppState;

/// Length of the fixed window.
pub const WINDOW: Duration = Duration::from_secs(60);

/// Upper bound of tracked clients before expired windows are pruned.
const MAX_TRACKED_CLIENTS: usize = 10_000;

/// What is being limited. Login and the rest of the API have separate budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// `/v1/auth/login` and `/v1/auth/callback`.
    Login,
    /// Any other `/v1/` endpoint.
    Api,
}

#[derive(Debug)]
struct Window {
    started: Instant,
    count: u32,
}

#[derive(Debug, Default)]
struct Inner {
    windows: HashMap<(Scope, Option<IpAddr>), Window>,
}

/// Fixed-window limiter shared by every request of one process.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    login_per_minute: u32,
    api_per_minute: u32,
    inner: Arc<Mutex<Inner>>,
}

impl RateLimiter {
    /// Builds a limiter with the configured per-minute budgets.
    #[must_use]
    pub fn new(login_per_minute: u32, api_per_minute: u32) -> Self {
        Self {
            login_per_minute: login_per_minute.max(1),
            api_per_minute: api_per_minute.max(1),
            inner: Arc::new(Mutex::new(Inner::default())),
        }
    }

    fn limit(&self, scope: Scope) -> u32 {
        match scope {
            Scope::Login => self.login_per_minute,
            Scope::Api => self.api_per_minute,
        }
    }

    /// Records a request and returns the time to wait when the budget is spent.
    ///
    /// `None` means the request may proceed. `Some(retry_after)` means the
    /// client exceeded its budget and must wait that long.
    #[must_use]
    pub fn check(&self, scope: Scope, client: Option<IpAddr>) -> Option<Duration> {
        self.check_at(scope, client, Instant::now())
    }

    fn check_at(&self, scope: Scope, client: Option<IpAddr>, now: Instant) -> Option<Duration> {
        let limit = self.limit(scope);
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.windows.len() >= MAX_TRACKED_CLIENTS {
            inner
                .windows
                .retain(|_, window| now.duration_since(window.started) < WINDOW);
            if inner.windows.len() >= MAX_TRACKED_CLIENTS
                && let Some(evicted) = inner.windows.keys().next().copied()
            {
                // Keep memory bounded even if every tracked window is fresh.
                inner.windows.remove(&evicted);
            }
        }
        let window = inner
            .windows
            .entry((scope, client))
            .or_insert_with(|| Window {
                started: now,
                count: 0,
            });
        let elapsed = now.saturating_duration_since(window.started);
        if elapsed >= WINDOW {
            window.started = now;
            window.count = 0;
        }
        if window.count >= limit {
            return Some(WINDOW.saturating_sub(elapsed));
        }
        window.count += 1;
        None
    }
}

/// Axum middleware enforcing the configured budgets.
pub async fn enforce(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let config = state.config.rate_limit;
    if !config.enabled {
        return next.run(request).await;
    }
    let path = request.uri().path();
    let scope = if path == "/v1/auth/login" || path == "/v1/auth/callback" {
        Scope::Login
    } else if path.starts_with("/v1/") {
        Scope::Api
    } else {
        // Health checks and probe endpoints must never be throttled.
        return next.run(request).await;
    };
    let client = client_ip(
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0),
        request.headers(),
        config.trust_forwarded_for,
    );
    if let Some(retry_after) = state.rate_limiter.check(scope, client) {
        return too_many_requests(retry_after);
    }
    next.run(request).await
}

fn client_ip(
    peer: Option<SocketAddr>,
    headers: &axum::http::HeaderMap,
    trust_forwarded_for: bool,
) -> Option<IpAddr> {
    if trust_forwarded_for
        && let Some(value) = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
        && let Some(last) = value
            .rsplit(',')
            .map(str::trim)
            .find(|part| !part.is_empty())
        && let Ok(ip) = last.parse::<IpAddr>()
    {
        return Some(ip);
    }
    peer.map(|peer| peer.ip())
}

fn too_many_requests(retry_after: Duration) -> Response {
    let seconds = retry_after.as_secs().max(1);
    let problem = Problem {
        kind: "https://neodns.local/problems/429".to_owned(),
        title: StatusCode::TOO_MANY_REQUESTS
            .canonical_reason()
            .unwrap_or("too many requests")
            .to_owned(),
        status: 429,
        detail: "rate limit exceeded; retry later".to_owned(),
    };
    let mut response = (StatusCode::TOO_MANY_REQUESTS, axum::Json(problem)).into_response();
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_str(&seconds.to_string())
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("60")),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_budget_is_per_client() {
        let limiter = RateLimiter::new(2, 10);
        let now = Instant::now();
        let first = Some("192.0.2.1".parse().unwrap());
        let second = Some("192.0.2.2".parse().unwrap());
        assert!(limiter.check_at(Scope::Login, first, now).is_none());
        assert!(limiter.check_at(Scope::Login, first, now).is_none());
        assert!(limiter.check_at(Scope::Login, first, now).is_some());
        assert!(limiter.check_at(Scope::Login, second, now).is_none());
    }

    #[test]
    fn window_resets_after_a_minute() {
        let limiter = RateLimiter::new(1, 1);
        let now = Instant::now();
        let client = Some("192.0.2.1".parse().unwrap());
        assert!(limiter.check_at(Scope::Api, client, now).is_none());
        assert!(
            limiter
                .check_at(Scope::Api, client, now + Duration::from_secs(30))
                .is_some()
        );
        assert!(limiter.check_at(Scope::Api, client, now + WINDOW).is_none());
    }

    #[test]
    fn scopes_do_not_share_budgets() {
        let limiter = RateLimiter::new(1, 1);
        let now = Instant::now();
        let client = Some("192.0.2.1".parse().unwrap());
        assert!(limiter.check_at(Scope::Login, client, now).is_none());
        assert!(limiter.check_at(Scope::Api, client, now).is_none());
        assert!(limiter.check_at(Scope::Login, client, now).is_some());
    }

    #[test]
    fn unknown_clients_share_a_bucket() {
        let limiter = RateLimiter::new(1, 1);
        let now = Instant::now();
        assert!(limiter.check_at(Scope::Api, None, now).is_none());
        assert!(limiter.check_at(Scope::Api, None, now).is_some());
    }

    #[test]
    fn retry_after_matches_the_window_remaining() {
        let limiter = RateLimiter::new(1, 1);
        let now = Instant::now();
        let client = Some("192.0.2.1".parse().unwrap());
        assert!(limiter.check_at(Scope::Login, client, now).is_none());
        let retry = limiter
            .check_at(Scope::Login, client, now + Duration::from_secs(20))
            .expect("limited");
        assert_eq!(retry, Duration::from_secs(40));
    }

    #[test]
    fn forwarded_for_uses_the_last_entry_only_when_trusted() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "203.0.113.9, 198.51.100.4".parse().unwrap(),
        );
        let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        assert_eq!(
            client_ip(Some(peer), &headers, true),
            Some("198.51.100.4".parse().unwrap())
        );
        assert_eq!(client_ip(Some(peer), &headers, false), Some(peer.ip()));
    }

    #[test]
    fn invalid_forwarded_for_falls_back_to_the_peer() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-forwarded-for", "not-an-ip".parse().unwrap());
        let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        assert_eq!(client_ip(Some(peer), &headers, true), Some(peer.ip()));
    }

    #[test]
    fn tracked_clients_stay_bounded() {
        let limiter = RateLimiter::new(1, 1);
        let now = Instant::now();
        for index in 0..=MAX_TRACKED_CLIENTS {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + u32::try_from(index).unwrap(),
            ));
            let _ = limiter.check_at(Scope::Api, Some(ip), now);
        }
        let inner = limiter
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(inner.windows.len(), MAX_TRACKED_CLIENTS);
    }
}
