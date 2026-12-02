//! Application state and public HTTP configuration.

use std::sync::Arc;

use neodns_auth::{LoginService, SessionService};
use neodns_core::{
    AuditLog, PublicationService, RecordService, SettingsService, SnapshotService, ZoneService,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::rate_limit::RateLimiter;

/// Organization allowed to run installation-wide operations.
///
/// Only the stable id is kept: a slug is mutable and never participates in an
/// authorization decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlOrganization {
    /// Stable organization id.
    pub id: Uuid,
}

/// Request rate limiting applied at the HTTP boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Whether the limiter is active.
    pub enabled: bool,
    /// Login and callback requests allowed per client and minute.
    pub login_per_minute: u32,
    /// Remaining `/v1/` requests allowed per client and minute.
    pub api_per_minute: u32,
    /// Use the last `X-Forwarded-For` entry instead of the socket address.
    pub trust_forwarded_for: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            login_per_minute: 20,
            api_per_minute: 600,
            trust_forwarded_for: false,
        }
    }
}

/// HTTP-facing configuration that is not secret.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// Public base URL, used for documentation and redirects.
    pub public_url: String,
    /// NeoID issuer, exposed to the console for account links.
    pub oidc_issuer: String,
    /// Service token for `GET /v1/dns/snapshot`. `None` disables the endpoint.
    pub snapshot_token: Option<String>,
    /// Optional BIND test address (`host:port`) shown in the services view.
    pub dns_bind_address: Option<String>,
    /// Engine key used for publication status, default `bind`.
    pub dns_engine: String,
    /// Organization that owns installation-wide engine settings.
    /// `None` disables every global operation.
    pub control_organization: Option<ControlOrganization>,
    /// Seconds without a heartbeat before the agent is considered stale.
    pub agent_stale_seconds: i64,
    /// Add `Secure` to cookies. Mandatory outside local development.
    pub cookie_secure: bool,
    /// Session cookie name.
    pub session_cookie: String,
    /// CSRF cookie name (readable by the SPA).
    pub csrf_cookie: String,
    /// Short-lived login state cookie name.
    pub login_cookie: String,
    /// Where to send the browser after login.
    pub post_login_redirect: String,
    /// Session lifetime, for the cookie `Max-Age`.
    pub session_ttl_seconds: i64,
    /// Maximum request body size.
    pub body_limit: usize,
    /// Login and API rate limits.
    pub rate_limit: RateLimitConfig,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            public_url: "http://localhost:8081".to_owned(),
            oidc_issuer: String::new(),
            snapshot_token: None,
            dns_bind_address: None,
            dns_engine: "bind".to_owned(),
            control_organization: None,
            agent_stale_seconds: 120,
            cookie_secure: false,
            session_cookie: "neodns_session".to_owned(),
            csrf_cookie: "neodns_csrf".to_owned(),
            login_cookie: "neodns_login".to_owned(),
            post_login_redirect: "/".to_owned(),
            session_ttl_seconds: 43_200,
            body_limit: 256 * 1024,
            rate_limit: RateLimitConfig::default(),
        }
    }
}

/// Shared state. Every field is cheap to clone.
#[derive(Clone)]
pub struct AppState {
    /// HTTP configuration.
    pub config: Arc<ApiConfig>,
    /// Database pool.
    pub pool: PgPool,
    /// Zone CRUD.
    pub zones: Arc<ZoneService>,
    /// Record CRUD.
    pub records: Arc<RecordService>,
    /// Session storage.
    pub sessions: Arc<SessionService>,
    /// Login flow; `None` in tests that do not exercise NeoID.
    pub login: Option<Arc<LoginService>>,
    /// Read-only audit access.
    pub audit: Arc<AuditLog>,
    /// Engine-neutral DNS snapshot.
    pub snapshots: Arc<SnapshotService>,
    /// Publication reports from DNS agents.
    pub publications: Arc<PublicationService>,
    /// Engine settings published with the snapshot.
    pub settings: Arc<SettingsService>,
    /// In-process login and API rate limiter.
    pub rate_limiter: Arc<RateLimiter>,
}

impl AppState {
    /// Builds the state from a pool and services.
    #[must_use]
    pub fn new(
        pool: PgPool,
        config: ApiConfig,
        sessions: Arc<SessionService>,
        login: Option<Arc<LoginService>>,
    ) -> Self {
        let rate_limit = config.rate_limit;
        Self {
            config: Arc::new(config),
            zones: Arc::new(ZoneService::new(pool.clone())),
            records: Arc::new(RecordService::new(pool.clone())),
            audit: Arc::new(AuditLog::new(pool.clone())),
            snapshots: Arc::new(SnapshotService::new(pool.clone())),
            publications: Arc::new(PublicationService::new(pool.clone())),
            settings: Arc::new(SettingsService::new(pool.clone())),
            rate_limiter: Arc::new(RateLimiter::new(
                rate_limit.login_per_minute,
                rate_limit.api_per_minute,
            )),
            sessions,
            login,
            pool,
        }
    }
}
