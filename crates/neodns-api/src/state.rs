//! Application state and public HTTP configuration.

use std::sync::Arc;

use neodns_auth::{LoginService, SessionService};
use neodns_core::{AuditLog, RecordService, ZoneService};
use sqlx::PgPool;

/// HTTP-facing configuration that is not secret.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// Public base URL, used for documentation and redirects.
    pub public_url: String,
    /// NeoID issuer, exposed to the console for account links.
    pub oidc_issuer: String,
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
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            public_url: "http://localhost:8081".to_owned(),
            oidc_issuer: String::new(),
            cookie_secure: false,
            session_cookie: "neodns_session".to_owned(),
            csrf_cookie: "neodns_csrf".to_owned(),
            login_cookie: "neodns_login".to_owned(),
            post_login_redirect: "/".to_owned(),
            session_ttl_seconds: 43_200,
            body_limit: 256 * 1024,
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
        Self {
            config: Arc::new(config),
            zones: Arc::new(ZoneService::new(pool.clone())),
            records: Arc::new(RecordService::new(pool.clone())),
            audit: Arc::new(AuditLog::new(pool.clone())),
            sessions,
            login,
            pool,
        }
    }
}
