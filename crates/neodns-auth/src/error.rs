//! Authentication errors.

use neodns_core::DomainError;

/// Error returned by the authentication layer.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// No valid session cookie.
    #[error("not authenticated")]
    Unauthenticated,
    /// The CSRF token is missing or wrong.
    #[error("invalid CSRF token")]
    Csrf,
    /// The login state is unknown, expired or already used.
    #[error("invalid or expired login state")]
    InvalidState,
    /// The provider rejected the login or token exchange.
    #[error("OpenID Connect error: {0}")]
    Oidc(String),
    /// The provider is unreachable.
    #[error("identity provider unavailable: {0}")]
    Network(#[from] reqwest::Error),
    /// Configuration is invalid.
    #[error("configuration error: {0}")]
    Config(String),
    /// A secret could not be decrypted.
    #[error("stored secret is invalid")]
    Crypto,
    /// Persistence failure.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// JSON encoding failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Database failure.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Result alias for the authentication layer.
pub type Result<T> = std::result::Result<T, AuthError>;
