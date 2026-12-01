//! HTTP error mapping.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use neodns_auth::AuthError;
use neodns_core::DomainError;
use serde::Serialize;

/// Error returned by HTTP handlers.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// No session or an expired one.
    #[error("authentication required")]
    Unauthenticated,
    /// The CSRF token is missing or wrong.
    #[error("invalid CSRF token")]
    Csrf,
    /// The caller lacks a permission.
    #[error("missing permission {0}")]
    Forbidden(String),
    /// Installation-wide state is managed by the control organization.
    #[error("operation reserved for the control organization")]
    ControlOrganization,
    /// The resource does not exist in this tenant.
    #[error("resource not found")]
    NotFound,
    /// Invalid input.
    #[error("{0}")]
    Validation(String),
    /// Conflicting input.
    #[error("{0}")]
    Conflict(String),
    /// The login flow is not configured (tests or a degraded deployment).
    #[error("login is not configured")]
    LoginUnavailable,
    /// The snapshot endpoint has no service token configured.
    #[error("snapshot publishing is not configured")]
    SnapshotUnavailable,
    /// The provider failed.
    #[error("identity provider unavailable")]
    Upstream,
    /// Unexpected server failure.
    #[error("internal server error")]
    Internal,
}

/// RFC 9457 problem document.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Problem {
    /// Stable problem type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Short title.
    pub title: String,
    /// HTTP status.
    pub status: u16,
    /// Human-readable detail.
    pub detail: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, detail) = match &self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, self.to_string()),
            Self::Csrf | Self::Forbidden(_) | Self::ControlOrganization => {
                (StatusCode::FORBIDDEN, self.to_string())
            }
            Self::NotFound => (StatusCode::NOT_FOUND, self.to_string()),
            Self::Validation(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            Self::Conflict(_) => (StatusCode::CONFLICT, self.to_string()),
            Self::LoginUnavailable | Self::SnapshotUnavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, self.to_string())
            }
            Self::Upstream => (StatusCode::BAD_GATEWAY, self.to_string()),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
        };
        let problem = Problem {
            kind: format!("https://neodns.local/problems/{status}"),
            title: status.canonical_reason().unwrap_or("error").to_owned(),
            status: status.as_u16(),
            detail,
        };
        (status, Json(problem)).into_response()
    }
}

impl From<DomainError> for ApiError {
    fn from(error: DomainError) -> Self {
        match error {
            DomainError::Validation(message) => Self::Validation(message),
            DomainError::NotFound => Self::NotFound,
            DomainError::Conflict(message) => Self::Conflict(message),
            DomainError::Forbidden(permission) => Self::Forbidden(permission),
            DomainError::Database(error) => {
                tracing::error!(error = %error, "database failure");
                Self::Internal
            }
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Unauthenticated => Self::Unauthenticated,
            AuthError::Csrf => Self::Csrf,
            AuthError::InvalidState => {
                Self::Validation("the login state is invalid or expired".to_owned())
            }
            AuthError::Oidc(message) => {
                tracing::warn!(error = %message, "OIDC failure");
                Self::Upstream
            }
            AuthError::Network(error) => {
                tracing::warn!(error = %error, "identity provider network failure");
                Self::Upstream
            }
            AuthError::Config(message) => {
                tracing::error!(error = %message, "authentication configuration error");
                Self::Internal
            }
            AuthError::Crypto => {
                tracing::error!("stored secret cannot be decrypted");
                Self::Internal
            }
            AuthError::Domain(error) => error.into(),
            AuthError::Json(error) => {
                tracing::error!(error = %error, "json encoding failure");
                Self::Internal
            }
            AuthError::Database(error) => {
                tracing::error!(error = %error, "database failure");
                Self::Internal
            }
        }
    }
}
