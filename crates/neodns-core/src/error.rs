//! Domain errors shared by storage and HTTP layers.

/// Error returned by the NeoDNS domain layer.
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    /// Input failed validation. The message is safe to show to the user.
    #[error("{0}")]
    Validation(String),
    /// The resource does not exist in the caller's organization.
    #[error("resource not found")]
    NotFound,
    /// The operation collides with an existing resource.
    #[error("{0}")]
    Conflict(String),
    /// The caller lacks the required permission.
    #[error("missing permission {0}")]
    Forbidden(String),
    /// Unexpected database failure.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl DomainError {
    /// Builds a validation error.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }
}

/// Result alias for the domain layer.
pub type Result<T> = std::result::Result<T, DomainError>;
