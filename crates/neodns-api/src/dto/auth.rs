//! Authentication request and response bodies.

use chrono::{DateTime, Utc};
use neodns_auth::Principal;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

/// Session representation.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionDto {
    /// Always true on success.
    pub authenticated: bool,
    /// NeoID subject.
    pub subject_id: Uuid,
    /// Active organization id.
    pub organization_id: Uuid,
    /// Active organization slug.
    pub organization: String,
    /// Display name.
    pub display_name: Option<String>,
    /// Email.
    pub email: Option<String>,
    /// Effective NeoDNS permissions.
    pub permissions: Vec<String>,
    /// Assurance level.
    pub aal: i16,
    /// Authentication methods.
    pub amr: Vec<String>,
    /// Absolute session expiry.
    pub expires_at: DateTime<Utc>,
}

impl SessionDto {
    /// Builds the DTO from a principal.
    #[must_use]
    pub fn from_principal(principal: &Principal, expires_at: DateTime<Utc>) -> Self {
        Self {
            authenticated: true,
            subject_id: principal.subject_id,
            organization_id: principal.organization_id,
            organization: principal.organization_slug.clone(),
            display_name: principal.display_name.clone(),
            email: principal.email.clone(),
            permissions: principal.permissions.clone(),
            aal: principal.aal,
            amr: principal.amr.clone(),
            expires_at,
        }
    }
}

/// Logout response.
#[derive(Debug, Serialize, ToSchema)]
pub struct LogoutDto {
    /// RP-initiated logout URL at NeoID, when available.
    pub logout_url: Option<String>,
}
