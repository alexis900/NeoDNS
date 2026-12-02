//! Tokens and UserInfo returned by NeoID.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Tokens obtained from NeoID plus their access-token expiry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenBundle {
    /// Bearer access token.
    pub access_token: String,
    /// Refresh token, when `offline_access` was granted.
    pub refresh_token: Option<String>,
    /// ID token, used as the RP-initiated logout hint.
    pub id_token: Option<String>,
    /// Access-token expiry.
    pub access_expires_at: DateTime<Utc>,
    /// Assurance level derived from the validated ID token `acr`.
    #[serde(default)]
    pub aal: Option<i16>,
    /// Authentication methods from the validated ID token `amr`.
    #[serde(default)]
    pub amr: Vec<String>,
}

/// UserInfo subset consumed by NeoDNS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    /// Global identity id.
    pub sub: String,
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Email.
    #[serde(default)]
    pub email: Option<String>,
    /// Active organization slug.
    pub org: String,
    /// Active organization id.
    pub org_id: String,
    /// Effective application permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Assurance level.
    #[serde(default)]
    pub aal: Option<i16>,
    /// Authentication methods.
    #[serde(default)]
    pub amr: Vec<String>,
}
