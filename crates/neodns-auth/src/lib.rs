//! NeoDNS authentication: OpenID Connect login against NeoID and opaque
//! server-side sessions.
//!
//! The browser never sees access or refresh tokens. NeoID is the only source of
//! identity and permissions; this crate stores a snapshot, refreshes it with
//! UserInfo when the access token expires, and never accepts an organization
//! id from the client.

pub mod crypto;
pub mod error;
pub mod login;
pub mod oidc;
pub mod session;

pub use crypto::SecretCipher;
pub use error::{AuthError, Result};
pub use login::{CompletedLogin, LoginService, LoginStart};
pub use oidc::{OidcClient, OidcSettings, TokenBundle, UserInfo, principal_from_userinfo};
pub use session::{AuthenticatedSession, NewSession, Principal, SessionService, SessionSettings};
