//! OpenID Connect client for NeoID.
//!
//! Only the authorization code flow with PKCE S256 is implemented. The ID
//! token is validated by `openidconnect` (signature, issuer, audience, nonce);
//! application permissions and organization claims come from UserInfo, which
//! NeoID validates against its own revocation and session state on each call.

mod client;
mod principal;
mod token;

pub use client::{AuthorizationStart, OidcClient, OidcSettings};
pub use principal::principal_from_userinfo;
pub use token::{TokenBundle, UserInfo};
