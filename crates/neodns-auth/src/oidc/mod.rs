//! OpenID Connect client for NeoID.
//!
//! Only the authorization code flow with PKCE S256 is implemented. NeoSDK
//! (`neosdk::neoid`) validates the ID token (signature, issuer, audience,
//! nonce) and normalizes organization/permission claims; NeoID revalidates
//! revocation and session state on each UserInfo call.

mod client;
mod principal;
mod token;

pub use client::{AuthorizationStart, OidcClient, OidcSettings};
pub use principal::principal_from_userinfo;
pub use token::{TokenBundle, UserInfo};
