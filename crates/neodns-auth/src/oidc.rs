//! OpenID Connect client for NeoID.
//!
//! Only the authorization code flow with PKCE S256 is implemented. The ID
//! token is validated by `openidconnect` (signature, issuer, audience, nonce);
//! application permissions and organization claims come from UserInfo, which
//! NeoID validates against its own revocation and session state on each call.

use std::time::Duration as StdDuration;

use chrono::{DateTime, Utc};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreProviderMetadata, CoreUserInfoClaims,
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, OAuth2TokenResponse as _, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, RefreshToken, Scope, TokenResponse as _, UserInfoUrl,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{AuthError, Result};

type ProviderClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Configuration for the NeoID client.
#[derive(Clone)]
pub struct OidcSettings {
    /// Issuer URL, without a trailing slash.
    pub issuer: String,
    /// Client id registered in NeoID.
    pub client_id: String,
    /// Client secret for a confidential client.
    pub client_secret: Option<String>,
    /// Exact redirect URI registered in NeoID.
    pub redirect_uri: String,
    /// Post-logout redirect URI registered in NeoID.
    pub post_logout_redirect_uri: Option<String>,
    /// Organization slug forced for the login, for example `homelab`.
    pub organization: Option<String>,
    /// Stable organization id pinned for every login. When present it is the
    /// authorization source of truth and the slug is only the provider hint.
    pub organization_id: Option<uuid::Uuid>,
    /// Scopes requested at authorization time.
    pub scopes: Vec<String>,
    /// Optional end-session endpoint; defaults to `{issuer}/oauth2/logout`.
    pub end_session_endpoint: Option<String>,
    /// Optional revocation endpoint; defaults to `{issuer}/oauth2/revoke`.
    pub revocation_endpoint: Option<String>,
}

impl std::fmt::Debug for OidcSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcSettings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("organization", &self.organization)
            .field("organization_id", &self.organization_id)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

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

/// Result of starting an authorization request.
#[derive(Debug, Clone)]
pub struct AuthorizationStart {
    /// URL to redirect the browser to.
    pub url: Url,
    /// CSRF state to bind to the browser cookie.
    pub state: String,
    /// OIDC nonce, stored server-side.
    pub nonce: String,
    /// PKCE verifier, stored encrypted.
    pub verifier: String,
}

/// Discovered NeoID client.
pub struct OidcClient {
    settings: OidcSettings,
    provider: CoreProviderMetadata,
    client: ProviderClient,
    http: reqwest::Client,
}

impl std::fmt::Debug for OidcClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcClient")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl OidcClient {
    /// Runs discovery and builds the client.
    pub async fn discover(settings: OidcSettings) -> Result<Self> {
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(StdDuration::from_secs(10))
            .user_agent(concat!("neodns/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let issuer = IssuerUrl::new(settings.issuer.clone())
            .map_err(|error| AuthError::Config(format!("invalid issuer: {error}")))?;
        let provider = CoreProviderMetadata::discover_async(issuer, &http)
            .await
            .map_err(|error| AuthError::Oidc(format!("discovery failed: {error}")))?;
        let mut client = CoreClient::from_provider_metadata(
            provider.clone(),
            ClientId::new(settings.client_id.clone()),
            settings.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(
            RedirectUrl::new(settings.redirect_uri.clone())
                .map_err(|error| AuthError::Config(format!("invalid redirect URI: {error}")))?,
        );
        if settings.client_secret.is_none() {
            // A public client must not send a secret, but PKCE remains mandatory.
            client = client.set_auth_type(openidconnect::AuthType::RequestBody);
        }
        Ok(Self {
            settings,
            provider,
            client,
            http,
        })
    }

    /// Builds the authorization URL and the secrets bound to it.
    pub fn authorize(&self) -> AuthorizationStart {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scopes(
                self.settings
                    .scopes
                    .iter()
                    .filter(|scope| scope.as_str() != "openid")
                    .map(|scope| Scope::new(scope.clone())),
            )
            .set_pkce_challenge(challenge);
        if let Some(organization) = &self.settings.organization {
            request = request.add_extra_param("neoid_organization", organization);
        }
        let (url, state, nonce) = request.url();
        AuthorizationStart {
            url,
            state: state.secret().clone(),
            nonce: nonce.secret().clone(),
            verifier: verifier.secret().clone(),
        }
    }

    /// Exchanges an authorization code and validates the ID token nonce.
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
        expected_nonce: &str,
    ) -> Result<TokenBundle> {
        let request = self
            .client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|error| AuthError::Config(format!("token endpoint unavailable: {error}")))?;
        let response = request
            .set_pkce_verifier(PkceCodeVerifier::new(verifier.to_owned()))
            .request_async(&self.http)
            .await
            .map_err(|error| AuthError::Oidc(format!("code exchange failed: {error}")))?;
        let id_token = response
            .id_token()
            .ok_or_else(|| AuthError::Oidc("provider did not return an ID token".to_owned()))?;
        let nonce = Nonce::new(expected_nonce.to_owned());
        let claims = id_token
            .claims(&self.client.id_token_verifier(), &nonce)
            .map_err(|error| AuthError::Oidc(format!("ID token rejected: {error}")))?;
        let amr = claims
            .auth_method_refs()
            .map(|methods| methods.iter().map(|method| (**method).clone()).collect())
            .unwrap_or_default();
        let aal = claims
            .auth_context_ref()
            .and_then(|acr| acr.strip_prefix("urn:neoid:aal"))
            .and_then(|level| level.parse::<i16>().ok());
        let mut bundle = Self::bundle_from(&response);
        bundle.aal = aal;
        bundle.amr = amr;
        Ok(bundle)
    }

    /// Refreshes an access token. The refresh token is rotated by NeoID.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenBundle> {
        let refresh = RefreshToken::new(refresh_token.to_owned());
        let request = self
            .client
            .exchange_refresh_token(&refresh)
            .map_err(|error| AuthError::Config(format!("token endpoint unavailable: {error}")))?;
        let response = request
            .request_async(&self.http)
            .await
            .map_err(|error| AuthError::Oidc(format!("refresh failed: {error}")))?;
        Ok(Self::bundle_from(&response))
    }

    fn bundle_from(response: &openidconnect::core::CoreTokenResponse) -> TokenBundle {
        let seconds = response
            .expires_in()
            .map_or(600, |duration| duration.as_secs().min(86_400));
        TokenBundle {
            access_token: response.access_token().secret().clone(),
            refresh_token: response.refresh_token().map(|token| token.secret().clone()),
            id_token: response.id_token().map(ToString::to_string),
            access_expires_at: Utc::now()
                + chrono::Duration::seconds(i64::try_from(seconds).unwrap_or(600)),
            aal: None,
            amr: Vec::new(),
        }
    }

    /// Fetches UserInfo; NeoID revalidates signature, revocation and session.
    pub async fn userinfo(&self, access_token: &str) -> Result<UserInfo> {
        let endpoint = self
            .provider
            .userinfo_endpoint()
            .ok_or_else(|| AuthError::Oidc("provider has no UserInfo endpoint".to_owned()))?;
        let response = self
            .http
            .get(endpoint.as_str())
            .bearer_auth(access_token)
            .header("Accept", "application/json")
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(AuthError::Unauthenticated);
        }
        response
            .json::<UserInfo>()
            .await
            .map_err(AuthError::Network)
    }

    /// Configured organization slug, if the deployment pins one.
    #[must_use]
    pub fn organization(&self) -> Option<&str> {
        self.settings.organization.as_deref()
    }

    /// Configured stable organization id, if the deployment pins one.
    #[must_use]
    pub fn organization_id(&self) -> Option<uuid::Uuid> {
        self.settings.organization_id
    }

    /// Builds the RP-initiated logout URL.
    #[must_use]
    pub fn logout_url(&self, id_token: Option<&str>) -> Option<String> {
        let endpoint = self
            .settings
            .end_session_endpoint
            .clone()
            .unwrap_or_else(|| {
                format!(
                    "{}/oauth2/logout",
                    self.settings.issuer.trim_end_matches('/')
                )
            });
        let mut url = Url::parse(&endpoint).ok()?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("client_id", &self.settings.client_id);
            if let Some(token) = id_token {
                query.append_pair("id_token_hint", token);
            }
            if let Some(redirect) = &self.settings.post_logout_redirect_uri {
                query.append_pair("post_logout_redirect_uri", redirect);
            }
        }
        Some(url.to_string())
    }

    /// Revokes a refresh token at NeoID. Failures are intentionally ignored by
    /// the caller: the local session is already gone.
    pub async fn revoke(&self, token: &str) -> Result<()> {
        let endpoint = self
            .settings
            .revocation_endpoint
            .clone()
            .unwrap_or_else(|| {
                format!(
                    "{}/oauth2/revoke",
                    self.settings.issuer.trim_end_matches('/')
                )
            });
        let mut request = self
            .http
            .post(endpoint)
            .form(&[("token", token), ("token_type_hint", "refresh_token")]);
        if let Some(secret) = &self.settings.client_secret {
            request = request.basic_auth(&self.settings.client_id, Some(secret));
        } else {
            request = request.form(&[("client_id", self.settings.client_id.as_str())]);
        }
        let _ = request.send().await?;
        Ok(())
    }
}

/// Parses a UserInfo payload into a principal, rejecting a different tenant.
pub fn principal_from_userinfo(
    info: UserInfo,
    expected_organization: Option<&str>,
    expected_organization_id: Option<uuid::Uuid>,
) -> Result<crate::session::Principal> {
    let organization_id: uuid::Uuid = info
        .org_id
        .parse()
        .map_err(|_| AuthError::Oidc("UserInfo organization id is not a UUID".to_owned()))?;
    if let Some(expected) = expected_organization_id
        && organization_id != expected
    {
        return Err(AuthError::Oidc(
            "the token belongs to a different organization".to_owned(),
        ));
    }
    if expected_organization_id.is_none()
        && expected_organization.is_some_and(|expected| info.org != expected)
    {
        return Err(AuthError::Oidc(
            "the token belongs to a different organization".to_owned(),
        ));
    }
    let subject_id = info
        .sub
        .parse()
        .map_err(|_| AuthError::Oidc("UserInfo subject is not a UUID".to_owned()))?;
    Ok(crate::session::Principal {
        subject_id,
        organization_id,
        organization_slug: info.org,
        display_name: info.name,
        email: info.email,
        permissions: info.permissions,
        aal: info.aal.unwrap_or(1),
        amr: info.amr,
    })
}

// Keep the import used across openidconnect versions where UserInfoUrl is
// needed for the type alias; this also documents the endpoint we consume.
#[allow(dead_code)]
const _USERINFO: Option<UserInfoUrl> = None;
#[allow(dead_code)]
const _CLAIMS: Option<CoreUserInfoClaims> = None;

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn userinfo(org: &str, org_id: Uuid) -> UserInfo {
        UserInfo {
            sub: Uuid::now_v7().to_string(),
            name: None,
            email: None,
            org: org.to_owned(),
            org_id: org_id.to_string(),
            permissions: Vec::new(),
            aal: Some(2),
            amr: Vec::new(),
        }
    }

    #[test]
    fn organization_id_is_authoritative_over_the_slug() {
        let organization_id = Uuid::now_v7();
        let principal = principal_from_userinfo(
            userinfo("renamed", organization_id),
            Some("old-slug"),
            Some(organization_id),
        )
        .expect("the stable id matches");
        assert_eq!(principal.organization_id, organization_id);
    }

    #[test]
    fn a_different_organization_id_is_rejected() {
        let expected = Uuid::now_v7();
        let error = principal_from_userinfo(
            userinfo("homelab", Uuid::now_v7()),
            Some("homelab"),
            Some(expected),
        )
        .expect_err("a different id must be rejected");
        assert!(error.to_string().contains("different organization"));
    }

    #[test]
    fn slug_is_only_used_as_a_legacy_fallback() {
        let organization_id = Uuid::now_v7();
        principal_from_userinfo(userinfo("homelab", organization_id), Some("homelab"), None)
            .expect("legacy slug match");
        assert!(
            principal_from_userinfo(userinfo("other", organization_id), Some("homelab"), None)
                .is_err()
        );
    }
}
