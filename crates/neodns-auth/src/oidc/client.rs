//! Discovery, authorization and token endpoint client backed by NeoSDK.

use std::time::Duration as StdDuration;

use chrono::Utc;
use neosdk::neoid::HttpClientConfig;
use neosdk::neoid::{ClientAuth, NeoIdClient, NeoIdConfig};
use neosdk::oidc::IdTokenClaims;
use neosdk::{OrganizationId, SdkError, SecretString};
use serde_json::Value;
use url::Url;

use crate::error::{AuthError, Result};

use super::principal::principal_from_identity;
use super::token::{TokenBundle, UserInfo};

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
    /// Optional end-session endpoint; defaults to discovery/{issuer}/oauth2/logout.
    pub end_session_endpoint: Option<String>,
    /// Optional revocation endpoint override (kept for configuration compatibility).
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
    client: NeoIdClient,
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
    /// Runs discovery and builds the NeoSDK-backed client.
    pub async fn discover(settings: OidcSettings) -> Result<Self> {
        let application_permissions = settings
            .scopes
            .iter()
            .filter(|scope| {
                !matches!(
                    scope.as_str(),
                    "openid" | "profile" | "email" | "offline_access"
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        let client_auth = match &settings.client_secret {
            Some(secret) => ClientAuth::ConfidentialSecret(SecretString::new(secret.clone())),
            None => ClientAuth::Public,
        };
        let mut config = NeoIdConfig::new(
            settings.issuer.clone(),
            settings.client_id.clone(),
            client_auth,
            settings.redirect_uri.clone(),
        )
        .with_application_permissions(application_permissions)
        .with_offline_access(
            settings
                .scopes
                .iter()
                .any(|scope| scope == "offline_access"),
        )
        .with_http(HttpClientConfig {
            timeout: StdDuration::from_secs(10),
            connect_timeout: StdDuration::from_secs(3),
            allow_loopback_http: is_loopback_http(&settings.issuer),
            user_agent_product: format!("neodns/{}", env!("CARGO_PKG_VERSION")),
            ..HttpClientConfig::default()
        });
        if let Some(organization) = &settings.organization {
            config = config.with_organization(organization.clone());
        }
        if let Some(organization_id) = settings.organization_id {
            config = config.with_expected_organization(OrganizationId::new(organization_id));
        }
        if let Some(redirect) = &settings.post_logout_redirect_uri {
            config = config.with_post_logout_redirect(redirect.clone());
        }
        config.allow_loopback_redirect = is_loopback_http(&settings.redirect_uri)
            || settings
                .post_logout_redirect_uri
                .as_deref()
                .is_some_and(is_loopback_http);
        let client = NeoIdClient::discover(config).await.map_err(map_sdk_error)?;
        Ok(Self { settings, client })
    }

    /// Builds the authorization URL and the secrets bound to it.
    pub fn authorize(&self) -> AuthorizationStart {
        match self.client.begin_authorization() {
            Ok(request) => AuthorizationStart {
                url: request.url,
                state: request.state.expose_secret().to_owned(),
                nonce: request.nonce.expose_secret().to_owned(),
                verifier: request.pkce_verifier.expose_secret().to_owned(),
            },
            Err(error) => {
                tracing::error!(error = %error, "NeoID authorization URL could not be built");
                AuthorizationStart {
                    url: Url::parse("about:blank").expect("static blank URL"),
                    state: String::new(),
                    nonce: String::new(),
                    verifier: String::new(),
                }
            }
        }
    }

    /// Exchanges an authorization code and validates the ID token nonce.
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
        expected_nonce: &str,
    ) -> Result<TokenBundle> {
        self.exchange_login(code, verifier, expected_nonce)
            .await
            .map(|(tokens, _)| tokens)
    }

    pub(crate) async fn exchange_login(
        &self,
        code: &str,
        verifier: &str,
        expected_nonce: &str,
    ) -> Result<(TokenBundle, crate::session::Principal)> {
        let login = self
            .client
            .exchange_code(
                code,
                &self.settings.redirect_uri,
                &SecretString::new(verifier.to_owned()),
                &SecretString::new(expected_nonce.to_owned()),
            )
            .await
            .map_err(map_sdk_error)?;
        let principal = principal_from_identity(
            &login.identity,
            self.settings.organization.as_deref(),
            self.settings.organization_id,
        )?;
        let tokens = token_bundle(
            &login.tokens,
            Some(login.identity.assurance.aal),
            &login.identity.assurance.amr,
        );
        Ok((tokens, principal))
    }

    /// Refreshes an access token. The refresh token is rotated by NeoID.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenBundle> {
        let secret = SecretString::new(refresh_token.to_owned());
        let (tokens, claims) = self
            .client
            .oidc()
            .refresh_with_claims(&secret, None)
            .await
            .map_err(map_sdk_error)?;
        let (aal, amr) = claims
            .as_ref()
            .map_or((None, Vec::new()), assurance_from_claims);
        Ok(token_bundle(&tokens, aal, &amr))
    }

    /// Fetches UserInfo; NeoID revalidates signature, revocation and session.
    pub async fn userinfo(&self, access_token: &str) -> Result<UserInfo> {
        let info = self
            .client
            .oidc()
            .userinfo(&SecretString::new(access_token.to_owned()))
            .await
            .map_err(map_sdk_error)?;
        let org = info.claim_str("org").unwrap_or_default().to_owned();
        let org_id = info.claim_str("org_id").unwrap_or_default().to_owned();
        let permissions = info.claim_strings("permissions");
        let aal = info
            .extra
            .get("aal")
            .and_then(Value::as_i64)
            .and_then(|value| i16::try_from(value).ok());
        let amr = info.claim_strings("amr");
        Ok(UserInfo {
            sub: info.subject,
            name: info.name,
            email: info.email,
            org,
            org_id,
            permissions,
            aal,
            amr,
        })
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
            .or_else(|| self.client.oidc().metadata().end_session_endpoint.clone())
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
        let secret = SecretString::new(token.to_owned());
        match self.client.revoke_refresh(&secret).await {
            Ok(()) | Err(SdkError::Unsupported { .. }) => Ok(()),
            Err(error) => Err(map_sdk_error(error)),
        }
    }
}

fn token_bundle(tokens: &neosdk::neoid::TokenSet, aal: Option<i16>, amr: &[String]) -> TokenBundle {
    let seconds = tokens.expires_in.as_secs().min(86_400);
    let seconds = i64::try_from(seconds).unwrap_or(600);
    TokenBundle {
        access_token: tokens.access_token.expose_secret().to_owned(),
        refresh_token: tokens
            .refresh_token
            .as_ref()
            .map(|token| token.expose_secret().to_owned()),
        id_token: tokens
            .id_token
            .as_ref()
            .map(|token| token.expose_secret().to_owned()),
        access_expires_at: Utc::now() + chrono::Duration::seconds(seconds),
        aal: aal.filter(|level| *level > 0),
        amr: amr.to_vec(),
    }
}

fn assurance_from_claims(claims: &IdTokenClaims) -> (Option<i16>, Vec<String>) {
    let aal = claims
        .claim("aal")
        .and_then(Value::as_i64)
        .and_then(|value| i16::try_from(value).ok())
        .or_else(|| {
            claims
                .acr
                .as_deref()
                .and_then(|acr| acr.strip_prefix("urn:neoid:aal"))
                .and_then(|level| level.parse::<i16>().ok())
        });
    (aal, claims.amr.clone())
}

fn is_loopback_http(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

fn map_sdk_error(error: SdkError) -> AuthError {
    match error {
        SdkError::Configuration(error) => AuthError::Config(error.to_string()),
        SdkError::Authentication(neosdk::AuthenticationError::Revoked) => {
            AuthError::Unauthenticated
        }
        SdkError::Authentication(error) => AuthError::Oidc(format!("authentication: {error}")),
        SdkError::OrganizationScope => {
            AuthError::Oidc("the token belongs to a different organization".to_owned())
        }
        SdkError::Transport(error) => {
            AuthError::Oidc(format!("identity provider unavailable: {error}"))
        }
        SdkError::RateLimited { .. } => {
            AuthError::Oidc("identity provider rate limited".to_owned())
        }
        SdkError::Api(problem) => AuthError::Oidc(format!(
            "identity provider returned status {}",
            problem.status
        )),
        SdkError::Unsupported { capability } => {
            AuthError::Oidc(format!("unsupported capability: {capability}"))
        }
        SdkError::Protocol(error) => AuthError::Oidc(format!("OIDC protocol error: {error}")),
        SdkError::Authorization { .. } | SdkError::Crypto(_) | SdkError::Storage => {
            AuthError::Oidc("identity provider failure".to_owned())
        }
        _ => AuthError::Oidc("identity provider failure".to_owned()),
    }
}
