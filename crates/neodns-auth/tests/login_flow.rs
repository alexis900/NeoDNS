//! End-to-end login test against a mock OpenID Provider.
//!
//! ```text
//! TEST_DATABASE_URL=postgres://neodns:neodns@localhost:5432/neodns \
//!   cargo test -p neodns-auth -- --ignored
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State as AxumState};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use neodns_auth::{
    AuthError, LoginService, OidcClient, OidcSettings, Principal, SecretCipher, SessionService,
    SessionSettings, TokenBundle,
};
use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::LineEnding;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use url::Url;

#[derive(Clone)]
struct MockState {
    issuer: String,
    client_id: String,
    subject: String,
    organization: String,
    organization_id: String,
    nonce: Arc<Mutex<Option<String>>>,
    encoding: Arc<EncodingKey>,
    jwks: Arc<Value>,
    revoked: Arc<Mutex<bool>>,
    permissions: Arc<Mutex<Vec<String>>>,
    userinfo_status: Arc<Mutex<Option<u16>>>,
}

async fn discovery(AxumState(state): AxumState<MockState>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/oauth2/authorize", state.issuer),
        "token_endpoint": format!("{}/oauth2/token", state.issuer),
        "userinfo_endpoint": format!("{}/oauth2/userinfo", state.issuer),
        "jwks_uri": format!("{}/.well-known/jwks.json", state.issuer),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email", "neoid.permissions"]
    }))
}

async fn jwks_handler(AxumState(state): AxumState<MockState>) -> Json<Value> {
    Json((*state.jwks).clone())
}

async fn token(
    AxumState(state): AxumState<MockState>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    let grant = form.get("grant_type").map(String::as_str).unwrap_or("");
    let nonce = if grant == "authorization_code" {
        Some(
            state
                .nonce
                .lock()
                .unwrap()
                .clone()
                .ok_or(axum::http::StatusCode::BAD_REQUEST)?,
        )
    } else {
        None
    };
    let now = Utc::now().timestamp();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test".to_owned());
    let mut claims = json!({
        "iss": state.issuer,
        "sub": state.subject,
        "aud": state.client_id,
        "exp": now + 600,
        "iat": now,
        "auth_time": now,
        "amr": ["pwd"],
        "aal": 2,
        "acr": "urn:neoid:aal2",
        "sid": uuid::Uuid::now_v7().to_string()
    });
    if let Some(nonce) = nonce {
        claims["nonce"] = json!(nonce);
    }
    let id_token = encode(&header, &claims, &state.encoding)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({
        "access_token": "access-token",
        "token_type": "Bearer",
        "expires_in": 600,
        "refresh_token": "refresh-token",
        "scope": "openid neoid.permissions neodns.zone.read",
        "id_token": id_token
    })))
}

async fn userinfo(
    AxumState(state): AxumState<MockState>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    if let Some(status) = *state.userinfo_status.lock().unwrap() {
        return Err(axum::http::StatusCode::from_u16(status)
            .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR));
    }
    if *state.revoked.lock().unwrap() {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    Ok(Json(json!({
        "sub": state.subject,
        "name": "Ada Lovelace",
        "email": "ada@example.com",
        "email_verified": true,
        "org": state.organization,
        "org_id": state.organization_id,
        "permissions": state.permissions.lock().unwrap().clone(),
        "aal": 2,
        "amr": ["pwd", "totp"]
    })))
}

struct MockProvider {
    state: MockState,
}

impl MockProvider {
    async fn start(organization: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let issuer = format!("http://{address}");
        let private = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap();
        let pem = private.to_pkcs1_pem(LineEnding::LF).unwrap();
        let encoding = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        let public = private.to_public_key();
        let jwks = json!({
            "keys": [{
                "kty": "RSA",
                "kid": "test",
                "use": "sig",
                "alg": "RS256",
                "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be())
            }]
        });
        let state = MockState {
            issuer: issuer.clone(),
            client_id: "neodns".to_owned(),
            subject: uuid::Uuid::now_v7().to_string(),
            organization: organization.to_owned(),
            organization_id: uuid::Uuid::now_v7().to_string(),
            nonce: Arc::new(Mutex::new(None)),
            encoding: Arc::new(encoding),
            jwks: Arc::new(jwks),
            revoked: Arc::new(Mutex::new(false)),
            permissions: Arc::new(Mutex::new(vec![
                "neodns.zone.read".to_owned(),
                "neodns.record.read".to_owned(),
            ])),
            userinfo_status: Arc::new(Mutex::new(None)),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/.well-known/jwks.json", get(jwks_handler))
            .route("/oauth2/token", post(token))
            .route("/oauth2/userinfo", get(userinfo))
            .with_state(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { state }
    }

    fn set_nonce(&self, nonce: String) {
        self.state.nonce.lock().unwrap().replace(nonce);
    }

    fn subject(&self) -> uuid::Uuid {
        self.state.subject.parse().unwrap()
    }

    fn organization_id(&self) -> uuid::Uuid {
        self.state.organization_id.parse().unwrap()
    }

    fn revoke(&self) {
        *self.state.revoked.lock().unwrap() = true;
    }

    fn set_permissions(&self, permissions: &[&str]) {
        *self.state.permissions.lock().unwrap() = permissions
            .iter()
            .map(|value| (*value).to_owned())
            .collect();
    }

    fn fail_userinfo(&self, status: u16) {
        *self.state.userinfo_status.lock().unwrap() = Some(status);
    }
}

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to an empty PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("cannot connect to TEST_DATABASE_URL");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("cannot migrate test database");
    neodns_core::audit::ensure_chain(&pool)
        .await
        .expect("cannot ensure the audit chain");
    pool
}

async fn oidc(provider: &MockProvider) -> OidcClient {
    OidcClient::discover(OidcSettings {
        issuer: provider.state.issuer.clone(),
        client_id: provider.state.client_id.clone(),
        client_secret: Some("secret".to_owned()),
        redirect_uri: "http://localhost:8081/v1/auth/callback".to_owned(),
        post_logout_redirect_uri: Some("http://localhost:8081/".to_owned()),
        organization: Some("homelab".to_owned()),
        organization_id: None,
        scopes: vec![
            "openid".to_owned(),
            "neoid.permissions".to_owned(),
            "neodns.zone.read".to_owned(),
        ],
        end_session_endpoint: None,
        revocation_endpoint: None,
    })
    .await
    .expect("discovery")
}

async fn login(provider: &MockProvider, pool: PgPool) -> neodns_auth::LoginService {
    let oidc = oidc(provider).await;
    LoginService::new(
        pool,
        SecretCipher::new(&[3_u8; 32]).unwrap(),
        Arc::new(oidc),
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn authorization_code_flow_creates_principal_and_audits() {
    let provider = MockProvider::start("homelab").await;
    let pool = pool().await;
    let service = login(&provider, pool.clone()).await;
    let start = service.start().await.expect("start");
    let url = Url::parse(&start.url).expect("authorization URL");
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        params.get("neoid_organization").map(String::as_str),
        Some("homelab")
    );
    let scope = params.get("scope").expect("scope");
    assert_eq!(scope.matches("openid").count(), 1, "scope: {scope}");
    provider.set_nonce(params.get("nonce").expect("nonce").clone());

    let completed = service.complete("code", &start.state).await.expect("login");
    assert_eq!(completed.principal.organization_slug, "homelab");
    assert_eq!(
        completed.principal.email.as_deref(),
        Some("ada@example.com")
    );
    assert_eq!(completed.principal.aal, 2);
    assert_eq!(completed.tokens.access_token, "access-token");
    assert_eq!(
        completed.tokens.refresh_token.as_deref(),
        Some("refresh-token")
    );

    let logins: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'auth.login' AND actor_id = $1",
    )
    .bind(provider.subject())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(logins, 1);

    // The state is single-use even if the provider repeats the callback.
    assert!(service.complete("code", &start.state).await.is_err());
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_different_organization_is_rejected() {
    let provider = MockProvider::start("other").await;
    let pool = pool().await;
    let service = login(&provider, pool).await;
    let start = service.start().await.expect("start");
    let url = Url::parse(&start.url).expect("authorization URL");
    let nonce = url
        .query_pairs()
        .find(|(key, _)| key == "nonce")
        .map(|(_, value)| value.into_owned())
        .expect("nonce");
    provider.set_nonce(nonce);
    assert!(service.complete("code", &start.state).await.is_err());
}

async fn session_service(
    provider: &MockProvider,
    pool: PgPool,
    revalidate_seconds: i64,
) -> SessionService {
    let oidc = oidc(provider).await;
    SessionService::new(
        pool,
        SecretCipher::new(&[3_u8; 32]).unwrap(),
        Some(Arc::new(oidc)),
        SessionSettings {
            ttl: Duration::hours(1),
            revalidate_after: Duration::seconds(revalidate_seconds),
        },
    )
}

fn session_principal(provider: &MockProvider) -> Principal {
    Principal {
        subject_id: provider.subject(),
        organization_id: provider.organization_id(),
        organization_slug: "homelab".to_owned(),
        display_name: None,
        email: None,
        permissions: Vec::new(),
        aal: 1,
        amr: vec!["pwd".to_owned()],
    }
}

fn session_tokens() -> TokenBundle {
    TokenBundle {
        access_token: "access-token".to_owned(),
        refresh_token: Some("refresh-token".to_owned()),
        id_token: None,
        access_expires_at: Utc::now() + Duration::minutes(10),
        aal: None,
        amr: Vec::new(),
    }
}

async fn age_revalidation(pool: &PgPool, subject: uuid::Uuid) {
    sqlx::query(
        "UPDATE auth_sessions SET revalidated_at = now() - interval '1 hour'
          WHERE subject_id = $1",
    )
    .bind(subject)
    .execute(pool)
    .await
    .expect("cannot age the session");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_session_revoked_in_neoid_is_rejected() {
    let provider = MockProvider::start("homelab").await;
    let pool = pool().await;
    let service = session_service(&provider, pool.clone(), 30).await;
    let session = service
        .create(&session_principal(&provider), &session_tokens())
        .await
        .expect("session");
    age_revalidation(&pool, provider.subject()).await;
    provider.set_nonce("test-nonce".to_owned());
    provider.revoke();

    let error = service
        .authenticate(&session.session_token, None, false)
        .await
        .expect_err("a revoked session must not authenticate");
    assert!(matches!(error, AuthError::Unauthenticated));

    let reason: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM auth_sessions WHERE subject_id = $1")
            .bind(provider.subject())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("userinfo rejected"));
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn revalidation_refreshes_identity_and_permissions() {
    let provider = MockProvider::start("homelab").await;
    let pool = pool().await;
    let service = session_service(&provider, pool.clone(), 30).await;
    let session = service
        .create(&session_principal(&provider), &session_tokens())
        .await
        .expect("session");
    age_revalidation(&pool, provider.subject()).await;
    provider.set_permissions(&["neodns.zone.read", "neodns.record.write"]);

    let authenticated = service
        .authenticate(&session.session_token, None, false)
        .await
        .expect("revalidated session");
    assert_eq!(
        authenticated.principal.permissions,
        vec!["neodns.zone.read", "neodns.record.write"]
    );
    assert_eq!(
        authenticated.principal.display_name.as_deref(),
        Some("Ada Lovelace")
    );
    assert_eq!(
        authenticated.principal.email.as_deref(),
        Some("ada@example.com")
    );
    assert_eq!(authenticated.principal.aal, 2);
    assert_eq!(authenticated.principal.amr, vec!["pwd", "totp"]);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn disabled_revalidation_keeps_the_local_session() {
    let provider = MockProvider::start("homelab").await;
    let pool = pool().await;
    let service = session_service(&provider, pool.clone(), 0).await;
    let session = service
        .create(&session_principal(&provider), &session_tokens())
        .await
        .expect("session");
    age_revalidation(&pool, provider.subject()).await;
    provider.revoke();

    assert!(
        service
            .authenticate(&session.session_token, None, false)
            .await
            .is_ok()
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_provider_outage_defers_revalidation_instead_of_revoking() {
    let provider = MockProvider::start("homelab").await;
    let pool = pool().await;
    let service = session_service(&provider, pool.clone(), 30).await;
    let session = service
        .create(&session_principal(&provider), &session_tokens())
        .await
        .expect("session");
    age_revalidation(&pool, provider.subject()).await;
    provider.fail_userinfo(503);

    let authenticated = service
        .authenticate(&session.session_token, None, false)
        .await
        .expect("the outage must not revoke the session");
    assert_eq!(authenticated.principal.subject_id, provider.subject());

    let (revalidated, revoked): (bool, Option<String>) = sqlx::query_as(
        "SELECT revalidated_at > now() - interval '10 seconds', revoke_reason
           FROM auth_sessions WHERE subject_id = $1",
    )
    .bind(provider.subject())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(revalidated, "the attempt must be recorded");
    assert!(revoked.is_none());
}
