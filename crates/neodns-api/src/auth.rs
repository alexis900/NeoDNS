//! Cookie handling, session extractor and login endpoints.

use axum::Json;
use axum::extract::{FromRequestParts, Query, State};
use axum::http::header::{CACHE_CONTROL, LOCATION, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::response::{IntoResponse, Response};
use neodns_auth::AuthenticatedSession;
use serde::Deserialize;

use crate::dto::{LogoutDto, SessionDto};
use crate::error::{ApiError, Problem};
use crate::state::AppState;

/// Extracts and validates the session cookie and, for mutating requests, the
/// double-submit CSRF token.
#[derive(Debug, Clone)]
pub struct CurrentSession(pub AuthenticatedSession);

impl FromRequestParts<AppState> for CurrentSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = cookie_value(&parts.headers, &state.config.session_cookie)
            .ok_or(ApiError::Unauthenticated)?;
        let mutating = !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        let csrf = parts
            .headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok());
        let session = state.sessions.authenticate(&token, csrf, mutating).await?;
        Ok(Self(session))
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for pair in header.split(';') {
        let pair = pair.trim();
        if let Some((key, value)) = pair.split_once('=')
            && key == name
        {
            return Some(value.to_owned());
        }
    }
    None
}

fn cookie(name: &str, value: &str, max_age: i64, http_only: bool, secure: bool) -> String {
    let mut cookie = format!("{name}={value}; Path=/; Max-Age={max_age}; SameSite=Lax");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn clear_cookie(name: &str, secure: bool) -> String {
    cookie(name, "", 0, true, secure)
}

fn header_value(value: &str) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(value).map_err(|error| {
        tracing::error!(error = %error, "cannot build Set-Cookie header");
        ApiError::Internal
    })
}

fn append_cookie(response: &mut Response, value: &str) -> Result<(), ApiError> {
    response
        .headers_mut()
        .append(SET_COOKIE, header_value(value)?);
    Ok(())
}

/// `GET /v1/auth/login`: starts the authorization code flow.
#[utoipa::path(
    get,
    path = "/v1/auth/login",
    tag = "auth",
    responses(
        (status = 303, description = "Redirect to NeoID"),
        (status = 503, body = Problem)
    )
)]
pub async fn login(State(state): State<AppState>) -> Result<Response, ApiError> {
    let login = state.login.as_ref().ok_or(ApiError::LoginUnavailable)?;
    let start = login.start().await?;
    let state_cookie = cookie(
        &state.config.login_cookie,
        &start.state,
        600,
        true,
        state.config.cookie_secure,
    );
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = axum::http::StatusCode::SEE_OTHER;
    response
        .headers_mut()
        .insert(LOCATION, header_value(&start.url)?);
    append_cookie(&mut response, &state_cookie)?;
    response
        .headers_mut()
        .append(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Query string returned by NeoID.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    /// Authorization code.
    pub code: Option<String>,
    /// CSRF state.
    pub state: Option<String>,
    /// OAuth error code.
    pub error: Option<String>,
    /// OAuth error description.
    pub error_description: Option<String>,
}

/// `GET /v1/auth/callback`: consumes the code and creates the local session.
#[utoipa::path(
    get,
    path = "/v1/auth/callback",
    tag = "auth",
    responses(
        (status = 303, description = "Session created"),
        (status = 400, body = Problem),
        (status = 502, body = Problem)
    )
)]
pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    if let Some(error) = query.error {
        let detail = query
            .error_description
            .unwrap_or(error)
            .chars()
            .take(200)
            .collect::<String>();
        return Err(ApiError::Validation(format!(
            "NeoID rejected the login: {detail}"
        )));
    }
    let code = query
        .code
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::Validation("missing authorization code".to_owned()))?;
    let callback_state = query
        .state
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::Validation("missing login state".to_owned()))?;
    let cookie_state = cookie_value(&headers, &state.config.login_cookie)
        .ok_or_else(|| ApiError::Validation("missing login state cookie".to_owned()))?;
    if cookie_state != callback_state {
        return Err(ApiError::Validation(
            "login state does not match the browser cookie".to_owned(),
        ));
    }
    let login = state.login.as_ref().ok_or(ApiError::LoginUnavailable)?;
    let completed = login.complete(&code, &callback_state).await?;
    let session = state
        .sessions
        .create(&completed.principal, &completed.tokens)
        .await?;
    let session_cookie = cookie(
        &state.config.session_cookie,
        &session.session_token,
        state.config.session_ttl_seconds,
        true,
        state.config.cookie_secure,
    );
    let csrf_cookie = cookie(
        &state.config.csrf_cookie,
        &session.csrf_token,
        state.config.session_ttl_seconds,
        false,
        state.config.cookie_secure,
    );
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = axum::http::StatusCode::SEE_OTHER;
    response
        .headers_mut()
        .insert(LOCATION, header_value(&state.config.post_login_redirect)?);
    append_cookie(&mut response, &session_cookie)?;
    append_cookie(&mut response, &csrf_cookie)?;
    append_cookie(
        &mut response,
        &clear_cookie(&state.config.login_cookie, state.config.cookie_secure),
    )?;
    response
        .headers_mut()
        .append(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// `GET /v1/auth/session`: returns the current principal.
#[utoipa::path(
    get,
    path = "/v1/auth/session",
    tag = "auth",
    responses(
        (status = 200, body = SessionDto),
        (status = 401, body = Problem)
    )
)]
pub async fn session(CurrentSession(session): CurrentSession) -> Json<SessionDto> {
    Json(SessionDto::from_principal(
        &session.principal,
        session.expires_at,
    ))
}

/// `POST /v1/auth/logout`: revokes the session and returns the provider URL.
#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    tag = "auth",
    responses(
        (status = 200, body = LogoutDto),
        (status = 401, body = Problem),
        (status = 403, body = Problem)
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<Response, ApiError> {
    let logout_url = state.sessions.logout(&session).await?;
    let mut response = Json(LogoutDto { logout_url }).into_response();
    append_cookie(
        &mut response,
        &clear_cookie(&state.config.session_cookie, state.config.cookie_secure),
    )?;
    append_cookie(
        &mut response,
        &clear_cookie(&state.config.csrf_cookie, state.config.cookie_secure),
    )?;
    response
        .headers_mut()
        .append(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
