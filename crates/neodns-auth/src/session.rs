//! Server-side sessions backed by opaque cookies.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use neodns_core::Permission;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::crypto::SecretCipher;
use crate::error::{AuthError, Result};
use crate::oidc::{OidcClient, TokenBundle, UserInfo, principal_from_userinfo};

/// Identity and tenant snapshot attached to a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    /// NeoID subject id.
    pub subject_id: Uuid,
    /// Active organization id.
    pub organization_id: Uuid,
    /// Active organization slug.
    pub organization_slug: String,
    /// Display name.
    pub display_name: Option<String>,
    /// Email.
    pub email: Option<String>,
    /// Effective NeoDNS permissions from the token.
    pub permissions: Vec<String>,
    /// Assurance level.
    pub aal: i16,
    /// Authentication methods.
    pub amr: Vec<String>,
}

impl Principal {
    /// Whether the session holds `permission`.
    #[must_use]
    pub fn has(&self, permission: Permission) -> bool {
        neodns_core::has_permission(&self.permissions, permission)
    }

    /// Returns a forbidden error unless the session holds `permission`.
    pub fn require(&self, permission: Permission) -> Result<()> {
        if self.has(permission) {
            Ok(())
        } else {
            Err(neodns_core::DomainError::Forbidden(permission.key().to_owned()).into())
        }
    }
}

/// A freshly created session, before the response writes the cookies.
#[derive(Debug, Clone)]
pub struct NewSession {
    /// Opaque session token, only sent to the browser.
    pub session_token: String,
    /// Double-submit CSRF token, readable by the SPA.
    pub csrf_token: String,
    /// Absolute expiry.
    pub expires_at: DateTime<Utc>,
}

/// An authenticated request.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    /// Session row id.
    pub session_id: Uuid,
    /// Principal snapshot.
    pub principal: Principal,
    /// Tokens, needed to revoke at logout.
    pub tokens: TokenBundle,
    /// Absolute expiry.
    pub expires_at: DateTime<Utc>,
}

/// Session settings.
#[derive(Debug, Clone, Copy)]
pub struct SessionSettings {
    /// Absolute session lifetime.
    pub ttl: Duration,
    /// How long a session may go without a UserInfo check. Zero disables it.
    pub revalidate_after: Duration,
}

/// Creates, loads and revokes sessions. The OIDC client is optional so tests
/// can exercise the API without an identity provider.
#[derive(Debug, Clone)]
pub struct SessionService {
    pool: PgPool,
    cipher: SecretCipher,
    oidc: Option<Arc<OidcClient>>,
    ttl: Duration,
    revalidate_after: Duration,
    refresh_locks: Arc<std::sync::Mutex<HashMap<Uuid, Arc<Mutex<()>>>>>,
}

impl SessionService {
    /// Builds the service.
    #[must_use]
    pub fn new(
        pool: PgPool,
        cipher: SecretCipher,
        oidc: Option<Arc<OidcClient>>,
        settings: SessionSettings,
    ) -> Self {
        Self {
            pool,
            cipher,
            oidc,
            ttl: settings.ttl,
            revalidate_after: settings.revalidate_after,
            refresh_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Creates a new session and returns the opaque cookie value.
    pub async fn create(&self, principal: &Principal, tokens: &TokenBundle) -> Result<NewSession> {
        let session_id = Uuid::now_v7();
        let session_token = random_token();
        let csrf_token = random_token();
        let token_hash = hash_token(&session_token);
        let payload = serde_json::to_vec(tokens)
            .map_err(|error| AuthError::Config(format!("cannot encode tokens: {error}")))?;
        let (ciphertext, nonce) = self.cipher.encrypt(&payload, session_id.as_bytes())?;
        let expires_at = Utc::now() + self.ttl;
        sqlx::query(
            "INSERT INTO auth_sessions (
                id, token_hash, csrf_token, subject_id, organization_id,
                organization_slug, display_name, email, permissions, aal, amr,
                tokens_ciphertext, tokens_nonce, access_expires_at,
                created_at, last_seen_at, expires_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                now(), now(), $15
             )",
        )
        .bind(session_id)
        .bind(token_hash.as_slice())
        .bind(&csrf_token)
        .bind(principal.subject_id)
        .bind(principal.organization_id)
        .bind(&principal.organization_slug)
        .bind(&principal.display_name)
        .bind(&principal.email)
        .bind(serde_json::to_value(&principal.permissions)?)
        .bind(principal.aal)
        .bind(serde_json::to_value(&principal.amr)?)
        .bind(ciphertext)
        .bind(nonce)
        .bind(tokens.access_expires_at)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(NewSession {
            session_token,
            csrf_token,
            expires_at,
        })
    }

    /// Loads and, when needed, refreshes a session.
    pub async fn authenticate(
        &self,
        session_token: &str,
        csrf_token: Option<&str>,
        mutating: bool,
    ) -> Result<AuthenticatedSession> {
        if session_token.len() < 32 {
            return Err(AuthError::Unauthenticated);
        }
        let token_hash = hash_token(session_token);
        let row = sqlx::query(
            "SELECT id, csrf_token, subject_id, organization_id, organization_slug,
                    display_name, email, permissions, aal, amr,
                    tokens_ciphertext, tokens_nonce, access_expires_at, expires_at,
                    revalidated_at
               FROM auth_sessions
              WHERE token_hash = $1
                AND revoked_at IS NULL
                AND expires_at > now()",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::Unauthenticated)?;
        let session_id: Uuid = row.try_get("id")?;
        let stored_csrf: String = row.try_get("csrf_token")?;
        if mutating {
            let provided = csrf_token.unwrap_or("");
            if provided
                .as_bytes()
                .ct_eq(stored_csrf.as_bytes())
                .unwrap_u8()
                != 1
            {
                return Err(AuthError::Csrf);
            }
        }
        let (mut tokens, mut principal) = self.decode_row(&row, session_id)?;
        let revalidated_at: DateTime<Utc> = row.try_get("revalidated_at")?;
        if tokens.access_expires_at <= Utc::now() + Duration::seconds(30) {
            // Serialize refreshes within this process. NeoID rotates the
            // refresh token and treats a reused one as a family compromise.
            let lock = self.refresh_lock(session_id);
            let _guard = lock.lock().await;
            let fresh = self.load_by_id(session_id).await?;
            let (fresh_tokens, fresh_principal) = self.decode_row(&fresh, session_id)?;
            if fresh_tokens.access_expires_at <= Utc::now() + Duration::seconds(30) {
                let refreshed = self
                    .refresh(session_id, &fresh_tokens, &fresh_principal)
                    .await?;
                tokens = refreshed.0;
                principal = refreshed.1;
            } else {
                tokens = fresh_tokens;
                principal = fresh_principal;
            }
        } else if self.oidc.is_some()
            && revalidation_due(revalidated_at, Utc::now(), self.revalidate_after)
        {
            let (next_tokens, next_principal) =
                self.revalidate(session_id, &tokens, &principal).await?;
            tokens = next_tokens;
            principal = next_principal;
        }
        sqlx::query("UPDATE auth_sessions SET last_seen_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&self.pool)
            .await?;
        let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
        Ok(AuthenticatedSession {
            session_id,
            principal,
            tokens,
            expires_at,
        })
    }

    /// Revokes the local session and returns the provider logout URL.
    pub async fn logout(&self, session: &AuthenticatedSession) -> Result<Option<String>> {
        sqlx::query(
            "UPDATE auth_sessions
                SET revoked_at = now(), revoke_reason = 'logout'
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session.session_id)
        .execute(&self.pool)
        .await?;
        let event = neodns_core::audit::AuditEvent::now(
            session.principal.organization_id,
            &session.principal.organization_slug,
            "auth.logout",
            "session",
            Some(session.session_id.to_string()),
        )
        .with_actor(
            session.principal.subject_id,
            session.principal.email.clone(),
        );
        if let Err(error) = neodns_core::audit::insert_pool(&self.pool, &event).await {
            tracing::warn!(error = %error, "cannot write logout audit event");
        }
        if let (Some(oidc), Some(refresh)) = (&self.oidc, &session.tokens.refresh_token) {
            let _ = oidc.revoke(refresh).await;
        }
        self.refresh_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session.session_id);
        Ok(self
            .oidc
            .as_ref()
            .and_then(|oidc| oidc.logout_url(session.tokens.id_token.as_deref())))
    }

    /// Returns the in-process refresh lock for a session.
    ///
    /// The map only holds a strong reference per entry, so entries with a
    /// strong count of one have no waiter and can be pruned. This bounds growth
    /// when sessions expire or are removed by `cleanup` without a logout.
    fn refresh_lock(&self, session_id: Uuid) -> Arc<Mutex<()>> {
        let mut locks = self
            .refresh_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_unused_locks(&mut locks);
        locks.entry(session_id).or_default().clone()
    }

    async fn load_by_id(&self, session_id: Uuid) -> Result<sqlx::postgres::PgRow> {
        sqlx::query(
            "SELECT id, csrf_token, subject_id, organization_id, organization_slug,
                    display_name, email, permissions, aal, amr,
                    tokens_ciphertext, tokens_nonce, access_expires_at, expires_at,
                    revalidated_at
               FROM auth_sessions
              WHERE id = $1
                AND revoked_at IS NULL
                AND expires_at > now()",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::Unauthenticated)
    }

    fn decode_row(
        &self,
        row: &sqlx::postgres::PgRow,
        session_id: Uuid,
    ) -> Result<(TokenBundle, Principal)> {
        let ciphertext: Vec<u8> = row.try_get("tokens_ciphertext")?;
        let nonce: Vec<u8> = row.try_get("tokens_nonce")?;
        let plaintext = self
            .cipher
            .decrypt(&ciphertext, &nonce, session_id.as_bytes())?;
        let tokens: TokenBundle =
            serde_json::from_slice(&plaintext).map_err(|_| AuthError::Crypto)?;
        let permissions: serde_json::Value = row.try_get("permissions")?;
        let amr: serde_json::Value = row.try_get("amr")?;
        let principal = Principal {
            subject_id: row.try_get("subject_id")?,
            organization_id: row.try_get("organization_id")?,
            organization_slug: row.try_get("organization_slug")?,
            display_name: row.try_get("display_name")?,
            email: row.try_get("email")?,
            permissions: serde_json::from_value(permissions).unwrap_or_default(),
            aal: row.try_get("aal")?,
            amr: serde_json::from_value(amr).unwrap_or_default(),
        };
        Ok((tokens, principal))
    }

    async fn refresh(
        &self,
        session_id: Uuid,
        tokens: &TokenBundle,
        principal: &Principal,
    ) -> Result<(TokenBundle, Principal)> {
        let oidc = self.oidc.as_ref().ok_or(AuthError::Unauthenticated)?;
        let refresh_token = tokens
            .refresh_token
            .as_deref()
            .ok_or(AuthError::Unauthenticated)?;
        let bundle = match oidc.refresh(refresh_token).await {
            Ok(bundle) => bundle,
            Err(error) => {
                if matches!(error, AuthError::Oidc(_)) {
                    self.revoke(session_id, "refresh rejected").await;
                    return Err(AuthError::Unauthenticated);
                }
                return Err(error);
            }
        };
        let info = match oidc.userinfo(&bundle.access_token).await {
            Ok(info) => info,
            Err(AuthError::Unauthenticated) => {
                self.revoke(session_id, "userinfo rejected").await;
                return Err(AuthError::Unauthenticated);
            }
            Err(error) => return Err(error),
        };
        let Ok(next) = Self::next_principal(principal, info) else {
            self.revoke(session_id, "userinfo invalid").await;
            return Err(AuthError::Unauthenticated);
        };
        if next.subject_id != principal.subject_id
            || next.organization_id != principal.organization_id
        {
            self.revoke(session_id, "identity changed").await;
            return Err(AuthError::Unauthenticated);
        }
        let payload = serde_json::to_vec(&bundle)
            .map_err(|error| AuthError::Config(format!("cannot encode tokens: {error}")))?;
        let (ciphertext, nonce) = self.cipher.encrypt(&payload, session_id.as_bytes())?;
        sqlx::query(
            "UPDATE auth_sessions
                SET tokens_ciphertext = $2, tokens_nonce = $3,
                    access_expires_at = $4, display_name = $5, email = $6,
                    permissions = $7, aal = $8, amr = $9, last_seen_at = now(),
                    revalidated_at = now()
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(ciphertext)
        .bind(nonce)
        .bind(bundle.access_expires_at)
        .bind(&next.display_name)
        .bind(&next.email)
        .bind(serde_json::to_value(&next.permissions)?)
        .bind(next.aal)
        .bind(serde_json::to_value(&next.amr)?)
        .execute(&self.pool)
        .await?;
        Ok((bundle, next))
    }

    /// Revalidates a session with UserInfo without rotating its tokens.
    ///
    /// A definitive rejection revokes the local session after one refresh
    /// attempt. A provider outage is fail-open for one interval: the attempt is
    /// recorded so the next request does not hammer NeoID, and the session
    /// stays bounded by its absolute expiry.
    async fn revalidate(
        &self,
        session_id: Uuid,
        tokens: &TokenBundle,
        principal: &Principal,
    ) -> Result<(TokenBundle, Principal)> {
        let oidc = self.oidc.as_ref().ok_or(AuthError::Unauthenticated)?;
        match oidc.userinfo(&tokens.access_token).await {
            Ok(info) => {
                let next = self.persist_identity(session_id, principal, info).await?;
                Ok((tokens.clone(), next))
            }
            Err(AuthError::Unauthenticated) => {
                self.after_rejected_userinfo(session_id, tokens).await
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "cannot revalidate session; deferring until the next interval"
                );
                self.touch_revalidated(session_id).await?;
                Ok((tokens.clone(), principal.clone()))
            }
        }
    }

    /// Handles a UserInfo rejection: another request may have refreshed first,
    /// otherwise the refresh token is used once to recover.
    async fn after_rejected_userinfo(
        &self,
        session_id: Uuid,
        rejected: &TokenBundle,
    ) -> Result<(TokenBundle, Principal)> {
        let lock = self.refresh_lock(session_id);
        let _guard = lock.lock().await;
        let fresh = self.load_by_id(session_id).await?;
        let (fresh_tokens, fresh_principal) = self.decode_row(&fresh, session_id)?;
        if fresh_tokens.access_token != rejected.access_token {
            let oidc = self.oidc.as_ref().ok_or(AuthError::Unauthenticated)?;
            return match oidc.userinfo(&fresh_tokens.access_token).await {
                Ok(info) => {
                    let next = self
                        .persist_identity(session_id, &fresh_principal, info)
                        .await?;
                    Ok((fresh_tokens, next))
                }
                Err(AuthError::Unauthenticated) => {
                    self.revoke(session_id, "userinfo rejected").await;
                    Err(AuthError::Unauthenticated)
                }
                Err(error) => Err(error),
            };
        }
        self.refresh(session_id, &fresh_tokens, &fresh_principal)
            .await
    }

    /// Stores the authoritative UserInfo claims without touching the tokens.
    async fn persist_identity(
        &self,
        session_id: Uuid,
        principal: &Principal,
        info: UserInfo,
    ) -> Result<Principal> {
        let Ok(next) = Self::next_principal(principal, info) else {
            self.revoke(session_id, "userinfo invalid").await;
            return Err(AuthError::Unauthenticated);
        };
        if next.subject_id != principal.subject_id
            || next.organization_id != principal.organization_id
        {
            self.revoke(session_id, "identity changed").await;
            return Err(AuthError::Unauthenticated);
        }
        sqlx::query(
            "UPDATE auth_sessions
                SET display_name = $2, email = $3, permissions = $4,
                    aal = $5, amr = $6, last_seen_at = now(),
                    revalidated_at = now()
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(&next.display_name)
        .bind(&next.email)
        .bind(serde_json::to_value(&next.permissions)?)
        .bind(next.aal)
        .bind(serde_json::to_value(&next.amr)?)
        .execute(&self.pool)
        .await?;
        Ok(next)
    }

    async fn touch_revalidated(&self, session_id: Uuid) -> Result<()> {
        sqlx::query(
            "UPDATE auth_sessions SET revalidated_at = now()
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    fn next_principal(principal: &Principal, info: UserInfo) -> Result<Principal> {
        let info_aal = info.aal;
        let info_amr = info.amr.clone();
        let mut next = principal_from_userinfo(
            info,
            Some(&principal.organization_slug),
            Some(principal.organization_id),
        )?;
        // UserInfo is authoritative; keep the stored assurance only when the
        // provider does not report it on revalidation.
        if info_aal.is_none() {
            next.aal = principal.aal;
        }
        if info_amr.is_empty() {
            next.amr.clone_from(&principal.amr);
        }
        Ok(next)
    }

    async fn revoke(&self, session_id: Uuid, reason: &str) {
        if let Err(error) = sqlx::query(
            "UPDATE auth_sessions
                SET revoked_at = now(), revoke_reason = $2
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(reason)
        .execute(&self.pool)
        .await
        {
            tracing::warn!(error = %error, "cannot revoke session");
        }
    }
}

fn random_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn prune_unused_locks(locks: &mut HashMap<Uuid, Arc<Mutex<()>>>) {
    locks.retain(|_, lock| Arc::strong_count(lock) > 1);
}

/// Whether a session must be revalidated with UserInfo.
///
/// `interval <= 0` disables revalidation. A clock that moved backwards is
/// treated as due rather than trusting a future timestamp.
fn revalidation_due(last: DateTime<Utc>, now: DateTime<Utc>, interval: Duration) -> bool {
    if interval <= Duration::zero() {
        return false;
    }
    let elapsed = now.signed_duration_since(last);
    elapsed < Duration::zero() || elapsed >= interval
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unused_refresh_locks_are_pruned() {
        let mut locks: HashMap<Uuid, Arc<Mutex<()>>> = HashMap::new();
        let idle = Uuid::now_v7();
        locks.insert(idle, Arc::new(Mutex::new(())));
        let busy = Uuid::now_v7();
        let busy_lock = Arc::new(Mutex::new(()));
        locks.insert(busy, busy_lock.clone());
        prune_unused_locks(&mut locks);
        assert!(!locks.contains_key(&idle));
        assert!(locks.contains_key(&busy));
        drop(busy_lock);
        prune_unused_locks(&mut locks);
        assert!(locks.is_empty());
    }

    #[test]
    fn tokens_are_opaque_and_hashed() {
        let first = random_token();
        let second = random_token();
        assert_ne!(first, second);
        assert_eq!(first.len(), 43);
        assert_ne!(hash_token(&first), hash_token(&second));
        assert_eq!(hash_token(&first).len(), 32);
    }

    #[test]
    fn permission_gate_rejects_unknown() {
        let principal = Principal {
            subject_id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            organization_slug: "homelab".to_owned(),
            display_name: None,
            email: None,
            permissions: vec!["neodns.zone.read".to_owned()],
            aal: 1,
            amr: vec!["pwd".to_owned()],
        };
        assert!(principal.require(Permission::ZoneRead).is_ok());
        assert!(principal.require(Permission::ZoneWrite).is_err());
    }

    #[test]
    fn revalidation_respects_its_interval() {
        let now = Utc::now();
        let interval = Duration::seconds(30);
        assert!(!revalidation_due(now, now, interval));
        assert!(!revalidation_due(
            now - Duration::seconds(29),
            now,
            interval
        ));
        assert!(revalidation_due(now - Duration::seconds(30), now, interval));
        assert!(revalidation_due(now + Duration::seconds(5), now, interval));
    }

    #[test]
    fn zero_interval_disables_revalidation() {
        let now = Utc::now();
        assert!(!revalidation_due(
            now - Duration::hours(1),
            now,
            Duration::zero()
        ));
    }
}
