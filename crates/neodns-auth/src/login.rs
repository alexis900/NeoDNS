//! Authorization-code login orchestration.

use std::sync::Arc;

use chrono::{Duration, Utc};
use neodns_core::audit::{self, AuditEvent};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};

use crate::crypto::SecretCipher;
use crate::error::{AuthError, Result};
use crate::oidc::{OidcClient, TokenBundle};
use crate::session::Principal;

/// A redirect to NeoID plus the state cookie value.
#[derive(Debug, Clone)]
pub struct LoginStart {
    /// Authorization URL.
    pub url: String,
    /// CSRF state to store in a short-lived cookie.
    pub state: String,
}

/// Successful login result.
#[derive(Debug, Clone)]
pub struct CompletedLogin {
    /// Principal resolved from UserInfo.
    pub principal: Principal,
    /// Tokens to seal into the session.
    pub tokens: TokenBundle,
}

/// Starts and completes the authorization code flow.
#[derive(Debug, Clone)]
pub struct LoginService {
    pool: PgPool,
    cipher: SecretCipher,
    oidc: Arc<OidcClient>,
    state_ttl: Duration,
}

impl LoginService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool, cipher: SecretCipher, oidc: Arc<OidcClient>) -> Self {
        Self {
            pool,
            cipher,
            oidc,
            state_ttl: Duration::minutes(10),
        }
    }

    /// Creates a login request and returns the provider URL.
    pub async fn start(&self) -> Result<LoginStart> {
        let authorization = self.oidc.authorize();
        let state_hash = hash_state(&authorization.state);
        let (ciphertext, nonce) = self
            .cipher
            .encrypt(authorization.verifier.as_bytes(), &state_hash)?;
        sqlx::query(
            "INSERT INTO login_requests
                (state_hash, nonce, verifier_ciphertext, verifier_nonce, created_at, expires_at)
             VALUES ($1, $2, $3, $4, now(), $5)",
        )
        .bind(&state_hash)
        .bind(&authorization.nonce)
        .bind(ciphertext)
        .bind(nonce)
        .bind(Utc::now() + self.state_ttl)
        .execute(&self.pool)
        .await?;
        Ok(LoginStart {
            url: authorization.url.to_string(),
            state: authorization.state,
        })
    }

    /// Consumes a login request and exchanges the code.
    pub async fn complete(&self, code: &str, state: &str) -> Result<CompletedLogin> {
        if code.is_empty() || state.is_empty() {
            return Err(AuthError::InvalidState);
        }
        let state_hash = hash_state(state);
        let row = sqlx::query(
            "DELETE FROM login_requests
              WHERE state_hash = $1 AND expires_at > now()
          RETURNING nonce, verifier_ciphertext, verifier_nonce",
        )
        .bind(&state_hash)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthError::InvalidState)?;
        let nonce: String = row.try_get("nonce")?;
        let ciphertext: Vec<u8> = row.try_get("verifier_ciphertext")?;
        let nonce_bytes: Vec<u8> = row.try_get("verifier_nonce")?;
        let verifier = self
            .cipher
            .decrypt(&ciphertext, &nonce_bytes, &state_hash)?;
        let verifier = String::from_utf8(verifier).map_err(|_| AuthError::Crypto)?;
        let tokens = self.oidc.exchange_code(code, &verifier, &nonce).await?;
        let userinfo = self.oidc.userinfo(&tokens.access_token).await?;
        let userinfo_aal = userinfo.aal;
        let userinfo_amr = userinfo.amr.clone();
        let mut principal = crate::oidc::principal_from_userinfo(
            userinfo,
            self.oidc.organization(),
            self.oidc.organization_id(),
        )?;
        // UserInfo is the authoritative, current assurance source. The ID token
        // only fills gaps when UserInfo omits the claim.
        if userinfo_aal.is_none()
            && let Some(aal) = tokens.aal
        {
            principal.aal = aal;
        }
        if userinfo_amr.is_empty() && !tokens.amr.is_empty() {
            principal.amr.clone_from(&tokens.amr);
        }
        audit::insert_pool(
            &self.pool,
            &AuditEvent::now(
                principal.organization_id,
                &principal.organization_slug,
                "auth.login",
                "identity",
                Some(principal.subject_id.to_string()),
            )
            .with_actor(principal.subject_id, principal.email.clone())
            .with_details(json!({
                "aal": principal.aal,
                "amr": principal.amr,
            })),
        )
        .await?;
        Ok(CompletedLogin { principal, tokens })
    }

    /// Removes expired, never-completed login requests.
    pub async fn cleanup(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM login_requests WHERE expires_at < now()")
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

fn hash_state(state: &str) -> Vec<u8> {
    Sha256::digest(state.as_bytes()).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_hashes_are_stable_and_sized() {
        assert_eq!(hash_state("abc"), hash_state("abc"));
        assert_ne!(hash_state("abc"), hash_state("abd"));
        assert_eq!(hash_state("abc").len(), 32);
    }
}
