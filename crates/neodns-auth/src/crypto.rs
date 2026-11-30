//! AES-256-GCM helper for tokens and PKCE verifiers stored at rest.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::error::{AuthError, Result};

const NONCE_LEN: usize = 12;

/// Symmetric cipher keyed by the deployment's 32-byte master key.
#[derive(Clone)]
pub struct SecretCipher {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for SecretCipher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretCipher")
            .finish_non_exhaustive()
    }
}

impl SecretCipher {
    /// Builds the cipher from a 32-byte key.
    pub fn new(key: &[u8]) -> Result<Self> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| AuthError::Config("session key must be exactly 32 bytes".to_owned()))?;
        Ok(Self { cipher })
    }

    /// Encrypts `plaintext`, binding it to `aad` (for example a row id).
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                aes_gcm::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AuthError::Crypto)?;
        Ok((ciphertext, nonce.to_vec()))
    }

    /// Decrypts a value produced by [`Self::encrypt`].
    pub fn decrypt(&self, ciphertext: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if nonce.len() != NONCE_LEN {
            return Err(AuthError::Crypto);
        }
        let nonce = Nonce::from_slice(nonce);
        self.cipher
            .decrypt(
                nonce,
                aes_gcm::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| AuthError::Crypto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let key = [7_u8; 32];
        let cipher = SecretCipher::new(&key).unwrap();
        let (ciphertext, nonce) = cipher.encrypt(b"access-token", b"row-1").unwrap();
        assert_eq!(
            cipher.decrypt(&ciphertext, &nonce, b"row-1").unwrap(),
            b"access-token"
        );
        assert!(cipher.decrypt(&ciphertext, &nonce, b"row-2").is_err());
    }

    #[test]
    fn rejects_wrong_key_length() {
        assert!(SecretCipher::new(&[0_u8; 16]).is_err());
    }
}
