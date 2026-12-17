//! Authenticated encryption for tokens and PKCE verifiers stored at rest.
//!
//! Delegates the AES-256-GCM/HKDF/AAD format to NeoSDK `TokenCipher` while
//! preserving NeoDNS's public `SecretCipher` API and database columns.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use neosdk::{SecretString, TokenCipher};

use crate::error::{AuthError, Result};

/// Symmetric cipher keyed by the deployment's 32-byte master key.
#[derive(Clone)]
pub struct SecretCipher {
    cipher: TokenCipher,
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
        if key.len() != 32 {
            return Err(AuthError::Config(
                "session key must be exactly 32 bytes".to_owned(),
            ));
        }
        let master = SecretString::new(URL_SAFE_NO_PAD.encode(key));
        let cipher = TokenCipher::new(&master).map_err(|_| AuthError::Crypto)?;
        Ok(Self { cipher })
    }

    /// Encrypts `plaintext`, binding it to `aad` (for example a row id).
    ///
    /// The sealed value embeds NeoSDK's version byte and nonce; the legacy
    /// `nonce` return value is empty and `decrypt` ignores it.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let text = std::str::from_utf8(plaintext).map_err(|_| AuthError::Crypto)?;
        let sealed = self
            .cipher
            .seal(aad, &SecretString::new(text))
            .map_err(|_| AuthError::Crypto)?;
        Ok((sealed, Vec::new()))
    }

    /// Decrypts a value produced by [`Self::encrypt`].
    pub fn decrypt(&self, ciphertext: &[u8], _nonce: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let plaintext = self
            .cipher
            .open(aad, ciphertext)
            .map_err(|_| AuthError::Crypto)?;
        Ok(plaintext.expose_secret().as_bytes().to_vec())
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
        assert!(nonce.is_empty());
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
