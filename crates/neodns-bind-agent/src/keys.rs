//! Signing key loading, generation and permission checks.

use std::io::Write as _;

use anyhow::{Context, Result};
use neodns_dns::{SigningKey, VerifyingKey};
use rand::RngCore as _;

use crate::config::AgentConfig;

pub(crate) fn read_signing_key(path: &str) -> Result<SigningKey> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("cannot stat manifest key at {path}"))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        anyhow::bail!("manifest key {path} must be a regular file, not a symlink");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            anyhow::bail!("manifest key {path} must not be group or world accessible");
        }
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read manifest key at {path}"))?;
    let mut bytes = hex::decode(raw.trim()).context("manifest key must be hex encoded")?;
    let secret: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest key must be exactly 32 bytes"))?;
    bytes.fill(0);
    Ok(SigningKey::from_bytes(&secret))
}

pub(crate) fn load_manifest_keys(agent: &AgentConfig) -> Result<(SigningKey, VerifyingKey)> {
    let key = read_signing_key(&agent.manifest_key_file)?;
    let raw = std::fs::read_to_string(&agent.manifest_public_key_file).with_context(|| {
        format!(
            "cannot read manifest public key at {}",
            agent.manifest_public_key_file
        )
    })?;
    let bytes = hex::decode(raw.trim()).context("manifest public key must be hex encoded")?;
    let public: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest public key must be exactly 32 bytes"))?;
    let verifier = VerifyingKey::from_bytes(&public)
        .map_err(|_| anyhow::anyhow!("manifest public key is not a valid Ed25519 key"))?;
    if key.verifying_key() != verifier {
        anyhow::bail!(
            "manifest public key at {} does not match the private key",
            agent.manifest_public_key_file
        );
    }
    Ok((key, verifier))
}

pub(crate) fn keygen() -> Result<()> {
    let mut private = None;
    let mut public = None;
    let mut arguments = std::env::args().skip(2);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--private" => private = arguments.next(),
            "--public" => public = arguments.next(),
            other => anyhow::bail!("unknown keygen argument {other:?}"),
        }
    }
    let (Some(private), Some(public)) = (private, public) else {
        anyhow::bail!("usage: neodns-bind-agent keygen --private <path> --public <path>");
    };
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let key = SigningKey::from_bytes(&secret);
    secret.fill(0);
    write_key_file(&private, &hex::encode(key.to_bytes()), 0o600)?;
    if let Err(error) = write_key_file(&public, &hex::encode(key.verifying_key().to_bytes()), 0o644)
    {
        let _ = std::fs::remove_file(&private);
        return Err(error);
    }
    println!("{}", hex::encode(key.verifying_key().to_bytes()));
    Ok(())
}

pub(crate) fn read_verifying_key(path: &str) -> Result<VerifyingKey> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read manifest public key at {path}"))?;
    let bytes = hex::decode(raw.trim()).context("manifest public key must be hex encoded")?;
    let public: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest public key must be exactly 32 bytes"))?;
    VerifyingKey::from_bytes(&public)
        .map_err(|_| anyhow::anyhow!("manifest public key is not a valid Ed25519 key"))
}

pub(crate) fn write_key_file(path: &str, contents: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("cannot create key file at {path}"))?;
    writeln!(file, "{contents}")?;
    file.sync_all()?;
    Ok(())
}
