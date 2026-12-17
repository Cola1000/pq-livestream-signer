//! Key files for the PC backend.
//!
//! `signer.key` holds the secret seeds (64 bytes) and is read only by the signer process. With the PC
//! backend, this is the file that malware running as the same user can copy (E4).
//! `signer.pub` holds the hybrid public key (1344 bytes) that the streamer publishes.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

use protocol::{HybridKey, PublicKeys, SECRET_SEEDS_LEN};

pub const SECRET_FILE: &str = "signer.key";
pub const PUBLIC_FILE: &str = "signer.pub";

/// Creates a new key pair in `dir` from OS randomness. Refuses to overwrite an existing key.
pub fn generate(dir: &Path) -> io::Result<PublicKeys> {
    let mut seeds = [0u8; SECRET_SEEDS_LEN];
    getrandom::fill(&mut seeds).map_err(io::Error::other)?;
    save(dir, &seeds)
}

/// Saves existing seeds (e.g. extracted in E4) as a key file. Refuses to overwrite.
pub fn save(dir: &Path, seeds: &[u8; SECRET_SEEDS_LEN]) -> io::Result<PublicKeys> {
    fs::create_dir_all(dir)?;
    let public = HybridKey::from_seeds(seeds).public_keys().clone();
    let mut secret = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(SECRET_FILE))?;
    secret.write_all(seeds)?;
    fs::write(dir.join(PUBLIC_FILE), public.to_bytes())?;
    Ok(public)
}

pub fn load_secret(dir: &Path) -> io::Result<[u8; SECRET_SEEDS_LEN]> {
    let bytes = fs::read(dir.join(SECRET_FILE))?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        io::Error::other(format!(
            "{SECRET_FILE}: {} bytes, expected {SECRET_SEEDS_LEN}",
            b.len()
        ))
    })
}

pub fn load_public(path: &Path) -> io::Result<PublicKeys> {
    PublicKeys::from_bytes(&fs::read(path)?)
        .map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_then_load() {
        // Unit tests only: a temporary folder for a test key that is thrown away afterwards.
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!("host-signer-keyfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let public = generate(&dir).unwrap();
        assert!(
            generate(&dir).is_err(),
            "refusing to overwrite an existing key"
        );
        let seeds = load_secret(&dir).unwrap();
        assert_eq!(HybridKey::from_seeds(&seeds).public_keys(), &public);
        assert_eq!(load_public(&dir.join(PUBLIC_FILE)).unwrap(), public);
        fs::remove_dir_all(&dir).unwrap();
    }
}
