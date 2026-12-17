//! Hybrid Ed25519 + ML-DSA-44 keys.

use ed25519_dalek::{Signer as _, SigningKey};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use sha2::{Digest, Sha256};

use crate::wire::{DecodeError, ED25519_SIG_LEN, MLDSA44_SIG_LEN, check_len, take};

pub const ED25519_PK_LEN: usize = 32;
pub const MLDSA44_PK_LEN: usize = ml_dsa_44::PK_LEN;
/// Hybrid public key: Ed25519 (32 bytes) || ML-DSA-44 (1312 bytes).
pub const PUBLIC_KEYS_LEN: usize = ED25519_PK_LEN + MLDSA44_PK_LEN;
/// Signer secret: Ed25519 seed (32 bytes, RFC 8032) || ML-DSA-44 seed ξ (32 bytes, FIPS 204).
pub const SECRET_SEEDS_LEN: usize = 64;
/// ML-DSA context string (FIPS 204). Left empty; domain separation is already done by
/// [`crate::MANIFEST_TAG`] inside the message, so it applies equally to both schemes.
pub const MLDSA_CTX: &[u8] = b"";

/// The streamer's hybrid public key. Viewers pin this key by its fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    pub ed25519: [u8; ED25519_PK_LEN],
    pub mldsa44: [u8; MLDSA44_PK_LEN],
}

impl PublicKeys {
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEYS_LEN] {
        let mut b = [0u8; PUBLIC_KEYS_LEN];
        b[..ED25519_PK_LEN].copy_from_slice(&self.ed25519);
        b[ED25519_PK_LEN..].copy_from_slice(&self.mldsa44);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        check_len(b, PUBLIC_KEYS_LEN)?;
        Ok(Self {
            ed25519: take(b, 0),
            mldsa44: take(b, ED25519_PK_LEN),
        })
    }

    /// Fingerprint: SHA-256 of both public keys.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.to_bytes()).into()
    }
}

/// Hybrid secret key. It cannot be read back through this API; only its seeds need to be stored.
pub struct HybridKey {
    ed: SigningKey,
    ml: ml_dsa_44::PrivateKey,
    public: PublicKeys,
}

impl HybridKey {
    /// Derives both key pairs from the seeds (deterministic: same seeds, same keys).
    ///
    /// On the Pico, ML-DSA-44 key generation with `fips204` uses about 177 KB of stack.
    pub fn from_seeds(seeds: &[u8; SECRET_SEEDS_LEN]) -> Self {
        let ed = SigningKey::from_bytes(&take(seeds, 0));
        let (ml_pk, ml) = ml_dsa_44::KG::keygen_from_seed(&take(seeds, 32));
        let public = PublicKeys {
            ed25519: ed.verifying_key().to_bytes(),
            mldsa44: ml_pk.into_bytes(),
        };
        Self { ed, ml, public }
    }

    pub fn public_keys(&self) -> &PublicKeys {
        &self.public
    }

    /// Signs `msg` with both schemes.
    ///
    /// `mldsa_rnd` is the rnd input to ML-DSA.Sign (FIPS 204): 32 random bytes for the hedged variant, or
    /// 0^32 for the deterministic variant. Ed25519 is always deterministic.
    pub fn sign(
        &self,
        msg: &[u8],
        mldsa_rnd: &[u8; 32],
    ) -> ([u8; ED25519_SIG_LEN], [u8; MLDSA44_SIG_LEN]) {
        let ed = self.ed.sign(msg).to_bytes();
        let ml = self
            .ml
            .try_sign_with_seed(mldsa_rnd, msg, MLDSA_CTX)
            .expect("an empty context is always valid");
        (ed, ml)
    }
}
