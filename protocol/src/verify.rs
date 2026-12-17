//! Viewer side: the hybrid rule and chain checks.

use ed25519_dalek::{Signature, VerifyingKey};
use fips204::ml_dsa_44;
use fips204::traits::{SerDes as _, Verifier as _};

use crate::keys::{MLDSA_CTX, PublicKeys};
use crate::wire::{ED25519_SIG_LEN, MLDSA44_SIG_LEN, SignedSegment, segment_hash};

/// Which signature is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureError {
    Ed25519,
    MlDsa44,
    Both,
}

/// A public key that could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    Ed25519,
    MlDsa44,
}

/// Hybrid signature checker for one pinned public key.
pub struct HybridVerifier {
    ed: VerifyingKey,
    ml: ml_dsa_44::PublicKey,
}

impl HybridVerifier {
    pub fn new(keys: &PublicKeys) -> Result<Self, KeyError> {
        let ed = VerifyingKey::from_bytes(&keys.ed25519).map_err(|_| KeyError::Ed25519)?;
        let ml =
            ml_dsa_44::PublicKey::try_from_bytes(keys.mldsa44).map_err(|_| KeyError::MlDsa44)?;
        Ok(Self { ed, ml })
    }

    /// Hybrid rule: valid only if **both** signatures are valid. Both are always checked, so the
    /// error names which signature failed. Ed25519 is checked strictly
    /// (`verify_strict`), which rejects malleable signatures.
    pub fn verify(
        &self,
        msg: &[u8],
        ed25519: &[u8; ED25519_SIG_LEN],
        mldsa44: &[u8; MLDSA44_SIG_LEN],
    ) -> Result<(), SignatureError> {
        let ed_ok = self
            .ed
            .verify_strict(msg, &Signature::from_bytes(ed25519))
            .is_ok();
        let ml_ok = self.ml.verify(msg, mldsa44, MLDSA_CTX);
        match (ed_ok, ml_ok) {
            (true, true) => Ok(()),
            (false, true) => Err(SignatureError::Ed25519),
            (true, false) => Err(SignatureError::MlDsa44),
            (false, false) => Err(SignatureError::Both),
        }
    }

    pub fn verify_segment(&self, s: &SignedSegment) -> Result<(), SignatureError> {
        self.verify(&s.manifest.to_bytes(), &s.ed25519, &s.mldsa44)
    }
}

/// Result of checking one segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Valid and links directly to the previous manifest.
    Ok,
    /// Valid, but `missing` earlier manifests were never received (the segments were dropped or lost on
    /// the network; the two cannot be told apart). The chain continues from this manifest.
    Gap { missing: u64 },
    /// One or both signatures are invalid: the manifest was modified, signed with another key, or
    /// one of the signatures was replaced (downgrade).
    BadSignature(SignatureError),
    /// Valid signature, but from another stream by the same streamer.
    WrongStream,
    /// Valid signature, but the sequence number has already passed: replayed or reordered.
    Stale { seq: u64, expected: u64 },
    /// Correct sequence number, but `prev_hash` does not point to the previous manifest: there are two chains
    /// under the same key (e.g. a stolen key used by another signer).
    ChainBroken,
    /// The timestamp is smaller than that of a manifest already accepted.
    TimestampWentBack,
    /// The manifest is older than the age limit, by the viewer's clock.
    NotFresh { age_ms: u64 },
    /// The manifest is valid and accepted, but the segment's content does not match its `seg_hash`
    /// (segment replaced).
    SegmentMismatch,
}

impl Verdict {
    /// Whether this manifest is accepted into the chain.
    pub fn accepted(&self) -> bool {
        matches!(
            self,
            Verdict::Ok | Verdict::Gap { .. } | Verdict::SegmentMismatch
        )
    }

    /// Whether this segment may be shown as verified.
    pub fn verified(&self) -> bool {
        matches!(self, Verdict::Ok | Verdict::Gap { .. })
    }
}

#[derive(Clone, Copy)]
struct Last {
    stream_id: [u8; 16],
    seq: u64,
    hash: [u8; 32],
    timestamp_ms: u64,
}

/// Viewer-side chain checker, for one stream under one pinned public key.
///
/// A viewer can join mid-stream: the first valid manifest sets the `stream_id` and the starting point
/// of the chain. Later manifests must come from the same stream and link to the chain.
pub struct ChainVerifier {
    keys: HybridVerifier,
    max_age_ms: Option<u64>,
    last: Option<Last>,
}

impl ChainVerifier {
    /// `max_age_ms`: manifest age limit by the viewer's clock (`None` for recorded files).
    pub fn new(pinned: &PublicKeys, max_age_ms: Option<u64>) -> Result<Self, KeyError> {
        Ok(Self {
            keys: HybridVerifier::new(pinned)?,
            max_age_ms,
            last: None,
        })
    }

    /// Checks one segment. `segment`: the segment's content if it has been received (`None` if only the
    /// manifest arrived). `now_ms`: the viewer's clock, used only when `max_age_ms` is set.
    ///
    /// The chain state only advances when [`Verdict::accepted`].
    pub fn check(
        &mut self,
        signed: &SignedSegment,
        segment: Option<&[u8]>,
        now_ms: u64,
    ) -> Verdict {
        if let Err(e) = self.keys.verify_segment(signed) {
            return Verdict::BadSignature(e);
        }
        let m = &signed.manifest;
        let mut missing = 0;
        if let Some(last) = &self.last {
            if m.stream_id != last.stream_id {
                return Verdict::WrongStream;
            }
            let expected = last.seq + 1;
            if m.seq < expected {
                return Verdict::Stale {
                    seq: m.seq,
                    expected,
                };
            }
            if m.seq == expected && m.prev_hash != last.hash {
                return Verdict::ChainBroken;
            }
            if m.timestamp_ms < last.timestamp_ms {
                return Verdict::TimestampWentBack;
            }
            missing = m.seq - expected;
        }
        if let Some(max_age) = self.max_age_ms {
            let age_ms = now_ms.saturating_sub(m.timestamp_ms);
            if age_ms > max_age {
                return Verdict::NotFresh { age_ms };
            }
        }

        self.last = Some(Last {
            stream_id: m.stream_id,
            seq: m.seq,
            hash: m.hash(),
            timestamp_ms: m.timestamp_ms,
        });

        if let Some(bytes) = segment
            && segment_hash(bytes) != m.seg_hash
        {
            return Verdict::SegmentMismatch;
        }
        if missing > 0 {
            Verdict::Gap { missing }
        } else {
            Verdict::Ok
        }
    }
}
