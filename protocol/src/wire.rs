//! Binary formats that are signed and transmitted. All sizes are fixed and all integers big-endian,
//! so every manifest has exactly one encoding (important, because these bytes are what gets signed).

use core::fmt;

use sha2::{Digest, Sha256};

/// Format tag for manifest version 1. Also a domain separator: a signature over a manifest cannot be
/// interpreted as a signature over another kind of message under the same key.
pub const MANIFEST_TAG: [u8; 4] = *b"PLV1";
/// Manifest length: tag (4) + stream_id (16) + seq (8) + prev_hash (32) + seg_hash (32) + timestamp_ms (8).
pub const MANIFEST_LEN: usize = 100;
/// Length of a signing request from the host: seg_hash (32) + timestamp_ms (8).
pub const SIGN_REQUEST_LEN: usize = 40;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA44_SIG_LEN: usize = fips204::ml_dsa_44::SIG_LEN;
/// Per-segment sidecar file: manifest || Ed25519 signature || ML-DSA-44 signature.
pub const SIDECAR_LEN: usize = MANIFEST_LEN + ED25519_SIG_LEN + MLDSA44_SIG_LEN;

/// Segment hash recorded in the manifest: SHA-256 of the segment file's bytes (e.g. `.m4s`).
pub fn segment_hash(segment: &[u8]) -> [u8; 32] {
    Sha256::digest(segment).into()
}

/// Error while parsing binary data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Wrong data length, e.g. a sidecar whose ML-DSA signature was stripped.
    Length { expected: usize, actual: usize },
    /// The format tag is not [`MANIFEST_TAG`].
    Tag,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(f, "length {actual} bytes, expected {expected}")
            }
            Self::Tag => write!(f, "unknown format tag"),
        }
    }
}

/// Slices `b[at..at + N]` into an array. The caller has already checked the length of `b`.
pub(crate) fn take<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    b[at..at + N].try_into().expect("length already checked")
}

pub(crate) fn check_len(b: &[u8], expected: usize) -> Result<(), DecodeError> {
    if b.len() == expected {
        Ok(())
    } else {
        Err(DecodeError::Length {
            expected,
            actual: b.len(),
        })
    }
}

/// What the host sends to the signer for each segment. Only 40 bytes, whatever the segment size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignRequest {
    pub seg_hash: [u8; 32],
    /// Host clock (milliseconds since the Unix epoch). The signer has no clock; it only rejects values
    /// that go backwards.
    pub timestamp_ms: u64,
}

impl SignRequest {
    pub fn for_segment(segment: &[u8], timestamp_ms: u64) -> Self {
        Self {
            seg_hash: segment_hash(segment),
            timestamp_ms,
        }
    }

    pub fn to_bytes(&self) -> [u8; SIGN_REQUEST_LEN] {
        let mut b = [0u8; SIGN_REQUEST_LEN];
        b[..32].copy_from_slice(&self.seg_hash);
        b[32..].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; SIGN_REQUEST_LEN]) -> Self {
        Self {
            seg_hash: take(b, 0),
            timestamp_ms: u64::from_be_bytes(take(b, 32)),
        }
    }
}

/// Manifest for one segment. The signer fills in every field except `seg_hash` and `timestamp_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentManifest {
    /// Random per stream, created by the signer when the stream starts.
    pub stream_id: [u8; 16],
    /// Sequence number from the signer, starting at 0.
    pub seq: u64,
    /// SHA-256 of the previous manifest (zero for seq 0).
    pub prev_hash: [u8; 32],
    pub seg_hash: [u8; 32],
    pub timestamp_ms: u64,
}

impl SegmentManifest {
    /// The bytes signed by both schemes.
    pub fn to_bytes(&self) -> [u8; MANIFEST_LEN] {
        let mut b = [0u8; MANIFEST_LEN];
        b[0..4].copy_from_slice(&MANIFEST_TAG);
        b[4..20].copy_from_slice(&self.stream_id);
        b[20..28].copy_from_slice(&self.seq.to_be_bytes());
        b[28..60].copy_from_slice(&self.prev_hash);
        b[60..92].copy_from_slice(&self.seg_hash);
        b[92..100].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        check_len(b, MANIFEST_LEN)?;
        if b[0..4] != MANIFEST_TAG {
            return Err(DecodeError::Tag);
        }
        Ok(Self {
            stream_id: take(b, 4),
            seq: u64::from_be_bytes(take(b, 20)),
            prev_hash: take(b, 28),
            seg_hash: take(b, 60),
            timestamp_ms: u64::from_be_bytes(take(b, 92)),
        })
    }

    /// Chain link: SHA-256 of the manifest bytes. The next manifest stores it as `prev_hash`.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.to_bytes()).into()
    }
}

/// A manifest with both of its signatures; stored as a sidecar file next to the segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSegment {
    pub manifest: SegmentManifest,
    pub ed25519: [u8; ED25519_SIG_LEN],
    pub mldsa44: [u8; MLDSA44_SIG_LEN],
}

impl SignedSegment {
    pub fn to_bytes(&self) -> [u8; SIDECAR_LEN] {
        let mut b = [0u8; SIDECAR_LEN];
        b[..MANIFEST_LEN].copy_from_slice(&self.manifest.to_bytes());
        b[MANIFEST_LEN..MANIFEST_LEN + ED25519_SIG_LEN].copy_from_slice(&self.ed25519);
        b[MANIFEST_LEN + ED25519_SIG_LEN..].copy_from_slice(&self.mldsa44);
        b
    }

    /// Parses a sidecar. Its length must be exactly [`SIDECAR_LEN`]: a sidecar missing either signature
    /// is rejected here, and is never accepted with only the remaining signature.
    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        check_len(b, SIDECAR_LEN)?;
        Ok(Self {
            manifest: SegmentManifest::from_bytes(&b[..MANIFEST_LEN])?,
            ed25519: take(b, MANIFEST_LEN),
            mldsa44: take(b, MANIFEST_LEN + ED25519_SIG_LEN),
        })
    }
}
