//! Signer side: chain state and per-segment signing.

use crate::keys::{HybridKey, PublicKeys};
use crate::wire::{SegmentManifest, SignRequest, SignedSegment};

/// A request rejected by the signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// The timestamp is smaller than the previous request's.
    TimestampWentBack { last: u64, got: u64 },
    /// Sequence numbers exhausted (2^64 segments; never happens in practice).
    SeqExhausted,
}

/// Chain state of one stream. Kept by the signer (in the PC process or on the Pico), not by the host,
/// so the host cannot request two manifests with the same sequence number or go backwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    stream_id: [u8; 16],
    next_seq: u64,
    prev_hash: [u8; 32],
    last_timestamp_ms: Option<u64>,
}

impl ChainState {
    /// New chain. `stream_id` must be random and different for every stream.
    pub fn new(stream_id: [u8; 16]) -> Self {
        Self {
            stream_id,
            next_seq: 0,
            prev_hash: [0; 32],
            last_timestamp_ms: None,
        }
    }

    pub fn stream_id(&self) -> &[u8; 16] {
        &self.stream_id
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Builds the next manifest from the host's request, then advances the chain.
    pub fn advance(&mut self, req: &SignRequest) -> Result<SegmentManifest, ChainError> {
        if let Some(last) = self.last_timestamp_ms
            && req.timestamp_ms < last
        {
            return Err(ChainError::TimestampWentBack {
                last,
                got: req.timestamp_ms,
            });
        }
        let next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(ChainError::SeqExhausted)?;
        let manifest = SegmentManifest {
            stream_id: self.stream_id,
            seq: self.next_seq,
            prev_hash: self.prev_hash,
            seg_hash: req.seg_hash,
            timestamp_ms: req.timestamp_ms,
        };
        self.next_seq = next_seq;
        self.prev_hash = manifest.hash();
        self.last_timestamp_ms = Some(req.timestamp_ms);
        Ok(manifest)
    }
}

/// Complete signer: hybrid key plus chain state. The same code is used by the PC backend and the
/// Pico firmware; they differ only in where the key lives.
pub struct Signer {
    key: HybridKey,
    chain: ChainState,
}

impl Signer {
    pub fn new(key: HybridKey, stream_id: [u8; 16]) -> Self {
        Self {
            key,
            chain: ChainState::new(stream_id),
        }
    }

    pub fn public_keys(&self) -> &PublicKeys {
        self.key.public_keys()
    }

    pub fn chain(&self) -> &ChainState {
        &self.chain
    }

    /// Starts a new chain (a new stream) with the same key.
    pub fn new_stream(&mut self, stream_id: [u8; 16]) {
        self.chain = ChainState::new(stream_id);
    }

    /// Builds the next manifest and signs it with both schemes.
    /// `mldsa_rnd`: see [`HybridKey::sign`].
    pub fn sign_segment(
        &mut self,
        req: &SignRequest,
        mldsa_rnd: &[u8; 32],
    ) -> Result<SignedSegment, ChainError> {
        let manifest = self.chain.advance(req)?;
        let (ed25519, mldsa44) = self.key.sign(&manifest.to_bytes(), mldsa_rnd);
        Ok(SignedSegment {
            manifest,
            ed25519,
            mldsa44,
        })
    }
}

/// Signer backend used by `host-signer`: the key in the PC process, or on the Pico over USB.
/// Both produce manifests in the same format, so the verifier does not need to know which
/// backend signed.
pub trait SegmentSigner {
    type Error;

    fn public_keys(&self) -> PublicKeys;

    fn sign_segment(&mut self, req: &SignRequest) -> Result<SignedSegment, Self::Error>;
}
