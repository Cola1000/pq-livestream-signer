//! PC backend (baseline): the key and chain state live in the `host-signer` process.

use std::fmt;

use protocol::{
    ChainError, HybridKey, PublicKeys, SECRET_SEEDS_LEN, SegmentSigner, SignRequest, SignedSegment,
    Signer,
};

#[derive(Debug)]
pub enum PcError {
    Chain(ChainError),
    Rng(getrandom::Error),
}

impl fmt::Display for PcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(e) => write!(f, "request rejected by the signer: {e:?}"),
            Self::Rng(e) => write!(f, "OS randomness failed: {e}"),
        }
    }
}

impl std::error::Error for PcError {}

pub struct PcSigner {
    inner: Signer,
}

impl PcSigner {
    /// Starts a new stream with a random `stream_id`.
    pub fn new(seeds: &[u8; SECRET_SEEDS_LEN]) -> Result<Self, PcError> {
        let mut stream_id = [0u8; 16];
        getrandom::fill(&mut stream_id).map_err(PcError::Rng)?;
        Ok(Self {
            inner: Signer::new(HybridKey::from_seeds(seeds), stream_id),
        })
    }

    pub fn stream_id(&self) -> [u8; 16] {
        *self.inner.chain().stream_id()
    }
}

impl SegmentSigner for PcSigner {
    type Error = PcError;

    fn public_keys(&self) -> PublicKeys {
        self.inner.public_keys().clone()
    }

    /// ML-DSA uses the hedged variant (the FIPS 204 default): rnd comes from OS randomness.
    fn sign_segment(&mut self, req: &SignRequest) -> Result<SignedSegment, PcError> {
        let mut rnd = [0u8; 32];
        getrandom::fill(&mut rnd).map_err(PcError::Rng)?;
        self.inner.sign_segment(req, &rnd).map_err(PcError::Chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{ChainVerifier, Verdict};

    #[test]
    fn pc_signer_output_verifies() {
        let mut s = PcSigner::new(&[1; SECRET_SEEDS_LEN]).unwrap();
        let mut v = ChainVerifier::new(&s.public_keys(), None).unwrap();
        for i in 0..3u64 {
            let seg = i.to_be_bytes();
            let signed = s
                .sign_segment(&SignRequest::for_segment(&seg, 1_000 + i))
                .unwrap();
            assert_eq!(signed.manifest.stream_id, s.stream_id());
            assert_eq!(v.check(&signed, Some(&seg), 0), Verdict::Ok);
        }
    }

    #[test]
    fn each_run_is_a_new_stream() {
        let a = PcSigner::new(&[1; SECRET_SEEDS_LEN]).unwrap();
        let b = PcSigner::new(&[1; SECRET_SEEDS_LEN]).unwrap();
        assert_ne!(a.stream_id(), b.stream_id());
    }
}
