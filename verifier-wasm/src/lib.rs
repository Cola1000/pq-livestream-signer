//! Viewer-side checker for the browser: wraps [`protocol::ChainVerifier`] with wasm-bindgen,
//! so the overlay uses the same verification code as the E3 harness and the CLI.
//!
//! Build (from the repository root):
//!
//! ```text
//! cargo build -p verifier-wasm --release --target wasm32-unknown-unknown
//! wasm-bindgen target/wasm32-unknown-unknown/release/verifier_wasm.wasm --target web --out-dir web-overlay/pkg
//! ```

use protocol::{
    ChainVerifier, HybridVerifier, PublicKeys, SignatureError, SignedSegment, Verdict, segment_hash,
};
use wasm_bindgen::prelude::*;

/// Result of checking one segment, in a form that is easy to use from JavaScript.
#[wasm_bindgen(getter_with_clone)]
pub struct Check {
    /// `ok`, `gap`, `bad-signature`, `wrong-stream`, `stale`, `chain-broken`, `timestamp-went-back`,
    /// `not-fresh`, `segment-mismatch`, or `malformed` (the sidecar cannot be parsed).
    pub kind: String,
    /// Extra detail, e.g. which signature failed.
    pub detail: String,
    /// The manifest's `seq` (-1 if the sidecar cannot be parsed).
    pub seq: f64,
    /// Number of manifests missing before this one (only for `gap`).
    pub missing: f64,
    /// The segment may be shown as verified.
    pub verified: bool,
}

fn signature_name(e: SignatureError) -> &'static str {
    match e {
        SignatureError::Ed25519 => "Ed25519",
        SignatureError::MlDsa44 => "ML-DSA-44",
        SignatureError::Both => "Ed25519 and ML-DSA-44",
    }
}

fn to_check(v: Verdict, seq: u64) -> Check {
    let (kind, detail, missing) = match v {
        Verdict::Ok => ("ok", String::new(), 0),
        Verdict::Gap { missing } => ("gap", format!("{missing} manifest(s) missing"), missing),
        Verdict::BadSignature(e) => (
            "bad-signature",
            format!("invalid signature: {}", signature_name(e)),
            0,
        ),
        Verdict::WrongStream => ("wrong-stream", String::new(), 0),
        Verdict::Stale { seq, expected } => ("stale", format!("seq {seq}, expected {expected}"), 0),
        Verdict::ChainBroken => ("chain-broken", String::new(), 0),
        Verdict::TimestampWentBack => ("timestamp-went-back", String::new(), 0),
        Verdict::NotFresh { age_ms } => ("not-fresh", format!("age {age_ms} ms"), 0),
        Verdict::SegmentMismatch => (
            "segment-mismatch",
            "segment content does not match the manifest".into(),
            0,
        ),
    };
    Check {
        kind: kind.into(),
        detail,
        seq: seq as f64,
        missing: missing as f64,
        verified: v.verified(),
    }
}

fn public_keys(pinned: &[u8]) -> Result<PublicKeys, JsError> {
    PublicKeys::from_bytes(pinned).map_err(|e| JsError::new(&format!("public key: {e}")))
}

#[wasm_bindgen]
pub struct Verifier {
    inner: ChainVerifier,
}

#[wasm_bindgen]
impl Verifier {
    /// `pinned`: the streamer's public key (1344 bytes). `max_age_ms`: manifest age limit, or empty.
    #[wasm_bindgen(constructor)]
    pub fn new(pinned: &[u8], max_age_ms: Option<f64>) -> Result<Verifier, JsError> {
        let inner = ChainVerifier::new(&public_keys(pinned)?, max_age_ms.map(|m| m as u64))
            .map_err(|e| JsError::new(&format!("invalid public key: {e:?}")))?;
        Ok(Verifier { inner })
    }

    /// Checks one sidecar. An empty `segment` means the segment failed to download (only the manifest is
    /// checked, glitch).
    pub fn check(&mut self, sidecar: &[u8], segment: Option<Vec<u8>>, now_ms: f64) -> Check {
        match SignedSegment::from_bytes(sidecar) {
            Err(e) => Check {
                kind: "malformed".into(),
                detail: e.to_string(),
                seq: -1.0,
                missing: 0.0,
                verified: false,
            },
            Ok(signed) => {
                let v = self.inner.check(&signed, segment.as_deref(), now_ms as u64);
                to_check(v, signed.manifest.seq)
            }
        }
    }
}

/// Public key fingerprint (SHA-256, hex) for display and for comparison with the channel page.
#[wasm_bindgen]
pub fn fingerprint(pinned: &[u8]) -> Result<String, JsError> {
    Ok(public_keys(pinned)?
        .fingerprint()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// For the E2 measurement: both signatures only, without the chain.
#[wasm_bindgen]
pub struct SignatureVerifier {
    inner: HybridVerifier,
}

#[wasm_bindgen]
impl SignatureVerifier {
    #[wasm_bindgen(constructor)]
    pub fn new(pinned: &[u8]) -> Result<SignatureVerifier, JsError> {
        let inner = HybridVerifier::new(&public_keys(pinned)?)
            .map_err(|e| JsError::new(&format!("{e:?}")))?;
        Ok(SignatureVerifier { inner })
    }

    pub fn verify(&self, sidecar: &[u8]) -> bool {
        SignedSegment::from_bytes(sidecar).is_ok_and(|s| self.inner.verify_segment(&s).is_ok())
    }
}

/// For the E2 measurement: SHA-256 of the segment, the first step of checking a segment.
#[wasm_bindgen]
pub fn hash_segment(segment: &[u8]) -> u8 {
    segment_hash(segment)[0]
}
