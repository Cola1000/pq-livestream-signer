//! Shared protocol for the stream signer (PC or Pico) and its verifier.
//!
//! - Every stream segment gets a manifest holding the segment's hash and the previous manifest's hash,
//!   so the manifests of one stream form a hash chain ([`SegmentManifest`]).
//! - Manifests are signed in hybrid fashion: Ed25519 and ML-DSA-44 sign the same manifest bytes, and
//!   the verifier accepts only if **both** are valid ([`HybridVerifier`]).
//! - The signer keeps the sequence number and the previous manifest's hash itself ([`ChainState`]); the
//!   host only sends the segment hash and a timestamp ([`SignRequest`]).
//! - The viewer-side verifier ([`ChainVerifier`]) detects segments that are dropped, inserted,
//!   reordered, replayed, replaced, or signed with another key.
//!
//! This crate is `no_std` and allocation-free, so the same code runs on the PC, on the Pico and in the
//! browser (WASM). The cryptographic primitives come from validated crates (`ed25519-dalek`, `fips204`,
//! `sha2`); this crate only contains the data formats and the chain logic.

#![no_std]

#[cfg(test)]
extern crate std;

mod chain;
mod keys;
mod verify;
mod wire;

pub use chain::{ChainError, ChainState, SegmentSigner, Signer};
pub use keys::{
    ED25519_PK_LEN, HybridKey, MLDSA_CTX, MLDSA44_PK_LEN, PUBLIC_KEYS_LEN, PublicKeys,
    SECRET_SEEDS_LEN,
};
pub use verify::{ChainVerifier, HybridVerifier, KeyError, SignatureError, Verdict};
pub use wire::{
    DecodeError, ED25519_SIG_LEN, MANIFEST_LEN, MANIFEST_TAG, MLDSA44_SIG_LEN, SIDECAR_LEN,
    SIGN_REQUEST_LEN, SegmentManifest, SignRequest, SignedSegment, segment_hash,
};

#[cfg(test)]
mod kat;
#[cfg(test)]
mod tests;
