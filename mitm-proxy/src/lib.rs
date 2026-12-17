//! E3 test tooling (not part of the system the streamer uses):
//!
//! - [`attack`]: attack modes and the virtual playlist mapping.
//! - [`proxy`]: an HTTP proxy between the origin and the viewer that applies the attacks.
//! - [`viewer`]: a Rust viewer that uses `protocol::ChainVerifier`, like the browser overlay.

pub mod attack;
pub mod proxy;
pub mod viewer;

/// Uniform random number in [0, 1) from OS randomness.
pub fn random_unit() -> f64 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("OS randomness");
    u32::from_le_bytes(b) as f64 / 4_294_967_296.0
}

/// Uniform random number in [lo, hi].
pub fn random_range(lo: u64, hi: u64) -> u64 {
    lo + ((random_unit() * (hi - lo + 1) as f64) as u64).min(hi - lo)
}
