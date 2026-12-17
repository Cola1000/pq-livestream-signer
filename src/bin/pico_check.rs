//! Cross-checker for the `pico-bench` firmware.
//!
//! Computes keys and signatures with the same seeds, messages and context as the firmware,
//! then prints their SHA-256 digests. The `digest,...` lines must be identical to the Pico's output.
//!
//! ML-DSA-44 is computed with three implementations (RustCrypto `ml-dsa`, `fips204`, `libcrux-ml-dsa`).
//! Because the keys are generated from the same seed and signing uses the deterministic FIPS 204
//! variant (rnd = 0^32), all three must produce the same bytes; the program exits with an
//! error if they do not. It also prints the time of each operation on the PC for comparison.
//!
//!     cargo run --release --bin pico_check

use ed25519_dalek::{Signer as _, Verifier as _};
use experiment::measure::{Stats, measure};
use experiment::to_hex;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use libcrux_ml_dsa::ml_dsa_44::portable as libcrux;
use ml_dsa::signature::Keypair as _;
use sha2::{Digest, Sha256};

type EdKey = ed25519_dalek::SigningKey;
type RcKey = ml_dsa::SigningKey<ml_dsa::MlDsa44>;

// Must match pico-bench/src/main.rs
const ED_SEED: [u8; 32] = [0x11; 32];
const ML_SEED: [u8; 32] = [0x22; 32];
const CTX: &[u8] = b"";
const ZERO_RND: [u8; 32] = [0; 32];

const WARMUP: usize = 10;
const RUNS: usize = 200;

/// Message i: SHA-256 of i (u32 little-endian), standing in for a 32-byte segment hash.
fn message(i: usize) -> [u8; 32] {
    Sha256::digest((i as u32).to_le_bytes()).into()
}

fn sha(data: &[u8]) -> String {
    to_hex(&<[u8; 32]>::from(Sha256::digest(data)))
}

fn row(op: &str, s: Stats) {
    let us = |d: std::time::Duration| d.as_secs_f64() * 1e6;
    println!(
        "{op},{},{:.1},{:.1},{:.1},{:.1}",
        s.runs,
        us(s.min),
        us(s.median),
        us(s.mean),
        us(s.max)
    );
}

fn main() {
    let m0 = message(0);

    // Ed25519
    let ed = EdKey::from_bytes(&ED_SEED);
    let ed_vk = ed.verifying_key();

    // ML-DSA-44, three implementations
    let rc = RcKey::from_seed(&ml_dsa::Seed::from(ML_SEED));
    let rc_vk = rc.verifying_key();
    let (fp_vk, fp_sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&ML_SEED);
    let lc = libcrux::generate_key_pair(ML_SEED);

    let rc_sig0 = rc
        .expanded_key()
        .sign_deterministic(&m0, CTX)
        .unwrap()
        .encode();
    let fp_sig0 = fp_sk.try_sign_with_seed(&ZERO_RND, &m0, CTX).unwrap();
    let lc_sig0 = libcrux::sign(&lc.signing_key, &m0, CTX, ZERO_RND).unwrap();

    let vks = [
        sha(&rc_vk.encode()),
        sha(&fp_vk.clone().into_bytes()),
        sha(lc.verification_key.as_slice()),
    ];
    let sigs = [sha(&rc_sig0), sha(&fp_sig0), sha(lc_sig0.as_slice())];
    assert!(
        vks.iter().all(|d| *d == vks[0]),
        "ML-DSA public keys differ between implementations: {vks:?}"
    );
    assert!(
        sigs.iter().all(|d| *d == sigs[0]),
        "ML-DSA signatures differ between implementations: {sigs:?}"
    );

    println!("# pico_check (PC); ML-DSA-44: rustcrypto, fips204, and libcrux agree");
    println!("digest,ed25519,vk,{}", sha(&ed_vk.to_bytes()));
    println!("digest,ed25519,sig0,{}", sha(&ed.sign(&m0).to_bytes()));
    println!("digest,mldsa44,vk,{}", vks[0]);
    println!("digest,mldsa44,sig0,{}", sigs[0]);

    println!("op,n,min_us,median_us,mean_us,max_us");
    let mut i = 0;
    let mut next = || {
        i += 1;
        message(i)
    };

    row(
        "ed25519_keygen",
        measure(WARMUP, RUNS, || EdKey::from_bytes(&next())),
    );
    row("ed25519_sign", measure(WARMUP, RUNS, || ed.sign(&next())));
    let ed_sig = ed.sign(&m0);
    row(
        "ed25519_verify",
        measure(WARMUP, RUNS, || ed_vk.verify(&m0, &ed_sig).is_ok()),
    );

    row(
        "rustcrypto_keygen",
        measure(WARMUP, RUNS, || {
            let sk = RcKey::from_seed(&ml_dsa::Seed::from(next()));
            sk.verifying_key()
        }),
    );
    row(
        "rustcrypto_sign",
        measure(WARMUP, RUNS, || {
            rc.expanded_key().sign_deterministic(&next(), CTX).unwrap()
        }),
    );
    let rc_sig = rc.expanded_key().sign_deterministic(&m0, CTX).unwrap();
    row(
        "rustcrypto_verify",
        measure(WARMUP, RUNS, || {
            rc_vk.verify_with_context(&m0, CTX, &rc_sig)
        }),
    );

    row(
        "fips204_keygen",
        measure(WARMUP, RUNS, || {
            fips204::ml_dsa_44::KG::keygen_from_seed(&next())
        }),
    );
    row(
        "fips204_sign",
        measure(WARMUP, RUNS, || {
            fp_sk.try_sign_with_seed(&ZERO_RND, &next(), CTX).unwrap()
        }),
    );
    row(
        "fips204_verify",
        measure(WARMUP, RUNS, || fp_vk.verify(&m0, &fp_sig0, CTX)),
    );

    row(
        "libcrux_keygen",
        measure(WARMUP, RUNS, || libcrux::generate_key_pair(next())),
    );
    row(
        "libcrux_sign",
        measure(WARMUP, RUNS, || {
            libcrux::sign(&lc.signing_key, &next(), CTX, ZERO_RND).unwrap()
        }),
    );
    row(
        "libcrux_verify",
        measure(WARMUP, RUNS, || {
            libcrux::verify(&lc.verification_key, &m0, CTX, &lc_sig0).is_ok()
        }),
    );
}
