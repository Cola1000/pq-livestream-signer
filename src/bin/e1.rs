//! E1 on the PC: cost of key generation, signing and verification for the hybrid Ed25519 + ML-DSA-44 and each
//! of its parts, with the same seeds, messages and crates as `pico-bench --features e1` on the Pico; plus
//! SHA-256 vs Ascon-Hash256 throughput for hashing segments.
//!
//!     cargo run --release --bin e1
//!
//! The output `results/e1-pc-<time>.txt` uses the same line format as the Pico output
//! (`op,n,min_us,median_us,mean_us,p95_us,max_us,peak_stack_bytes` and `sample,<op>,<i>,<us>`), so
//! one analysis script can read both. Hash throughput is written to `results/e1-hash-pc-<time>.csv`.

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::time::{Duration, Instant};

use ascon_hash::AsconHash256;
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
use experiment::measure::{Stats, measure, stats};
use experiment::{to_hex, utc_stamp};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, Signer as _, Verifier as _};
use protocol::{ChainVerifier, HybridKey, SignRequest, Signer};
use sha2::{Digest, Sha256};

const ED_SEED: [u8; 32] = [0x11; 32];
const ML_SEED: [u8; 32] = [0x22; 32];
const CTX: &[u8] = b"";
const ZERO_RND: [u8; 32] = [0; 32];
const N: usize = 1000;
const WARMUP: usize = 20;

/// Message i: SHA-256 of i (u32 little-endian), standing in for a 32-byte segment hash (same as pico-bench).
/// Warm-up uses messages 0..WARMUP, so line `sample,<op>,j,...` is message j + WARMUP; in pico-bench
/// sample i is message i (see `analysis/summarize.py`, `PC_WARMUP`).
fn message(i: usize) -> [u8; 32] {
    Sha256::digest((i as u32).to_le_bytes()).into()
}

fn time<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let r = black_box(f());
    (r, t.elapsed())
}

struct Report {
    text: String,
}

impl Report {
    fn line(&mut self, s: &str) {
        println!("{s}");
        self.text.push_str(s);
        self.text.push('\n');
    }

    fn row(&mut self, op: &str, samples: &[Duration]) {
        for (i, d) in samples.iter().enumerate() {
            let _ = writeln!(self.text, "sample,{op},{i},{:.3}", us(*d));
        }
        let s: Stats = stats(samples.to_vec());
        self.line(&format!(
            "{op},{},{:.3},{:.3},{:.3},{:.3},{:.3},",
            s.runs,
            us(s.min),
            us(s.median),
            us(s.mean),
            us(s.p95),
            us(s.max)
        ));
    }
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn main() -> std::io::Result<()> {
    let stamp = utc_stamp();
    let mut r = Report {
        text: String::new(),
    };
    r.line("# e1 on PC (cargo --release), same seeds and messages as pico-bench e1");
    r.line(&format!(
        "cpu,{}",
        std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_default()
    ));
    r.line("op,n,min_us,median_us,mean_us,p95_us,max_us,peak_stack_bytes");

    // Ed25519
    let mut kg = Vec::with_capacity(N);
    for i in 0..WARMUP + N {
        let mut seed = ED_SEED;
        seed[0] ^= i as u8;
        let (_, d) = time(|| SigningKey::from_bytes(black_box(&seed)).verifying_key());
        if i >= WARMUP {
            kg.push(d);
        }
    }
    r.row("ed25519_keygen", &kg);
    let ed = SigningKey::from_bytes(&ED_SEED);
    let ed_vk = ed.verifying_key();
    let (mut sg, mut vf, mut failures) = (Vec::with_capacity(N), Vec::with_capacity(N), 0);
    for i in 0..WARMUP + N {
        let m = message(i);
        let (sig, ts) = time(|| ed.sign(black_box(&m)));
        let (ok, tv) = time(|| ed_vk.verify(black_box(&m), &sig).is_ok());
        failures += u32::from(!ok);
        if i >= WARMUP {
            sg.push(ts);
            vf.push(tv);
        }
    }
    r.row("ed25519_sign", &sg);
    r.row("ed25519_verify", &vf);

    // ML-DSA-44 (fips204), deterministic as on the Pico
    let mut kg = Vec::with_capacity(N);
    for i in 0..WARMUP + N {
        let mut seed = ML_SEED;
        seed[0] ^= i as u8;
        let (_, d) = time(|| ml_dsa_44::KG::keygen_from_seed(black_box(&seed)));
        if i >= WARMUP {
            kg.push(d);
        }
    }
    r.row("mldsa44_fips204_keygen", &kg);
    let (ml_vk, ml_sk) = ml_dsa_44::KG::keygen_from_seed(&ML_SEED);
    let (mut sg, mut vf) = (Vec::with_capacity(N), Vec::with_capacity(N));
    for i in 0..WARMUP + N {
        let m = message(i);
        let (sig, ts) = time(|| {
            ml_sk
                .try_sign_with_seed(&ZERO_RND, black_box(&m), CTX)
                .unwrap()
        });
        let (ok, tv) = time(|| ml_vk.verify(black_box(&m), &sig, CTX));
        failures += u32::from(!ok);
        if i >= WARMUP {
            sg.push(ts);
            vf.push(tv);
        }
    }
    r.row("mldsa44_fips204_sign", &sg);
    r.row("mldsa44_fips204_verify", &vf);

    // Hybrid: both schemes sign the same message; valid only if both are valid
    let (mut sg, mut vf) = (Vec::with_capacity(N), Vec::with_capacity(N));
    for i in 0..WARMUP + N {
        let m = message(i);
        let ((s_ed, s_ml), ts) = time(|| {
            (
                ed.sign(black_box(&m)),
                ml_sk
                    .try_sign_with_seed(&ZERO_RND, black_box(&m), CTX)
                    .unwrap(),
            )
        });
        let (ok, tv) = time(|| {
            ed_vk.verify(black_box(&m), &s_ed).is_ok() & ml_vk.verify(black_box(&m), &s_ml, CTX)
        });
        failures += u32::from(!ok);
        if i >= WARMUP {
            sg.push(ts);
            vf.push(tv);
        }
    }
    r.row("hybrid_fips204_sign", &sg);
    r.row("hybrid_fips204_verify", &vf);

    // The path the system uses: Signer::sign_segment (chain + 100-byte manifest + both signatures)
    // and ChainVerifier::check (both verifications + chain), with keys from the same seeds
    let mut seeds = [0u8; 64];
    seeds[..32].copy_from_slice(&ED_SEED);
    seeds[32..].copy_from_slice(&ML_SEED);
    let mut signer = Signer::new(HybridKey::from_seeds(&seeds), [0x33; 16]);
    let mut verifier = ChainVerifier::new(signer.public_keys(), None).unwrap();
    let (mut sg, mut vf) = (Vec::with_capacity(N), Vec::with_capacity(N));
    for i in 0..WARMUP + N {
        let req = SignRequest {
            seg_hash: message(i),
            timestamp_ms: i as u64,
        };
        let (signed, ts) = time(|| signer.sign_segment(&req, &ZERO_RND).unwrap());
        let (verdict, tv) = time(|| verifier.check(&signed, None, i as u64));
        failures += u32::from(!verdict.verified());
        if i >= WARMUP {
            sg.push(ts);
            vf.push(tv);
        }
    }
    r.row("protocol_sign_segment", &sg);
    r.row("protocol_check_manifest", &vf);

    r.line(&format!(
        "digest,ed25519,vk,{}",
        to_hex(&Sha256::digest(ed_vk.to_bytes()))
    ));
    r.line(&format!(
        "digest,ed25519,sig0,{}",
        to_hex(&Sha256::digest(ed.sign(&message(0)).to_bytes()))
    ));
    let vk_bytes = fips204::traits::SerDes::into_bytes(ml_vk.clone());
    r.line(&format!(
        "digest,fips204,vk,{}",
        to_hex(&Sha256::digest(vk_bytes))
    ));
    let sig0 = ml_sk
        .try_sign_with_seed(&ZERO_RND, &message(0), CTX)
        .unwrap();
    r.line(&format!(
        "digest,fips204,sig0,{}",
        to_hex(&Sha256::digest(sig0))
    ));
    r.line(&format!("verify_failures,{failures}"));

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    fs::create_dir_all(&dir)?;
    let out = dir.join(format!("e1-pc-{stamp}.txt"));
    fs::write(&out, &r.text)?;
    println!("results: {}", out.display());

    // Segment hash throughput: 1–4 s segments at 1–8 Mbit/s are about 0.1–4 MiB
    let mut csv = String::from("algorithm,size_bytes,runs,median_us,p95_us,throughput_mib_s\n");
    println!(
        "{:>14} {:>10} {:>12} {:>10}",
        "algorithm", "size", "median (us)", "MiB/s"
    );
    for size in [1usize << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20] {
        let mut data = vec![0u8; size];
        rand::fill(&mut data[..]);
        let runs = if size >= 1 << 20 { 200 } else { 1000 };
        for (name, s) in [
            ("sha256", measure(10, runs, || Sha256::digest(&data))),
            (
                "ascon-hash256",
                measure(10, runs, || AsconHash256::digest(&data)),
            ),
        ] {
            let mib_s = size as f64 / (1u64 << 20) as f64 / s.median.as_secs_f64();
            let _ = writeln!(
                csv,
                "{name},{size},{runs},{:.3},{:.3},{mib_s:.2}",
                us(s.median),
                us(s.p95)
            );
            println!("{name:>14} {size:>10} {:>12.3} {mib_s:>10.2}", us(s.median));
        }
    }
    let out = dir.join(format!("e1-hash-pc-{stamp}.csv"));
    fs::write(&out, csv)?;
    println!("results: {}", out.display());
    Ok(())
}
