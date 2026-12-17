//! Tests against official vectors:
//! - Ed25519: RFC 8032 section 7.1 (TEST 1, 2, 3, 1024, SHA(abc)), through [`HybridKey`] and
//!   [`HybridVerifier`].
//! - ML-DSA-44: NIST ACVP (FIPS 204, external interface, pure) for keyGen, deterministic and hedged
//!   sigGen, and sigVer (including cases that must be rejected).
//!
//! The vectors are pulled from their original sources by a script, not copied by hand; the source and
//! access date are in the `source` and `accessed` fields of the JSON files in `tests/data/`.

use std::vec::Vec;

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use serde_json::Value;

use crate::{HybridKey, HybridVerifier, SignatureError};

const RFC8032: &str = include_str!("../tests/data/rfc8032-ed25519.json");
const ACVP: &str = include_str!("../tests/data/acvp-mldsa44.json");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn field(t: &Value, key: &str) -> Vec<u8> {
    unhex(
        t[key]
            .as_str()
            .unwrap_or_else(|| panic!("missing field {key}")),
    )
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().expect("wrong test vector length")
}

fn cases<'a>(d: &'a Value, group: &str, n: usize) -> &'a Vec<Value> {
    let cases = d[group].as_array().unwrap();
    assert_eq!(cases.len(), n, "number of cases in {group}");
    cases
}

#[test]
fn ed25519_rfc8032() {
    let d: Value = serde_json::from_str(RFC8032).unwrap();
    let vectors = cases(&d, "vectors", 5);
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let msg = field(v, "message");
        let mut seeds = [0x5a; 64]; // arbitrary ML-DSA seed; this tests the Ed25519 part
        seeds[..32].copy_from_slice(&field(v, "secret_key"));
        let key = HybridKey::from_seeds(&seeds);
        assert_eq!(
            key.public_keys().ed25519.as_slice(),
            field(v, "public_key"),
            "{name}: public key"
        );

        let (ed, ml) = key.sign(&msg, &[0; 32]);
        assert_eq!(ed.as_slice(), field(v, "signature"), "{name}: signature");

        // The hybrid verifier accepts the RFC signature, and rejects it if one bit is flipped
        let verifier = HybridVerifier::new(key.public_keys()).unwrap();
        let rfc_sig: [u8; 64] = arr(&field(v, "signature"));
        assert_eq!(verifier.verify(&msg, &rfc_sig, &ml), Ok(()), "{name}");
        let mut flipped = rfc_sig;
        flipped[0] ^= 1;
        assert_eq!(
            verifier.verify(&msg, &flipped, &ml),
            Err(SignatureError::Ed25519),
            "{name}"
        );
    }
}

#[test]
fn mldsa44_acvp_keygen() {
    let d: Value = serde_json::from_str(ACVP).unwrap();
    for t in cases(&d, "keyGen", 25) {
        let id = &t["tcId"];
        let seed: [u8; 32] = arr(&field(t, "seed"));
        let mut seeds = [0x5a; 64]; // arbitrary Ed25519 seed; this tests the ML-DSA part
        seeds[32..].copy_from_slice(&seed);
        let pk = HybridKey::from_seeds(&seeds).public_keys().mldsa44;
        assert_eq!(pk.as_slice(), field(t, "pk"), "tcId {id}: public key");
        let (_, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
        assert_eq!(
            sk.into_bytes().as_slice(),
            field(t, "sk"),
            "tcId {id}: secret key"
        );
    }
}

fn siggen(group: &str, deterministic: bool) {
    let d: Value = serde_json::from_str(ACVP).unwrap();
    for t in cases(&d, group, 15) {
        let id = &t["tcId"];
        let sk = ml_dsa_44::PrivateKey::try_from_bytes(arr(&field(t, "sk"))).unwrap();
        let rnd: [u8; 32] = if deterministic {
            [0; 32]
        } else {
            arr(&field(t, "rnd"))
        };
        let sig = sk
            .try_sign_with_seed(&rnd, &field(t, "message"), &field(t, "context"))
            .unwrap();
        assert_eq!(sig.as_slice(), field(t, "signature"), "tcId {id}");
    }
}

#[test]
fn mldsa44_acvp_siggen_deterministic() {
    siggen("sigGenDeterministic", true);
}

#[test]
fn mldsa44_acvp_siggen_hedged() {
    siggen("sigGenHedged", false);
}

#[test]
fn mldsa44_acvp_sigver() {
    let d: Value = serde_json::from_str(ACVP).unwrap();
    let (mut accepted, mut rejected) = (0, 0);
    for t in cases(&d, "sigVer", 15) {
        let id = &t["tcId"];
        let expected = t["testPassed"].as_bool().unwrap();
        let ok = match ml_dsa_44::PublicKey::try_from_bytes(arr(&field(t, "pk"))) {
            Ok(pk) => pk.verify(
                &field(t, "message"),
                &arr(&field(t, "signature")),
                &field(t, "context"),
            ),
            Err(_) => false,
        };
        assert_eq!(ok, expected, "tcId {id}");
        if ok { accepted += 1 } else { rejected += 1 }
    }
    assert!(
        accepted > 0 && rejected > 0,
        "there must be both valid and invalid cases"
    );
}
