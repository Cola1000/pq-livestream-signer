//! Behavior tests: data formats, the chain, the hybrid rule, and one test per E3 attack mode.

use std::format;
use std::vec::Vec;

use crate::*;

const STREAM: [u8; 16] = [7; 16];
const T0: u64 = 1_800_000_000_000;

fn signer(seed: u8, stream_id: [u8; 16]) -> Signer {
    Signer::new(HybridKey::from_seeds(&[seed; 64]), stream_id)
}

fn segment(i: usize) -> Vec<u8> {
    format!("content of segment {i}").into_bytes()
}

/// `n` segments signed in order, one every 2 seconds.
fn stream(s: &mut Signer, n: usize) -> Vec<(Vec<u8>, SignedSegment)> {
    (0..n)
        .map(|i| {
            let seg = segment(i);
            let req = SignRequest::for_segment(&seg, T0 + 2_000 * i as u64);
            let signed = s.sign_segment(&req, &[0; 32]).unwrap();
            (seg, signed)
        })
        .collect()
}

fn verifier(s: &Signer) -> ChainVerifier {
    ChainVerifier::new(s.public_keys(), None).unwrap()
}

/// Checks the segments (with their content) in the given order.
fn check_all(v: &mut ChainVerifier, items: &[&(Vec<u8>, SignedSegment)]) -> Vec<Verdict> {
    items
        .iter()
        .map(|(seg, signed)| v.check(signed, Some(seg), 0))
        .collect()
}

#[test]
fn sha256_fips180_4() {
    // The "abc" and empty-message examples from FIPS 180-4
    let hex = |b: [u8; 32]| {
        b.iter()
            .map(|x| format!("{x:02x}"))
            .collect::<std::string::String>()
    };
    assert_eq!(
        hex(segment_hash(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(segment_hash(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn encodings_round_trip() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 2);
    let signed = &items[1].1;

    let m = signed.manifest;
    assert_eq!(SegmentManifest::from_bytes(&m.to_bytes()), Ok(m));
    assert_eq!(
        SignedSegment::from_bytes(&signed.to_bytes()).as_ref(),
        Ok(signed)
    );
    let req = SignRequest {
        seg_hash: [3; 32],
        timestamp_ms: T0,
    };
    assert_eq!(SignRequest::from_bytes(&req.to_bytes()), req);
    let pk = s.public_keys();
    assert_eq!(PublicKeys::from_bytes(&pk.to_bytes()).as_ref(), Ok(pk));

    assert_eq!(SIDECAR_LEN, 2584);
    assert_eq!(PUBLIC_KEYS_LEN, 1344);
}

#[test]
fn decoding_rejects_bad_input() {
    let mut s = signer(1, STREAM);
    let bytes = stream(&mut s, 1)[0].1.to_bytes();

    let mut bad_tag = bytes;
    bad_tag[0] = b'X';
    assert_eq!(SignedSegment::from_bytes(&bad_tag), Err(DecodeError::Tag));
    // Downgrade by stripping the ML-DSA signature: the sidecar is too short and is rejected when parsed
    let stripped = &bytes[..MANIFEST_LEN + ED25519_SIG_LEN];
    assert_eq!(
        SignedSegment::from_bytes(stripped),
        Err(DecodeError::Length {
            expected: SIDECAR_LEN,
            actual: MANIFEST_LEN + ED25519_SIG_LEN
        })
    );
    assert!(PublicKeys::from_bytes(&[0; 32]).is_err());
}

#[test]
fn honest_stream_forms_a_chain_and_verifies() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 6);
    for (i, (_, signed)) in items.iter().enumerate() {
        let m = &signed.manifest;
        assert_eq!(m.seq, i as u64);
        assert_eq!(m.stream_id, STREAM);
        let prev = if i == 0 {
            [0; 32]
        } else {
            items[i - 1].1.manifest.hash()
        };
        assert_eq!(m.prev_hash, prev, "seq {i}");
    }
    let mut v = verifier(&s);
    let all: Vec<_> = items.iter().collect();
    assert!(check_all(&mut v, &all).iter().all(|x| *x == Verdict::Ok));
}

#[test]
fn viewer_can_join_mid_stream() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 6);
    let mut v = verifier(&s);
    assert_eq!(
        check_all(&mut v, &[&items[3], &items[4], &items[5]]),
        [Verdict::Ok; 3]
    );
}

#[test]
fn manifest_without_segment_is_checked_alone() {
    // The manifest arrives but its segment does not (glitch): the manifest is still checked and accepted
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 2);
    let mut v = verifier(&s);
    assert_eq!(v.check(&items[0].1, None, 0), Verdict::Ok);
    assert_eq!(v.check(&items[1].1, Some(&items[1].0), 0), Verdict::Ok);
}

// --- E3 attack modes -------------------------------------------------------

#[test]
fn drop_is_a_gap() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 5);
    let mut v = verifier(&s);
    let got = check_all(&mut v, &[&items[0], &items[1], &items[3], &items[4]]);
    assert_eq!(
        got,
        [
            Verdict::Ok,
            Verdict::Ok,
            Verdict::Gap { missing: 1 },
            Verdict::Ok
        ]
    );
}

#[test]
fn reorder_is_a_gap_then_stale() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 5);
    let mut v = verifier(&s);
    let got = check_all(
        &mut v,
        &[&items[0], &items[1], &items[3], &items[2], &items[4]],
    );
    assert_eq!(
        got,
        [
            Verdict::Ok,
            Verdict::Ok,
            Verdict::Gap { missing: 1 },
            Verdict::Stale {
                seq: 2,
                expected: 4
            },
            Verdict::Ok
        ]
    );
}

#[test]
fn replay_is_stale() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 4);
    let mut v = verifier(&s);
    let got = check_all(
        &mut v,
        &[&items[0], &items[1], &items[2], &items[1], &items[3]],
    );
    assert_eq!(
        got[3],
        Verdict::Stale {
            seq: 1,
            expected: 3
        }
    );
    assert_eq!(got[4], Verdict::Ok); // a rejection does not advance the chain
}

#[test]
fn foreign_signed_insert_is_rejected() {
    // The attacker uses their own key and even copies the stream_id and sequence number
    let mut s = signer(1, STREAM);
    let mut attacker = signer(2, STREAM);
    let items = stream(&mut s, 3);
    let fake = stream(&mut attacker, 3);
    let mut v = verifier(&s);
    let got = check_all(&mut v, &[&items[0], &fake[1], &items[1]]);
    assert_eq!(
        got,
        [
            Verdict::Ok,
            Verdict::BadSignature(SignatureError::Both),
            Verdict::Ok
        ]
    );
}

#[test]
fn tampered_manifest_is_rejected() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 1);
    let mut v = verifier(&s);
    let mut forged = items[0].1.clone();
    forged.manifest.seg_hash = segment_hash(b"fake segment");
    assert_eq!(
        v.check(&forged, None, 0),
        Verdict::BadSignature(SignatureError::Both)
    );
}

#[test]
fn downgrade_is_rejected() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 1);
    let honest = &items[0].1;
    let mut v = verifier(&s);

    let mut no_ml = honest.clone();
    no_ml.mldsa44 = [0; MLDSA44_SIG_LEN];
    assert_eq!(
        v.check(&no_ml, None, 0),
        Verdict::BadSignature(SignatureError::MlDsa44)
    );

    // An ML-DSA signature from the attacker over the same manifest is not enough either
    let mut swapped = honest.clone();
    swapped.mldsa44 = HybridKey::from_seeds(&[2; 64])
        .sign(&honest.manifest.to_bytes(), &[0; 32])
        .1;
    assert_eq!(
        v.check(&swapped, None, 0),
        Verdict::BadSignature(SignatureError::MlDsa44)
    );

    let mut no_ed = honest.clone();
    no_ed.ed25519 = [0; ED25519_SIG_LEN];
    assert_eq!(
        v.check(&no_ed, None, 0),
        Verdict::BadSignature(SignatureError::Ed25519)
    );

    assert_eq!(v.check(honest, None, 0), Verdict::Ok);
}

#[test]
fn substituted_segment_is_detected_and_chain_continues() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 3);
    let mut v = verifier(&s);
    assert_eq!(v.check(&items[0].1, Some(&items[0].0), 0), Verdict::Ok);
    assert_eq!(
        v.check(&items[1].1, Some(b"replacement segment"), 0),
        Verdict::SegmentMismatch
    );
    assert_eq!(v.check(&items[2].1, Some(&items[2].0), 0), Verdict::Ok);
}

#[test]
fn segment_from_another_stream_is_rejected() {
    // Same key, different stream (e.g. a clip from yesterday's stream spliced in)
    let mut today = signer(1, STREAM);
    let mut yesterday = signer(1, [9; 16]);
    let a = stream(&mut today, 2);
    let b = stream(&mut yesterday, 2);
    let mut v = verifier(&today);
    assert_eq!(
        check_all(&mut v, &[&a[0], &b[1], &a[1]]),
        [Verdict::Ok, Verdict::WrongStream, Verdict::Ok]
    );
}

#[test]
fn forked_chain_with_a_stolen_key_is_detected() {
    // An attacker who stole the key (and the stream_id) runs a second signer
    let mut honest = signer(1, STREAM);
    let mut thief = signer(1, STREAM);
    let a = stream(&mut honest, 2);
    let fake_seg = b"segment from the key thief".to_vec();
    let _ = thief
        .sign_segment(&SignRequest::for_segment(&segment(0), T0), &[0; 32])
        .unwrap();
    // The thief signs a different segment as seq 1, on top of the same seq 0
    let fake = thief
        .sign_segment(&SignRequest::for_segment(&fake_seg, T0 + 1_000), &[0; 32])
        .unwrap();
    assert_eq!(fake.manifest.seq, 1);

    let mut v = verifier(&honest);
    assert_eq!(v.check(&a[0].1, Some(&a[0].0), 0), Verdict::Ok);
    assert_eq!(v.check(&a[1].1, Some(&a[1].0), 0), Verdict::Ok);
    assert_eq!(
        v.check(&fake, Some(&fake_seg), 0),
        Verdict::Stale {
            seq: 1,
            expected: 2
        }
    );

    // If the thief's manifest arrives first, it is the genuine manifest that gets rejected; so the chain only
    // shows that there are two signers. A stolen key still has to be revoked (see the threat model).
    let mut v = verifier(&honest);
    assert_eq!(v.check(&a[0].1, None, 0), Verdict::Ok);
    assert_eq!(v.check(&fake, None, 0), Verdict::Ok);
    assert_eq!(
        v.check(&a[1].1, None, 0),
        Verdict::Stale {
            seq: 1,
            expected: 2
        }
    );
}

#[test]
fn chain_broken_when_prev_hash_does_not_link() {
    // The thief signs their own seq 0 and 1; their seq 1 points to the thief's seq 0
    let mut honest = signer(1, STREAM);
    let mut thief = signer(1, STREAM);
    let a = stream(&mut honest, 1);
    let _ = thief
        .sign_segment(&SignRequest::for_segment(b"another", T0), &[0; 32])
        .unwrap();
    let fake = thief
        .sign_segment(
            &SignRequest::for_segment(b"yet another", T0 + 2_000),
            &[0; 32],
        )
        .unwrap();
    let mut v = verifier(&honest);
    assert_eq!(v.check(&a[0].1, None, 0), Verdict::Ok);
    assert_eq!(v.check(&fake, None, 0), Verdict::ChainBroken);
}

#[test]
fn signer_rejects_decreasing_timestamps() {
    let mut s = signer(1, STREAM);
    let r = |t| SignRequest {
        seg_hash: [0; 32],
        timestamp_ms: t,
    };
    assert!(s.sign_segment(&r(T0), &[0; 32]).is_ok());
    assert!(s.sign_segment(&r(T0), &[0; 32]).is_ok()); // equal is allowed
    assert_eq!(
        s.sign_segment(&r(T0 - 1), &[0; 32]).map(|x| x.manifest.seq),
        Err(ChainError::TimestampWentBack {
            last: T0,
            got: T0 - 1
        })
    );
    assert_eq!(
        s.chain().next_seq(),
        2,
        "a rejected request does not advance the chain"
    );
}

#[test]
fn verifier_rejects_timestamps_going_back() {
    let mut honest = signer(1, STREAM);
    let mut thief = signer(1, STREAM);
    let a = stream(&mut honest, 1); // timestamp T0
    let r = |t| SignRequest {
        seg_hash: [0; 32],
        timestamp_ms: t,
    };
    let _ = thief.sign_segment(&r(T0 - 10_000), &[0; 32]).unwrap();
    let _ = thief.sign_segment(&r(T0 - 9_000), &[0; 32]).unwrap();
    let late = thief.sign_segment(&r(T0 - 8_000), &[0; 32]).unwrap(); // seq 2, timestamp goes backwards
    let mut v = verifier(&honest);
    assert_eq!(v.check(&a[0].1, None, 0), Verdict::Ok);
    assert_eq!(v.check(&late, None, 0), Verdict::TimestampWentBack);
}

#[test]
fn stale_manifests_fail_freshness() {
    let mut s = signer(1, STREAM);
    let items = stream(&mut s, 2);
    let mut v = ChainVerifier::new(s.public_keys(), Some(10_000)).unwrap();
    assert_eq!(v.check(&items[0].1, None, T0 + 5_000), Verdict::Ok);
    let ts = items[1].1.manifest.timestamp_ms;
    assert_eq!(
        v.check(&items[1].1, None, ts + 20_000),
        Verdict::NotFresh { age_ms: 20_000 }
    );
}

#[test]
fn new_stream_restarts_the_chain_with_the_same_key() {
    let mut s = signer(1, STREAM);
    let first = stream(&mut s, 3);
    s.new_stream([8; 16]);
    let second = stream(&mut s, 2);
    assert_eq!(second[0].1.manifest.seq, 0);
    assert_eq!(second[0].1.manifest.prev_hash, [0; 32]);
    assert_eq!(second[0].1.manifest.stream_id, [8; 16]);
    let mut v = verifier(&s);
    assert_eq!(
        check_all(&mut v, &[&second[0], &second[1]]),
        [Verdict::Ok; 2]
    );
    assert_eq!(check_all(&mut v, &[&first[2]]), [Verdict::WrongStream]);
}

#[test]
fn deterministic_and_hedged_signing() {
    let mut a = signer(1, STREAM);
    let mut b = signer(1, STREAM);
    let req = SignRequest::for_segment(b"x", T0);
    let sa = a.sign_segment(&req, &[0; 32]).unwrap();
    let sb = b.sign_segment(&req, &[0; 32]).unwrap();
    assert_eq!(sa, sb, "rnd = 0^32: deterministic signature");

    let mut c = signer(1, STREAM);
    let sc = c.sign_segment(&req, &[0xa5; 32]).unwrap();
    assert_eq!(sc.ed25519, sa.ed25519, "Ed25519 is always deterministic");
    assert_ne!(
        sc.mldsa44, sa.mldsa44,
        "different rnd: different ML-DSA signature"
    );
    assert_eq!(verifier(&c).check(&sc, None, 0), Verdict::Ok);
}
