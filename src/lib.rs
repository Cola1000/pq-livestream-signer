//! Implementation of the cryptographic solution discussed in the paper.
//!
//! The example below (SHA-256 from the `sha2` crate) only shows the workflow:
//! the implementation here, correctness tests in the `tests` module, measurements in
//! `src/main.rs`. Replace it with your own algorithm or scheme.

pub mod measure;

use sha2::{Digest, Sha256};

/// The operation under test: SHA-256 of `data`.
pub fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Lowercase hexadecimal representation, e.g. for comparing against a test vector.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// UTC timestamp for result file names, e.g. `20261208T132745Z`.
pub fn utc_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is before 1970")
        .as_secs();
    stamp_from_unix(secs)
}

/// Calendar date from the number of days since 1970 (H. Hinnant's `civil_from_days` algorithm).
pub fn stamp_from_unix(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors from FIPS 180-4 (the "abc" and empty-message examples).
    #[test]
    fn sha256_abc() {
        assert_eq!(
            to_hex(&digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_empty() {
        assert_eq!(
            to_hex(&digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
    #[test]
    fn utc_stamps() {
        assert_eq!(stamp_from_unix(0), "19700101T000000Z");
        assert_eq!(stamp_from_unix(951_782_400), "20000229T000000Z"); // century leap day
        assert_eq!(stamp_from_unix(1_796_734_065), "20261208T124745Z"); // matches `date -u`
    }
}
