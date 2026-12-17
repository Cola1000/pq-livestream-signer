//! The `host-signer` library: signer backends (PC and Pico), key files, and the HLS folder watcher.
//! Used by the `host-signer` program and by `mitm-proxy` (the E3 harness).

pub mod backend;
pub mod hls;
pub mod keyfile;
pub mod pc;
pub mod pico;

use std::time::{SystemTime, UNIX_EPOCH};

pub use backend::{BACKEND_HELP, Backend, BoxError};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Unix time in milliseconds (PC clock; the Pico has no clock).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is before 1970")
        .as_millis() as u64
}

/// Sidecar name for a segment: `<segment>.sig`.
pub fn sidecar_name(segment: &str) -> String {
    format!("{segment}.sig")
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
