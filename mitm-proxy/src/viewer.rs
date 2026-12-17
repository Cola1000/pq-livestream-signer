//! Rust viewer for E3: follows the live playlist, downloads every segment and its sidecar,
//! then checks them with `protocol::ChainVerifier`, like the browser overlay.

use std::time::{Duration, Instant};

use host_signer::hls::Playlist;
use host_signer::{now_ms, sidecar_name};
use protocol::{ChainVerifier, PublicKeys, SignedSegment, Verdict};

use crate::proxy::{Fetch, get};

/// Status class shown by the overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    /// Verified.
    Ok,
    /// The manifest is valid, but the segment failed to download.
    Glitch,
    /// A manifest is missing: a segment was dropped or lost on the network (they cannot be told apart).
    Gap,
    /// Invalid signature, chain or segment content, or an unsigned segment.
    Tamper,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Ok => "ok",
            Class::Glitch => "glitch",
            Class::Gap => "gap",
            Class::Tamper => "tamper",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Verified,
    Glitch,
    Gap {
        missing: u64,
        segment_missing: bool,
    },
    /// The sidecar failed to download (not a 404): the segment cannot be verified.
    Missing,
    /// The sidecar does not exist (404).
    Unsigned,
    /// The sidecar cannot be parsed, e.g. the ML-DSA signature was stripped.
    Malformed,
    Rejected(Verdict),
}

impl Status {
    pub fn class(&self) -> Class {
        match self {
            Status::Verified => Class::Ok,
            Status::Glitch => Class::Glitch,
            Status::Gap { .. } | Status::Missing => Class::Gap,
            Status::Unsigned | Status::Malformed | Status::Rejected(_) => Class::Tamper,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Status::Verified => "ok".into(),
            Status::Glitch => "glitch".into(),
            Status::Gap {
                missing,
                segment_missing,
            } => {
                format!(
                    "gap({missing}){}",
                    if *segment_missing { "+glitch" } else { "" }
                )
            }
            Status::Missing => "missing".into(),
            Status::Unsigned => "unsigned".into(),
            Status::Malformed => "malformed".into(),
            Status::Rejected(v) => match v {
                Verdict::BadSignature(e) => format!("bad-signature({e:?})"),
                Verdict::Stale { .. } => "stale".into(),
                Verdict::WrongStream => "wrong-stream".into(),
                Verdict::ChainBroken => "chain-broken".into(),
                Verdict::TimestampWentBack => "timestamp-went-back".into(),
                Verdict::NotFresh { .. } => "not-fresh".into(),
                Verdict::SegmentMismatch => "segment-mismatch".into(),
                Verdict::Ok | Verdict::Gap { .. } => {
                    unreachable!("a valid verdict is never rejected")
                }
            },
        }
    }
}

/// One checked segment.
#[derive(Clone, Debug)]
pub struct Observation {
    /// Media number (virtual, as the viewer sees it).
    pub msn: u64,
    pub status: Status,
    pub at: Instant,
    /// Time taken to check it (segment hash + both signatures + chain).
    pub check_us: u128,
}

pub fn classify(verifier: &mut ChainVerifier, sidecar: Fetch, segment: Fetch) -> (Status, u128) {
    let signed = match sidecar {
        Fetch::NotFound => return (Status::Unsigned, 0),
        Fetch::Failed(_) => return (Status::Missing, 0),
        Fetch::Ok(bytes) => match SignedSegment::from_bytes(&bytes) {
            Ok(s) => s,
            Err(_) => return (Status::Malformed, 0),
        },
    };
    let segment = match &segment {
        Fetch::Ok(b) => Some(&b[..]),
        _ => None,
    };
    let t = Instant::now();
    let verdict = verifier.check(&signed, segment, now_ms());
    let us = t.elapsed().as_micros();
    let status = match verdict {
        Verdict::Ok if segment.is_some() => Status::Verified,
        Verdict::Ok => Status::Glitch,
        Verdict::Gap { missing } => Status::Gap {
            missing,
            segment_missing: segment.is_none(),
        },
        other => Status::Rejected(other),
    };
    (status, us)
}

pub struct Viewer {
    client: reqwest::Client,
    base: String,
    playlist: String,
    verifier: ChainVerifier,
    attempts: u32,
    start_behind: usize,
    next: Option<u64>,
    target_duration: Duration,
}

impl Viewer {
    /// `base`: URL of the stream folder (ending in `/`). `attempts`: attempts per download (1 = no
    /// retries). Like an HLS player, the viewer starts `start_behind` segments behind the live edge.
    pub fn new(
        base: &str,
        playlist: &str,
        pinned: &PublicKeys,
        max_age_ms: Option<u64>,
        attempts: u32,
    ) -> Self {
        Self {
            client: reqwest::Client::new(),
            base: base.to_string(),
            playlist: playlist.to_string(),
            verifier: ChainVerifier::new(pinned, max_age_ms).expect("valid public key"),
            attempts: attempts.max(1),
            start_behind: 3,
            next: None,
            target_duration: Duration::from_secs(1),
        }
    }

    pub fn target_duration(&self) -> Duration {
        self.target_duration
    }

    async fn fetch(&self, name: &str) -> Fetch {
        let url = format!("{}{name}", self.base);
        let mut last = Fetch::Failed("not tried yet".into());
        for i in 0..self.attempts {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            last = get(&self.client, &url).await;
            if !matches!(last, Fetch::Failed(_)) {
                break;
            }
        }
        last
    }

    /// One playlist reload: checks every new segment in order.
    pub async fn poll(&mut self) -> Vec<Observation> {
        let Fetch::Ok(body) = self.fetch(&self.playlist).await else {
            return Vec::new();
        };
        let p = Playlist::parse(&String::from_utf8_lossy(&body));
        self.target_duration = Duration::from_secs(p.target_duration.max(1));
        let start = match self.next {
            Some(n) => n,
            None => match p
                .entries
                .get(p.entries.len().saturating_sub(self.start_behind))
            {
                Some(e) => e.msn,
                None => return Vec::new(),
            },
        };
        let mut out = Vec::new();
        for e in p.entries.iter().filter(|e| e.msn >= start) {
            let sidecar_uri = sidecar_name(&e.uri);
            let (sidecar, segment) = tokio::join!(self.fetch(&sidecar_uri), self.fetch(&e.uri));
            let (status, check_us) = classify(&mut self.verifier, sidecar, segment);
            out.push(Observation {
                msn: e.msn,
                status,
                at: Instant::now(),
                check_us,
            });
            self.next = Some(e.msn + 1);
        }
        out
    }
}
