//! Attacker proxy: fetches playlists, segments and sidecars from the origin, then applies one [`Plan`].
//!
//! The viewer requests `stream.m3u8`, `v<n>.ts` and `v<n>.ts.sig`, where `n` is the virtual media number.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use axum::body::Bytes;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use host_signer::hls::{Entry, Playlist};
use host_signer::{now_ms, sidecar_name};
use protocol::{
    ED25519_SIG_LEN, HybridKey, MANIFEST_LEN, SignRequest, SignedSegment, Signer, segment_hash,
};

use crate::attack::{Mode, Plan, Source};
use crate::random_unit;

pub const PLAYLIST: &str = "stream.m3u8";

/// Result of one HTTP request to the origin.
#[derive(Debug)]
pub enum Fetch {
    Ok(Bytes),
    NotFound,
    Failed(String),
}

#[derive(Clone)]
pub struct Upstream {
    client: reqwest::Client,
    base: String,
}

impl Upstream {
    /// `base`: URL of the origin folder, e.g. `http://127.0.0.1:8081/`.
    pub fn new(base: &str) -> Self {
        let base = if base.ends_with('/') {
            base.to_string()
        } else {
            format!("{base}/")
        };
        Self {
            client: reqwest::Client::new(),
            base,
        }
    }

    pub async fn get(&self, name: &str) -> Fetch {
        get(&self.client, &format!("{}{name}", self.base)).await
    }
}

pub async fn get(client: &reqwest::Client, url: &str) -> Fetch {
    match client.get(url).send().await {
        Err(e) => Fetch::Failed(e.to_string()),
        Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => Fetch::NotFound,
        Ok(r) if !r.status().is_success() => Fetch::Failed(r.status().to_string()),
        Ok(r) => match r.bytes().await {
            Ok(b) => Fetch::Ok(b),
            Err(e) => Fetch::Failed(e.to_string()),
        },
    }
}

/// The proxy's response to the viewer.
#[derive(Debug)]
pub enum Reply {
    Playlist(String),
    Segment(Bytes),
    Sidecar(Bytes),
    NotFound,
    /// Artificial failure (`Loss` mode).
    Lost,
    /// The origin failed.
    BadGateway,
    Error(String),
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let (status, kind, body) = match self {
            Reply::Playlist(s) => (
                StatusCode::OK,
                "application/vnd.apple.mpegurl",
                Bytes::from(s),
            ),
            Reply::Segment(b) => (StatusCode::OK, "video/mp2t", b),
            Reply::Sidecar(b) => (StatusCode::OK, "application/octet-stream", b),
            Reply::NotFound => (
                StatusCode::NOT_FOUND,
                "text/plain",
                Bytes::from_static(b"not found"),
            ),
            Reply::Lost => (
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain",
                Bytes::from_static(b"lost"),
            ),
            Reply::BadGateway => (
                StatusCode::BAD_GATEWAY,
                "text/plain",
                Bytes::from_static(b"origin"),
            ),
            Reply::Error(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain",
                Bytes::from(e),
            ),
        };
        (
            status,
            [
                (header::CONTENT_TYPE, kind),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response()
    }
}

/// One attack for one viewer (E3), or the active attack of a standalone proxy.
pub struct Trial {
    mode: Mode,
    /// Attack point: this many segments after the newest segment in the first playlist the proxy sees.
    offset: u64,
    loss: f64,
    base_shift: i64,
    plan: Option<Plan>,
    /// Upstream segments that have ever been listed: media number → entry.
    entries: BTreeMap<u64, Entry>,
    last_upstream: Option<u64>,
    attacker: Option<Signer>,
    /// Sidecars made by the attacker, per virtual number, so repeated requests get the same response.
    forged: HashMap<u64, Bytes>,
    attack_started: Option<Instant>,
    pub lost_segments: u32,
    pub lost_sidecars: u32,
}

impl Trial {
    pub fn new(mode: Mode, offset: u64, loss: f64, base_shift: i64) -> Self {
        let attacker = matches!(mode, Mode::InsertForeign | Mode::Resign).then(|| {
            // The attacker's own key and stream, from OS randomness
            let mut seeds = [0u8; 64];
            let mut stream_id = [0u8; 16];
            getrandom::fill(&mut seeds).expect("OS randomness");
            getrandom::fill(&mut stream_id).expect("OS randomness");
            Signer::new(HybridKey::from_seeds(&seeds), stream_id)
        });
        Self {
            mode,
            offset,
            loss,
            base_shift,
            plan: None,
            entries: BTreeMap::new(),
            last_upstream: None,
            attacker,
            forged: HashMap::new(),
            attack_started: None,
            lost_segments: 0,
            lost_sidecars: 0,
        }
    }

    /// Per-request failure probability in `loss` mode.
    pub fn loss(&self) -> f64 {
        self.loss
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn plan(&self) -> Option<Plan> {
        self.plan
    }

    /// When the proxy first served a playlist affected by the attack.
    pub fn attack_started(&self) -> Option<Instant> {
        self.attack_started
    }

    /// Numbering shift for the next attack (a standalone proxy that switches modes).
    pub fn shift_after(&self) -> i64 {
        match (self.plan, self.last_upstream) {
            (Some(p), Some(last)) => p.shift_after(last),
            _ => self.base_shift,
        }
    }

    pub async fn handle(&mut self, up: &Upstream, file: &str) -> Reply {
        if file == PLAYLIST {
            return self.playlist(up).await;
        }
        let Some(rest) = file.strip_prefix('v') else {
            return Reply::NotFound;
        };
        if let Some(n) = rest.strip_suffix(".ts.sig").and_then(|n| n.parse().ok()) {
            return self.sidecar(up, n).await;
        }
        if let Some(n) = rest.strip_suffix(".ts").and_then(|n| n.parse().ok()) {
            return self.segment(up, n).await;
        }
        Reply::NotFound
    }

    async fn playlist(&mut self, up: &Upstream) -> Reply {
        let Fetch::Ok(body) = up.get(PLAYLIST).await else {
            return Reply::BadGateway;
        };
        let p = Playlist::parse(&String::from_utf8_lossy(&body));
        let Some(last) = p.entries.last().map(|e| e.msn) else {
            return Reply::Playlist(p.render());
        };
        for e in &p.entries {
            self.entries.insert(e.msn, e.clone());
        }
        while self.entries.len() > 256 {
            self.entries.pop_first();
        }
        self.last_upstream = Some(last);
        let plan = *self.plan.get_or_insert(Plan {
            mode: self.mode,
            at: last + self.offset,
            shift: self.base_shift,
        });
        if plan.active(last) && self.attack_started.is_none() {
            self.attack_started = Some(Instant::now());
        }

        let mut out = Playlist {
            target_duration: p.target_duration,
            ..Playlist::default()
        };
        if let Some(lv) = plan.last_virtual(last) {
            for v in lv.saturating_sub(p.entries.len() as u64 - 1)..=lv {
                match self.source_entry(&plan, v) {
                    Some(e) => out.entries.push(Entry {
                        msn: v,
                        duration: e.duration,
                        uri: format!("v{v}.ts"),
                    }),
                    None if out.entries.is_empty() => continue, // start of the window, no longer known
                    None => break,
                }
            }
        }
        out.ended = p.ended
            && out
                .entries
                .last()
                .is_some_and(|e| plan.source(e.msn) == Some(Source::Upstream(last)));
        Reply::Playlist(out.render())
    }

    fn source_entry(&self, plan: &Plan, v: u64) -> Option<&Entry> {
        match plan.source(v)? {
            Source::Upstream(u) => self.entries.get(&u),
            Source::Injected { copy_of } => self.entries.get(&copy_of),
        }
    }

    async fn fetch_segment(&self, up: &Upstream, msn: u64) -> Reply {
        let Some(e) = self.entries.get(&msn) else {
            return Reply::NotFound;
        };
        match up.get(&e.uri).await {
            Fetch::Ok(b) => Reply::Segment(b),
            Fetch::NotFound => Reply::NotFound,
            Fetch::Failed(_) => Reply::BadGateway,
        }
    }

    async fn segment(&mut self, up: &Upstream, v: u64) -> Reply {
        let Some(plan) = self.plan else {
            return Reply::NotFound;
        };
        if self.mode == Mode::Loss && random_unit() < self.loss {
            self.lost_segments += 1;
            return Reply::Lost;
        }
        match plan.source(v) {
            None => Reply::NotFound,
            Some(Source::Injected { copy_of }) => self.fetch_segment(up, copy_of).await,
            Some(Source::Upstream(u)) if self.mode == Mode::Substitute && u == plan.at => {
                self.fetch_segment(up, u.saturating_sub(crate::attack::REPLAY_BACK))
                    .await
            }
            Some(Source::Upstream(u)) => self.fetch_segment(up, u).await,
        }
    }

    async fn upstream_sidecar(&self, up: &Upstream, msn: u64) -> Result<Bytes, Reply> {
        let Some(e) = self.entries.get(&msn) else {
            return Err(Reply::NotFound);
        };
        match up.get(&sidecar_name(&e.uri)).await {
            Fetch::Ok(b) => Ok(b),
            Fetch::NotFound => Err(Reply::NotFound),
            Fetch::Failed(_) => Err(Reply::BadGateway),
        }
    }

    /// The attacker signs `req` with their own key (and stores the result for `v`).
    fn forge(&mut self, v: u64, req: SignRequest) -> Reply {
        if let Some(b) = self.forged.get(&v) {
            return Reply::Sidecar(b.clone());
        }
        let mut rnd = [0u8; 32];
        getrandom::fill(&mut rnd).expect("OS randomness");
        let signer = self
            .attacker
            .as_mut()
            .expect("this mode has an attacker key");
        match signer.sign_segment(&req, &rnd) {
            Ok(s) => {
                let b = Bytes::copy_from_slice(&s.to_bytes());
                self.forged.insert(v, b.clone());
                Reply::Sidecar(b)
            }
            Err(e) => Reply::Error(format!("attacker failed to sign: {e:?}")),
        }
    }

    async fn sidecar(&mut self, up: &Upstream, v: u64) -> Reply {
        let Some(plan) = self.plan else {
            return Reply::NotFound;
        };
        if self.mode == Mode::Loss && random_unit() < self.loss {
            self.lost_sidecars += 1;
            return Reply::Lost;
        }
        let Some(source) = plan.source(v) else {
            return Reply::NotFound;
        };
        match (self.mode, source) {
            (Mode::InsertUnsigned, Source::Injected { .. }) => Reply::NotFound,
            (Mode::InsertForeign, Source::Injected { copy_of }) => {
                let Reply::Segment(bytes) = self.fetch_segment(up, copy_of).await else {
                    return Reply::BadGateway;
                };
                self.forge(
                    v,
                    SignRequest {
                        seg_hash: segment_hash(&bytes),
                        timestamp_ms: now_ms(),
                    },
                )
            }
            (Mode::Replay, Source::Injected { copy_of }) => {
                match self.upstream_sidecar(up, copy_of).await {
                    Ok(b) => Reply::Sidecar(b),
                    Err(r) => r,
                }
            }
            (Mode::Resign, Source::Upstream(u)) => {
                if let Some(b) = self.forged.get(&v) {
                    return Reply::Sidecar(b.clone());
                }
                // The genuine manifest is only used for its segment hash and timestamp
                let original = match self.upstream_sidecar(up, u).await {
                    Ok(b) => b,
                    Err(r) => return r,
                };
                match SignedSegment::from_bytes(&original) {
                    Ok(s) => self.forge(
                        v,
                        SignRequest {
                            seg_hash: s.manifest.seg_hash,
                            timestamp_ms: s.manifest.timestamp_ms,
                        },
                    ),
                    Err(e) => Reply::Error(e.to_string()),
                }
            }
            (_, Source::Upstream(u)) => {
                let original = match self.upstream_sidecar(up, u).await {
                    Ok(b) => b,
                    Err(r) => return r,
                };
                match self.mode {
                    Mode::StripManifest if plan.from_at(v) => Reply::NotFound,
                    Mode::Downgrade if plan.from_at(v) => {
                        Reply::Sidecar(original.slice(..MANIFEST_LEN + ED25519_SIG_LEN))
                    }
                    _ => Reply::Sidecar(original),
                }
            }
            (_, Source::Injected { .. }) => Reply::NotFound,
        }
    }
}
