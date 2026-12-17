//! HLS: reading and writing media playlists, and the folder watcher that signs new segments (E2).
//!
//! ffmpeg writes the source playlist (e.g. `ffmpeg.m3u8`) and `.ts` segments. Each time that playlist
//! changes, the watcher signs the newly listed segments (in order), writes `<segment>.sig`,
//! then writes the public playlist (e.g. `stream.m3u8`), which lists only segments that are already
//! signed. Viewers use the public playlist, so they never see a segment whose sidecar does not
//! exist yet. The latency added by signing (E2) is the time between the source playlist changing
//! and the public playlist listing that segment.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use notify::{RecursiveMode, Watcher as _};
use protocol::{SegmentSigner, SignRequest, segment_hash};

use crate::{Backend, BoxError, now_ms, sidecar_name};

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// HLS media sequence number (not the manifest `seq`).
    pub msn: u64,
    pub duration: f64,
    pub uri: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Playlist {
    pub target_duration: u64,
    pub media_sequence: u64,
    pub entries: Vec<Entry>,
    pub ended: bool,
}

impl Playlist {
    /// Simple media playlist parser: enough for ffmpeg's output and the playlists written here.
    pub fn parse(text: &str) -> Self {
        let mut p = Playlist::default();
        let mut duration = None;
        let mut first = true;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(v) = line.strip_prefix("#EXT-X-TARGETDURATION:") {
                p.target_duration = v.parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("#EXT-X-MEDIA-SEQUENCE:") {
                p.media_sequence = v.parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("#EXTINF:") {
                duration = v.split(',').next().and_then(|d| d.parse().ok());
            } else if line == "#EXT-X-ENDLIST" {
                p.ended = true;
            } else if !line.starts_with('#') {
                let msn = if first {
                    p.media_sequence
                } else {
                    p.entries.last().map_or(0, |e| e.msn + 1)
                };
                first = false;
                p.entries.push(Entry {
                    msn,
                    duration: duration.take().unwrap_or(0.0),
                    uri: line.to_string(),
                });
            }
        }
        p
    }

    pub fn render(&self) -> String {
        let mut s = String::from("#EXTM3U\n#EXT-X-VERSION:3\n");
        let _ = writeln!(s, "#EXT-X-TARGETDURATION:{}", self.target_duration);
        let _ = writeln!(
            s,
            "#EXT-X-MEDIA-SEQUENCE:{}",
            self.entries.first().map_or(self.media_sequence, |e| e.msn)
        );
        for e in &self.entries {
            let _ = writeln!(s, "#EXTINF:{:.6},\n{}", e.duration, e.uri);
        }
        if self.ended {
            s.push_str("#EXT-X-ENDLIST\n");
        }
        s
    }
}

/// Writes through a temporary file and then renames it, so the server never serves a half-written file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

pub struct WatchConfig {
    pub dir: PathBuf,
    /// The playlist written by ffmpeg.
    pub source: String,
    /// The playlist read by viewers.
    pub output: String,
    /// Number of segments in the public playlist (the live window); 0 means all.
    pub window: usize,
    /// Stop after this many segments (for E2); `None` means until `#EXT-X-ENDLIST`.
    pub max_segments: Option<usize>,
    pub csv: Option<PathBuf>,
}

pub const WATCH_CSV_HEADER: &str = "msn,seq,bytes,mtime_to_event_ms,read_us,hash_us,sign_us,device_us,write_us,event_to_publish_us,mtime_to_publish_ms";

fn ms_between(earlier: SystemTime, later: SystemTime) -> f64 {
    match later.duration_since(earlier) {
        Ok(d) => d.as_secs_f64() * 1e3,
        Err(e) => -e.duration().as_secs_f64() * 1e3,
    }
}

/// Watches `cfg.dir` and signs every new segment with `backend`. Returns the number of segments.
pub fn watch(backend: &mut Backend, cfg: &WatchConfig) -> Result<usize, BoxError> {
    let source = cfg.dir.join(&cfg.source);
    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    watcher.watch(&cfg.dir, RecursiveMode::NonRecursive)?;

    let mut csv = match &cfg.csv {
        Some(path) => {
            let mut f = io::BufWriter::new(fs::File::create(path)?);
            writeln!(f, "{WATCH_CSV_HEADER}")?;
            Some(f)
        }
        None => None,
    };

    // Segments that existed before the watcher started belong to another stream: they are not signed.
    let mut seen: HashSet<String> = HashSet::new();
    if let Ok(text) = fs::read_to_string(&source) {
        let old = Playlist::parse(&text);
        eprintln!(
            "warning: {} already contains {} segments; they are skipped",
            cfg.source,
            old.entries.len()
        );
        seen.extend(old.entries.into_iter().map(|e| e.uri));
    }

    let mut published = Playlist::default();
    let mut signed = 0usize;
    let mut last_text = String::new();
    loop {
        // An event from notify, or re-check every 200 ms in case an event was missed
        let woke = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(event)) => event
                .paths
                .iter()
                .any(|p| p.file_name().is_some_and(|n| n == cfg.source.as_str())),
            Ok(Err(e)) => return Err(e.into()),
            Err(mpsc::RecvTimeoutError::Timeout) => true,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("folder watcher stopped".into());
            }
        };
        if !woke {
            continue;
        }
        let event_at = Instant::now();
        let event_wall = SystemTime::now();
        let Ok(text) = fs::read_to_string(&source) else {
            continue;
        };
        if text == last_text {
            continue;
        }
        let current = Playlist::parse(&text);
        last_text = text;
        published.target_duration = current.target_duration;

        for entry in &current.entries {
            if !seen.insert(entry.uri.clone()) {
                continue;
            }
            let path = cfg.dir.join(&entry.uri);
            let t = Instant::now();
            let mtime = fs::metadata(&path)?.modified()?;
            let bytes = fs::read(&path)?;
            let read_us = t.elapsed().as_micros();

            let t = Instant::now();
            let seg_hash = segment_hash(&bytes);
            let hash_us = t.elapsed().as_micros();

            let req = SignRequest {
                seg_hash,
                timestamp_ms: now_ms(),
            };
            let t = Instant::now();
            let sig = backend.sign_segment(&req)?;
            let sign_us = t.elapsed().as_micros();

            let t = Instant::now();
            write_atomic(&cfg.dir.join(sidecar_name(&entry.uri)), &sig.to_bytes())?;
            published.entries.push(entry.clone());
            if cfg.window > 0 && published.entries.len() > cfg.window {
                published.entries.remove(0);
            }
            published.ended = current.ended && current.entries.last() == Some(entry);
            write_atomic(&cfg.dir.join(&cfg.output), published.render().as_bytes())?;
            let write_us = t.elapsed().as_micros();
            let event_to_publish_us = event_at.elapsed().as_micros();
            let mtime_to_publish_ms = ms_between(mtime, SystemTime::now());
            let device = backend
                .last_device_us()
                .map_or(String::new(), |us| us.to_string());

            signed += 1;
            println!(
                "msn {:>5}  seq {:>5}  {:>8} B  sign {:>7} us  published +{:.1} ms after the segment was finished",
                entry.msn,
                sig.manifest.seq,
                bytes.len(),
                sign_us,
                mtime_to_publish_ms
            );
            if let Some(f) = csv.as_mut() {
                writeln!(
                    f,
                    "{},{},{},{:.3},{read_us},{hash_us},{sign_us},{device},{write_us},{event_to_publish_us},{mtime_to_publish_ms:.3}",
                    entry.msn,
                    sig.manifest.seq,
                    bytes.len(),
                    ms_between(mtime, event_wall),
                )?;
                f.flush()?;
            }
            if cfg.max_segments.is_some_and(|max| signed >= max) {
                return Ok(signed);
            }
        }
        if current.ended && current.entries.iter().all(|e| seen.contains(&e.uri)) {
            return Ok(signed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FFMPEG: &str = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n#EXT-X-MEDIA-SEQUENCE:7\n\
        #EXTINF:2.000000,\nseg00007.ts\n#EXTINF:1.966667,\nseg00008.ts\n#EXT-X-ENDLIST\n";

    #[test]
    fn parse_ffmpeg_playlist() {
        let p = Playlist::parse(FFMPEG);
        assert_eq!(p.target_duration, 2);
        assert_eq!(p.media_sequence, 7);
        assert!(p.ended);
        assert_eq!(p.entries.len(), 2);
        assert_eq!(
            p.entries[1],
            Entry {
                msn: 8,
                duration: 1.966667,
                uri: "seg00008.ts".into()
            }
        );
    }

    #[test]
    fn render_round_trips() {
        let p = Playlist::parse(FFMPEG);
        assert_eq!(Playlist::parse(&p.render()), p);
    }
}
