//! E3: whether the manifest chain catches attacks, and how quickly.
//!
//!     e3 <origin-url> <signer.pub> <label> [--trials 20] [--modes drop,replay,...] [--after 4]
//!        [--plain 15] [--loss 0.05] [--attempts 1] [--max-age-ms 30000]
//!
//! The origin is a running livestream (ffmpeg → `host-signer watch` → `mitm-proxy serve`).
//! Each round runs one trial for every mode at the same time; each trial has its own
//! proxy and viewer. The viewer starts 3 segments behind the live edge; the attack starts 2–4
//! segments after the newest segment the proxy first sees (random per trial). A trial ends
//! `--after` segments after the attack point, or after `--plain` segments for the `none` and `loss` modes.
//!
//! Output: `results/e3-<label>-<time>.csv` (one row per trial) and `...-summary.txt`.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::Path as FsPath;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use host_signer::{hex, keyfile, utc_stamp};
use mitm_proxy::attack::Mode;
use mitm_proxy::proxy::{Fetch, PLAYLIST, Trial, Upstream};
use mitm_proxy::random_range;
use mitm_proxy::viewer::{Class, Observation, Viewer};
use protocol::PublicKeys;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
struct Config {
    trials: usize,
    modes: Vec<Mode>,
    after: usize,
    plain: usize,
    loss: f64,
    attempts: u32,
    max_age_ms: Option<u64>,
}

struct App {
    upstream: Upstream,
    trials: std::sync::Mutex<HashMap<u32, Arc<Mutex<Trial>>>>,
}

async fn route(State(app): State<Arc<App>>, Path((id, file)): Path<(u32, String)>) -> Response {
    let trial = app.trials.lock().unwrap().get(&id).cloned();
    match trial {
        Some(t) => t
            .lock()
            .await
            .handle(&app.upstream, &file)
            .await
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

struct TrialResult {
    round: usize,
    mode: Mode,
    attack_msn: Option<u64>,
    attack_started: Option<Instant>,
    observations: Vec<Observation>,
    lost_segments: u32,
    lost_sidecars: u32,
    timed_out: bool,
}

async fn run_trial(
    app: Arc<App>,
    base: String,
    id: u32,
    round: usize,
    mode: Mode,
    cfg: Config,
    pinned: PublicKeys,
) -> TrialResult {
    let trial = Arc::new(Mutex::new(Trial::new(
        mode,
        random_range(2, 4),
        cfg.loss,
        0,
    )));
    app.trials.lock().unwrap().insert(id, trial.clone());
    let mut viewer = Viewer::new(
        &format!("{base}/t/{id}/"),
        PLAYLIST,
        &pinned,
        cfg.max_age_ms,
        cfg.attempts,
    );
    let started = Instant::now();
    let mut observations: Vec<Observation> = Vec::new();
    let mut timed_out = false;
    loop {
        observations.extend(viewer.poll().await);
        let attack_msn = attack_msn(
            mode,
            &observations,
            trial.lock().await.plan().and_then(|p| p.virtual_at()),
        );
        let done = if mode.is_attack() {
            attack_msn
                .is_some_and(|a| observations.iter().filter(|o| o.msn >= a).count() > cfg.after)
        } else {
            observations.len() >= cfg.plain
        };
        if done {
            break;
        }
        if started.elapsed() > Duration::from_secs(120) {
            timed_out = true;
            break;
        }
        tokio::time::sleep(viewer.target_duration() / 2).await;
    }
    app.trials.lock().unwrap().remove(&id);
    let t = trial.lock().await;
    TrialResult {
        round,
        mode,
        attack_msn: attack_msn(mode, &observations, t.plan().and_then(|p| p.virtual_at())),
        attack_started: t.attack_started(),
        observations,
        lost_segments: t.lost_segments,
        lost_sidecars: t.lost_sidecars,
        timed_out,
    }
}

/// Virtual media number of the attack point. `resign` applies from the start: the first segment
/// the viewer sees.
fn attack_msn(mode: Mode, obs: &[Observation], virtual_at: Option<u64>) -> Option<u64> {
    match mode {
        Mode::Resign => obs.first().map(|o| o.msn),
        m if m.is_attack() => virtual_at,
        _ => None,
    }
}

const CSV_HEADER: &str = "round,mode,label,attack_msn,first_msn,last_msn,segments,detected,alarm,alarm_class,\
alarm_msn,segments_to_detect,delay_ms,false_alarms_before,ok,glitch,gap,tamper,lost_segment_requests,\
lost_sidecar_requests,timed_out,sequence";

struct Row {
    detected: bool,
    alarm: String,
    delay_ms: Option<f64>,
    segments_to_detect: Option<u64>,
    false_alarms_before: usize,
    counts: BTreeMap<Class, usize>,
}

fn analyse(r: &TrialResult) -> Row {
    let mut counts = BTreeMap::new();
    for o in &r.observations {
        *counts.entry(o.status.class()).or_insert(0) += 1;
    }
    let alarm = r.attack_msn.and_then(|a| {
        r.observations
            .iter()
            .find(|o| o.msn >= a && o.status.class() != Class::Ok)
    });
    let false_alarms_before = match r.attack_msn {
        Some(a) => r
            .observations
            .iter()
            .filter(|o| o.msn < a && o.status.class() != Class::Ok)
            .count(),
        None if r.mode == Mode::None => r
            .observations
            .iter()
            .filter(|o| o.status.class() != Class::Ok)
            .count(),
        None => 0,
    };
    Row {
        detected: alarm.is_some(),
        alarm: alarm.map_or(String::new(), |o| o.status.label()),
        delay_ms: alarm
            .zip(r.attack_started)
            .map(|(o, s)| o.at.saturating_duration_since(s).as_secs_f64() * 1e3),
        segments_to_detect: alarm.zip(r.attack_msn).map(|(o, a)| o.msn - a),
        false_alarms_before,
        counts,
    }
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or(String::new(), |v| v.to_string())
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), BoxError> {
    let mut positional = Vec::new();
    let mut named = HashMap::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.strip_prefix("--") {
            Some(k) => {
                named.insert(
                    k.to_string(),
                    args.next().ok_or(format!("--{k} has no value"))?,
                );
            }
            None => positional.push(a),
        }
    }
    let [origin, pub_path, label] = positional.as_slice() else {
        return Err(
            "usage: e3 <origin-url> <signer.pub> <label> [--trials 20] [--modes a,b] [--after 4] \
                    [--plain 15] [--loss 0.05] [--attempts 1] [--max-age-ms 30000]"
                .into(),
        );
    };
    let num = |k: &str, d: f64| -> Result<f64, BoxError> {
        Ok(named.get(k).map_or(Ok(d), |v| v.parse())?)
    };
    let modes = match named.get("modes") {
        Some(list) => list
            .split(',')
            .map(|m| Mode::parse(m).ok_or(format!("unknown mode: {m}")))
            .collect::<Result<_, _>>()?,
        None => Mode::ALL.to_vec(),
    };
    let max_age = num("max-age-ms", 30_000.0)?;
    let cfg = Config {
        trials: num("trials", 20.0)? as usize,
        modes,
        after: num("after", 4.0)? as usize,
        plain: num("plain", 15.0)? as usize,
        loss: num("loss", 0.05)?,
        attempts: num("attempts", 1.0)? as u32,
        max_age_ms: (max_age > 0.0).then_some(max_age as u64),
    };
    let pinned = keyfile::load_public(FsPath::new(pub_path))?;

    let upstream = Upstream::new(origin);
    if !matches!(upstream.get(PLAYLIST).await, Fetch::Ok(_)) {
        return Err(
            format!("origin {origin} is not serving {PLAYLIST}; is the stream running?").into(),
        );
    }
    let app = Arc::new(App {
        upstream,
        trials: std::sync::Mutex::new(HashMap::new()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let router = Router::new()
        .route("/t/{id}/{file}", get(route))
        .with_state(app.clone());
    tokio::spawn(async move { axum::serve(listener, router).await });

    println!("E3 {label}: pinned key {}", hex(&pinned.fingerprint()));
    println!(
        "{} rounds x {} modes; {} segments after the attack; loss p = {}, {} download attempts",
        cfg.trials,
        cfg.modes.len(),
        cfg.after,
        cfg.loss,
        cfg.attempts
    );
    let mut results = Vec::new();
    let mut next_id = 0u32;
    for round in 0..cfg.trials {
        let t = Instant::now();
        let mut set = JoinSet::new();
        for &mode in &cfg.modes {
            next_id += 1;
            set.spawn(run_trial(
                app.clone(),
                base.clone(),
                next_id,
                round,
                mode,
                cfg.clone(),
                pinned.clone(),
            ));
        }
        let mut line = format!(
            "round {:>2} ({:.0} s):",
            round + 1,
            t.elapsed().as_secs_f64()
        );
        let mut round_results = set.join_all().await;
        round_results.sort_by_key(|r| r.mode);
        for r in &round_results {
            let row = analyse(r);
            let mark = if r.mode.is_attack() {
                if row.detected { "+" } else { "-" }
            } else {
                "."
            };
            let _ = write!(line, " {}{mark}", r.mode.name());
        }
        println!("{line} ({:.0} s)", t.elapsed().as_secs_f64());
        results.extend(round_results);
    }

    // Per-trial CSV
    let mut csv = String::from(CSV_HEADER);
    csv.push('\n');
    for r in &results {
        let row = analyse(r);
        let c = |k| row.counts.get(&k).copied().unwrap_or(0);
        let seq: Vec<String> = r
            .observations
            .iter()
            .map(|o| format!("{}:{}", o.msn, o.status.label()))
            .collect();
        let _ = writeln!(
            csv,
            "{},{},{label},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            r.round,
            r.mode.name(),
            opt(r.attack_msn),
            opt(r.observations.first().map(|o| o.msn)),
            opt(r.observations.last().map(|o| o.msn)),
            r.observations.len(),
            row.detected,
            row.alarm,
            opt(r
                .observations
                .iter()
                .find(|o| Some(o.msn) >= r.attack_msn
                    && r.attack_msn.is_some()
                    && o.status.class() != Class::Ok)
                .map(|o| o.status.class().name())),
            opt(row.segments_to_detect.zip(r.attack_msn).map(|(s, a)| s + a)),
            opt(row.segments_to_detect),
            opt(row.delay_ms.map(|d| format!("{d:.1}"))),
            row.false_alarms_before,
            c(Class::Ok),
            c(Class::Glitch),
            c(Class::Gap),
            c(Class::Tamper),
            r.lost_segments,
            r.lost_sidecars,
            r.timed_out,
            seq.join(" ")
        );
    }

    // Per-mode summary
    let mut summary = format!(
        "# E3 {label}, {} trials per mode; {} segments after the attack; loss p = {}, {} download attempts\n",
        cfg.trials, cfg.after, cfg.loss, cfg.attempts
    );
    summary.push_str("mode,trials,detected,alarms,median_delay_ms,max_delay_ms,median_segments_to_detect,false_alarms,ok,glitch,gap,tamper,lost_segment_requests,lost_sidecar_requests,timed_out,labels\n");
    for &mode in &cfg.modes {
        let rs: Vec<&TrialResult> = results.iter().filter(|r| r.mode == mode).collect();
        let rows: Vec<Row> = rs.iter().map(|r| analyse(r)).collect();
        let mut alarms: BTreeMap<String, usize> = BTreeMap::new();
        for row in rows.iter().filter(|r| r.detected) {
            *alarms.entry(row.alarm.clone()).or_insert(0) += 1;
        }
        let alarms: Vec<String> = alarms.iter().map(|(k, n)| format!("{k} x{n}")).collect();
        let delays: Vec<f64> = rows.iter().filter_map(|r| r.delay_ms).collect();
        let segs: Vec<f64> = rows
            .iter()
            .filter_map(|r| r.segments_to_detect.map(|s| s as f64))
            .collect();
        let total = |k| {
            rows.iter()
                .map(|r| r.counts.get(&k).copied().unwrap_or(0))
                .sum::<usize>()
        };
        // Every status per mode, e.g. one missing sidecar shows up as `missing` followed by `gap(1)`
        let mut labels: BTreeMap<String, usize> = BTreeMap::new();
        for o in rs.iter().flat_map(|r| &r.observations) {
            *labels.entry(o.status.label()).or_insert(0) += 1;
        }
        let labels: Vec<String> = labels.iter().map(|(k, n)| format!("{k} x{n}")).collect();
        let _ = writeln!(
            summary,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            mode.name(),
            rs.len(),
            if mode.is_attack() {
                rows.iter().filter(|r| r.detected).count().to_string()
            } else {
                String::new()
            },
            alarms.join(" "),
            opt(median(delays.clone()).map(|d| format!("{d:.1}"))),
            opt(delays
                .iter()
                .copied()
                .reduce(f64::max)
                .map(|d| format!("{d:.1}"))),
            opt(median(segs)),
            rows.iter().map(|r| r.false_alarms_before).sum::<usize>(),
            total(Class::Ok),
            total(Class::Glitch),
            total(Class::Gap),
            total(Class::Tamper),
            rs.iter().map(|r| r.lost_segments).sum::<u32>(),
            rs.iter().map(|r| r.lost_sidecars).sum::<u32>(),
            rs.iter().filter(|r| r.timed_out).count(),
            labels.join(" "),
        );
    }
    print!("\n{summary}");

    let dir = FsPath::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository folder")
        .join("results");
    std::fs::create_dir_all(&dir)?;
    let stamp = utc_stamp();
    let csv_path = dir.join(format!("e3-{label}-{stamp}.csv"));
    std::fs::write(&csv_path, csv)?;
    let sum_path = dir.join(format!("e3-{label}-{stamp}-summary.csv"));
    std::fs::write(&sum_path, summary)?;
    println!(
        "results: {}\n         {}",
        csv_path.display(),
        sum_path.display()
    );
    Ok(())
}
