//! `mitm-proxy`: HLS origin and attacker proxy for the overlay demo.
//!
//!     mitm-proxy serve <hls-folder> [--listen 127.0.0.1:8081]
//!     mitm-proxy proxy <origin-url> [--listen 127.0.0.1:8080] [--web <folder>] [--pub <signer.pub>]
//!                      [--results <folder>] [--mode none] [--in 2] [--loss 0.05]
//!
//! `serve` serves the HLS folder (the public playlist `stream.m3u8`, segments, sidecars) like the
//! streamer's server. `proxy` sits between the origin and the browser:
//!
//! - `/live/...`: the stream from the origin, with the currently active attack;
//! - `/_control?mode=<mode>&in=<n>&loss=<p>`: switches the attack (used by the overlay's attacker panel);
//! - `/_status`: the currently active attack;
//! - `/channel/signer.pub`: the streamer's public key, as on a channel page (never attacked);
//! - `/_results/<name>` (POST): the measurement page saves its results to the `--results` folder;
//! - anything else: overlay files from the `--web` folder.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use mitm_proxy::attack::Mode;
use mitm_proxy::proxy::{Trial, Upstream};
use tokio::sync::Mutex;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;

const USAGE: &str = "usage:
  mitm-proxy serve <hls-folder> [--listen 127.0.0.1:8081]
  mitm-proxy proxy <origin-url> [--listen 127.0.0.1:8080] [--web <folder>] [--pub <signer.pub>]
                   [--results <folder>] [--mode none] [--in 2] [--loss 0.05]";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

struct Options {
    positional: Vec<String>,
    named: HashMap<String, String>,
}

fn parse_args() -> Result<Options, String> {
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
    Ok(Options { positional, named })
}

#[tokio::main]
async fn main() -> ExitCode {
    let result = match parse_args() {
        Err(e) => Err(e.into()),
        Ok(o) => match o.positional.first().map(String::as_str) {
            Some("serve") if o.positional.len() == 2 => serve(&o).await,
            Some("proxy") if o.positional.len() == 2 => proxy(&o).await,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn no_store<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(SetResponseHeaderLayer::overriding(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    ))
}

async fn listen(o: &Options, default: &str, app: Router) -> Result<(), BoxError> {
    let addr: SocketAddr = o
        .named
        .get("listen")
        .map_or(default, String::as_str)
        .parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("listening on http://{addr}/");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn serve(o: &Options) -> Result<(), BoxError> {
    let dir = PathBuf::from(&o.positional[1]);
    println!("origin: serving {}", dir.display());
    listen(
        o,
        "127.0.0.1:8081",
        no_store(Router::new().fallback_service(ServeDir::new(dir))),
    )
    .await
}

struct App {
    upstream: Upstream,
    trial: Mutex<Trial>,
    public_key: Option<Bytes>,
    results: Option<PathBuf>,
}

fn new_trial(q: &HashMap<String, String>, shift: i64) -> Result<Trial, String> {
    let mode = q
        .get("mode")
        .map_or(Some(Mode::None), |m| Mode::parse(m))
        .ok_or("unknown mode")?;
    let offset = q
        .get("in")
        .map_or(Ok(2), |n| n.parse())
        .map_err(|_| "in must be a number")?;
    let loss = q
        .get("loss")
        .map_or(Ok(0.05), |p| p.parse())
        .map_err(|_| "loss must be a number")?;
    Ok(Trial::new(mode, offset, loss, shift))
}

async fn proxy(o: &Options) -> Result<(), BoxError> {
    let upstream = Upstream::new(&o.positional[1]);
    let trial = new_trial(&o.named, 0)?;
    let public_key = match o.named.get("pub") {
        Some(p) => Some(Bytes::from(
            std::fs::read(p).map_err(|e| format!("{p}: {e}"))?,
        )),
        None => None,
    };
    let app = Arc::new(App {
        upstream,
        trial: Mutex::new(trial),
        public_key,
        results: o.named.get("results").map(PathBuf::from),
    });
    let mut router = Router::new()
        .route("/live/{file}", get(live))
        .route("/_control", get(control))
        .route("/_status", get(status))
        .route("/channel/signer.pub", get(channel_key))
        .route("/_results/{name}", post(save_result))
        .with_state(app);
    if let Some(web) = o.named.get("web") {
        router = router.fallback_service(ServeDir::new(web));
    }
    // Cross-origin isolation: makes performance.now() in the browser fine-grained enough to measure
    // per-segment verification. All of the page's resources come from the same origin.
    let router = no_store(router)
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("cross-origin-embedder-policy"),
            HeaderValue::from_static("require-corp"),
        ));
    println!(
        "proxying to {} (mode {})",
        o.positional[1],
        o.named.get("mode").map_or("none", String::as_str)
    );
    listen(o, "127.0.0.1:8080", router).await
}

async fn live(State(app): State<Arc<App>>, Path(file): Path<String>) -> Response {
    app.trial
        .lock()
        .await
        .handle(&app.upstream, &file)
        .await
        .into_response()
}

async fn control(
    State(app): State<Arc<App>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut trial = app.trial.lock().await;
    match new_trial(&q, trial.shift_after()) {
        Ok(t) => {
            println!("attack switched: {}", t.mode().name());
            *trial = t;
            (StatusCode::OK, format!("mode {}", trial.mode().name())).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn status(State(app): State<Arc<App>>) -> Response {
    let t = app.trial.lock().await;
    let at = t
        .plan()
        .and_then(|p| p.virtual_at())
        .map_or("null".to_string(), |v| v.to_string());
    let body = format!(
        "{{\"mode\":\"{}\",\"at\":{at},\"loss\":{},\"active\":{},\"lostSegments\":{},\"lostSidecars\":{}}}",
        t.mode().name(),
        t.loss(),
        t.attack_started().is_some(),
        t.lost_segments,
        t.lost_sidecars
    );
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

async fn channel_key(State(app): State<Arc<App>>) -> Response {
    match &app.public_key {
        Some(k) => (
            [(header::CONTENT_TYPE, "application/octet-stream")],
            k.clone(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "run the proxy with --pub").into_response(),
    }
}

async fn save_result(
    State(app): State<Arc<App>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let Some(dir) = &app.results else {
        return (StatusCode::NOT_FOUND, "run the proxy with --results").into_response();
    };
    let valid = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        && !name.starts_with('.');
    if !valid {
        return (StatusCode::BAD_REQUEST, "invalid file name").into_response();
    }
    let path = dir.join(FsPath::new(&name));
    match tokio::fs::write(&path, &body).await {
        Ok(()) => {
            println!("results saved: {}", path.display());
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
