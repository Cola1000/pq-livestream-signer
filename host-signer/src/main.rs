//! `host-signer`: signs stream segments (key on the PC or on the Pico) and verifies them like a viewer.
//!
//!     host-signer keygen <key-folder>                       # PC backend: creates signer.key and signer.pub
//!     host-signer sign <backend> <segment>...               # one new stream; writes <segment>.sig
//!     host-signer verify <signer.pub> <segment>...          # public key only, like a viewer
//!     host-signer watch <backend> <hls-folder> [csv] [n]    # signs new segments from ffmpeg (E2)
//!     host-signer bench <backend> <n> <csv>                 # n consecutive signatures (E1, E2)
//!     host-signer pico-provision <folder>                   # once: creates the key on the Pico; writes signer.pub
//!     host-signer pico-info | pico-pub <folder>
//!     host-signer e4-sweep <csv>                            # E4: every command byte to the Pico
//!     host-signer e4-dump <flash.bin>                       # E4: dump all of flash via e4-dumper
//!     host-signer e4-dumper-bootsel                         # E4: reboot e4-dumper into BOOTSEL
//!     host-signer e4-extract <flash.bin|.uf2> <folder> [sweep.bin]   # E4: key from a flash copy
//!     host-signer e4-crosscheck <key-folder> <segment>      # Pico sidecar == PC sidecar with the same seeds
//!
//! `<backend>` = `pc:<key-folder>`, `pico`, or `pico:<port>`. Segments are signed and checked
//! in the order given on the command line.

mod e4;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use host_signer::hls::{self, WatchConfig};
use host_signer::pico::Pico;
use host_signer::{BACKEND_HELP, Backend, BoxError, hex, keyfile, now_ms, sidecar_name};
use protocol::{ChainVerifier, SegmentSigner, SignRequest, SignedSegment};

const USAGE: &str = "usage:
  host-signer keygen <key-folder>
  host-signer sign <backend> <segment>...
  host-signer verify <signer.pub> <segment>...
  host-signer watch <backend> <hls-folder> [csv] [segment-count]
  host-signer bench <backend> <n> <csv>
  host-signer pico-provision <folder>
  host-signer pico-info
  host-signer pico-pub <folder>
  host-signer e4-sweep <csv>
  host-signer e4-dump <flash.bin>
  host-signer e4-dumper-bootsel
  host-signer e4-extract <flash.bin|.uf2> <folder> [sweep.bin]
  host-signer e4-crosscheck <key-folder> <segment>";

type Result<T> = std::result::Result<T, BoxError>;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let a = |i: usize| args[i].as_str();
    let result = match (args.first().map(String::as_str), args.len()) {
        (Some("keygen"), 2) => keygen(Path::new(a(1))),
        (Some("sign"), 3..) => sign(a(1), &args[2..]),
        (Some("verify"), 3..) => verify(Path::new(a(1)), &args[2..]),
        (Some("watch"), 3..=5) => watch(
            a(1),
            Path::new(a(2)),
            args.get(3).map(PathBuf::from),
            args.get(4),
        ),
        (Some("bench"), 4) => bench(a(1), a(2), Path::new(a(3))),
        (Some("pico-provision"), 2) => pico_provision(Path::new(a(1))),
        (Some("pico-info"), 1) => pico_info(),
        (Some("pico-pub"), 2) => pico_pub(Path::new(a(1))),
        (Some("e4-sweep"), 2) => e4::sweep(Path::new(a(1))),
        (Some("e4-dump"), 2) => e4::dump(Path::new(a(1))),
        (Some("e4-dumper-bootsel"), 1) => e4::dumper_bootsel(),
        (Some("e4-extract"), 3 | 4) => {
            e4::extract(Path::new(a(1)), Path::new(a(2)), args.get(3).map(Path::new))
        }
        (Some("e4-crosscheck"), 3) => e4::crosscheck(Path::new(a(1)), Path::new(a(2))),
        _ => {
            eprintln!("{USAGE}\n{BACKEND_HELP}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_signer(b: &Backend) {
    println!("backend     {}", b.kind());
    println!("fingerprint {}", hex(&b.public_keys().fingerprint()));
    println!("stream_id   {}", hex(&b.stream_id()));
}

fn keygen(dir: &Path) -> Result<bool> {
    let public = keyfile::generate(dir)?;
    println!("new key in {}", dir.display());
    println!("fingerprint {}", hex(&public.fingerprint()));
    Ok(true)
}

fn sign(spec: &str, segments: &[String]) -> Result<bool> {
    let mut signer = Backend::open(spec)?;
    print_signer(&signer);
    for path in segments {
        let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let req = SignRequest::for_segment(&bytes, now_ms());
        let t = Instant::now();
        let signed = signer.sign_segment(&req)?;
        let us = t.elapsed().as_micros();
        hls::write_atomic(Path::new(&sidecar_name(path)), &signed.to_bytes())?;
        let device = signer
            .last_device_us()
            .map_or(String::new(), |d| format!(", on the Pico {d} us"));
        println!(
            "seq {:>5}  {path}  (signed in {us} us{device})",
            signed.manifest.seq
        );
    }
    Ok(true)
}

fn verify(pub_path: &Path, segments: &[String]) -> Result<bool> {
    let pinned = keyfile::load_public(pub_path)?;
    println!("fingerprint {}", hex(&pinned.fingerprint()));
    let mut verifier =
        ChainVerifier::new(&pinned, None).map_err(|e| format!("invalid public key: {e:?}"))?;
    let mut all_verified = true;
    for path in segments {
        let (verified, detail) = match fs::read(sidecar_name(path)) {
            Err(_) => (false, "unsigned (no sidecar)".to_string()),
            Ok(bytes) => match SignedSegment::from_bytes(&bytes) {
                Err(e) => (false, format!("corrupt sidecar: {e}")),
                Ok(signed) => {
                    // Segment missing: only the manifest is checked (glitch)
                    let segment = fs::read(path).ok();
                    let verdict = verifier.check(&signed, segment.as_deref(), now_ms());
                    let note = if segment.is_none() {
                        ", segment missing"
                    } else {
                        ""
                    };
                    (
                        verdict.verified(),
                        format!("seq {:>5}  {verdict:?}{note}", signed.manifest.seq),
                    )
                }
            },
        };
        all_verified &= verified;
        println!(
            "{:<5}  {path}  {detail}",
            if verified { "OK" } else { "FAIL" }
        );
    }
    Ok(all_verified)
}

fn watch(spec: &str, dir: &Path, csv: Option<PathBuf>, max: Option<&String>) -> Result<bool> {
    let max_segments = max
        .map(|m| m.parse())
        .transpose()
        .map_err(|_| "segment count must be a number")?;
    let mut signer = Backend::open(spec)?;
    print_signer(&signer);
    let cfg = WatchConfig {
        dir: dir.to_path_buf(),
        source: "ffmpeg.m3u8".into(),
        output: "stream.m3u8".into(),
        window: 6,
        max_segments,
        csv,
    };
    println!(
        "watching {}: {} -> {}",
        dir.display(),
        cfg.source,
        cfg.output
    );
    let n = hls::watch(&mut signer, &cfg)?;
    println!("done: {n} segments signed");
    Ok(true)
}

/// Nearest-rank percentile (same as pico-bench).
fn percentile(sorted: &[u128], p: usize) -> u128 {
    sorted[(sorted.len() * p).div_ceil(100).max(1) - 1]
}

fn summary(label: &str, mut v: Vec<u128>) {
    if v.is_empty() {
        return;
    }
    v.sort_unstable();
    let mean = v.iter().sum::<u128>() as f64 / v.len() as f64;
    println!(
        "{label:<22} min {:>8}  median {:>8}  mean {:>10.1}  p95 {:>8}  max {:>8} us",
        v[0],
        percentile(&v, 50),
        mean,
        percentile(&v, 95),
        v[v.len() - 1]
    );
}

/// `n` consecutive signatures over random hashes: time per signature as seen from the host (for the Pico
/// including the USB round trip) and on the device, plus the highest sustainable rate.
fn bench(spec: &str, n: &str, csv_path: &Path) -> Result<bool> {
    let n: usize = n.parse().map_err(|_| "n must be a number")?;
    let mut signer = Backend::open(spec)?;
    print_signer(&signer);
    let request = || -> Result<SignRequest> {
        let mut seg_hash = [0u8; 32];
        getrandom::fill(&mut seg_hash).map_err(|e| e.to_string())?;
        Ok(SignRequest {
            seg_hash,
            timestamp_ms: now_ms(),
        })
    };
    for _ in 0..3 {
        signer.sign_segment(&request()?)?; // warm-up, not recorded
    }
    let mut csv = String::from("i,seq,host_us,device_us\n");
    let (mut host, mut device, mut usb) = (Vec::with_capacity(n), Vec::new(), Vec::new());
    let start = Instant::now();
    for i in 0..n {
        let req = request()?;
        let t = Instant::now();
        let signed = signer.sign_segment(&req)?;
        let us = t.elapsed().as_micros();
        host.push(us);
        let dev = signer.last_device_us();
        if let Some(d) = dev {
            device.push(d as u128);
            usb.push(us.saturating_sub(d as u128));
        }
        let dev = dev.map_or(String::new(), |d| d.to_string());
        csv.push_str(&format!("{i},{},{us},{dev}\n", signed.manifest.seq));
    }
    let elapsed = start.elapsed().as_secs_f64();
    fs::write(csv_path, csv)?;
    println!(
        "{n} signatures in {elapsed:.2} s: {:.2} segments/s back to back",
        n as f64 / elapsed
    );
    summary("on host (end to end)", host);
    summary("on device", device);
    summary("overhead (USB + host)", usb);
    println!("CSV {}", csv_path.display());
    Ok(true)
}

fn pico_provision(out_dir: &Path) -> Result<bool> {
    let mut pico = Pico::open(None)?;
    println!("Pico on {}", pico.port_name());
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy).map_err(|e| e.to_string())?;
    let t = Instant::now();
    let public = pico.provision(&entropy)?;
    println!("key created on the Pico in {} ms", t.elapsed().as_millis());
    write_public(out_dir, &public.to_bytes())?;
    println!("fingerprint {}", hex(&public.fingerprint()));
    Ok(true)
}

fn pico_info() -> Result<bool> {
    let mut pico = Pico::open(None)?;
    let info = pico.info()?;
    println!("port        {}", pico.port_name());
    println!("provisioned {}", info.provisioned);
    if info.provisioned {
        println!("fingerprint {}", hex(&pico.public_keys()?.fingerprint()));
    }
    println!(
        "streaming   {} (stream_id {}, next seq {})",
        info.streaming,
        hex(&info.stream_id),
        info.next_seq
    );
    Ok(true)
}

fn pico_pub(out_dir: &Path) -> Result<bool> {
    let public = Pico::open(None)?.public_keys()?;
    write_public(out_dir, &public.to_bytes())?;
    println!("fingerprint {}", hex(&public.fingerprint()));
    Ok(true)
}

fn write_public(dir: &Path, bytes: &[u8]) -> Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join(keyfile::PUBLIC_FILE);
    fs::write(&path, bytes)?;
    println!("public key written to {}", path.display());
    Ok(())
}
