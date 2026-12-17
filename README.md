# Hash-Chained Hybrid Post-Quantum Signatures for Livestreaming

*on a PC and a Raspberry Pi Pico*

This repository signs every segment of an HLS livestream so viewers can detect tampering, even from an
attacker sitting between them and the origin server.

- Each HLS segment gets a **100-byte manifest** that contains the hash of the previous manifest, so the
  manifests form a **hash chain**.
- Each manifest is signed twice, with **Ed25519** and **ML-DSA-44**.
- A viewer accepts a segment only if **both signatures are valid** under the pinned public key.
- The secret key lives either on the **PC** (in a key file) or on a **Raspberry Pi Pico (RP2040)** that
  accepts only 40-byte signing requests over USB.

## Contents

- [Repository layout](#repository-layout)
- [Download prebuilt binaries](#download-prebuilt-binaries)
- [Prerequisites](#prerequisites)
- [Build and test](#build-and-test)
- [Keys](#keys)
- [Signing and verifying segments](#signing-and-verifying-segments)
- [Livestream, attacks and overlay](#livestream-attacks-and-overlay)
- [Experiments](#experiments)
- [CI and releases](#ci-and-releases)
- [Version notes](#version-notes)

## Repository layout

| Path | Contents |
|---|---|
| `protocol/` | Manifest and sidecar formats, hash chain, hybrid keys, signer and verifier (`no_std`, no allocation). Shared by the PC tools, the Pico firmware and the browser. |
| `protocol/tests/data/` | RFC 8032 and NIST ACVP test vectors, extracted by script. **Do not edit by hand.** |
| `host-signer/` | Signer (PC and Pico backends), HLS folder watcher, and the E1/E2/E4 tools. |
| `mitm-proxy/` | HLS origin, attacker proxy (E3 attack modes), Rust viewer, and the E3 harness (`e3` binary). |
| `verifier-wasm/` | Verifier for the browser (`wasm-bindgen`). |
| `web-overlay/` | Viewer page (hls.js + verifier-wasm) and the WASM measurement page. |
| `firmware/` | Signer firmware for the Pico (separate crate, target `thumbv6m-none-eabi`). |
| `pico-bench/` | Pico benchmark firmware (go/no-go and E1). |
| `e4-dumper/` | E4 attacker firmware: sends the Pico's entire flash over USB. |
| `src/` | Root package: E1 on the PC (`src/bin/e1.rs`) and the `pico_check` cross-checker. |
| `analysis/` | Summarizes results into `results/summary.md` (Python standard library only). |
| `run-live.ps1` | Livestream for E2, E3, the WASM measurement, and the demo. |
| `run-e4.ps1` | E4: key theft on the PC, Pico USB command sweep, flash dump via BOOTSEL. |
| `record-clips.ps1` | Records the overlay during each attack (uses `record-clips.mjs`). |
| `.github/workflows/` | Checks (`ci.yml`) and automatic releases (`release.yml`). |

Keys (`keys/`) and experiment results (`results/`) are not checked in; the scripts create them.

## Download prebuilt binaries

Every push to `main` that passes all checks publishes a new release under **Releases**:

| File | Contents |
|---|---|
| `plv-windows-x64-<version>.zip` | `host-signer.exe`, `mitm-proxy.exe`, `e3.exe`, `e1.exe` |
| `web-overlay-<version>.zip` | Viewer page with a prebuilt `pkg/` (verifier-wasm) |
| `firmware-<version>.uf2` | Signer firmware for the Pico |
| `pico-bench-<version>.uf2` | Benchmark firmware (E1) |
| `e4-dumper-<version>.uf2` | E4 attacker firmware |
| `SHA256SUMS.txt` | SHA-256 hashes of all the files above |

To install a `.uf2` file, hold **BOOTSEL** while plugging in the Pico, then copy the file to the
`RPI-RP2` drive.

> [!NOTE]
> The `.ps1` scripts always build from source, so install the [prerequisites](#prerequisites) to run
> the experiments.

## Prerequisites

- **Rust** stable via [rustup](https://rustup.rs) (edition 2024), then:

  ```sh
  rustup target add thumbv6m-none-eabi wasm32-unknown-unknown
  cargo install flip-link elf2uf2-rs                          # Pico firmware
  cargo install wasm-bindgen-cli --version 0.2.130 --locked   # must match the wasm-bindgen crate version
  ```

- **Windows 10/11 and PowerShell** for the `.ps1` scripts. The Rust tools also build on Linux (needs
  `libudev-dev` and `pkg-config` for the serial port) and macOS.
- **ffmpeg** on `PATH` (livestream).
- **Microsoft Edge** (WASM measurement, clip recording).
- **Node.js** (clip recording).
- **Python 3** (results summary).
- A genuine **Raspberry Pi Pico** (RP2040) and a USB data cable, for the `pico` backend. No debug
  probe is needed.

## Build and test

```sh
cargo test --workspace         # includes the RFC 8032 (Ed25519) and NIST ACVP (ML-DSA-44) test vectors
cargo build --release          # always use --release for measurements
cargo build -p verifier-wasm --release --target wasm32-unknown-unknown
wasm-bindgen target/wasm32-unknown-unknown/release/verifier_wasm.wasm --target web --out-dir web-overlay/pkg
```

Each firmware crate is built from its own folder, e.g. `cd firmware && cargo build --release`.

## Keys

### PC

```sh
cargo run --release -p host-signer -- keygen keys/pc
```

This writes `keys/pc/signer.pub` and `keys/pc/signer.key`.

> [!WARNING]
> `signer.key` is the secret key. Anyone who has it can sign as the streamer. It is already listed in
> `.gitignore`.

### Pico

Hold **BOOTSEL** while plugging in the Pico, then:

```powershell
cd firmware; cargo run --release      # elf2uf2-rs copies the firmware to the RPI-RP2 drive
cd ..; cargo run --release -p host-signer -- pico-provision keys\pico
```

- The key is generated on the Pico (ring-oscillator bits mixed with entropy from the host) and stored in
  the last flash sector, which is not overwritten when the firmware is re-flashed.
- The firmware has no USB command that reads the key or reboots the Pico into BOOTSEL.
- `pico-provision` writes `keys/pico/signer.pub`.

## Signing and verifying segments

`<backend>` selects where the secret key lives:

| Backend | Meaning |
|---|---|
| `pc:<key-folder>` | Key file loaded into this process |
| `pico` | Pico signer over USB |
| `pico:<port>` | Pico signer on a specific serial port, e.g. `pico:COM5` |

```sh
host-signer sign pc:keys/pc seg0.ts seg1.ts           # starts a new stream; writes seg0.ts.sig, ...
host-signer verify keys/pc/signer.pub seg0.ts seg1.ts
host-signer watch <backend> <hls-folder> [csv] [n]    # signs new segments from ffmpeg
host-signer bench <backend> <n> <csv>                 # n consecutive signatures (E1/E2)
```

- **`verify`** uses only the public key, like a viewer, and checks the segments in the order given.
  Each segment gets a verdict (`Ok`, `Gap`, `Stale`, `BadSignature`, `SegmentMismatch`, …). The exit
  code is non-zero if any segment fails.
- **`watch`** reads the ffmpeg playlist (`ffmpeg.m3u8`), signs each new segment, writes
  `<segment>.sig`, then writes a `stream.m3u8` that lists only signed segments.

## Livestream, attacks and overlay

```powershell
.\run-live.ps1 -Experiment demo -Signer pc   # open http://127.0.0.1:8080/ and use the proxy panel to attack
.\run-live.ps1 -Experiment e2   -Signer pc   # E2: added latency for 1, 2 and 4 s segments
.\run-live.ps1 -Experiment e3   -Signer pc   # E3: every attack mode, 20 trials per mode
.\run-live.ps1 -Experiment wasm -Signer pc   # E2: WASM verification time in headless Edge
```

### Pipeline

```mermaid
flowchart LR
    A["ffmpeg<br/>720p30 test pattern<br/>H.264 + AAC, MPEG-TS"] --> B["host-signer watch"]
    B --> C["mitm-proxy serve<br/>origin, port 8081"]
    C --> D["mitm-proxy proxy<br/>port 8080"]
    D --> E["Browser<br/>overlay"]
```

The proxy is a test tool: it injects whichever attack is selected in the panel at the bottom of the
overlay.

### Options

| Option | Applies to | Description |
|---|---|---|
| `-Experiment` | all | `demo`, `e2`, `e3` or `wasm` (required) |
| `-Signer` | all | `pc` (default) or `pico`. `pico` uses the Pico and pins `keys/pico/signer.pub`. |
| `-SegmentSeconds` | all | Segment length. Defaults to 1 for `e3`, 2 for `wasm` and `demo`; `e2` runs 1, 2 and 4. |
| `-Segments` | `e2` | Segments signed per segment length (default 40) |
| `-Trials` | `e3` | Trials per attack mode (default 20) |
| `-Modes` | `e3` | Comma-separated subset of attack modes (default: all) |
| `-Source` | `demo` | `test` (ffmpeg test pattern, default) or `obs` |
| `-NoBrowser` | `demo` | Don't open the overlay in the browser |
| `-DurationSeconds` | `demo` | Stop after this many seconds instead of waiting for Enter |

### Video from OBS

```powershell
.\run-live.ps1 -Experiment demo -Signer pico -Source obs
```

ffmpeg waits for OBS at `rtmp://127.0.0.1:1935/live` (stream key `plv`) and copies the H.264 + AAC
from OBS into MPEG-TS segments without re-encoding. In OBS:

1. **Settings → Stream:** set Service to "Custom...", Server to `rtmp://127.0.0.1:1935/live`, and
   Stream Key to `plv`.
2. **Settings → Output** (Output Mode "Advanced") **→ Streaming:** set Keyframe Interval to 2 s.
   Segments can only start on a keyframe.

### Attack clips

```powershell
.\record-clips.ps1 -Signer pico
```

This starts the stream, records the overlay in headless Edge (through DevTools, so only the page is
captured), runs each attack from the proxy panel, then cuts one clip per attack into
`results\clips-<signer>-<timestamp>\` together with a `timeline.json`.

## Experiments

| ID | What it measures | How to run |
|---|---|---|
| E1 | Signing benchmark on the PC and the Pico | `cargo run --release --bin e1`, `pico-bench\run-gonogo.ps1 -Variant e1` |
| E2 | Latency added to the stream, and WASM verification time | `run-live.ps1 -Experiment e2`, `run-live.ps1 -Experiment wasm` |
| E3 | Attacks through the MITM proxy | `run-live.ps1 -Experiment e3` |
| E4 | Key theft from the PC and the Pico | `run-e4.ps1 -Part <pc \| pico-usb \| pico-bootsel>` |

E2 and E3 are covered in [Livestream, attacks and overlay](#livestream-attacks-and-overlay). The
others are below.

### E1 on the PC

```sh
cargo run --release --bin e1
```

Uses the same seed and messages as `pico-bench`.

### E1 and go/no-go on the Pico

Hold **BOOTSEL** while plugging in the Pico, then:

```powershell
powershell -ExecutionPolicy Bypass -File pico-bench\run-gonogo.ps1 [-Variant e1]
```

- The script flashes the firmware, reads the results over USB serial, saves them to `results/`, then
  checks the key and signature digests against the PC (`cargo run --release --bin pico_check`).
- `-Variant rustcrypto` uses the `ml-dsa` crate (RustCrypto) instead. Its key generation never
  finishes on the Pico.
- A `# alive` line every 10 seconds reports core0's peak stack usage and any fault or panic.

> [!CAUTION]
> The `pico-bench` test key is generated from a fixed seed. Don't use it for anything else.

### E4: key theft

Run the three parts in order:

```powershell
.\run-e4.ps1 -Part pc             # the PC key is copied and used to forge segments
.\run-e4.ps1 -Part pico-usb       # sweeps every USB command
.\run-e4.ps1 -Part pico-bootsel   # hold BOOTSEL when prompted
```

The RP2040's `RPI-RP2` drive does not expose a copy of flash, but the RP2040 has no secure boot. So
the script flashes `e4-dumper`, reads the entire flash over USB, searches it for the key, then
re-flashes the signer firmware. The key survives because neither firmware image covers the key sector.

### Results summary

```sh
python analysis/summarize.py
```

Reads `results/` and writes `results/summary.md`.

## CI and releases

### `ci.yml`

Runs on every pull request and on every push to a branch other than `main`.

| Check | Details |
|---|---|
| Rust | `cargo fmt --check`, `cargo clippy -D warnings` and `cargo test`, on Linux and Windows |
| Firmware and WASM | fmt, clippy and build for all three firmware crates; verifier-wasm with wasm-bindgen 0.2.130 |
| Dependencies | `cargo audit` on all four `Cargo.lock` files (fails on any RustSec advisory); dependency review on pull requests |
| SAST | CodeQL (Rust, JavaScript, Python, GitHub Actions; `security-extended` queries) and Semgrep (`p/default`, `p/rust`, `p/github-actions`). Results appear in the **Security** tab. |
| Secrets | Gitleaks over the whole git history (`.gitleaks.toml` excludes the public test vectors and `Cargo.lock`); no `*.key` files or `keys/` folder allowed |
| Linters | actionlint for workflow files; PSScriptAnalyzer for PowerShell scripts (fails only on Error; Warnings are shown) |

**Semgrep exceptions.** Two rules are disabled:

- `unsafe-usage`: the firmware needs `unsafe`, and every block has a `SAFETY` comment.
- `args`: the CLI programs are meant to read their arguments.

Two other findings are marked `nosemgrep` with the reason next to them: a temporary folder in a unit
test, and a fetch to Edge DevTools on `127.0.0.1`.

### `release.yml`

Runs on every push to `main`. It runs the same `ci.yml`, and if everything passes, builds the release
files on Windows and publishes release `vMAJOR.MINOR.PATCH`.

- `MAJOR.MINOR` comes from `version` in the root `Cargo.toml`.
- `PATCH` goes up by one with each release.
- To start a new series, change `version` (e.g. to `0.2.0`).

### Dependencies and Security tab

- All actions are pinned to a commit SHA, with the version in a comment.
- Dependabot (`.github/dependabot.yml`) opens update pull requests weekly for actions and monthly for
  crates, once a release is 7 days old. Review updates to the cryptography crates (`fips204`,
  `ed25519-dalek`, `sha2`) before merging.
- The **Security** tab (CodeQL and Semgrep) requires a public repository, or GitHub Advanced Security
  for a private one.

## Version notes

The measurements in the paper used `fips204` 0.5.0. This repository uses 0.5.1, which fixes
[RUSTSEC-2026-0682](https://rustsec.org/advisories/RUSTSEC-2026-0682): a possible 32-bit overflow when
verifying an attacker-chosen public key and signature (no triggering input is known yet). The
RFC 8032 and NIST ACVP test vectors still pass.

`web-overlay/vendor/hls.min.js` is hls.js 1.7.4 from npm (Apache-2.0 license, see `hls.js-LICENSE`).
