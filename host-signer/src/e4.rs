//! E4: what malware on the PC can do to the key on the Pico, and what someone holding the Pico
//! can do.
//!
//! - `sweep`: as an ordinary user process, send every command byte (0–255) with several body
//!   lengths and record the responses. All raw responses are also saved so they can be searched
//!   for the seeds later.
//! - `dump`: with physical access (the BOOTSEL button), the attacker flashes their own firmware
//!   (`e4-dumper`), because the RP2040 has no secure boot. That firmware sends the entire flash over
//!   USB. (The RP2040 bootrom's RPI-RP2 drive only contains INDEX.HTM and INFO_UF2.TXT, with no copy
//!   of flash.)
//! - `extract`: searches that flash copy for the key record.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::time::{Duration, Instant};

use serialport::{ClearBuffer, SerialPortType};

use host_signer::pico::{DeviceError, Pico};
use host_signer::{BoxError, hex, keyfile};
use protocol::{SECRET_SEEDS_LEN, segment_hash};

/// Body lengths tried for each command byte: 0 to above the firmware's limit (40 bytes).
const LENGTHS: [usize; 6] = [0, 1, 16, 32, 40, 64];

/// How long to wait for extra responses after each response (firmware error responses arrive
/// within milliseconds).
const EXTRA_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

pub fn sweep(csv_path: &Path) -> Result<bool, BoxError> {
    let mut pico = Pico::open(None)?;
    let info = pico.info()?;
    if !info.provisioned {
        return Err(
            "Pico is not provisioned; run pico-provision first (P in the sweep would create a key)"
                .into(),
        );
    }
    let raw_path = csv_path.with_extension("bin");
    let mut raw = fs::File::create(&raw_path)?;
    let mut csv =
        String::from("command,payload_len,response_kind,response_len,error,extra_responses\n");
    // Response type and length, per command, for the summary
    let mut seen: BTreeMap<(u8, u8, usize), usize> = BTreeMap::new();
    let mut longest = 0;
    let mut extra_total = 0;
    for cmd in 0..=255u8 {
        for len in LENGTHS {
            // Patterned (non-zero) body so the G timestamp is non-zero and the P entropy is not trivial
            let payload: Vec<u8> = (0..len).map(|i| 0xa5 ^ i as u8).collect();
            let (kind, data) = pico.raw(cmd, &payload)?;
            raw.write_all(&data)?;
            // Extra responses to the same request (e.g. an oversized frame split across several
            // USB packets): recorded, and drained so the next responses stay paired.
            let mut extra = Vec::new();
            while let Some((k, d)) = pico.receive_within(EXTRA_WAIT)? {
                raw.write_all(&d)?;
                *seen.entry((cmd, k, d.len())).or_default() += 1;
                longest = longest.max(d.len());
                extra.push(format!("{}:{}", k as char, d.len()));
            }
            extra_total += extra.len();
            let error = if kind == b'e' {
                format!("{:?}", DeviceError::parse(&data))
            } else {
                String::new()
            };
            let _ = writeln!(
                csv,
                "{cmd},{len},{},{},{error},{}",
                kind as char,
                data.len(),
                extra.join(" ")
            );
            *seen.entry((cmd, kind, data.len())).or_default() += 1;
            longest = longest.max(data.len());
        }
    }
    fs::write(csv_path, csv)?;

    println!(
        "{} requests ({} commands x {} body lengths)",
        256 * LENGTHS.len(),
        256,
        LENGTHS.len()
    );
    println!("extra responses (more than one response to a single request): {extra_total}");
    println!("non-error responses (command -> response, length, count):");
    for ((cmd, kind, len), n) in seen.iter().filter(|((_, k, _), _)| *k != b'e') {
        println!(
            "  {:?} -> {:?} {len:>5} B  x{n}",
            *cmd as char, *kind as char
        );
    }
    let errors: usize = seen
        .iter()
        .filter(|((_, k, _), _)| *k == b'e')
        .map(|(_, n)| n)
        .sum();
    println!("error responses: {errors}; longest response {longest} B");
    println!(
        "CSV {}; raw responses {}",
        csv_path.display(),
        raw_path.display()
    );
    Ok(true)
}

/// The `e4-dumper` attacker firmware (USB c0de:cafd).
const DUMPER_PID: u16 = 0xcafd;
const FLASH_BASE: u32 = 0x1000_0000;
const FLASH_SIZE: usize = 2 * 1024 * 1024;

fn open_dumper() -> Result<(String, Box<dyn serialport::SerialPort>), BoxError> {
    let name = serialport::available_ports()?
        .into_iter()
        .find_map(|p| match p.port_type {
            SerialPortType::UsbPort(u)
                if u.vid == host_signer::pico::VID && u.pid == DUMPER_PID =>
            {
                Some(p.port_name)
            }
            _ => None,
        })
        .ok_or("e4-dumper firmware (USB c0de:cafd) not found")?;
    let mut port = serialport::new(&name, 115_200)
        .timeout(Duration::from_secs(10))
        .open()?;
    port.write_data_terminal_ready(true)?;
    std::thread::sleep(Duration::from_millis(200));
    port.clear(ClearBuffer::All)?;
    Ok((name, port))
}

/// Reads the entire flash (2 MiB) from the `e4-dumper` firmware into `out`.
pub fn dump(out: &Path) -> Result<bool, BoxError> {
    let (name, mut port) = open_dumper()?;
    let t = Instant::now();
    port.write_all(b"d")?;
    let mut image = vec![0u8; FLASH_SIZE];
    port.read_exact(&mut image)?;
    println!(
        "{name}: read {} KiB of flash in {:.1} s",
        FLASH_SIZE / 1024,
        t.elapsed().as_secs_f64()
    );
    fs::write(out, &image)?;
    println!("flash copy written to {}", out.display());
    Ok(true)
}

/// Reboots `e4-dumper` into BOOTSEL, to re-flash the signer firmware.
pub fn dumper_bootsel() -> Result<bool, BoxError> {
    let (name, mut port) = open_dumper()?;
    port.write_all(b"u")?;
    println!("{name}: asked e4-dumper to reboot into BOOTSEL");
    Ok(true)
}

/// Firmware key record in the last flash sector: marker ‖ seeds (64) ‖ SHA-256 of the seeds.
const KEY_ADDR: u32 = FLASH_BASE + FLASH_SIZE as u32 - 4096;
const KEY_MAGIC: &[u8; 8] = b"PLV1KEY\0";

/// Reads UF2: 512-byte blocks, each carrying a target address and up to 476 bytes of data.
fn parse_uf2(bytes: &[u8]) -> Result<BTreeMap<u32, Vec<u8>>, BoxError> {
    if !bytes.len().is_multiple_of(512) {
        return Err(format!("UF2 size {} is not a multiple of 512", bytes.len()).into());
    }
    let word = |b: &[u8], i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    let mut blocks = BTreeMap::new();
    for b in bytes.chunks(512) {
        if word(b, 0) != 0x0A32_4655 || word(b, 1) != 0x9E5D_5157 || word(b, 127) != 0x0AB1_6F30 {
            return Err("UF2 block with a bad magic number".into());
        }
        let (addr, size) = (word(b, 3), word(b, 4) as usize);
        if size > 476 {
            return Err("UF2 block with more than 476 bytes".into());
        }
        blocks.insert(addr, b[32..32 + size].to_vec());
    }
    Ok(blocks)
}

fn read_flash(blocks: &BTreeMap<u32, Vec<u8>>, addr: u32, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let want = addr + out.len() as u32;
        let (&start, data) = blocks.range(..=want).next_back()?;
        let off = (want - start) as usize;
        if off >= data.len() {
            return None;
        }
        let take = (data.len() - off).min(len - out.len());
        out.extend_from_slice(&data[off..off + take]);
    }
    Some(out)
}

/// A flash copy: UF2 (recognized by its magic) or a raw image from `dump`, starting at 0x10000000.
fn load_image(bytes: &[u8]) -> Result<BTreeMap<u32, Vec<u8>>, BoxError> {
    let uf2 = bytes.len() >= 8
        && bytes[..4] == 0x0A32_4655u32.to_le_bytes()
        && bytes[4..8] == 0x9E5D_5157u32.to_le_bytes();
    if uf2 {
        parse_uf2(bytes)
    } else {
        Ok(BTreeMap::from([(FLASH_BASE, bytes.to_vec())]))
    }
}

pub fn extract(image: &Path, out_dir: &Path, sweep_raw: Option<&Path>) -> Result<bool, BoxError> {
    let blocks = load_image(&fs::read(image)?)?;
    let total: usize = blocks.values().map(Vec::len).sum();
    println!(
        "{}: {} blocks, {} KiB of flash",
        image.display(),
        blocks.len(),
        total / 1024
    );
    let rec = read_flash(&blocks, KEY_ADDR, 8 + SECRET_SEEDS_LEN + 32)
        .ok_or("the key sector is not in the dump")?;
    if &rec[..8] != KEY_MAGIC {
        println!("no key record at {KEY_ADDR:#010x} (Pico not provisioned?)");
        return Ok(false);
    }
    let seeds: [u8; SECRET_SEEDS_LEN] = rec[8..8 + SECRET_SEEDS_LEN].try_into().unwrap();
    if segment_hash(&seeds)[..] != rec[8 + SECRET_SEEDS_LEN..] {
        return Err("key record found, but the SHA-256 of its seeds does not match".into());
    }
    println!("key record found at {KEY_ADDR:#010x}");
    let public = keyfile::save(out_dir, &seeds)?;
    println!(
        "fingerprint of the extracted public key: {}",
        hex(&public.fingerprint())
    );
    println!(
        "secret key written to {}",
        out_dir.join(keyfile::SECRET_FILE).display()
    );

    if let Some(raw) = sweep_raw {
        // Did any 8 consecutive bytes of the seeds ever come out over USB during the command sweep?
        let data = fs::read(raw)?;
        let leaked = seeds
            .windows(8)
            .filter(|w| data.windows(8).any(|d| d == *w))
            .count();
        println!(
            "{}: {} bytes of USB responses; {leaked} of {} 8-byte chunks of the seeds appear in them",
            raw.display(),
            data.len(),
            SECRET_SEEDS_LEN - 7
        );
    }
    Ok(true)
}

/// Cross-check: with the same seeds, `protocol::Signer` on the PC (deterministic ML-DSA, like the
/// firmware) must produce a sidecar that is byte-for-byte identical to the one made by the Pico.
/// Only for the first segment of a stream (`seq` 0), because the Pico's chain state cannot be read.
pub fn crosscheck(key_dir: &Path, segment: &Path) -> Result<bool, BoxError> {
    use protocol::{HybridKey, SignRequest, SignedSegment, Signer};
    let seeds = keyfile::load_secret(key_dir)?;
    let sidecar = fs::read(host_signer::sidecar_name(&segment.to_string_lossy()))?;
    let pico = SignedSegment::from_bytes(&sidecar).map_err(|e| e.to_string())?;
    if pico.manifest.seq != 0 {
        return Err(format!(
            "seq {}: only the first segment of a stream can be checked",
            pico.manifest.seq
        )
        .into());
    }
    if pico.manifest.seg_hash != segment_hash(&fs::read(segment)?) {
        return Err("segment hash does not match the manifest".into());
    }
    let mut signer = Signer::new(HybridKey::from_seeds(&seeds), pico.manifest.stream_id);
    let req = SignRequest {
        seg_hash: pico.manifest.seg_hash,
        timestamp_ms: pico.manifest.timestamp_ms,
    };
    let pc = signer
        .sign_segment(&req, &[0; 32])
        .map_err(|e| format!("{e:?}"))?;
    let same = pc.to_bytes()[..] == sidecar[..];
    println!(
        "Pico vs PC sidecar (same seeds, deterministic ML-DSA): {} ({} bytes)",
        if same { "IDENTICAL" } else { "DIFFERENT" },
        sidecar.len()
    );
    Ok(same)
}
