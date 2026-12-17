//! Segment-signing firmware for the Raspberry Pi Pico (RP2040).
//!
//! The hybrid key (Ed25519 + ML-DSA-44) is generated on the Pico during provisioning and stored in the
//! last flash sector. The key never leaves over USB: there is no command that reads the key or
//! reboots the Pico into BOOTSEL mode (a firmware rule from the research plan; tested in E4). The host only
//! sends the segment hash and a timestamp; the Pico builds the manifest from its own chain state with
//! [`protocol::Signer`], the same code as the PC backend, and then signs it.
//!
//! - Core0: cryptography. flip-link places its stack at the bottom of RAM (ML-DSA-44 key generation
//!   needs about 177 KB of stack), so a stack overflow becomes a fault instead of overwriting memory.
//! - Core1: USB serial (CDC ACM).
//!
//! ML-DSA uses the deterministic FIPS 204 variant (rnd = 0^32), because the RP2040 has no TRNG.
//!
//! USB protocol. Every message, in both directions: type (1 byte) || body length (u16 big-endian) || body.
//!
//! | Request                   | Response                                                      |
//! |----------------------------|---------------------------------------------------------------|
//! | `I`                        | `i`: provisioned (1) ‖ stream active (1) ‖ stream_id (16) ‖ next seq (8) |
//! | `P` host entropy (32)      | `p`: public key (1344); only once, while not yet provisioned  |
//! | `K`                        | `k`: public key (1344)                                        |
//! | `S` host nonce (16)        | `s`: stream_id (16); starts a new chain                       |
//! | `G` SignRequest (40)       | `g`: sidecar (2584) ‖ signing time on the Pico (u32 µs)       |
//! | other / error              | `e`: error code (1)                                           |
//!
//! If core0 crashes (HardFault/panic) or does not respond within 10 s, core1 answers on its own with
//! `e` E_FAULT ‖ kind (1 = HardFault, 2 = panic) ‖ core ‖ PC or line number (u32) ‖ uptime (u32 ms),
//! or `e` E_TIMEOUT, so the host never waits forever.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

use cortex_m_rt::{ExceptionFrame, exception};
use embassy_executor::{Executor, Spawner};
use embassy_futures::join::join;
use embassy_rp::clocks::RoscRng;
use embassy_rp::flash::{Blocking, Flash};
use embassy_rp::interrupt::{self as irq, InterruptExt as _};
use embassy_rp::multicore::{CoreId, Stack, current_core, spawn_core1};
use embassy_rp::peripherals::{FLASH, USB};
use embassy_rp::usb::{Driver, InterruptHandler};
use embassy_rp::{Peri, bind_interrupts};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Instant, with_timeout};
use embassy_usb::Builder;
use embassy_usb::class::cdc_acm::{CdcAcmClass, State};
use embassy_usb::driver::EndpointError;
use protocol::{
    ChainError, HybridKey, PUBLIC_KEYS_LEN, SECRET_SEEDS_LEN, SIDECAR_LEN, SIGN_REQUEST_LEN,
    SignRequest, Signer,
};
use sha2::{Digest, Sha256};
use static_cell::StaticCell;
use zeroize::Zeroize;

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<USB>;
});

type Serial = CdcAcmClass<'static, Driver<'static, USB>>;
type KeyFlash = Flash<'static, FLASH, Blocking, FLASH_SIZE>;

const FLASH_SIZE: usize = 2 * 1024 * 1024;
/// The last flash sector (4 KiB) holds the key; `memory.x` does not use it for the program.
const KEY_OFFSET: u32 = (FLASH_SIZE - 4096) as u32;
/// Key record: marker (8) ‖ seeds (64) ‖ SHA-256 of the seeds (32), to detect corrupted flash.
const KEY_MAGIC: [u8; 8] = *b"PLV1KEY\0";
const KEY_RECORD_LEN: usize = 8 + SECRET_SEEDS_LEN + 32;

const MAX_REQUEST: usize = if SIGN_REQUEST_LEN > 32 {
    SIGN_REQUEST_LEN
} else {
    32
};
const MAX_RESPONSE: usize = SIDECAR_LEN + 4;

const E_UNKNOWN: u8 = 1;
const E_LENGTH: u8 = 2;
const E_NOT_PROVISIONED: u8 = 3;
const E_ALREADY_PROVISIONED: u8 = 4;
const E_NO_STREAM: u8 = 5;
const E_TIMESTAMP_WENT_BACK: u8 = 6;
const E_SEQ_EXHAUSTED: u8 = 7;
const E_FLASH: u8 = 8;
const E_FAULT: u8 = 9;
const E_TIMEOUT: u8 = 10;

struct Request {
    kind: u8,
    len: usize,
    data: [u8; MAX_REQUEST],
}

struct Response {
    kind: u8,
    len: usize,
    data: [u8; MAX_RESPONSE],
}

impl Response {
    fn new(kind: u8, parts: &[&[u8]]) -> Self {
        let mut r = Response {
            kind,
            len: 0,
            data: [0; MAX_RESPONSE],
        };
        for p in parts {
            r.data[r.len..r.len + p.len()].copy_from_slice(p);
            r.len += p.len();
        }
        r
    }

    fn error(code: u8) -> Self {
        Self::new(b'e', &[&[code]])
    }
}

static REQUESTS: Channel<CriticalSectionRawMutex, Request, 1> = Channel::new();
static RESPONSES: Channel<CriticalSectionRawMutex, Response, 1> = Channel::new();

// ---------------------------------------------------------------------------
// Crash recorder: written by the core that crashed, reported to the host by core1
// ---------------------------------------------------------------------------

const NONE: u32 = u32::MAX;
const CRASH_HARDFAULT: u32 = 1;
const CRASH_PANIC: u32 = 2;
static CRASH_KIND: AtomicU32 = AtomicU32::new(0);
static CRASH_WHERE: AtomicU32 = AtomicU32::new(0); // PC (HardFault) or line number (panic)
static CRASH_MS: AtomicU32 = AtomicU32::new(0); // uptime at the time of the crash
static CRASH_CORE: AtomicU32 = AtomicU32::new(NONE); // written last: marks the record as complete

fn record_crash(kind: u32, at: u32) {
    if CRASH_CORE.load(Relaxed) != NONE {
        return; // keep only the first crash
    }
    CRASH_KIND.store(kind, Relaxed);
    CRASH_WHERE.store(at, Relaxed);
    CRASH_MS.store(Instant::now().as_millis() as u32, Relaxed); // only reads the TIMER register
    let core = match current_core() {
        CoreId::Core0 => 0,
        CoreId::Core1 => 1,
    };
    CRASH_CORE.store(core, Relaxed);
}

#[exception]
unsafe fn HardFault(ef: &ExceptionFrame) -> ! {
    record_crash(CRASH_HARDFAULT, ef.pc());
    loop {
        cortex_m::asm::nop();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    record_crash(CRASH_PANIC, info.location().map_or(0, |l| l.line()));
    loop {
        cortex_m::asm::nop();
    }
}

fn crash_report() -> Option<Response> {
    let core = CRASH_CORE.load(Relaxed);
    (core != NONE).then(|| {
        Response::new(
            b'e',
            &[
                &[E_FAULT, CRASH_KIND.load(Relaxed) as u8, core as u8],
                &CRASH_WHERE.load(Relaxed).to_be_bytes(),
                &CRASH_MS.load(Relaxed).to_be_bytes(),
            ],
        )
    })
}

// ---------------------------------------------------------------------------
// Key in flash
// ---------------------------------------------------------------------------

fn load_seeds(flash: &mut KeyFlash) -> Option<[u8; SECRET_SEEDS_LEN]> {
    let mut rec = [0u8; KEY_RECORD_LEN];
    flash.blocking_read(KEY_OFFSET, &mut rec).ok()?;
    let mut seeds: [u8; SECRET_SEEDS_LEN] = rec[8..8 + SECRET_SEEDS_LEN].try_into().unwrap();
    let check: [u8; 32] = Sha256::digest(seeds).into();
    let valid = rec[..8] == KEY_MAGIC && rec[8 + SECRET_SEEDS_LEN..] == check;
    rec.zeroize();
    if valid {
        Some(seeds)
    } else {
        seeds.zeroize();
        None
    }
}

fn store_seeds(
    flash: &mut KeyFlash,
    seeds: &[u8; SECRET_SEEDS_LEN],
) -> Result<(), embassy_rp::flash::Error> {
    let mut rec = [0u8; KEY_RECORD_LEN];
    rec[..8].copy_from_slice(&KEY_MAGIC);
    rec[8..8 + SECRET_SEEDS_LEN].copy_from_slice(seeds);
    rec[8 + SECRET_SEEDS_LEN..].copy_from_slice(&Sha256::digest(seeds));
    let result = flash
        .blocking_erase(KEY_OFFSET, KEY_OFFSET + 4096)
        .and_then(|()| flash.blocking_write(KEY_OFFSET, &rec));
    rec.zeroize();
    result
}

// ---------------------------------------------------------------------------
// Randomness: ROSC RANDOMBIT (not a TRNG) mixed with host input through SHA-256
// ---------------------------------------------------------------------------

/// 2048 bits from ROSC RANDOMBIT, condensed with SHA-256. The quality of ROSC randomness is not guaranteed;
/// that is why host input is mixed in, and this limitation is stated in the paper.
fn rosc_entropy() -> [u8; 32] {
    let mut h = Sha256::new();
    for _ in 0..256 {
        h.update([RoscRng::next_u8()]);
    }
    h.finalize().into()
}

fn derive(label: &[u8], rosc: &[u8; 32], host: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label);
    h.update(rosc);
    h.update(host);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Core0: commands
// ---------------------------------------------------------------------------

struct Device {
    flash: KeyFlash,
    signer: Option<Signer>,
    streaming: bool,
}

impl Device {
    fn handle(&mut self, req: &Request) -> Response {
        let data = &req.data[..req.len];
        let expect = |n: usize| req.len == n;
        match req.kind {
            b'I' if expect(0) => {
                let (provisioned, stream_id, next_seq) = match &self.signer {
                    Some(s) => (1, *s.chain().stream_id(), s.chain().next_seq()),
                    None => (0, [0; 16], 0),
                };
                Response::new(
                    b'i',
                    &[
                        &[provisioned, self.streaming as u8],
                        &stream_id,
                        &next_seq.to_be_bytes(),
                    ],
                )
            }
            b'P' if expect(32) => {
                if self.signer.is_some() {
                    return Response::error(E_ALREADY_PROVISIONED);
                }
                let rosc = rosc_entropy();
                let mut seeds = [0u8; SECRET_SEEDS_LEN];
                seeds[..32].copy_from_slice(&derive(b"PLV1 ed25519 seed", &rosc, data));
                seeds[32..].copy_from_slice(&derive(b"PLV1 ml-dsa-44 seed", &rosc, data));
                let stored = store_seeds(&mut self.flash, &seeds);
                let key = HybridKey::from_seeds(&seeds);
                seeds.zeroize();
                if stored.is_err() {
                    return Response::error(E_FLASH);
                }
                let public = key.public_keys().to_bytes();
                self.signer = Some(Signer::new(key, [0; 16]));
                self.streaming = false;
                Response::new(b'p', &[&public])
            }
            b'K' if expect(0) => match &self.signer {
                Some(s) => Response::new(b'k', &[&s.public_keys().to_bytes()]),
                None => Response::error(E_NOT_PROVISIONED),
            },
            b'S' if expect(16) => match &mut self.signer {
                Some(s) => {
                    let id = derive(b"PLV1 stream id", &rosc_entropy(), data);
                    let stream_id: [u8; 16] = id[..16].try_into().unwrap();
                    s.new_stream(stream_id);
                    self.streaming = true;
                    Response::new(b's', &[&stream_id])
                }
                None => Response::error(E_NOT_PROVISIONED),
            },
            b'G' if expect(SIGN_REQUEST_LEN) => {
                let Some(s) = &mut self.signer else {
                    return Response::error(E_NOT_PROVISIONED);
                };
                if !self.streaming {
                    return Response::error(E_NO_STREAM);
                }
                let req = SignRequest::from_bytes(data.try_into().unwrap());
                let t0 = Instant::now();
                match s.sign_segment(&req, &[0; 32]) {
                    Ok(signed) => {
                        let us = Instant::now().duration_since(t0).as_micros() as u32;
                        Response::new(b'g', &[&signed.to_bytes(), &us.to_be_bytes()])
                    }
                    Err(ChainError::TimestampWentBack { .. }) => {
                        Response::error(E_TIMESTAMP_WENT_BACK)
                    }
                    Err(ChainError::SeqExhausted) => Response::error(E_SEQ_EXHAUSTED),
                }
            }
            b'I' | b'P' | b'K' | b'S' | b'G' => Response::error(E_LENGTH),
            _ => Response::error(E_UNKNOWN),
        }
    }
}

// ---------------------------------------------------------------------------
// Core1: USB serial
// ---------------------------------------------------------------------------

async fn send_frame(serial: &mut Serial, resp: &Response) -> Result<(), EndpointError> {
    let mut out = [0u8; 3 + MAX_RESPONSE];
    out[0] = resp.kind;
    out[1..3].copy_from_slice(&(resp.len as u16).to_be_bytes());
    out[3..3 + resp.len].copy_from_slice(&resp.data[..resp.len]);
    let total = 3 + resp.len;
    let mps = serial.max_packet_size() as usize;
    for chunk in out[..total].chunks(mps) {
        serial.write_packet(chunk).await?;
    }
    if total.is_multiple_of(mps) {
        serial.write_packet(&[]).await?; // an empty packet ends a transfer that is an exact multiple of the packet size
    }
    Ok(())
}

/// Far above the longest core0 operation (provisioning and signing each take under 1 s).
const CORE0_TIMEOUT: Duration = Duration::from_secs(10);
static CORE0_STUCK: AtomicBool = AtomicBool::new(false);

/// Forwards one request to core0 and waits for its response. If core0 has already crashed or has ever
/// failed to respond, core1 answers with an error; a late core0 response is never sent.
async fn exchange(req: Request) -> Response {
    if let Some(report) = crash_report() {
        return report;
    }
    if CORE0_STUCK.load(Relaxed) {
        return Response::error(E_TIMEOUT);
    }
    let round_trip = async {
        REQUESTS.send(req).await;
        RESPONSES.receive().await
    };
    match with_timeout(CORE0_TIMEOUT, round_trip).await {
        Ok(resp) => resp,
        Err(_) => {
            CORE0_STUCK.store(true, Relaxed);
            crash_report().unwrap_or(Response::error(E_TIMEOUT))
        }
    }
}

/// Serves one host connection until it disconnects: assembles messages from USB packets and
/// forwards them to core0.
async fn serve(serial: &mut Serial) -> Result<(), EndpointError> {
    let mut buf = [0u8; 3 + MAX_REQUEST];
    let mut have = 0;
    // Remainder of an oversized frame that still has to be discarded; such a frame can span several packets
    let mut skip = 0usize;
    let mut packet = [0u8; 64];
    loop {
        let n = serial.read_packet(&mut packet).await?;
        let mut i = skip.min(n);
        skip -= i;
        while i < n {
            let take = (buf.len() - have).min(n - i);
            buf[have..have + take].copy_from_slice(&packet[i..i + take]);
            have += take;
            i += take;
            while have >= 3 {
                let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                if len > MAX_REQUEST {
                    // Invalid message: one error response, then discard the whole declared frame
                    // (including the part that has not arrived yet), so requests and responses stay paired.
                    // The host sends only one request before waiting for the response, so there is no
                    // next request in the same packet.
                    send_frame(serial, &Response::error(E_LENGTH)).await?;
                    let seen = have + (n - i);
                    skip = (3 + len).saturating_sub(seen);
                    have = 0;
                    i = n;
                    break;
                }
                if have < 3 + len {
                    break;
                }
                let mut req = Request {
                    kind: buf[0],
                    len,
                    data: [0; MAX_REQUEST],
                };
                req.data[..len].copy_from_slice(&buf[3..3 + len]);
                let resp = exchange(req).await;
                send_frame(serial, &resp).await?;
                buf.copy_within(3 + len..have, 0);
                have -= 3 + len;
            }
        }
    }
}

#[embassy_executor::task]
async fn usb_main(usb: Peri<'static, USB>) {
    let driver = Driver::new(usb, Irqs);
    let mut config = embassy_usb::Config::new(0xc0de, 0xcaf1); // test VID/PID (pico-bench uses c0de:cafe)
    config.manufacturer = Some("IF4020 Paper");
    config.product = Some("pico-signer");
    config.serial_number = Some("signer");

    static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 64]> = StaticCell::new();
    static STATE: StaticCell<State> = StaticCell::new();

    let mut builder = Builder::new(
        driver,
        config,
        CONFIG_DESC.init([0; 256]),
        BOS_DESC.init([0; 256]),
        &mut [],
        CONTROL_BUF.init([0; 64]),
    );
    let mut serial = CdcAcmClass::new(&mut builder, STATE.init(State::new()), 64);
    let mut device = builder.build();

    let app = async {
        loop {
            serial.wait_connection().await;
            let _ = serve(&mut serial).await;
        }
    };
    join(device.run(), app).await;
}

static mut CORE1_STACK: Stack<{ 16 * 1024 }> = Stack::new();
static EXECUTOR1: StaticCell<Executor> = StaticCell::new();

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    let p = embassy_rp::init(Default::default());
    let mut flash = KeyFlash::new_blocking(p.FLASH);

    // An already provisioned key is re-derived from the seeds in flash (~160 ms) before USB comes up
    let signer = load_seeds(&mut flash).map(|mut seeds| {
        let key = HybridKey::from_seeds(&seeds);
        seeds.zeroize();
        Signer::new(key, [0; 16])
    });
    let mut device = Device {
        flash,
        signer,
        streaming: false,
    };

    // SAFETY: CORE1_STACK is used only here, once, as core1's stack.
    // `&raw mut` avoids a direct reference to a `static mut` (rejected in edition 2024);
    // clippy's suggestion here is wrong.
    #[allow(clippy::deref_addrof)]
    let core1_stack = unsafe { &mut *(&raw mut CORE1_STACK) };
    let usb = p.USB;
    spawn_core1(p.CORE1, core1_stack, move || {
        // The timer interrupt (for timeouts on core1) is handled by core1, so it keeps running if core0 hangs
        // SAFETY: the handler belongs to the embassy-rp time driver and is safe to run on either core.
        unsafe { irq::TIMER_IRQ_0.enable() };
        let executor1 = EXECUTOR1.init(Executor::new());
        executor1.run(|spawner| spawner.spawn(usb_main(usb).unwrap()))
    });
    // Core0 only uses Instant::now (reads a register), not Timer
    irq::TIMER_IRQ_0.disable();

    loop {
        let req = REQUESTS.receive().await;
        let resp = device.handle(&req);
        RESPONSES.send(resp).await;
    }
}

const _: () = assert!(PUBLIC_KEYS_LEN + 3 <= MAX_RESPONSE + 3);
