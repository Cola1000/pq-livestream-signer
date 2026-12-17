//! Go/no-go test firmware for the Raspberry Pi Pico (RP2040).
//!
//! Measures key generation, signing and verification time for Ed25519, ML-DSA-44,
//! and the hybrid of the two, plus peak stack usage, then sends the results over USB serial.
//!
//! - Core0 runs the cryptography. flip-link places its stack at the bottom of RAM, so a stack
//!   overflow of any size immediately becomes a fault instead of silently overwriting other memory.
//! - Core1 only serves USB serial and sends an "# alive" marker every 10 seconds, with core0's
//!   current peak stack and a fault or panic report if there is one. The timer interrupt is also moved
//!   to core1, so USB and the "# alive" marker keep running even if core0 locks up.
//!
//! Commands from the host (one byte): `b` runs the benchmark, `u` reboots the Pico into BOOTSEL mode
//! so it can be re-flashed without unplugging the cable. The `u` command is ONLY for this benchmark
//! firmware; the signer firmware must not have it (see the threat model in the research plan).
//!
//! The default build compares ML-DSA-44 from the `fips204` and `libcrux-ml-dsa` crates. The
//! `--no-default-features --features rustcrypto` build measures the `ml-dsa` crate (RustCrypto) with
//! few runs, because it is very slow on the Cortex-M0+ (on 8 Dec 2026 not even one keygen finished
//! in 99 minutes; the cause has not been investigated, possibly its `u128` arithmetic).
//!
//! Keys are generated from a fixed seed and ML-DSA uses the deterministic FIPS 204 variant
//! (rnd = 0^32), so every implementation must produce exactly the same keys and
//! signatures. Their digests are compared with `cargo run --release --bin pico_check` on the PC.
//! This key is for testing only.

#![no_std]
#![no_main]

use core::fmt::{self, Write as _};
use core::hint::black_box;
use core::sync::atomic::Ordering::Relaxed;

use cortex_m_rt::{ExceptionFrame, exception};
use ed25519_dalek::{Signer as _, Verifier as _};
use embassy_executor::{Executor, Spawner};
use embassy_futures::join::join;
use embassy_futures::select::{Either, select};
use embassy_rp::interrupt::{self as irq, InterruptExt as _};
use embassy_rp::multicore::{CoreId, Stack, current_core, spawn_core1};
use embassy_rp::peripherals::USB;
use embassy_rp::usb::{Driver, InterruptHandler};
use embassy_rp::{Peri, bind_interrupts};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_time::{Instant, Timer};
use embassy_usb::Builder;
use embassy_usb::class::cdc_acm::{CdcAcmClass, State};
use embassy_usb::driver::EndpointError;
use portable_atomic::{AtomicU32, AtomicUsize};
use sha2::{Digest, Sha256};
use static_cell::StaticCell;

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<USB>;
});

type Serial = CdcAcmClass<'static, Driver<'static, USB>>;
type EdKey = ed25519_dalek::SigningKey;
type EdVk = ed25519_dalek::VerifyingKey;

// Must match src/bin/pico_check.rs
const ED_SEED: [u8; 32] = [0x11; 32];
const ML_SEED: [u8; 32] = [0x22; 32];
const CTX: &[u8] = b"";
/// rnd = 0^32: the deterministic variant of ML-DSA.Sign (FIPS 204). The `ml-dsa` crate uses it internally.
#[cfg(not(feature = "rustcrypto"))]
const ZERO_RND: [u8; 32] = [0; 32];
const SIG_LEN: usize = 2420;

// Number of runs. The `e1` build (experiment E1): 1000 runs, only Ed25519, fips204 and their hybrid.
#[cfg(not(feature = "e1"))]
const N_ED_KEYGEN: usize = 5;
#[cfg(not(feature = "e1"))]
const N_ED_SIGN: usize = 20;
#[cfg(feature = "e1")]
const N_ED_KEYGEN: usize = 1000;
#[cfg(feature = "e1")]
const N_ED_SIGN: usize = 1000;
#[cfg(not(any(feature = "rustcrypto", feature = "e1")))]
const N_KEYGEN: usize = 5;
#[cfg(not(any(feature = "rustcrypto", feature = "e1")))]
const N_SIGN: usize = 20;
#[cfg(all(feature = "e1", not(feature = "rustcrypto")))]
const N_KEYGEN: usize = 1000;
#[cfg(all(feature = "e1", not(feature = "rustcrypto")))]
const N_SIGN: usize = 1000;
#[cfg(feature = "rustcrypto")]
const N_KEYGEN: usize = 1;
#[cfg(feature = "rustcrypto")]
const N_SIGN: usize = 3;

const USB_STACK_SIZE: usize = 16 * 1024;
const DONE: &str = "# done";

/// Message i: SHA-256 of i (u32 little-endian), standing in for a 32-byte segment hash.
fn message(i: usize) -> [u8; 32] {
    Sha256::digest((i as u32).to_le_bytes()).into()
}

// ---------------------------------------------------------------------------
// ML-DSA-44 implementations being compared
// ---------------------------------------------------------------------------

trait MlDsa44 {
    const NAME: &'static str;
    type Sk;
    type Vk;
    fn keygen(seed: &[u8; 32]) -> (Self::Sk, Self::Vk);
    fn sign(sk: &Self::Sk, m: &[u8]) -> [u8; SIG_LEN];
    fn verify(vk: &Self::Vk, m: &[u8], sig: &[u8; SIG_LEN]) -> bool;
    fn vk_digest(vk: &Self::Vk) -> [u8; 32];
}

#[cfg(not(feature = "rustcrypto"))]
struct Fips204;

#[cfg(not(feature = "rustcrypto"))]
impl MlDsa44 for Fips204 {
    const NAME: &'static str = "fips204";
    type Sk = fips204::ml_dsa_44::PrivateKey;
    type Vk = fips204::ml_dsa_44::PublicKey;

    fn keygen(seed: &[u8; 32]) -> (Self::Sk, Self::Vk) {
        use fips204::traits::KeyGen as _;
        let (pk, sk) = fips204::ml_dsa_44::KG::keygen_from_seed(seed);
        (sk, pk)
    }
    fn sign(sk: &Self::Sk, m: &[u8]) -> [u8; SIG_LEN] {
        use fips204::traits::Signer as _;
        sk.try_sign_with_seed(&ZERO_RND, m, CTX).unwrap()
    }
    fn verify(vk: &Self::Vk, m: &[u8], sig: &[u8; SIG_LEN]) -> bool {
        use fips204::traits::Verifier as _;
        vk.verify(m, sig, CTX)
    }
    fn vk_digest(vk: &Self::Vk) -> [u8; 32] {
        use fips204::traits::SerDes as _;
        Sha256::digest(vk.clone().into_bytes()).into()
    }
}

#[cfg(not(any(feature = "rustcrypto", feature = "e1")))]
struct Libcrux;

#[cfg(not(any(feature = "rustcrypto", feature = "e1")))]
impl MlDsa44 for Libcrux {
    const NAME: &'static str = "libcrux";
    type Sk = libcrux_ml_dsa::ml_dsa_44::MLDSA44SigningKey;
    type Vk = libcrux_ml_dsa::ml_dsa_44::MLDSA44VerificationKey;

    fn keygen(seed: &[u8; 32]) -> (Self::Sk, Self::Vk) {
        let kp = libcrux_ml_dsa::ml_dsa_44::portable::generate_key_pair(*seed);
        (kp.signing_key, kp.verification_key)
    }
    fn sign(sk: &Self::Sk, m: &[u8]) -> [u8; SIG_LEN] {
        *libcrux_ml_dsa::ml_dsa_44::portable::sign(sk, m, CTX, ZERO_RND)
            .unwrap()
            .as_ref()
    }
    fn verify(vk: &Self::Vk, m: &[u8], sig: &[u8; SIG_LEN]) -> bool {
        let sig = libcrux_ml_dsa::ml_dsa_44::MLDSA44Signature::new(*sig);
        libcrux_ml_dsa::ml_dsa_44::portable::verify(vk, m, CTX, &sig).is_ok()
    }
    fn vk_digest(vk: &Self::Vk) -> [u8; 32] {
        Sha256::digest(vk.as_slice()).into()
    }
}

#[cfg(feature = "rustcrypto")]
struct RustCrypto;

#[cfg(feature = "rustcrypto")]
impl MlDsa44 for RustCrypto {
    const NAME: &'static str = "rustcrypto";
    type Sk = ml_dsa::SigningKey<ml_dsa::MlDsa44>;
    type Vk = ml_dsa::VerifyingKey<ml_dsa::MlDsa44>;

    fn keygen(seed: &[u8; 32]) -> (Self::Sk, Self::Vk) {
        use ml_dsa::signature::Keypair as _;
        let sk = ml_dsa::SigningKey::from_seed(&ml_dsa::Seed::from(*seed));
        let vk = sk.verifying_key();
        (sk, vk)
    }
    fn sign(sk: &Self::Sk, m: &[u8]) -> [u8; SIG_LEN] {
        sk.expanded_key()
            .sign_deterministic(m, CTX)
            .unwrap()
            .encode()
            .into()
    }
    fn verify(vk: &Self::Vk, m: &[u8], sig: &[u8; SIG_LEN]) -> bool {
        match ml_dsa::Signature::decode(&(*sig).into()) {
            Some(s) => vk.verify_with_context(m, CTX, &s),
            None => false,
        }
    }
    fn vk_digest(vk: &Self::Vk) -> [u8; 32] {
        Sha256::digest(vk.encode()).into()
    }
}

// ---------------------------------------------------------------------------
// Fault and panic recorder (reported by core1 on the "# alive" line)
// ---------------------------------------------------------------------------

const NONE: u32 = u32::MAX;
static FAULT_CORE: AtomicU32 = AtomicU32::new(NONE);
static FAULT_PC: AtomicU32 = AtomicU32::new(0);
static PANIC_CORE: AtomicU32 = AtomicU32::new(NONE);
static PANIC_LINE: AtomicU32 = AtomicU32::new(0);
static PANIC_FILE_PTR: AtomicUsize = AtomicUsize::new(0);
static PANIC_FILE_LEN: AtomicUsize = AtomicUsize::new(0);

fn core_num() -> u32 {
    match current_core() {
        CoreId::Core0 => 0,
        CoreId::Core1 => 1,
    }
}

#[exception]
unsafe fn HardFault(ef: &ExceptionFrame) -> ! {
    FAULT_PC.store(ef.pc(), Relaxed);
    FAULT_CORE.store(core_num(), Relaxed);
    loop {
        cortex_m::asm::nop();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    if let Some(loc) = info.location() {
        PANIC_LINE.store(loc.line(), Relaxed);
        PANIC_FILE_PTR.store(loc.file().as_ptr() as usize, Relaxed);
        PANIC_FILE_LEN.store(loc.file().len(), Relaxed);
    }
    PANIC_CORE.store(core_num(), Relaxed);
    loop {
        cortex_m::asm::nop();
    }
}

// ---------------------------------------------------------------------------
// Timing and stack measurement (core0)
// ---------------------------------------------------------------------------

/// Runs `f` and returns its result together with its duration in microseconds.
fn time_us<T>(f: impl FnOnce() -> T) -> (T, u32) {
    let t0 = Instant::now();
    let r = black_box(f());
    (r, Instant::now().duration_since(t0).as_micros() as u32)
}

struct Stats {
    n: usize,
    min: u32,
    median: u32,
    mean: u32,
    /// 95th percentile (nearest-rank).
    p95: u32,
    max: u32,
}

fn stats(samples: &mut [u32]) -> Stats {
    samples.sort_unstable();
    let n = samples.len();
    let sum: u64 = samples.iter().map(|&x| x as u64).sum();
    Stats {
        n,
        min: samples[0],
        median: if n % 2 == 1 {
            samples[n / 2]
        } else {
            ((samples[n / 2 - 1] as u64 + samples[n / 2] as u64) / 2) as u32
        },
        mean: (sum / n as u64) as u32,
        p95: samples[(n * 95).div_ceil(100) - 1],
        max: samples[n - 1],
    }
}

unsafe extern "C" {
    static _stack_start: u8; // top of core0's stack (highest address)
    static __sdata: u8; // start of static data
    static __sheap: u8; // end of static data
}

const RAM_START: usize = 0x2000_0000;
const PAINT: u32 = 0xCAFE_F00D;

fn statics_range() -> (usize, usize) {
    ((&raw const __sdata) as usize, (&raw const __sheap) as usize)
}

/// Core0's stack region. With flip-link, the stack sits at the bottom of RAM, below static data.
fn stack_range() -> (usize, usize) {
    let top = (&raw const _stack_start) as usize;
    let (sdata, sheap) = statics_range();
    (if sdata >= top { RAM_START } else { sheap }, top)
}

/// Fills the unused stack with a pattern so peak usage can be measured.
#[inline(never)]
fn paint_stack() {
    critical_section::with(|_| {
        let here = 0u32;
        let sp = black_box(&here) as *const u32 as usize;
        let (mut p, _) = stack_range();
        while p < sp - 1024 {
            // SAFETY: the region [stack base, sp - 1024) is not in use yet, and interrupts are disabled.
            unsafe { core::ptr::write_volatile(p as *mut u32, PAINT) };
            p += 4;
        }
    });
}

/// Core0's peak stack usage (bytes) since the last `paint_stack`.
fn stack_peak() -> usize {
    let (mut p, top) = stack_range();
    // SAFETY: reads RAM inside the stack region.
    while p < top && unsafe { core::ptr::read_volatile(p as *const u32) } == PAINT {
        p += 4;
    }
    top - p
}

// ---------------------------------------------------------------------------
// One sample per call (synchronous, so all of its working memory is on the stack)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ed_keygen_once(i: usize) -> u32 {
    let mut seed = ED_SEED;
    seed[0] ^= i as u8;
    time_us(|| EdKey::from_bytes(black_box(&seed))).1
}

#[inline(never)]
fn ed_sign_verify_once(sk: &EdKey, vk: &EdVk, i: usize) -> (u32, u32, bool) {
    let m = message(i);
    let (sig, ts) = time_us(|| sk.sign(black_box(&m)));
    let (ok, tv) = time_us(|| vk.verify(black_box(&m), &sig).is_ok());
    (ts, tv, ok)
}

#[inline(never)]
fn ml_keygen_once<M: MlDsa44>(i: usize) -> u32 {
    let mut seed = ML_SEED;
    seed[0] ^= i as u8;
    time_us(|| M::keygen(black_box(&seed))).1
}

#[inline(never)]
fn ml_sign_verify_once<M: MlDsa44>(sk: &M::Sk, vk: &M::Vk, i: usize) -> (u32, u32, bool) {
    let m = message(i);
    let (sig, ts) = time_us(|| M::sign(sk, black_box(&m)));
    let (ok, tv) = time_us(|| M::verify(vk, black_box(&m), &sig));
    (ts, tv, ok)
}

/// Hybrid: both schemes sign the same message; valid only if both are valid.
#[inline(never)]
fn hybrid_once<M: MlDsa44>(
    ed: &EdKey,
    ed_vk: &EdVk,
    sk: &M::Sk,
    vk: &M::Vk,
    i: usize,
) -> (u32, u32, bool) {
    let m = message(i);
    let ((s_ed, s_ml), ts) = time_us(|| (ed.sign(black_box(&m)), M::sign(sk, black_box(&m))));
    // `&` (not `&&`): both signatures are always verified
    let (ok, tv) = time_us(|| {
        ed_vk.verify(black_box(&m), &s_ed).is_ok() & M::verify(vk, black_box(&m), &s_ml)
    });
    (ts, tv, ok)
}

#[inline(never)]
fn ml_keys<M: MlDsa44>() -> (M::Sk, M::Vk) {
    M::keygen(&ML_SEED)
}

#[inline(never)]
fn ml_sig0_digest<M: MlDsa44>(sk: &M::Sk) -> [u8; 32] {
    Sha256::digest(M::sign(sk, &message(0))).into()
}

// ---------------------------------------------------------------------------
// Output: core0 sends lines to core1 over a channel, core1 forwards them to USB
// ---------------------------------------------------------------------------

struct Line {
    buf: [u8; 256],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Self {
            buf: [0; 256],
            len: 0,
        }
    }
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

static LINES: Channel<CriticalSectionRawMutex, Line, 8> = Channel::new();
static START: Signal<CriticalSectionRawMutex, ()> = Signal::new();

macro_rules! emit {
    ($($arg:tt)*) => {{
        let mut l = Line::new();
        let _ = write!(l, $($arg)*);
        let _ = l.write_str("\r\n");
        LINES.send(l).await;
    }};
}

async fn row(name: &str, op: &str, samples: &mut [u32], stack: usize) {
    let s = stats(samples);
    emit!(
        "{name}_{op},{},{},{},{},{},{},{stack}",
        s.n,
        s.min,
        s.median,
        s.mean,
        s.p95,
        s.max
    );
}

async fn digest_row(scheme: &str, kind: &str, d: &[u8; 32]) {
    let mut l = Line::new();
    let _ = write!(l, "digest,{scheme},{kind},");
    for b in d {
        let _ = write!(l, "{b:02x}");
    }
    let _ = l.write_str("\r\n");
    LINES.send(l).await;
}

/// Measures one ML-DSA-44 implementation (and its hybrid); returns the number of failed verifications.
async fn bench_mldsa<M: MlDsa44>(ed: &EdKey, ed_vk: &EdVk, hybrid: bool) -> u32 {
    let name = M::NAME;
    let mut failures = 0;
    emit!("# running mldsa44_{name} keygen");
    let mut kg = [0u32; N_KEYGEN];
    paint_stack();
    for (i, t) in kg.iter_mut().enumerate() {
        *t = ml_keygen_once::<M>(i);
        emit!("sample,mldsa44_{name}_keygen,{i},{t}");
    }
    let mut label = Line::new();
    let _ = write!(label, "mldsa44_{name}");
    let label = core::str::from_utf8(label.bytes()).unwrap_or("mldsa44");
    row(label, "keygen", &mut kg, stack_peak()).await;

    let (sk, vk) = ml_keys::<M>();
    digest_row(name, "vk", &M::vk_digest(&vk)).await;
    digest_row(name, "sig0", &ml_sig0_digest::<M>(&sk)).await;

    emit!("# running mldsa44_{name} sign/verify");
    let mut sg = [0u32; N_SIGN];
    let mut vf = [0u32; N_SIGN];
    paint_stack();
    for i in 0..N_SIGN {
        let (ts, tv, ok) = ml_sign_verify_once::<M>(&sk, &vk, i);
        sg[i] = ts;
        vf[i] = tv;
        failures += u32::from(!ok);
        emit!("sample,mldsa44_{name}_sign,{i},{ts}");
    }
    let st = stack_peak();
    row(label, "sign", &mut sg, st).await;
    row(label, "verify", &mut vf, st).await;

    if hybrid {
        emit!("# running hybrid_{name}");
        paint_stack();
        for i in 0..N_SIGN {
            let (ts, tv, ok) = hybrid_once::<M>(ed, ed_vk, &sk, &vk, i);
            sg[i] = ts;
            vf[i] = tv;
            failures += u32::from(!ok);
            emit!("sample,hybrid_{name}_sign,{i},{ts}");
        }
        let st = stack_peak();
        let mut h = Line::new();
        let _ = write!(h, "hybrid_{name}");
        let h = core::str::from_utf8(h.bytes()).unwrap_or("hybrid");
        row(h, "sign", &mut sg, st).await;
        row(h, "verify", &mut vf, st).await;
    }
    failures
}

async fn run() {
    let (sdata, sheap) = statics_range();
    let (bottom, top) = stack_range();
    emit!("# pico-bench go/no-go v3 (RP2040, crypto on core0, USB on core1)");
    emit!(
        "build,{}",
        if cfg!(feature = "rustcrypto") {
            "rustcrypto"
        } else if cfg!(feature = "e1") {
            "e1 (fips204, 1000 runs)"
        } else {
            "fips204+libcrux"
        }
    );
    emit!("clk_sys_hz,{}", embassy_rp::clocks::clk_sys_freq());
    emit!("static_ram_bytes,{}", sheap - sdata);
    emit!("stack_region_bytes,{}", top - bottom);
    paint_stack();
    emit!("stack_baseline_bytes,{}", stack_peak());
    emit!("op,n,min_us,median_us,mean_us,p95_us,max_us,peak_stack_bytes");

    let ed = EdKey::from_bytes(&ED_SEED);
    let ed_vk = ed.verifying_key();
    let mut failures = 0;

    emit!("# running ed25519");
    let mut kg = [0u32; N_ED_KEYGEN];
    paint_stack();
    for (i, t) in kg.iter_mut().enumerate() {
        *t = ed_keygen_once(i);
    }
    row("ed25519", "keygen", &mut kg, stack_peak()).await;
    let mut sg = [0u32; N_ED_SIGN];
    let mut vf = [0u32; N_ED_SIGN];
    paint_stack();
    for i in 0..N_ED_SIGN {
        let (ts, tv, ok) = ed_sign_verify_once(&ed, &ed_vk, i);
        sg[i] = ts;
        vf[i] = tv;
        failures += u32::from(!ok);
    }
    let st = stack_peak();
    row("ed25519", "sign", &mut sg, st).await;
    row("ed25519", "verify", &mut vf, st).await;
    digest_row("ed25519", "vk", &Sha256::digest(ed_vk.to_bytes()).into()).await;
    digest_row(
        "ed25519",
        "sig0",
        &Sha256::digest(ed.sign(&message(0)).to_bytes()).into(),
    )
    .await;

    #[cfg(not(feature = "rustcrypto"))]
    {
        failures += bench_mldsa::<Fips204>(&ed, &ed_vk, true).await;
        #[cfg(not(feature = "e1"))]
        {
            failures += bench_mldsa::<Libcrux>(&ed, &ed_vk, true).await;
        }
    }
    #[cfg(feature = "rustcrypto")]
    {
        failures += bench_mldsa::<RustCrypto>(&ed, &ed_vk, false).await;
    }
    emit!("verify_failures,{failures}");
}

// ---------------------------------------------------------------------------
// Core1: USB serial
// ---------------------------------------------------------------------------

async fn send(serial: &mut Serial, data: &[u8]) -> Result<(), EndpointError> {
    let mps = serial.max_packet_size() as usize;
    for chunk in data.chunks(mps) {
        serial.write_packet(chunk).await?;
    }
    if data.len().is_multiple_of(mps) {
        serial.write_packet(&[]).await?; // an empty packet ends a transfer that is an exact multiple of the packet size
    }
    Ok(())
}

/// The "# alive" line: time since the benchmark started, core0's peak stack since the last painting
/// (if it equals the region's size, core0's stack overflowed), and a fault/panic report if there is one.
fn heartbeat(t0: Instant) -> Line {
    let mut l = Line::new();
    let (bottom, top) = stack_range();
    let _ = write!(
        l,
        "# alive,{}s,core0_stack={}/{}",
        t0.elapsed().as_secs(),
        stack_peak(),
        top - bottom
    );
    let fc = FAULT_CORE.load(Relaxed);
    if fc != NONE {
        let _ = write!(l, ",hardfault_core{fc},pc={:#010x}", FAULT_PC.load(Relaxed));
    }
    let pc = PANIC_CORE.load(Relaxed);
    if pc != NONE {
        let (ptr, len) = (PANIC_FILE_PTR.load(Relaxed), PANIC_FILE_LEN.load(Relaxed));
        // SAFETY: ptr/len come from the panic Location's &'static str.
        let file = unsafe {
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr as *const u8, len))
        };
        let _ = write!(l, ",panic_core{pc},{file}:{}", PANIC_LINE.load(Relaxed));
    }
    let _ = l.write_str("\r\n");
    l
}

#[embassy_executor::task]
async fn usb_main(usb: Peri<'static, USB>) {
    let driver = Driver::new(usb, Irqs);
    let mut config = embassy_usb::Config::new(0xc0de, 0xcafe); // test VID/PID from the Embassy examples
    config.manufacturer = Some("IF4020 Paper");
    config.product = Some("pico-bench");
    config.serial_number = Some("gonogo");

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
            let mut cmd = [0u8; 64];
            let n = match serial.read_packet(&mut cmd).await {
                Ok(n) => n,
                Err(_) => continue,
            };
            match cmd[..n].first() {
                Some(b'u') => embassy_rp::rom_data::reset_to_usb_boot(0, 0), // benchmark firmware only
                Some(b'b') => {}
                _ => continue,
            }

            START.signal(());
            let t0 = Instant::now();
            loop {
                match select(LINES.receive(), Timer::after_secs(10)).await {
                    Either::First(line) => {
                        let done = line.bytes().starts_with(DONE.as_bytes());
                        // If the host disconnects, lines are still taken so core0 is not blocked
                        let _ = send(&mut serial, line.bytes()).await;
                        if done {
                            break;
                        }
                    }
                    Either::Second(()) => {
                        let l = heartbeat(t0);
                        let _ = send(&mut serial, l.bytes()).await;
                    }
                }
            }
        }
    };
    join(device.run(), app).await;
}

static mut USB_STACK: Stack<USB_STACK_SIZE> = Stack::new();
static EXECUTOR1: StaticCell<Executor> = StaticCell::new();

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    let p = embassy_rp::init(Default::default());

    // SAFETY: USB_STACK is used only here, once, as core1's stack.
    // `&raw mut` avoids a direct reference to a `static mut` (rejected in edition 2024);
    // clippy's suggestion here is wrong.
    #[allow(clippy::deref_addrof)]
    let usb_stack = unsafe { &mut *(&raw mut USB_STACK) };
    let usb = p.USB;
    spawn_core1(p.CORE1, usb_stack, move || {
        // The timer interrupt (which drives embassy-time's Timer) is handled by core1, not core0
        // SAFETY: the handler belongs to the embassy-rp time driver and is safe to run on either core.
        unsafe { irq::TIMER_IRQ_0.enable() };
        let executor1 = EXECUTOR1.init(Executor::new());
        executor1.run(|spawner| spawner.spawn(usb_main(usb).unwrap()))
    });
    // Core0 does not use Timer (only Instant::now), so the timer interrupt is disabled here.
    // If both were ever active at the same time, the handler is protected by a critical section.
    irq::TIMER_IRQ_0.disable();

    // Core0: benchmark
    loop {
        START.wait().await;
        run().await;
        emit!("{DONE}");
    }
}
