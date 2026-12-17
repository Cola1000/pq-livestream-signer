//! Pico backend: the key and chain state live on the Raspberry Pi Pico (firmware in `firmware/`),
//! reached over USB serial. The PC only sends the segment hash and a timestamp.
//!
//! Message format, both directions: type (1 byte) ‖ body length (u16 big-endian) ‖ body. The list of
//! commands is in the documentation of `firmware/src/main.rs`.

use std::fmt;
use std::io::{self, Read, Write};
use std::time::Duration;

use protocol::{
    PUBLIC_KEYS_LEN, PublicKeys, SIDECAR_LEN, SegmentSigner, SignRequest, SignedSegment,
};
use serialport::{ClearBuffer, SerialPort, SerialPortType};

/// Test VID/PID used by the signer firmware (pico-bench uses PID 0xcafe).
pub const VID: u16 = 0xc0de;
pub const PID: u16 = 0xcaf1;
/// Far above the longest operation on the Pico (provisioning and signing each take under 1 s);
/// the firmware itself answers E_TIMEOUT if core0 does not respond within 10 s.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Errors reported by the firmware (`e` response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceError {
    UnknownCommand,
    Length,
    NotProvisioned,
    AlreadyProvisioned,
    NoStream,
    TimestampWentBack,
    SeqExhausted,
    Flash,
    /// Core0 crashed: `at` is the PC (HardFault) or the line number (panic).
    Crash {
        kind: &'static str,
        core: u8,
        at: u32,
        uptime_ms: u32,
    },
    Timeout,
    Other(Vec<u8>),
}

impl DeviceError {
    pub fn parse(payload: &[u8]) -> Self {
        match payload {
            [1] => Self::UnknownCommand,
            [2] => Self::Length,
            [3] => Self::NotProvisioned,
            [4] => Self::AlreadyProvisioned,
            [5] => Self::NoStream,
            [6] => Self::TimestampWentBack,
            [7] => Self::SeqExhausted,
            [8] => Self::Flash,
            [9, kind, core, a0, a1, a2, a3, t0, t1, t2, t3] => Self::Crash {
                kind: if *kind == 1 { "HardFault" } else { "panic" },
                core: *core,
                at: u32::from_be_bytes([*a0, *a1, *a2, *a3]),
                uptime_ms: u32::from_be_bytes([*t0, *t1, *t2, *t3]),
            },
            [10] => Self::Timeout,
            other => Self::Other(other.to_vec()),
        }
    }
}

#[derive(Debug)]
pub enum PicoError {
    NotFound,
    Port(serialport::Error),
    Io(io::Error),
    Rng(getrandom::Error),
    Device(DeviceError),
    Protocol(String),
}

impl fmt::Display for PicoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "signer Pico (USB {VID:04x}:{PID:04x}) not found"),
            Self::Port(e) => write!(f, "serial port: {e}"),
            Self::Io(e) => write!(f, "USB serial: {e}"),
            Self::Rng(e) => write!(f, "OS randomness failed: {e}"),
            Self::Device(e) => write!(f, "Pico refused: {e:?}"),
            Self::Protocol(s) => write!(f, "invalid Pico response: {s}"),
        }
    }
}

impl std::error::Error for PicoError {}

impl From<serialport::Error> for PicoError {
    fn from(e: serialport::Error) -> Self {
        Self::Port(e)
    }
}

impl From<io::Error> for PicoError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Body of the `i` response.
#[derive(Debug)]
pub struct Info {
    pub provisioned: bool,
    pub streaming: bool,
    pub stream_id: [u8; 16],
    pub next_seq: u64,
}

/// Connection to the signer firmware.
pub struct Pico {
    port: Box<dyn SerialPort>,
    name: String,
}

impl Pico {
    /// Finds the signer Pico's serial port from its USB VID/PID.
    pub fn find() -> Result<String, PicoError> {
        serialport::available_ports()?
            .into_iter()
            .find_map(|p| match p.port_type {
                SerialPortType::UsbPort(u) if u.vid == VID && u.pid == PID => Some(p.port_name),
                _ => None,
            })
            .ok_or(PicoError::NotFound)
    }

    /// Opens `port` (e.g. `COM5`), or searches for it if `None`.
    pub fn open(port: Option<&str>) -> Result<Self, PicoError> {
        let name = match port {
            Some(p) => p.to_string(),
            None => Self::find()?,
        };
        let mut port = serialport::new(&name, 115_200).timeout(TIMEOUT).open()?;
        port.write_data_terminal_ready(true)?; // the firmware waits for DTR before serving
        let mut pico = Pico { port, name };
        pico.resync()?;
        Ok(pico)
    }

    pub fn port_name(&self) -> &str {
        &self.name
    }

    /// Responses from an earlier, interrupted session may still be buffered in USB: send `I` and ignore
    /// other messages until its response, `i`, arrives.
    fn resync(&mut self) -> Result<(), PicoError> {
        self.port.clear(ClearBuffer::All)?;
        self.send(b'I', &[])?;
        for _ in 0..4 {
            if self.receive()?.0 == b'i' {
                return Ok(());
            }
        }
        Err(PicoError::Protocol(
            "cannot resync; unplug the Pico and plug it back in".into(),
        ))
    }

    fn send(&mut self, kind: u8, payload: &[u8]) -> Result<(), PicoError> {
        let mut frame = Vec::with_capacity(3 + payload.len());
        frame.push(kind);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        self.port.write_all(&frame)?;
        self.port.flush()?;
        Ok(())
    }

    fn receive(&mut self) -> Result<(u8, Vec<u8>), PicoError> {
        let mut head = [0u8; 3];
        self.port.read_exact(&mut head)?;
        let mut payload = vec![0u8; u16::from_be_bytes([head[1], head[2]]) as usize];
        self.port.read_exact(&mut payload)?;
        Ok((head[0], payload))
    }

    /// A single request as-is, including an `e` error response (for the E4 command sweep).
    pub fn raw(&mut self, kind: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), PicoError> {
        self.send(kind, payload)?;
        self.receive()
    }

    /// The next message if one arrives within `wait`, or `None`. For the E4 sweep: one invalid request
    /// can be answered more than once, and those extra responses must be recorded too.
    pub fn receive_within(&mut self, wait: Duration) -> Result<Option<(u8, Vec<u8>)>, PicoError> {
        self.port.set_timeout(wait)?;
        let mut first = [0u8; 1];
        let got = self.port.read(&mut first);
        self.port.set_timeout(TIMEOUT)?;
        match got {
            Ok(0) => Ok(None),
            Ok(_) => {
                let mut len = [0u8; 2];
                self.port.read_exact(&mut len)?;
                let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                self.port.read_exact(&mut payload)?;
                Ok(Some((first[0], payload)))
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn expect(
        &mut self,
        kind: u8,
        payload: &[u8],
        want: u8,
        len: usize,
    ) -> Result<Vec<u8>, PicoError> {
        let (got, data) = self.raw(kind, payload)?;
        if got == b'e' {
            return Err(PicoError::Device(DeviceError::parse(&data)));
        }
        if got != want || data.len() != len {
            return Err(PicoError::Protocol(format!(
                "type {:?}, {} bytes",
                got as char,
                data.len()
            )));
        }
        Ok(data)
    }

    pub fn info(&mut self) -> Result<Info, PicoError> {
        let d = self.expect(b'I', &[], b'i', 26)?;
        Ok(Info {
            provisioned: d[0] == 1,
            streaming: d[1] == 1,
            stream_id: d[2..18].try_into().unwrap(),
            next_seq: u64::from_be_bytes(d[18..26].try_into().unwrap()),
        })
    }

    /// Once per key lifetime: the Pico generates the key from ROSC + `host_entropy` and stores it in flash.
    pub fn provision(&mut self, host_entropy: &[u8; 32]) -> Result<PublicKeys, PicoError> {
        let d = self.expect(b'P', host_entropy, b'p', PUBLIC_KEYS_LEN)?;
        PublicKeys::from_bytes(&d).map_err(|e| PicoError::Protocol(e.to_string()))
    }

    pub fn public_keys(&mut self) -> Result<PublicKeys, PicoError> {
        let d = self.expect(b'K', &[], b'k', PUBLIC_KEYS_LEN)?;
        PublicKeys::from_bytes(&d).map_err(|e| PicoError::Protocol(e.to_string()))
    }

    /// Starts a new chain; the Pico picks the `stream_id` from ROSC and `nonce`.
    pub fn start_stream(&mut self, nonce: &[u8; 16]) -> Result<[u8; 16], PicoError> {
        Ok(self.expect(b'S', nonce, b's', 16)?.try_into().unwrap())
    }

    /// Signs one segment; also returns how long signing took on the Pico (µs, Pico timer).
    pub fn sign(&mut self, req: &SignRequest) -> Result<(SignedSegment, u32), PicoError> {
        let d = self.expect(b'G', &req.to_bytes(), b'g', SIDECAR_LEN + 4)?;
        let signed = SignedSegment::from_bytes(&d[..SIDECAR_LEN])
            .map_err(|e| PicoError::Protocol(e.to_string()))?;
        Ok((
            signed,
            u32::from_be_bytes(d[SIDECAR_LEN..].try_into().unwrap()),
        ))
    }
}

/// Pico backend behind [`SegmentSigner`]: one new stream per object.
pub struct PicoSigner {
    pico: Pico,
    public: PublicKeys,
    stream_id: [u8; 16],
    last_device_us: Option<u32>,
}

impl PicoSigner {
    /// Uses an already provisioned Pico and starts a new stream on it.
    pub fn new(mut pico: Pico) -> Result<Self, PicoError> {
        let public = pico.public_keys()?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(PicoError::Rng)?;
        let stream_id = pico.start_stream(&nonce)?;
        Ok(Self {
            pico,
            public,
            stream_id,
            last_device_us: None,
        })
    }

    pub fn stream_id(&self) -> [u8; 16] {
        self.stream_id
    }

    pub fn port_name(&self) -> &str {
        self.pico.port_name()
    }

    /// Duration of the last signature by the Pico timer, excluding the USB round trip.
    pub fn last_device_us(&self) -> Option<u32> {
        self.last_device_us
    }
}

impl SegmentSigner for PicoSigner {
    type Error = PicoError;

    fn public_keys(&self) -> PublicKeys {
        self.public.clone()
    }

    /// ML-DSA on the Pico uses the deterministic variant (rnd = 0^32); see the firmware.
    fn sign_segment(&mut self, req: &SignRequest) -> Result<SignedSegment, PicoError> {
        let (signed, us) = self.pico.sign(req)?;
        let m = &signed.manifest;
        if m.seg_hash != req.seg_hash
            || m.timestamp_ms != req.timestamp_ms
            || m.stream_id != self.stream_id
        {
            return Err(PicoError::Protocol(
                "manifest does not match the request".into(),
            ));
        }
        self.last_device_us = Some(us);
        Ok(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_errors_parse() {
        assert_eq!(DeviceError::parse(&[5]), DeviceError::NoStream);
        assert_eq!(
            DeviceError::parse(&[9, 1, 0, 0x10, 0, 0x12, 0x34, 0, 0, 0x03, 0xe8]),
            DeviceError::Crash {
                kind: "HardFault",
                core: 0,
                at: 0x1000_1234,
                uptime_ms: 1000
            }
        );
        assert_eq!(DeviceError::parse(&[9, 1]), DeviceError::Other(vec![9, 1]));
    }
}
