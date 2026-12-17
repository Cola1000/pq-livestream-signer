//! Backend selection from the command line: `pc:<key-folder>`, `pico`, or `pico:<port>`.

use std::path::Path;

use protocol::{PublicKeys, SegmentSigner, SignRequest, SignedSegment};

use crate::keyfile;
use crate::pc::PcSigner;
use crate::pico::{Pico, PicoSigner};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub const BACKEND_HELP: &str = "<backend> = pc:<key-folder> | pico | pico:<port>, e.g. pico:COM5";

// There is only one Backend per process, so the variant size difference (PC key ~14 KB) does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Backend {
    Pc(PcSigner),
    Pico(PicoSigner),
}

impl Backend {
    /// Opens the backend and starts a new stream (new `stream_id`). No prefix means a PC key folder.
    pub fn open(spec: &str) -> Result<Self, BoxError> {
        if spec == "pico" {
            return Ok(Self::Pico(PicoSigner::new(Pico::open(None)?)?));
        }
        if let Some(port) = spec.strip_prefix("pico:") {
            return Ok(Self::Pico(PicoSigner::new(Pico::open(Some(port))?)?));
        }
        let dir = spec.strip_prefix("pc:").unwrap_or(spec);
        Ok(Self::Pc(PcSigner::new(&keyfile::load_secret(Path::new(
            dir,
        ))?)?))
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Pc(_) => "pc",
            Self::Pico(_) => "pico",
        }
    }

    pub fn stream_id(&self) -> [u8; 16] {
        match self {
            Self::Pc(s) => s.stream_id(),
            Self::Pico(s) => s.stream_id(),
        }
    }

    /// Duration of the last signature on the device (Pico only).
    pub fn last_device_us(&self) -> Option<u32> {
        match self {
            Self::Pc(_) => None,
            Self::Pico(s) => s.last_device_us(),
        }
    }
}

impl SegmentSigner for Backend {
    type Error = BoxError;

    fn public_keys(&self) -> PublicKeys {
        match self {
            Self::Pc(s) => s.public_keys(),
            Self::Pico(s) => s.public_keys(),
        }
    }

    fn sign_segment(&mut self, req: &SignRequest) -> Result<SignedSegment, BoxError> {
        Ok(match self {
            Self::Pc(s) => s.sign_segment(req)?,
            Self::Pico(s) => s.sign_segment(req)?,
        })
    }
}
