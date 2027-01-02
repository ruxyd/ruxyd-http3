//! HTTP/3 stream parsers (RFC 9114 sections 4, 6, 7) and the few frames a
//! server sends.
//!
//! Each parser is fed the bytes of one QUIC stream in order, in any split,
//! and buffers only what a bounded frame needs.
use crate::priority::Priority;

use crate::qpack::{self, DecodeError, Fields};

use crate::{ConnectionError, Limits, code, varint};

use std::borrow::Cow;

const DATA: u64 = 0x00;

const HEADERS: u64 = 0x01;

const CANCEL_PUSH: u64 = 0x03;

const SETTINGS: u64 = 0x04;

const PUSH_PROMISE: u64 = 0x05;

const GOAWAY: u64 = 0x07;

const MAX_PUSH_ID: u64 = 0x0d;

/// A byte-vector length must fit both the caller's limit and Rust's
/// addressable allocation range before conversion or reservation.
fn buffered_len(length: u64, limit: u64) -> Option<usize> {
    if length > limit {
        return None;
    }
    usize::try_from(length)
        .ok()
        .filter(|&n| n <= isize::MAX as usize)
}

/// RFC 9218 section 7: PRIORITY_UPDATE for a request stream / a push.
const PRIORITY_UPDATE_REQUEST: u64 = 0xf0700;

const PRIORITY_UPDATE_PUSH: u64 = 0xf0701;

/// HTTP/2 frame types reserved in HTTP/3 (section 7.2.8).
fn reserved_h2_frame(kind: u64) -> bool {
    matches!(kind, 0x02 | 0x06 | 0x08 | 0x09)
}

const fn conn(code: u64, reason: &'static str) -> ConnectionError {
    ConnectionError::new(code, reason)
}

/// Frame types that are a connection error wherever a request stream
/// reads a frame (RFC 9114 7.2): control-stream frames, PUSH_PROMISE from
/// a client and the reserved HTTP/2 types. Other unknown types are skipped.
fn request_stream_frame(kind: u64) -> Result<(), RequestError> {
    let reason = match kind {
        CANCEL_PUSH
        | SETTINGS
        | PUSH_PROMISE
        | GOAWAY
        | MAX_PUSH_ID
        | PRIORITY_UPDATE_REQUEST
        | PRIORITY_UPDATE_PUSH => "control frame on request stream",
        k if reserved_h2_frame(k) => "reserved frame type",
        _ => return Ok(()),
    };
    Err(conn(code::H3_FRAME_UNEXPECTED, reason).into())
}

/// RFC 9114 §4.2 applies to every field section. The exception for TE
/// with value "trailers" applies only in a request head.
fn connection_specific(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    )
}

fn is_tchar_lower(b: u8) -> bool {
    matches!(b,
        b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*'
        | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

fn is_token(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .iter()
            .all(|&b| is_tchar_lower(b) || b.is_ascii_uppercase())
}

#[derive(Debug)]
enum ControlState {
    Header(FrameHeader),
    Payload(u64, Payload),
    Skip(u64),
}

/// The payload of a frame that is read whole. It is copied only when it
/// arrives in several parts.
#[derive(Debug)]
struct Payload {
    /// What came before the current input.
    parts: Vec<u8>,
    length: usize,
}

impl Payload {
    /// `None` for a length over the limit.
    fn new(length: u64, limit: u64) -> Option<Self> {
        let length = buffered_len(length, limit)?;
        let parts = Vec::new();
        Some(Self { parts, length })
    }

    /// Takes the next bytes of the payload from the front of `data`; the
    /// whole payload once it is there.
    fn take<'a>(&mut self, data: &mut &'a [u8]) -> Option<Cow<'a, [u8]>> {
        let missing = self.length - self.parts.len();
        let (part, rest) = data.split_at(missing.min(data.len()));
        *data = rest;
        if part.len() == self.length {
            return Some(part.into());
        }
        if self.parts.is_empty() {
            self.parts.reserve_exact(self.length);
        }
        self.parts.extend_from_slice(part);
        (part.len() == missing).then(|| std::mem::take(&mut self.parts).into())
    }
}

/// A HEADERS frame whose field section is encoded in place, behind room for
/// the frame header, so the section is written once.
///
/// The caller writes a valid section within the peer's field limit; nothing
/// here applies [`Limits`].
#[derive(Debug)]
pub struct HeadersFrame {
    wire: Vec<u8>,
}

impl HeadersFrame {
    /// Bytes kept for the length: enough for sections of 64 bytes to 16 KiB.
    /// Others move by the difference.
    const LENGTH: usize = 2;
    const HEADER: usize = 1 + Self::LENGTH;

    /// An empty frame with room for a section of `section` bytes.
    pub fn with_capacity(section: usize) -> Self {
        let mut wire = Vec::with_capacity(Self::HEADER + section);
        varint::encode(HEADERS, &mut wire);
        wire.resize(Self::HEADER, 0);
        Self { wire }
    }

    /// Where [`qpack`] encoders append. What is there already has to stay: it
    /// is the room for the frame header, which [`Self::finish`] fills in.
    pub fn section(&mut self) -> &mut Vec<u8> {
        &mut self.wire
    }

    /// The complete frame.
    ///
    /// # Panics
    ///
    /// If [`Self::section`] was made shorter than it came.
    pub fn finish(mut self) -> Vec<u8> {
        let length = self.wire.len().checked_sub(Self::HEADER);
        let length = length.expect("the room for the frame header") as u64;
        let (bytes, used) = (varint::to_bytes(length), varint::len(length));
        if used == Self::LENGTH {
            self.wire[1..Self::HEADER].copy_from_slice(&bytes[..used]);
        } else {
            self.wire
                .splice(1..Self::HEADER, bytes[..used].iter().copied());
        }
        self.wire
    }
}

#[cfg(test)]
mod tests;

mod body;
mod control;
mod encode;
mod head;
mod request;
mod uni;
pub use body::*;
pub use control::*;
pub use encode::*;
pub use head::*;
pub use request::*;
pub use uni::*;
