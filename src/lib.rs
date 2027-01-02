//! ruxyd-http3: sans-I/O HTTP/3 (RFC 9114) server framing with a QPACK
//! (RFC 9204) decoder restricted to the static table.
//!
//! The engine turns the bytes of QUIC streams into validated request heads,
//! peer settings and connection errors, and encodes response heads, DATA
//! frame headers, SETTINGS and GOAWAY. It performs no I/O and knows nothing
//! about QUIC: the glue owns the streams, the web layer answers requests.
//!
//! QPACK runs with a dynamic table capacity of zero in both directions: the
//! server advertises capacity 0 (so a peer may only use the static table and
//! literals) and encodes responses with static references and plain
//! literals. The server need not open encoder or decoder streams in this
//! mode (RFC 9204 section 4.2); [`QpackStream`] reads peer streams if opened.
//!
//! Strictness follows RFC 9114 sections 4.1-4.3: a malformed request is a
//! stream error (H3_MESSAGE_ERROR), a frame or stream that breaks the
//! connection's framing is a connection error. [`Limits`] bounds logical
//! field/frame contents before buffering or decoded-field append; QPACK
//! instruction parsing uses ten fixed scratch bytes. The caller owns
//! connection-wide protocol checks, body/aggregate budgets and scheduling.
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod huffman;
pub mod priority;
pub mod qpack;
pub mod stream;
pub mod varint;

pub use priority::Priority;
pub use stream::{BodyEvent, BodyStream};
pub use stream::{
    ControlEvent, ControlStream, Head, HeadersFrame, QpackStream, RequestError, RequestStream,
    Settings, UniKind, UniStream, data_frame_header, encode_goaway, encode_settings,
};

/// R4/R7: at most this many consecutive frames or unknown stream types
/// may consume work without starting a request, ending a stream, or
/// changing negotiated settings. Each octet of content makes up for one.
pub const MAX_NO_PROGRESS_FRAMES: usize = 1_024;

/// Connection-wide work bound. Glue passes one instance to every parser;
/// standalone parsers keep an equivalent local bound across feeds.
#[derive(Debug, Default)]
pub struct NoProgressBudget {
    count: usize,
}

impl NoProgressBudget {
    /// A request or a stream came to its next part.
    pub fn progress(&mut self) {
        self.count = 0;
    }

    /// `octets` of content were delivered. They make up for as many frames, so
    /// that one octet in between does not pay for a thousand.
    pub fn delivered(&mut self, octets: usize) {
        self.count = self.count.saturating_sub(octets);
    }

    pub fn no_progress(&mut self) -> Result<(), ConnectionError> {
        self.count = self.count.saturating_add(1);
        if self.count > MAX_NO_PROGRESS_FRAMES {
            return Err(ConnectionError::new(
                code::H3_EXCESSIVE_LOAD,
                "too many frames without progress",
            ));
        }
        Ok(())
    }
}

/// HTTP/3 and QPACK error codes (RFC 9114 section 8.1, RFC 9204 section 6).
pub mod code {
    pub const H3_NO_ERROR: u64 = 0x100;
    pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
    pub const H3_INTERNAL_ERROR: u64 = 0x102;
    pub const H3_STREAM_CREATION_ERROR: u64 = 0x103;
    pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
    pub const H3_FRAME_UNEXPECTED: u64 = 0x105;
    pub const H3_FRAME_ERROR: u64 = 0x106;
    pub const H3_EXCESSIVE_LOAD: u64 = 0x107;
    pub const H3_ID_ERROR: u64 = 0x108;
    pub const H3_SETTINGS_ERROR: u64 = 0x109;
    pub const H3_MISSING_SETTINGS: u64 = 0x10a;
    pub const H3_REQUEST_REJECTED: u64 = 0x10b;
    pub const H3_REQUEST_CANCELLED: u64 = 0x10c;
    pub const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
    pub const H3_MESSAGE_ERROR: u64 = 0x10e;
    pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
    pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x201;
    pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x202;
}

/// A connection error: close the QUIC connection with this code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionError {
    pub code: u64,
    pub reason: &'static str,
}

impl ConnectionError {
    pub(crate) const fn new(code: u64, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

/// Per-parser bounds on buffered frame payloads and decoded field sections.
///
/// These bound logical contents, not allocator capacity, returned event
/// vectors, connection-wide memory, DATA totals or time. Choose limits
/// that fit the application's memory budget and address space. The caller
/// drains control events and applies aggregate limits across parsers.
/// Buffered frame lengths above `isize::MAX` (including lengths that do
/// not fit `usize` on 32-bit targets) fail before allocation. Decoded field
/// offsets additionally fit `u32`.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// SETTINGS_MAX_FIELD_SECTION_SIZE advertised and enforced: the sum of
    /// name + value + 32 over all decoded fields (RFC 9114 section 4.2.2).
    pub max_field_section: u64,
    /// Encoded HEADERS frame payload, also enforced by [`qpack::decode`].
    pub max_headers_frame: u64,
    /// Field lines per decoded section (request head or trailers).
    pub max_fields: usize,
    /// Payload of a known control frame (SETTINGS, GOAWAY, ...).
    pub max_control_frame: u64,
    /// Also accept in `:path` what RFC 3986 excludes but browsers send as it
    /// is (the WHATWG URL standard does not escape it): `[`, `]`, `^` and `|`,
    /// and in the query also `\\`, `` ` ``, `{`, `}` and a `%` without two hex
    /// digits. When `false`, the default, such a request is malformed.
    pub browser_targets: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_field_section: 32 * 1024,
            max_headers_frame: 32 * 1024,
            max_fields: 128,
            max_control_frame: 4 * 1024,
            browser_targets: false,
        }
    }
}
