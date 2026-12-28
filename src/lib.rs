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
/// may consume work without starting a request, delivering content,
/// ending a stream, or changing negotiated settings.
pub const MAX_NO_PROGRESS_FRAMES: usize = 1_024;

/// Connection-wide work bound. Glue passes one instance to every parser;
/// standalone parsers keep an equivalent local bound across feeds.
#[derive(Debug, Default)]
pub struct NoProgressBudget {
    count: usize,
}

impl NoProgressBudget {
    pub fn progress(&mut self) {
        self.count = 0;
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

#[cfg(test)]
mod fuzz {
    //! Deterministic smoke fuzzing: random and mutated inputs must never
    //! panic, loop, or exceed the limits (no cargo-fuzz offline).
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn bytes(&mut self, max: usize) -> Vec<u8> {
            let n = self.below(max + 1);
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    fn valid_request() -> Vec<u8> {
        let mut block = Vec::new();
        qpack::begin(&mut block);
        for (n, v) in [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "/x?y"),
        ] {
            qpack::field(&mut block, n.as_bytes(), v.as_bytes());
        }
        qpack::literal(&mut block, b"user-agent", b"fuzz");
        let mut frame = HeadersFrame::with_capacity(block.len());
        frame.section().extend_from_slice(&block);
        frame.finish()
    }

    fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
        let mut data = seed.to_vec();
        for _ in 0..1 + rng.below(4) {
            match rng.below(4) {
                0 if !data.is_empty() => {
                    let i = rng.below(data.len());
                    data[i] ^= 1 << rng.below(8);
                }
                1 if !data.is_empty() => {
                    let i = rng.below(data.len());
                    data[i] = rng.next() as u8;
                }
                2 => {
                    let i = rng.below(data.len() + 1);
                    let extra = rng.bytes(8);
                    data.splice(i..i, extra);
                }
                _ if !data.is_empty() => {
                    let i = rng.below(data.len());
                    data.truncate(i);
                }
                _ => {}
            }
        }
        data
    }

    /// Feeds `data` in random splits.
    fn feed_request(rng: &mut Rng, data: &[u8]) {
        let mut p = RequestStream::new(Limits::default());
        let mut rest = data;
        while !rest.is_empty() {
            let n = 1 + rng.below(rest.len());
            let (chunk, tail) = rest.split_at(n);
            rest = tail;
            if p.feed(chunk, rest.is_empty()).is_err() {
                return;
            }
        }
    }

    #[test]
    fn parsers_survive_random_and_mutated_input() {
        let mut rng = Rng(0x6e65_7875_7833);
        let seed = valid_request();
        let settings = encode_settings(&Limits::default());
        let limits = Limits::default();
        for _ in 0..200_000 {
            let random = rng.bytes(64);
            let mutated = mutate(&mut rng, &seed);
            feed_request(&mut rng, &random);
            feed_request(&mut rng, &mutated);
            let mut fields = qpack::Fields::default();
            let _ = qpack::decode(&random, &limits, &mut fields);
            let _ = qpack::decode(mutated.get(2..).unwrap_or(&[]), &limits, &mut fields);
            assert!(fields.len() <= limits.max_fields);
            let mut control = ControlStream::new(limits);
            let _ = control.feed(&mutate(&mut rng, &settings[1..]), false, &mut Vec::new());
            let _ = control.feed(&random, rng.below(2) == 0, &mut Vec::new());
            let _ = QpackStream::encoder().feed(&random, false);
            let _ = QpackStream::decoder().feed(&random, false);
            let _ = UniStream::default().feed(&random);
            let _ = varint::decode(&random);
        }
    }
}
