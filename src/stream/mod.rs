//! HTTP/3 stream parsers (RFC 9114 sections 4, 6, 7) and the few frames a
//! server sends.
//!
//! Each parser is fed the bytes of one QUIC stream in order, in any split,
//! and buffers only what a bounded frame needs.
use crate::priority::Priority;

use crate::qpack::{self, DecodeError, Fields};

use crate::{ConnectionError, Limits, code, varint};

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
    Payload(u64, Vec<u8>, usize),
    Skip(u64),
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

    /// Where [`qpack`](crate::qpack) encoders append.
    pub fn section(&mut self) -> &mut Vec<u8> {
        &mut self.wire
    }

    /// The complete frame.
    pub fn finish(mut self) -> Vec<u8> {
        let length = (self.wire.len() - Self::HEADER) as u64;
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

#[cfg(test)]
mod body_tests {
    use super::*;

    fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
        assert!(kind < 64 && payload.len() < 64);
        let mut out = vec![kind as u8, payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }

    /// Runs the whole input through the parser in `step`-byte feeds with a
    /// content credit of `limit` per call.
    fn run(wire: &[u8], step: usize, limit: usize) -> Result<(Vec<u8>, usize), RequestError> {
        let mut body = BodyStream::new(Limits::default());
        let (mut content, mut trailers) = (Vec::new(), 0);
        for piece in wire.chunks(step) {
            let mut at = 0;
            loop {
                let (used, event) = body.next(&piece[at..], limit)?;
                at += used;
                match event {
                    BodyEvent::Data(data) => content.extend_from_slice(data),
                    BodyEvent::Trailers(fields) => trailers += fields.len(),
                    BodyEvent::More if at == piece.len() => break,
                    BodyEvent::More => unreachable!("credit is never zero here"),
                }
            }
        }
        body.finish()?;
        Ok((content, trailers))
    }

    #[test]
    fn data_frames_in_any_split_with_unknown_frames_skipped() {
        let wire = [
            frame(DATA, b"hello "),
            frame(0x21, b"grease"),
            frame(DATA, b""),
            frame(DATA, b"world"),
        ]
        .concat();
        for step in 1..=wire.len() {
            for limit in [1, 3, 1000] {
                let (content, trailers) = run(&wire, step, limit).unwrap();
                assert_eq!((content.as_slice(), trailers), (&b"hello world"[..], 0));
            }
        }
        // No credit: frame headers are consumed, content is held back.
        let mut body = BodyStream::new(Limits::default());
        assert_eq!(body.next(&wire, 0).unwrap(), (2, BodyEvent::More));
        assert_eq!(body.next(&wire[2..], 0).unwrap(), (0, BodyEvent::More));
        assert_eq!(
            body.next(&wire[2..], 4).unwrap(),
            (4, BodyEvent::Data(b"hell"))
        );
    }

    #[test]
    fn truncated_and_forbidden_frames_are_errors() {
        let data = frame(DATA, b"hello");
        for cut in 1..data.len() {
            assert!(
                matches!(run(&data[..cut], 2, 100), Err(RequestError::Connection(e)) if e.code == code::H3_FRAME_ERROR),
                "{cut}"
            );
        }
        for kind in [
            SETTINGS,
            GOAWAY,
            CANCEL_PUSH,
            MAX_PUSH_ID,
            PUSH_PROMISE,
            0x02,
            0x06,
        ] {
            assert!(
                matches!(
                    run(&frame(kind, b"x"), 1, 100),
                    Err(RequestError::Connection(e)) if e.code == code::H3_FRAME_UNEXPECTED
                ),
                "{kind}"
            );
        }
        // An undecodable trailer block is refused, never ignored.
        assert!(
            run(
                &[frame(DATA, b"a"), frame(HEADERS, b"\xff")].concat(),
                1,
                100
            )
            .is_err()
        );
        // A trailer block above the limit is refused before it is buffered.
        let mut body = BodyStream::new(Limits {
            max_headers_frame: 3,
            ..Limits::default()
        });
        assert!(matches!(
            body.next(&frame(HEADERS, b"12345"), 100),
            Err(RequestError::TooLarge)
        ));
    }

    #[test]
    fn trailers_end_the_content_and_are_ordinary_fields() {
        let section = |name: &[u8], value: &[u8], sensitive| {
            let mut block = Vec::new();
            crate::qpack::begin(&mut block);
            crate::qpack::literal(&mut block, b"x-first", b"1");
            crate::qpack::literal_sensitive(&mut block, name, value, sensitive);
            frame(HEADERS, &block)
        };
        let content = frame(DATA, b"a");
        let good = [
            content.clone(),
            section(b"x-sum", b"2", true),
            frame(0x21, b"z"),
        ]
        .concat();
        for step in 1..=good.len() {
            assert_eq!(run(&good, step, 100).unwrap(), (b"a".to_vec(), 2), "{step}");
        }
        let mut body = BodyStream::new(Limits::default());
        let (used, event) = body.next(&good[content.len()..], 100).unwrap();
        let expected = [
            (b"x-first".to_vec(), b"1".to_vec()),
            (b"x-sum".to_vec(), b"2".to_vec()),
        ];
        assert_eq!(event, BodyEvent::Trailers(expected.to_vec()));
        assert_eq!(used, good.len() - content.len() - 3);
        assert_eq!(
            [0, 1, 2].map(|i| body.trailer_sensitive(i)),
            [false, true, false]
        );
        for (name, value) in [
            (&b""[..], &b"2"[..]),
            (b":status", b"200"),
            (b"X-Sum", b"2"),
            (b"x-sum", b"2\r\nx: y"),
            (b"x-sum", b" 2"),
        ] {
            let wire = [content.clone(), section(name, value, false)].concat();
            assert!(
                matches!(run(&wire, 100, 100), Err(RequestError::Malformed(_))),
                "{name:?}"
            );
        }
        for late in [
            frame(DATA, b"b"),
            frame(DATA, b""),
            section(b"x-sum", b"2", false),
        ] {
            let result = run(&[&good[..], &late[..]].concat(), 100, 100);
            assert!(
                matches!(result, Err(RequestError::Connection(e)) if e.code == code::H3_FRAME_UNEXPECTED)
            );
        }
    }
}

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
