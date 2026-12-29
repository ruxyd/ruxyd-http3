//! Tests of the stream parsers and writers, by topic.
use super::*;
use crate::qpack;

mod body;
mod control;
mod encode;
mod limits;
mod request;
mod uni;

fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut b = Vec::new();
    qpack::begin(&mut b);
    for (n, v) in fields {
        qpack::field(&mut b, n.as_bytes(), v.as_bytes());
    }
    b
}

/// A HEADERS frame around `section`, appended to `out`.
fn encode_headers(section: &[u8], out: &mut Vec<u8>) {
    let mut frame = HeadersFrame::with_capacity(section.len());
    frame.section().extend_from_slice(section);
    out.extend(frame.finish());
}

fn headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_headers(&block(fields), &mut out);
    out
}

const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "localhost"),
    (":path", "/static/1k.bin?x=1"),
];

fn parse(bytes: &[u8], fin: bool) -> Result<Option<Head>, RequestError> {
    RequestStream::new(Limits::default()).feed(bytes, fin)
}
