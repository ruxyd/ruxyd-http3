//! Encoding SETTINGS, GOAWAY and DATA frame headers.
use super::*;

/// RFC 9114 section 7.2.4.1 reserves 0x1f*N+0x21 for exercising unknown
/// SETTINGS. Its value has no meaning and is ignored by conforming peers.
const GREASE_SETTING: u64 = 0x21;

/// The server's control stream preamble: stream type and SETTINGS
/// advertising the field section limit (QPACK capacity and blocked streams
/// stay at their default of 0).
/// A `limits.max_field_section` above [`varint::MAX`] is announced as that.
pub fn encode_settings(limits: &Limits) -> Vec<u8> {
    let mut payload = Vec::new();
    varint::encode(0x06, &mut payload);
    varint::encode(limits.max_field_section.min(varint::MAX), &mut payload);
    varint::encode(GREASE_SETTING, &mut payload);
    varint::encode(0, &mut payload);
    let mut out = vec![0x00];
    varint::encode(SETTINGS, &mut out);
    varint::encode(payload.len() as u64, &mut out);
    out.extend_from_slice(&payload);
    out
}

/// GOAWAY carrying the first request stream ID that will not be processed.
/// The caller supplies a client-initiated bidirectional stream ID (multiple
/// of four) and enforces non-increasing GOAWAY IDs.
///
/// # Panics
///
/// If `stream_id` exceeds [`varint::MAX`].
pub fn encode_goaway(stream_id: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    varint::encode(GOAWAY, &mut out);
    varint::encode(varint::len(stream_id) as u64, &mut out);
    varint::encode(stream_id, &mut out);
    out
}

/// DATA frame header for `length` payload bytes.
///
/// # Panics
///
/// If `length` exceeds [`varint::MAX`].
pub fn data_frame_header(length: u64) -> ([u8; 9], usize) {
    const { assert!(DATA < 64, "the frame type takes one byte") };
    let mut out = [0u8; 9];
    out[0] = DATA as u8;
    let encoded = varint::to_bytes(length);
    let n = varint::len(length);
    out[1..=n].copy_from_slice(&encoded[..n]);
    (out, 1 + n)
}
