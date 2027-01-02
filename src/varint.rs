//! QUIC variable-length integers (RFC 9000 section 16), used by HTTP/3
//! frame and stream headers.

/// Largest encodable value (2^62 - 1).
pub const MAX: u64 = (1 << 62) - 1;

/// Decodes one varint from the front of `buf`: `Some((value, length))`, or
/// `None` if `buf` holds only part of it.
pub fn decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        value = (value << 8) | u64::from(b);
    }
    Some((value, len))
}

/// Encoded length of `value`.
///
/// # Panics
///
/// If `value` exceeds [`MAX`]: its encoding would be another number.
pub fn len(value: u64) -> usize {
    assert!(value <= MAX, "no QUIC integer has this value");
    match value {
        0..=63 => 1,
        64..=16383 => 2,
        16384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// The shortest encoding of `value`: the first [`len`] bytes.
pub(crate) fn to_bytes(value: u64) -> [u8; 8] {
    let bits = 8 * len(value) as u32;
    // The two top bits hold the exponent of the length (section 16).
    let exponent = u64::from(len(value).trailing_zeros()) << 62;
    ((value << (64 - bits)) | exponent).to_be_bytes()
}

/// Appends the shortest encoding of `value`.
///
/// # Panics
///
/// If `value` exceeds [`MAX`].
pub fn encode(value: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(&to_bytes(value)[..len(value)]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_examples() {
        // RFC 9000 appendix A.1.
        let cases: [(&[u8], u64); 4] = [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ];
        for (bytes, value) in cases {
            assert_eq!(decode(bytes), Some((value, bytes.len())));
            let mut out = Vec::new();
            encode(value, &mut out);
            assert_eq!(out, bytes);
        }
        // Non-minimal encodings decode too (37 in two bytes).
        assert_eq!(decode(&[0x40, 0x25]), Some((37, 2)));
    }

    #[test]
    fn partial_input() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0x7b]), None);
        assert_eq!(decode(&[0xc2, 0x19, 0x7c]), None);
    }
}
