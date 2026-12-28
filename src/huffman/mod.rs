//! RFC 7541 Appendix B Huffman code (shared by HPACK and QPACK).
//!
//! The table is generated from the RFC 7541 Appendix B text by
//! `scripts/gen_http3_tables.py`. The unit tests check it against the
//! Appendix C.4 vectors, for prefix-freeness and for completeness (Kraft
//! sum 1).
//!
//! Decoding walks a 4-bit state machine built once from the code table:
//! each internal tree node is a state, each nibble moves to a new state and
//! emits at most one symbol (the shortest code has 5 bits).

mod codes;

pub(crate) use codes::CODES;

const EOS: u16 = 256;

#[derive(Clone, Copy, Default)]
struct Step {
    /// State after the nibble.
    next: u16,
    /// Emitted symbol plus one (0 = none).
    emit: u16,
    /// The nibble completed the EOS code: always an error.
    eos: bool,
}

struct Machine {
    steps: Vec<[Step; 16]>,
    /// The state may end a string: reached from the root by fewer than 8
    /// one-bits (the EOS prefix used as padding).
    accept: Vec<bool>,
}

fn machine() -> &'static Machine {
    static MACHINE: std::sync::OnceLock<Machine> = std::sync::OnceLock::new();
    MACHINE.get_or_init(build)
}

fn build() -> Machine {
    // Binary tree: internal nodes hold child links; leaves are symbols,
    // encoded as `LEAF | symbol`.
    const LEAF: u32 = 1 << 31;
    let mut children: Vec<[u32; 2]> = vec![[0, 0]];
    for (symbol, &(code, len)) in CODES.iter().enumerate() {
        let mut node = 0usize;
        for i in (0..len).rev() {
            let bit = ((code >> i) & 1) as usize;
            if i == 0 {
                children[node][bit] = LEAF | symbol as u32;
            } else {
                if children[node][bit] == 0 {
                    children.push([0, 0]);
                    children[node][bit] = (children.len() - 1) as u32;
                }
                node = children[node][bit] as usize;
            }
        }
    }
    // Padding states: the all-ones path from the root, depth 0..=7.
    let mut accept = vec![false; children.len()];
    let mut node = 0usize;
    accept[0] = true;
    for _ in 0..7 {
        node = children[node][1] as usize;
        accept[node] = true;
    }
    let mut steps = vec![[Step::default(); 16]; children.len()];
    for (state, row) in steps.iter_mut().enumerate() {
        for (nibble, step) in row.iter_mut().enumerate() {
            let mut node = state;
            for i in (0..4).rev() {
                let link = children[node][(nibble >> i) & 1];
                if link & LEAF != 0 {
                    let symbol = (link & !LEAF) as u16;
                    if symbol == EOS {
                        step.eos = true;
                    } else {
                        step.emit = symbol + 1;
                    }
                    node = 0;
                } else {
                    node = link as usize;
                }
            }
            step.next = node as u16;
        }
    }
    Machine { steps, accept }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeError {
    InvalidEncoding,
    OutputTooLarge,
}

/// Appends decoded bytes without exceeding `max_len`, including existing
/// output. Checks before each append; malformed EOS or padding also fail.
pub(crate) fn decode_limited(
    src: &[u8],
    out: &mut Vec<u8>,
    max_len: usize,
) -> Result<(), DecodeError> {
    if out.len() > max_len {
        return Err(DecodeError::OutputTooLarge);
    }
    let m = machine();
    let mut state = 0usize;
    for &byte in src {
        for nibble in [byte >> 4, byte & 0x0f] {
            let step = m.steps[state][nibble as usize];
            if step.eos {
                return Err(DecodeError::InvalidEncoding);
            }
            if step.emit != 0 {
                if out.len() == max_len {
                    return Err(DecodeError::OutputTooLarge);
                }
                out.push((step.emit - 1) as u8);
            }
            state = step.next as usize;
        }
    }
    if m.accept[state] {
        Ok(())
    } else {
        Err(DecodeError::InvalidEncoding)
    }
}

#[cfg(test)]
fn decode(src: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
    decode_limited(src, out, usize::MAX).map_err(|_| ())
}

/// Huffman-encoded length of `src` in bytes.
#[cfg(test)]
pub(crate) fn encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u64, 0u32);
    for &b in src {
        let (code, len) = CODES[b as usize];
        acc = (acc << len) | code as u64;
        bits += len as u32;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (8 - bits)) | ((1 << (8 - bits)) - 1)) as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const VECTORS: [(&str, &str); 6] = [
        ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
        ("no-cache", "a8eb10649cbf"),
        ("custom-key", "25a849e95ba97d7f"),
        ("custom-value", "25a849e95bb8e8b4bf"),
        (
            "Mon, 21 Oct 2013 20:13:21 GMT",
            "d07abe941054d444a8200595040b8166e082a62d1bff",
        ),
        (
            "https://www.example.com",
            "9d29ad171863c78f0b97c8e9ae82ae43d3",
        ),
    ];

    #[test]
    fn rfc7541_vectors() {
        for (text, code) in VECTORS {
            assert_eq!(encode(text.as_bytes()), hex(code), "{text}");
            let mut out = Vec::new();
            decode(&hex(code), &mut out).unwrap();
            assert_eq!(out, text.as_bytes());
        }
    }

    #[test]
    fn every_byte_round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        let mut out = Vec::new();
        decode(&encode(&all), &mut out).unwrap();
        assert_eq!(out, all);
    }

    #[test]
    fn expansion_checks_remaining_output_budget() {
        let encoded = encode(b"aaaaaaa");
        let mut out = b"x".to_vec();
        decode_limited(&encoded, &mut out, 8).unwrap();
        assert_eq!(out, b"xaaaaaaa");
        let mut out = b"x".to_vec();
        assert_eq!(
            decode_limited(&encoded, &mut out, 7),
            Err(DecodeError::OutputTooLarge)
        );
        assert_eq!(out.len(), 7);
        let mut out = Vec::new();
        assert_eq!(
            decode_limited(&[0xff; 4], &mut out, 8),
            Err(DecodeError::InvalidEncoding)
        );
    }

    #[test]
    fn bad_padding_and_eos_rejected() {
        let mut out = Vec::new();
        // "0" is 00000 (5 bits); padding with zeros instead of ones.
        assert!(decode(&[0b0000_0000], &mut out).is_err());
        // A full byte of ones after a complete symbol is padding > 7 bits.
        let mut code = encode(b"a");
        code.push(0xff);
        assert!(decode(&code, &mut out).is_err());
        // EOS itself (30 one-bits) inside a string.
        assert!(decode(&[0xff, 0xff, 0xff, 0xff], &mut out).is_err());
        // Empty input is the empty string.
        out.clear();
        assert!(decode(&[], &mut out).is_ok() && out.is_empty());
    }
}
