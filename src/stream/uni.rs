//! Unidirectional streams: their type prefix and the QPACK streams.
use super::*;

/// Kinds of peer-initiated unidirectional streams (section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UniKind {
    Control,
    Push,
    QpackEncoder,
    QpackDecoder,
    /// Reserved or unknown: read nothing, STOP_SENDING
    /// H3_STREAM_CREATION_ERROR (section 6.2).
    Other(u64),
}

/// Reads the stream type that opens a unidirectional stream.
#[derive(Debug, Default)]
pub struct UniStream {
    pub(super) buf: [u8; 8],
    pub(super) len: usize,
}

impl UniStream {
    /// Returns the bytes consumed and, once complete, the stream kind.
    pub fn feed(&mut self, data: &[u8]) -> (usize, Option<UniKind>) {
        let take = (self.buf.len() - self.len).min(data.len());
        self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
        let have = self.len + take;
        match varint::decode(&self.buf[..have]) {
            Some((kind, n)) => {
                let used = n - self.len;
                self.len = 0;
                let kind = match kind {
                    0x00 => UniKind::Control,
                    0x01 => UniKind::Push,
                    0x02 => UniKind::QpackEncoder,
                    0x03 => UniKind::QpackDecoder,
                    other => UniKind::Other(other),
                };
                (used, Some(kind))
            }
            None => {
                self.len = have;
                (take, None)
            }
        }
    }
}

/// The peer's QPACK encoder or decoder stream (RFC 9204 section 4.2),
/// checked against a dynamic table capacity of zero. Retains at most ten
/// instruction bytes, independently of the size of a `feed` input slice.
/// The caller limits stream count, input rate and work per scheduling turn.
#[derive(Debug)]
pub struct QpackStream {
    pub(super) encoder: bool,
    pub(super) pending: [u8; 10],
    pub(super) pending_len: usize,
    budget: crate::NoProgressBudget,
}

impl QpackStream {
    pub fn encoder() -> Self {
        Self {
            encoder: true,
            pending: [0; 10],
            pending_len: 0,
            budget: crate::NoProgressBudget::default(),
        }
    }

    pub fn decoder() -> Self {
        Self {
            encoder: false,
            pending: [0; 10],
            pending_len: 0,
            budget: crate::NoProgressBudget::default(),
        }
    }

    pub fn feed(&mut self, data: &[u8], fin: bool) -> Result<(), ConnectionError> {
        let mut budget = std::mem::take(&mut self.budget);
        let result = self.feed_with_budget(data, fin, &mut budget);
        self.budget = budget;
        result
    }

    /// Zero-capacity instructions do not deliver content or change state.
    pub fn feed_with_budget(
        &mut self,
        data: &[u8],
        fin: bool,
        budget: &mut crate::NoProgressBudget,
    ) -> Result<(), ConnectionError> {
        let (code, closed) = if self.encoder {
            (
                code::QPACK_ENCODER_STREAM_ERROR,
                "QPACK encoder stream closed",
            )
        } else {
            (
                code::QPACK_DECODER_STREAM_ERROR,
                "QPACK decoder stream closed",
            )
        };
        for &byte in data {
            if self.pending_len == self.pending.len() {
                return Err(conn(code, "QPACK integer too long"));
            }
            self.pending[self.pending_len] = byte;
            self.pending_len += 1;
            let b = self.pending[0];
            // Instructions this server can accept are single integers.
            let prefix = if self.encoder {
                // 001xxxxx Set Dynamic Table Capacity; inserts and
                // duplicates cannot fit a zero-capacity table.
                if b & 0xe0 != 0x20 {
                    return Err(conn(code, "QPACK insertion into a zero-capacity table"));
                }
                5
            } else {
                // 01xxxxxx Stream Cancellation is harmless; Section
                // Acknowledgment and Insert Count Increment refer to dynamic
                // state this encoder never creates.
                if b & 0xc0 != 0x40 {
                    return Err(conn(code, "QPACK acknowledgment of unused dynamic state"));
                }
                6
            };
            let Some((value, _)) = prefixed(&self.pending[..self.pending_len], 0, prefix) else {
                // Stream IDs fit 62 bits; the only accepted encoder
                // instruction is capacity zero. Neither needs >10 bytes.
                if self.pending_len == self.pending.len() {
                    return Err(conn(code, "QPACK integer too long"));
                }
                continue;
            };
            if self.encoder && value != 0 {
                return Err(conn(
                    code,
                    "QPACK capacity above the advertised maximum (0)",
                ));
            }
            self.pending_len = 0;
            budget.no_progress()?;
        }
        if fin {
            return Err(conn(code::H3_CLOSED_CRITICAL_STREAM, closed));
        }
        Ok(())
    }
}

/// Prefixed integer (RFC 7541 section 5.1); `None` if incomplete.
pub(super) fn prefixed(buf: &[u8], pos: usize, prefix: u8) -> Option<(u64, usize)> {
    let mask = ((1u16 << prefix) - 1) as u8;
    let mut value = u64::from(buf[pos] & mask);
    let mut pos = pos + 1;
    if value < u64::from(mask) {
        return Some((value, pos));
    }
    let mut shift = 0;
    loop {
        let b = *buf.get(pos)?;
        pos += 1;
        if shift > 56 {
            return Some((u64::MAX, pos));
        }
        value += u64::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Some((value, pos));
        }
    }
}
