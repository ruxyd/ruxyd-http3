//! QPACK (RFC 9204) with a zero-capacity dynamic table.
//!
//! Decoding accepts the static table and literals (plain or Huffman); any
//! reference to the dynamic table, a non-zero Required Insert Count, or a
//! truncated representation is QPACK_DECOMPRESSION_FAILED. Encoding emits
//! static references and plain (non-Huffman) literals, which every decoder
//! accepts and which can be prepared ahead of time.
//!
//! Encoding helpers append to caller-owned vectors without a size budget.
//! Callers supply valid static indexes, lowercase field names, valid field
//! values/status codes and enforce the peer's field-section limit. These
//! helpers do not perform HTTP semantic validation.
use crate::{ConnectionError, Limits, code, huffman};

/// Why a field section could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Not decodable: a connection error (QPACK_DECOMPRESSION_FAILED).
    Connection(ConnectionError),
    /// Over an encoded/decoded field-section or field-count limit.
    TooLarge,
}

const FAILED: DecodeError = DecodeError::Connection(ConnectionError::new(
    code::QPACK_DECOMPRESSION_FAILED,
    "QPACK representation",
));

/// Decoded field lines; names and values live in one buffer.
/// Reuse retains allocated capacity; [`Self::clear`] resets logical contents.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Fields {
    buf: Vec<u8>,
    /// (name start, name end, value end): the value follows its name.
    lines: Vec<(u32, u32, u32, bool)>,
}

impl Fields {
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    pub fn get(&self, index: usize) -> (&[u8], &[u8]) {
        let (start, name_end, value_end, _) = self.lines[index];
        (
            &self.buf[start as usize..name_end as usize],
            &self.buf[name_end as usize..value_end as usize],
        )
    }

    /// The buffer that holds every name and value: what [`Self::get`]
    /// returns lies in it, so one copy of it can back them all.
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    /// RFC 9204 section 7.1.3: an intermediary must preserve the N bit
    /// when it re-encodes this field on another compressed HTTP hop.
    pub fn is_sensitive(&self, index: usize) -> bool {
        self.lines[index].3
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        (0..self.lines.len()).map(|i| self.get(i))
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.lines.clear();
    }

    /// Combines the `count` lines of a name at the first one's position,
    /// after the decoder's raw field count/size checks. Empty lines add
    /// nothing, not even a delimiter, so no value ends in white space. The delimiter cannot
    /// grow the arena: every removed field name is at least as long.
    pub(crate) fn combine(&mut self, name: &[u8], count: usize, delimiter: &[u8]) {
        assert!(delimiter.len() <= name.len());
        let source = std::mem::take(self);
        self.buf = Vec::with_capacity(source.buf.len());
        self.lines = Vec::with_capacity(source.len() - count + 1);
        let mut combined = false;
        for i in 0..source.len() {
            let (n, value) = source.get(i);
            if n == name && combined {
                continue;
            }
            let start = self.buf.len();
            self.buf.extend_from_slice(n);
            let name_end = self.buf.len();
            let mut sensitive = source.is_sensitive(i);
            if n == name {
                combined = true;
                for (line, (_, value)) in source.iter().enumerate().filter(|(_, (n, _))| *n == name)
                {
                    if !value.is_empty() && self.buf.len() > name_end {
                        self.buf.extend_from_slice(delimiter);
                    }
                    self.buf.extend_from_slice(value);
                    sensitive |= source.is_sensitive(line);
                }
            } else {
                self.buf.extend_from_slice(value);
            }
            self.lines.push((
                start as u32,
                name_end as u32,
                self.buf.len() as u32,
                sensitive,
            ));
        }
    }
}

/// More than any integer means here: one too long to decode.
const HUGE: u64 = u64::MAX;

/// N-bit prefixed integer (RFC 7541 section 5.1) at `buf[pos]`; `None` if it
/// is incomplete, and [`HUGE`] if it is too long.
pub(crate) fn prefixed(buf: &[u8], pos: usize, prefix: u8) -> Option<(u64, usize)> {
    let mask = ((1u16 << prefix) - 1) as u8;
    let mut value = u64::from(*buf.get(pos)? & mask);
    let mut pos = pos + 1;
    if value < u64::from(mask) {
        return Some((value, pos));
    }
    let mut shift = 0;
    loop {
        let b = *buf.get(pos)?;
        pos += 1;
        if shift > 56 {
            return Some((HUGE, pos));
        }
        value += u64::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Some((value, pos));
        }
    }
}

/// An integer of a field section, which is there as a whole.
fn int(buf: &[u8], pos: usize, prefix: u8) -> Result<(u64, usize), DecodeError> {
    prefixed(buf, pos, prefix)
        .filter(|&(value, _)| value != HUGE)
        .ok_or(FAILED)
}

/// String literal whose Huffman flag is bit `prefix` of the first byte and
/// whose length uses the `prefix` bits below it; appends it to `out`.
fn string(
    buf: &[u8],
    pos: usize,
    prefix: u8,
    out: &mut Vec<u8>,
    max_len: usize,
) -> Result<usize, DecodeError> {
    let huffman = *buf.get(pos).ok_or(FAILED)? & (1 << prefix) != 0;
    let (len, pos) = int(buf, pos, prefix)?;
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| pos.checked_add(len))
        .filter(|&end| end <= buf.len())
        .ok_or(FAILED)?;
    if huffman {
        huffman::decode_limited(&buf[pos..end], out, max_len).map_err(|error| match error {
            huffman::DecodeError::InvalidEncoding => FAILED,
            huffman::DecodeError::OutputTooLarge => DecodeError::TooLarge,
        })?;
    } else {
        append_limited(out, &buf[pos..end], max_len)?;
    }
    Ok(end)
}

fn append_limited(out: &mut Vec<u8>, data: &[u8], max_len: usize) -> Result<(), DecodeError> {
    if data.len() > max_len.saturating_sub(out.len()) || out.len() > max_len {
        return Err(DecodeError::TooLarge);
    }
    out.extend_from_slice(data);
    Ok(())
}

fn static_entry(index: u64) -> Result<&'static (&'static [u8], &'static [u8]), DecodeError> {
    usize::try_from(index)
        .ok()
        .and_then(|i| STATIC.get(i))
        .ok_or(FAILED)
}

/// Decodes one encoded field section (a HEADERS frame payload) into `out`.
///
/// Enforces [`Limits::max_headers_frame`] before parsing and the decoded
/// byte/count bounds before appending. Decoded offsets are additionally
/// limited to the smaller of `u32::MAX` and `isize::MAX`. On error, discard
/// the partial output. This checks
/// compression syntax, not HTTP field semantics; use [`crate::RequestStream`]
/// to validate request pseudo-fields and field syntax.
pub fn decode(block: &[u8], limits: &Limits, out: &mut Fields) -> Result<(), DecodeError> {
    out.clear();
    if block.len() as u64 > limits.max_headers_frame {
        return Err(DecodeError::TooLarge);
    }
    // Required Insert Count must be 0: the dynamic table has capacity 0.
    let (required, pos) = int(block, 0, 8)?;
    if required != 0 {
        return Err(FAILED);
    }
    // RFC 9204 section 4.5.1.2: a negative Base subtracts Delta Base + 1,
    // which underflows when Required Insert Count is zero.
    if block.get(pos).ok_or(FAILED)? & 0x80 != 0 {
        return Err(FAILED);
    }
    let (_, mut pos) = int(block, pos, 7)?;
    // Usual request heads then fit without growing: Huffman codes and
    // references to the static table about double in size.
    const USUAL_FIELDS: usize = 16;
    out.buf.reserve(2 * block.len());
    out.lines.reserve(USUAL_FIELDS.min(limits.max_fields));
    let mut size = 0u64;
    while pos < block.len() {
        if out.lines.len() >= limits.max_fields {
            return Err(DecodeError::TooLarge);
        }
        let start = out.buf.len();
        // Reserve the RFC 9114 per-field overhead before accepting any
        // decoded bytes, including bytes emitted by Huffman expansion.
        let remaining = limits
            .max_field_section
            .checked_sub(size)
            .and_then(|n| n.checked_sub(32))
            .ok_or(DecodeError::TooLarge)?;
        let max_len = start
            .saturating_add(usize::try_from(remaining).unwrap_or(usize::MAX))
            .min(usize::try_from(u32::MAX).unwrap_or(usize::MAX))
            .min(isize::MAX as usize);
        let b = block[pos];
        let name_end;
        let sensitive;
        if b & 0x80 != 0 {
            sensitive = false;
            // Indexed field line: 1 T index(6).
            if b & 0x40 == 0 {
                return Err(FAILED);
            }
            let (index, next) = int(block, pos, 6)?;
            let (name, value) = static_entry(index)?;
            append_limited(&mut out.buf, name, max_len)?;
            name_end = out.buf.len();
            append_limited(&mut out.buf, value, max_len)?;
            pos = next;
        } else if b & 0x40 != 0 {
            sensitive = b & 0x20 != 0;
            // Literal with name reference: 0 1 N T index(4), value.
            if b & 0x10 == 0 {
                return Err(FAILED);
            }
            let (index, next) = int(block, pos, 4)?;
            append_limited(&mut out.buf, static_entry(index)?.0, max_len)?;
            name_end = out.buf.len();
            pos = string(block, next, 7, &mut out.buf, max_len)?;
        } else if b & 0x20 != 0 {
            sensitive = b & 0x10 != 0;
            // Literal with literal name: 0 0 1 N H len(3), name, value.
            pos = string(block, pos, 3, &mut out.buf, max_len)?;
            name_end = out.buf.len();
            pos = string(block, pos, 7, &mut out.buf, max_len)?;
        } else {
            // Post-base forms reference the dynamic table.
            return Err(FAILED);
        }
        // RFC 9114 section 4.2.2: name + value + 32 per field.
        size += (out.buf.len() - start) as u64 + 32;
        out.lines.push((
            u32::try_from(start).map_err(|_| DecodeError::TooLarge)?,
            u32::try_from(name_end).map_err(|_| DecodeError::TooLarge)?,
            u32::try_from(out.buf.len()).map_err(|_| DecodeError::TooLarge)?,
            sensitive,
        ));
    }
    Ok(())
}

fn put_int(out: &mut Vec<u8>, flags: u8, prefix: u8, mut value: u64) {
    let mask = ((1u16 << prefix) - 1) as u8;
    if value < u64::from(mask) {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask);
    value -= u64::from(mask);
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Field section prefix: Required Insert Count 0, Delta Base 0.
pub fn begin(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0]);
}

/// Indexed field line referring to static entry `index`.
pub fn indexed(out: &mut Vec<u8>, index: usize) {
    put_int(out, 0b1100_0000, 6, index as u64);
}

/// Literal value with the name of static entry `index`.
pub fn name_ref(out: &mut Vec<u8>, index: usize, value: &[u8]) {
    name_ref_sensitive(out, index, value, false);
}

/// Literal value with a static name and the never-indexed property.
pub fn name_ref_sensitive(out: &mut Vec<u8>, index: usize, value: &[u8], sensitive: bool) {
    put_int(
        out,
        0b0101_0000 | if sensitive { 0x20 } else { 0 },
        4,
        index as u64,
    );
    put_int(out, 0, 7, value.len() as u64);
    out.extend_from_slice(value);
}

/// Literal name and value (the name must already be lowercase).
pub fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    literal_sensitive(out, name, value, false);
}

/// Literal name and value with the never-indexed property.
pub fn literal_sensitive(out: &mut Vec<u8>, name: &[u8], value: &[u8], sensitive: bool) {
    put_int(
        out,
        0b0010_0000 | if sensitive { 0x10 } else { 0 },
        3,
        name.len() as u64,
    );
    out.extend_from_slice(name);
    put_int(out, 0, 7, value.len() as u64);
    out.extend_from_slice(value);
}

/// Encodes one field line, using the static table where it matches.
pub fn field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    match name_index(name) {
        Some(first) => named(out, first, value),
        None => literal(out, name, value),
    }
}

/// [`field`] for the name of the static entry `first`, which [`name_index`]
/// has found: an indexed line where the table also has the value.
pub fn named(out: &mut Vec<u8>, first: usize, value: &[u8]) {
    match lookup::exact(first, value) {
        Some(index) => indexed(out, index),
        None => name_ref(out, first, value),
    }
}

/// `:status` as a static reference where the table has the code.
pub fn status(out: &mut Vec<u8>, status: u16) {
    match lookup::status(status) {
        Some(index) => indexed(out, index),
        None => other_status(out, status),
    }
}

/// Apart, so that the usual codes do not pay for its stack frame.
#[inline(never)]
fn other_status(out: &mut Vec<u8>, status: u16) {
    const STATUS: usize = name_index(b":status").unwrap();
    let status = status.min(999);
    let digit = |power| b'0' + (status / power % 10) as u8;
    name_ref(out, STATUS, &[digit(100), digit(10), digit(1)]);
}

mod lookup;
mod static_table;
pub use lookup::name_index;
pub use static_table::*;

#[cfg(test)]
mod tests;
