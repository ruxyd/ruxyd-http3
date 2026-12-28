//! Request content after the head: DATA frames and trailers.
use super::*;

/// What [`BodyStream::next`] found at the front of its input.
#[derive(Debug, PartialEq, Eq)]
pub enum BodyEvent<'a> {
    /// Request content (part of a DATA frame payload).
    Data(&'a [u8]),
    /// The trailer section: validated regular fields in order.
    Trailers(Vec<(Vec<u8>, Vec<u8>)>),
    /// Nothing more can be taken from this input now: it is consumed, or
    /// content is held back by a `limit` of zero.
    More,
}

#[derive(Debug)]
pub(super) enum BodyState {
    Header(FrameHeader),
    Data(u64),
    Skip(u64),
    Trailers(Vec<u8>, usize),
}

/// The request stream after its HEADERS frame (RFC 9114 section 4.1):
/// DATA frames, then optionally one trailing HEADERS frame; unknown frame
/// types are skipped, control and reserved frames are connection errors.
/// Content is handed out by reference and only as far as the caller's
/// credit allows, so nothing but a bounded trailer block is buffered.
/// The caller enforces total body size, Content-Length and trailer policy.
/// Discard the parser after an error.
#[derive(Debug)]
pub struct BodyStream {
    pub(super) limits: Limits,
    pub(super) state: BodyState,
    pub(super) trailers: bool,
    budget: crate::NoProgressBudget,
    trailer_sensitive: Vec<bool>,
}

impl BodyStream {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: BodyState::Header(FrameHeader::default()),
            trailers: false,
            budget: crate::NoProgressBudget::default(),
            trailer_sensitive: Vec::new(),
        }
    }

    /// Parses from the front of `data`, releasing at most `limit` content
    /// bytes. Returns the bytes consumed and what they produced; call again
    /// with the rest until it yields [`BodyEvent::More`]. A zero credit may
    /// leave DATA unconsumed; do not spin on the same input without credit.
    pub fn next<'a>(
        &mut self,
        data: &'a [u8],
        limit: usize,
    ) -> Result<(usize, BodyEvent<'a>), RequestError> {
        let mut budget = std::mem::take(&mut self.budget);
        let result = self.next_with_budget(data, limit, &mut budget);
        self.budget = budget;
        result
    }

    /// Uses one budget for all streams in the connection.
    pub fn next_with_budget<'a>(
        &mut self,
        data: &'a [u8],
        limit: usize,
        budget: &mut crate::NoProgressBudget,
    ) -> Result<(usize, BodyEvent<'a>), RequestError> {
        let mut used = 0;
        loop {
            let rest = &data[used..];
            match &mut self.state {
                BodyState::Header(header) => {
                    if rest.is_empty() {
                        return Ok((used, BodyEvent::More));
                    }
                    let (n, frame) = header.feed(rest);
                    used += n;
                    let Some((kind, length)) = frame else {
                        continue;
                    };
                    request_stream_frame(kind)?;
                    self.state = match kind {
                        DATA | HEADERS if self.trailers => {
                            return Err(
                                conn(code::H3_FRAME_UNEXPECTED, "frame after trailers").into()
                            );
                        }
                        DATA => {
                            if length == 0 {
                                budget.no_progress()?;
                            }
                            BodyState::Data(length)
                        }
                        HEADERS => {
                            let length = buffered_len(length, self.limits.max_headers_frame)
                                .ok_or(RequestError::TooLarge)?;
                            BodyState::Trailers(Vec::with_capacity(length), length)
                        }
                        _ => {
                            budget.no_progress()?;
                            BodyState::Skip(length)
                        }
                    };
                    if matches!(self.state, BodyState::Data(0) | BodyState::Skip(0)) {
                        self.state = BodyState::Header(FrameHeader::default());
                    }
                }
                BodyState::Data(left) => {
                    if rest.is_empty() || limit == 0 {
                        return Ok((used, BodyEvent::More));
                    }
                    let n = (*left).min(rest.len() as u64).min(limit as u64) as usize;
                    *left -= n as u64;
                    if *left == 0 {
                        self.state = BodyState::Header(FrameHeader::default());
                    }
                    budget.progress();
                    return Ok((used + n, BodyEvent::Data(&rest[..n])));
                }
                BodyState::Skip(left) => {
                    let n = (*left).min(rest.len() as u64);
                    *left -= n;
                    used += n as usize;
                    if *left != 0 {
                        return Ok((used, BodyEvent::More));
                    }
                    self.state = BodyState::Header(FrameHeader::default());
                }
                BodyState::Trailers(buf, length) => {
                    let n = (*length - buf.len()).min(rest.len());
                    buf.extend_from_slice(&rest[..n]);
                    used += n;
                    if buf.len() < *length {
                        return Ok((used, BodyEvent::More));
                    }
                    let block = std::mem::take(buf);
                    self.state = BodyState::Header(FrameHeader::default());
                    self.trailers = true;
                    let mut fields = Fields::default();
                    match qpack::decode(&block, &self.limits, &mut fields) {
                        Ok(()) => {}
                        Err(DecodeError::TooLarge) => return Err(RequestError::TooLarge),
                        Err(DecodeError::Connection(e)) => return Err(e.into()),
                    }
                    let mut out = Vec::with_capacity(fields.len());
                    self.trailer_sensitive.clear();
                    for (i, (name, value)) in fields.iter().enumerate() {
                        // Pseudo-headers are not allowed in trailers.
                        if name.is_empty()
                            || !name.iter().all(|&b| is_tchar_lower(b))
                            || !valid_value(value)
                        {
                            return Err(RequestError::Malformed("invalid trailer field"));
                        }
                        out.push((name.to_vec(), value.to_vec()));
                        self.trailer_sensitive.push(fields.is_sensitive(i));
                    }
                    return Ok((used, BodyEvent::Trailers(out)));
                }
            }
        }
    }

    /// Never-indexed property of line `index` in the last trailer event.
    /// Retained for the parser's lifetime; false outside the emitted lines.
    pub fn trailer_sensitive(&self, index: usize) -> bool {
        self.trailer_sensitive.get(index).copied().unwrap_or(false)
    }

    /// The stream ended (FIN): an error if it ended inside a frame.
    /// Does not check Content-Length or an aggregate body-size limit.
    pub fn finish(&self) -> Result<(), RequestError> {
        match &self.state {
            BodyState::Header(header) if header.len == 0 => Ok(()),
            _ => Err(conn(code::H3_FRAME_ERROR, "truncated request frame").into()),
        }
    }
}
