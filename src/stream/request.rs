//! Request streams: frames up to the HEADERS frame.
use super::*;

/// Reads a frame header (type, length) split across any number of feeds.
#[derive(Default, Debug)]
pub(super) struct FrameHeader {
    pub(super) buf: [u8; 16],
    pub(super) len: usize,
}

impl FrameHeader {
    /// Consumes from `data`; returns the bytes used and, once complete, the
    /// frame type and payload length.
    pub(super) fn feed(&mut self, data: &[u8]) -> (usize, Option<(u64, u64)>) {
        let take = (self.buf.len() - self.len).min(data.len());
        self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
        let have = self.len + take;
        if let Some((kind, a)) = varint::decode(&self.buf[..have]) {
            if let Some((length, b)) = varint::decode(&self.buf[a..have]) {
                let used = a + b - self.len;
                self.len = 0;
                return (used, Some((kind, length)));
            }
        }
        self.len = have;
        (take, None)
    }
}

/// What a request stream yields.
#[derive(Debug)]
pub enum RequestError {
    /// Close the connection.
    Connection(ConnectionError),
    /// Malformed request: reset the stream with H3_MESSAGE_ERROR.
    Malformed(&'static str),
    /// The field section is over the limits: answer 431 (or reset).
    TooLarge,
    /// The stream ended before a complete head or body frame:
    /// H3_REQUEST_INCOMPLETE.
    Incomplete,
}

impl From<ConnectionError> for RequestError {
    fn from(e: ConnectionError) -> Self {
        Self::Connection(e)
    }
}

#[derive(Debug)]
pub(super) enum RequestState {
    Header(FrameHeader),
    /// Unknown frame before HEADERS: bytes left to skip.
    Skip(u64),
    /// HEADERS payload being collected.
    Headers(Vec<u8>, usize),
    Done,
}

/// The request stream up to and including its HEADERS frame. Content and
/// trailers after it belong to [`BodyStream`]; for requests answered from
/// the head alone the glue stops reading instead (STOP_SENDING with
/// H3_NO_ERROR).
#[derive(Debug)]
pub struct RequestStream {
    pub(super) limits: Limits,
    pub(super) state: RequestState,
    budget: crate::NoProgressBudget,
}

impl RequestStream {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: RequestState::Header(FrameHeader::default()),
            budget: crate::NoProgressBudget::default(),
        }
    }

    /// Feeds stream bytes in order (`fin` with the last). Returns the head
    /// once the HEADERS frame is complete and valid; later calls are no-ops.
    /// Use [`Self::feed_counted`] if the input may also contain body bytes.
    /// After an error, discard this parser and apply the error's scope.
    pub fn feed(&mut self, data: &[u8], fin: bool) -> Result<Option<Head>, RequestError> {
        self.feed_counted(data, fin).map(|(_, head)| head)
    }

    /// Like [`Self::feed`], also returning how many bytes of `data` belong
    /// to the head: with the head, the rest is the start of the content
    /// (for [`BodyStream`]); without it, all of `data` was consumed.
    pub fn feed_counted(
        &mut self,
        data: &[u8],
        fin: bool,
    ) -> Result<(usize, Option<Head>), RequestError> {
        let mut budget = std::mem::take(&mut self.budget);
        let result = self.feed_counted_with_budget(data, fin, &mut budget);
        self.budget = budget;
        result
    }

    /// Uses the connection's shared no-progress budget across stream types.
    pub fn feed_counted_with_budget(
        &mut self,
        mut data: &[u8],
        fin: bool,
        budget: &mut crate::NoProgressBudget,
    ) -> Result<(usize, Option<Head>), RequestError> {
        let total = data.len();
        loop {
            match &mut self.state {
                RequestState::Done => return Ok((0, None)),
                RequestState::Header(header) => {
                    if data.is_empty() {
                        return if fin {
                            Err(if header.len == 0 {
                                RequestError::Incomplete
                            } else {
                                conn(code::H3_FRAME_ERROR, "truncated request frame").into()
                            })
                        } else {
                            Ok((total, None))
                        };
                    }
                    let (used, frame) = header.feed(data);
                    data = &data[used..];
                    let Some((kind, length)) = frame else {
                        continue;
                    };
                    request_stream_frame(kind)?;
                    self.state = match kind {
                        HEADERS => {
                            let Some(length) = buffered_len(length, self.limits.max_headers_frame)
                            else {
                                self.state = RequestState::Done;
                                return Err(RequestError::TooLarge);
                            };
                            RequestState::Headers(Vec::with_capacity(length), length)
                        }
                        DATA => {
                            return Err(
                                conn(code::H3_FRAME_UNEXPECTED, "DATA before HEADERS").into()
                            );
                        }
                        _ => {
                            budget.no_progress()?;
                            RequestState::Skip(length)
                        }
                    };
                }
                RequestState::Skip(left) => {
                    let n = (*left).min(data.len() as u64);
                    *left -= n;
                    data = &data[n as usize..];
                    if *left == 0 {
                        self.state = RequestState::Header(FrameHeader::default());
                    } else if data.is_empty() {
                        return if fin {
                            Err(conn(code::H3_FRAME_ERROR, "truncated request frame").into())
                        } else {
                            Ok((total, None))
                        };
                    }
                }
                RequestState::Headers(buf, length) => {
                    let n = (*length - buf.len()).min(data.len());
                    buf.extend_from_slice(&data[..n]);
                    let rest = data.len() - n;
                    if buf.len() < *length {
                        return if fin {
                            Err(conn(code::H3_FRAME_ERROR, "truncated HEADERS frame").into())
                        } else {
                            Ok((total, None))
                        };
                    }
                    let block = std::mem::take(buf);
                    self.state = RequestState::Done;
                    let mut fields = Fields::default();
                    match qpack::decode(&block, &self.limits, &mut fields) {
                        Ok(()) => {}
                        Err(DecodeError::TooLarge) => return Err(RequestError::TooLarge),
                        Err(DecodeError::Connection(e)) => return Err(e.into()),
                    }
                    let head = Head::validate(fields, self.limits.browser_targets)?;
                    budget.progress();
                    return Ok((total - rest, Some(head)));
                }
            }
        }
    }
}
