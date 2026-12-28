//! The control stream: SETTINGS, GOAWAY, MAX_PUSH_ID and PRIORITY_UPDATE
//! (RFC 9114 section 6.2.1, RFC 9218 section 7).
use super::*;

/// The peer's SETTINGS (section 7.2.4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub max_field_section_size: Option<u64>,
    pub qpack_max_table_capacity: u64,
    pub qpack_blocked_streams: u64,
}

pub(super) fn parse_settings(mut payload: &[u8]) -> Result<Settings, ConnectionError> {
    let bad = |reason| conn(code::H3_SETTINGS_ERROR, reason);
    let mut settings = Settings::default();
    let mut seen = Vec::new();
    while !payload.is_empty() {
        let (id, a) =
            varint::decode(payload).ok_or(conn(code::H3_FRAME_ERROR, "truncated setting"))?;
        let (value, b) =
            varint::decode(&payload[a..]).ok_or(conn(code::H3_FRAME_ERROR, "truncated setting"))?;
        payload = &payload[a + b..];
        seen.push(id);
        match id {
            0x00 | 0x02 | 0x03 | 0x04 | 0x05 => return Err(bad("reserved HTTP/2 setting")),
            0x01 => settings.qpack_max_table_capacity = value,
            0x06 => settings.max_field_section_size = Some(value),
            0x07 => settings.qpack_blocked_streams = value,
            // ENABLE_CONNECT_PROTOCOL (RFC 9220), H3_DATAGRAM (RFC 9297).
            0x08 | 0x33 if value > 1 => return Err(bad("boolean setting above 1")),
            _ => {}
        }
    }
    seen.sort_unstable();
    if seen.windows(2).any(|w| w[0] == w[1]) {
        return Err(bad("duplicate setting"));
    }
    Ok(settings)
}

/// The peer's control stream, after its stream type (section 6.2.1).
/// The caller permits only one such stream per connection and applies
/// connection-wide GOAWAY/stream-ID state to the emitted events.
#[derive(Debug)]
pub struct ControlStream {
    pub(super) limits: Limits,
    pub(super) state: ControlState,
    pub(super) settings: Option<Settings>,
    goaway: Option<u64>,
    max_push_id: Option<u64>,
    budget: crate::NoProgressBudget,
}

/// Something the peer's control stream announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlEvent {
    Settings(Settings),
    /// GOAWAY from a client carries a push ID (section 5.2).
    GoAway(u64),
    /// RFC 9218 PRIORITY_UPDATE for a request stream (any state).
    PriorityUpdate {
        stream_id: u64,
        priority: Priority,
    },
}

impl ControlStream {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: ControlState::Header(FrameHeader::default()),
            settings: None,
            goaway: None,
            max_push_id: None,
            budget: crate::NoProgressBudget::default(),
        }
    }

    pub fn settings(&self) -> Option<Settings> {
        self.settings
    }

    /// Feeds control stream bytes; events are appended to `events`. The
    /// control stream is critical: its end is a connection error.
    /// The caller drains/bounds `events`, limits work per input batch, and
    /// discards this parser after an error.
    pub fn feed(
        &mut self,
        data: &[u8],
        fin: bool,
        events: &mut Vec<ControlEvent>,
    ) -> Result<(), ConnectionError> {
        let mut budget = std::mem::take(&mut self.budget);
        let result = self.feed_with_budget(data, fin, events, &mut budget);
        self.budget = budget;
        result
    }

    /// Applies the connection-wide budget before allocating/queuing work.
    pub fn feed_with_budget(
        &mut self,
        mut data: &[u8],
        fin: bool,
        events: &mut Vec<ControlEvent>,
        budget: &mut crate::NoProgressBudget,
    ) -> Result<(), ConnectionError> {
        while !data.is_empty() {
            match &mut self.state {
                ControlState::Header(header) => {
                    let (used, frame) = header.feed(data);
                    data = &data[used..];
                    let Some((kind, length)) = frame else {
                        continue;
                    };
                    if self.settings.is_none() && kind != SETTINGS {
                        return Err(conn(
                            code::H3_MISSING_SETTINGS,
                            "first control frame is not SETTINGS",
                        ));
                    }
                    if kind != SETTINGS {
                        budget.no_progress()?;
                    }
                    self.state = match kind {
                        SETTINGS if self.settings.is_some() => {
                            return Err(conn(code::H3_FRAME_UNEXPECTED, "second SETTINGS"));
                        }
                        SETTINGS
                        | GOAWAY
                        | MAX_PUSH_ID
                        | CANCEL_PUSH
                        | PRIORITY_UPDATE_REQUEST
                        | PRIORITY_UPDATE_PUSH => {
                            let length = buffered_len(length, self.limits.max_control_frame)
                                .ok_or(conn(code::H3_EXCESSIVE_LOAD, "control frame too large"))?;
                            ControlState::Payload(kind, Vec::with_capacity(length), length)
                        }
                        DATA | HEADERS | PUSH_PROMISE => {
                            return Err(conn(
                                code::H3_FRAME_UNEXPECTED,
                                "frame not allowed on control stream",
                            ));
                        }
                        k if reserved_h2_frame(k) => {
                            return Err(conn(code::H3_FRAME_UNEXPECTED, "reserved frame type"));
                        }
                        _ => ControlState::Skip(length),
                    };
                    if let ControlState::Payload(kind, _, 0) = self.state {
                        self.frame(kind, &[], events)?;
                        if kind == SETTINGS {
                            budget.progress();
                        }
                        self.state = ControlState::Header(FrameHeader::default());
                    }
                }
                ControlState::Skip(left) => {
                    let n = (*left).min(data.len() as u64);
                    *left -= n;
                    data = &data[n as usize..];
                    if *left == 0 {
                        self.state = ControlState::Header(FrameHeader::default());
                    }
                }
                ControlState::Payload(kind, buf, length) => {
                    let n = (*length - buf.len()).min(data.len());
                    buf.extend_from_slice(&data[..n]);
                    data = &data[n..];
                    if buf.len() == *length {
                        let (kind, payload) = (*kind, std::mem::take(buf));
                        self.frame(kind, &payload, events)?;
                        if kind == SETTINGS {
                            budget.progress();
                        }
                        self.state = ControlState::Header(FrameHeader::default());
                    }
                }
            }
        }
        if fin {
            return Err(conn(
                code::H3_CLOSED_CRITICAL_STREAM,
                "control stream closed",
            ));
        }
        Ok(())
    }

    pub(super) fn frame(
        &mut self,
        kind: u64,
        payload: &[u8],
        events: &mut Vec<ControlEvent>,
    ) -> Result<(), ConnectionError> {
        let single = |payload: &[u8]| match varint::decode(payload) {
            Some((value, n)) if n == payload.len() => Ok(value),
            _ => Err(conn(code::H3_FRAME_ERROR, "malformed frame payload")),
        };
        match kind {
            SETTINGS => {
                let settings = parse_settings(payload)?;
                self.settings = Some(settings);
                events.push(ControlEvent::Settings(settings));
            }
            GOAWAY => {
                let id = single(payload)?;
                if self.goaway.is_some_and(|previous| id > previous) {
                    return Err(conn(code::H3_ID_ERROR, "increasing GOAWAY push ID"));
                }
                self.goaway = Some(id);
                events.push(ControlEvent::GoAway(id));
            }
            MAX_PUSH_ID => {
                let id = single(payload)?;
                if self.max_push_id.is_some_and(|previous| id < previous) {
                    return Err(conn(code::H3_ID_ERROR, "decreasing MAX_PUSH_ID"));
                }
                self.max_push_id = Some(id);
            }
            CANCEL_PUSH => {
                single(payload)?;
                // No PUSH_PROMISE has ever been sent on this connection.
                return Err(conn(
                    code::H3_ID_ERROR,
                    "CANCEL_PUSH for an unpromised push",
                ));
            }
            PRIORITY_UPDATE_REQUEST | PRIORITY_UPDATE_PUSH => {
                let (id, n) = varint::decode(payload)
                    .ok_or(conn(code::H3_FRAME_ERROR, "truncated PRIORITY_UPDATE"))?;
                // RFC 9218 section 7.2: the element must be a client-initiated
                // bidirectional stream; no push IDs exist on this connection.
                if kind == PRIORITY_UPDATE_PUSH || id % 4 != 0 {
                    return Err(conn(
                        code::H3_ID_ERROR,
                        "PRIORITY_UPDATE for an invalid element",
                    ));
                }
                if let Some(priority) = Priority::parse_dictionary(&payload[n..]) {
                    events.push(ControlEvent::PriorityUpdate {
                        stream_id: id,
                        priority,
                    });
                }
            }
            _ => unreachable!("only buffered frame kinds reach here"),
        }
        Ok(())
    }
}
