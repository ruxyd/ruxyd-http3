//! What must hold for every input. `tests/mutations.rs` runs these checks on
//! random and mutated input with a fixed seed, and `fuzz/` lets libFuzzer look
//! for inputs that break them. Each takes its settings from the first bytes.
use ruxyd_http3::{
    BodyEvent, BodyStream, ConnectionError, ControlStream, HeadersFrame, Limits, Priority,
    QpackStream, RequestError, RequestStream, UniKind, UniStream, encode_settings,
    qpack::{self, DecodeError, Fields},
    varint,
};

/// Bytes in front of a message.
pub const SETTINGS: usize = 2;

struct Settings {
    flags: u8,
    /// Length of the pieces a message is cut into.
    piece: usize,
}

impl Settings {
    fn take(data: &[u8]) -> Option<(Self, &[u8])> {
        let (&[flags, piece], message) = data.split_first_chunk::<SETTINGS>()?;
        let piece = 1 + usize::from(piece % 32);
        Some((Self { flags, piece }, message))
    }

    fn limits(&self) -> Limits {
        let browser_targets = self.flags & 2 != 0;
        if self.flags & 1 != 0 {
            Limits {
                max_field_section: 200,
                max_headers_frame: 100,
                max_fields: 6,
                max_control_frame: 16,
                browser_targets,
            }
        } else {
            Limits {
                browser_targets,
                ..Limits::default()
            }
        }
    }
}

/// The scope and the code of an error: what the peer sees of it.
fn verdict(error: RequestError) -> String {
    match error {
        RequestError::Connection(error) => format!("connection {:#x}", error.code),
        RequestError::Malformed(_) => "malformed".to_owned(),
        RequestError::TooLarge => "too large".to_owned(),
        RequestError::Incomplete => "incomplete".to_owned(),
    }
}

/// What a request stream gave, in order.
#[derive(Debug, Default, PartialEq)]
struct Request {
    /// Fields of the head, the pseudo-fields first.
    head: Vec<(Vec<u8>, Vec<u8>)>,
    content: Vec<u8>,
    trailers: Option<Vec<(Vec<u8>, Vec<u8>)>>,
    error: Option<String>,
}

/// Reads a whole request stream in pieces, taking `credit` bytes at a time.
fn read(wire: &[u8], limits: Limits, piece: usize, credit: usize) -> Request {
    let mut request = Request::default();
    let mut head = RequestStream::new(limits);
    let mut body = None;
    let mut pieces = wire.chunks(piece).peekable();
    // An empty stream still has its end.
    let mut next = Some(pieces.next().unwrap_or_default());
    while let Some(mut data) = next {
        let fin = pieces.peek().is_none();
        if body.is_none() {
            match head.feed_counted(data, fin) {
                Ok((used, None)) => assert_eq!(used, data.len()),
                Ok((used, Some(head))) => {
                    check_head(&head, &limits);
                    let pseudo = [
                        (&b":method"[..], Some(head.method())),
                        (b":scheme", head.scheme()),
                        (b":authority", head.authority()),
                        (b":path", head.path()),
                    ];
                    request.head = pseudo
                        .into_iter()
                        .filter_map(|(name, value)| Some((name, value?)))
                        .chain(head.fields())
                        .map(|(name, value)| (name.to_vec(), value.to_vec()))
                        .collect();
                    data = &data[used..];
                    body = Some(BodyStream::new(limits));
                }
                Err(error) => {
                    request.error = Some(verdict(error));
                    return request;
                }
            }
        }
        if let Some(body) = &mut body {
            loop {
                match body.next(data, credit) {
                    Ok((used, BodyEvent::More)) => {
                        assert_eq!(used, data.len(), "input left with credit");
                        break;
                    }
                    Ok((used, BodyEvent::Data(part))) => {
                        assert!(!part.is_empty() && part.len() <= credit && used >= part.len());
                        request.content.extend_from_slice(part);
                        data = &data[used..];
                    }
                    Ok((used, BodyEvent::Trailers(fields))) => {
                        assert!(request.trailers.is_none(), "second trailers");
                        assert!(fields.len() <= limits.max_fields);
                        for (name, value) in &fields {
                            check_field(name, value);
                        }
                        request.trailers = Some(fields);
                        data = &data[used..];
                    }
                    Err(error) => {
                        request.error = Some(verdict(error));
                        return request;
                    }
                }
            }
            if fin {
                request.error = body.finish().err().map(verdict);
            }
        }
        next = pieces.next();
    }
    request
}

/// A regular field as RFC 9114 section 4.2 and RFC 9110 section 5.5 allow it.
fn check_field(name: &[u8], value: &[u8]) {
    assert!(!name.is_empty());
    assert!(
        name.iter()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase() && *b != b':')
    );
    assert!(!value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)));
    // Cookie lines are joined with "; " (RFC 9114 section 4.2.1), also when
    // one of them is empty.
    if name != b"cookie" {
        assert_eq!(value, value.trim_ascii());
    }
}

fn check_head(head: &ruxyd_http3::Head, limits: &Limits) {
    assert!(!head.method().is_empty());
    if head.method() != b"CONNECT" {
        assert!(head.scheme().is_some() && head.path().is_some_and(|path| !path.is_empty()));
    }
    for value in [head.scheme(), head.authority(), head.path()] {
        assert!(value.unwrap_or_default().iter().all(u8::is_ascii_graphic));
    }
    let mut count = 0;
    for (name, value) in head.fields() {
        check_field(name, value);
        let hop = [&b"connection"[..], b"transfer-encoding", b"upgrade"];
        assert!(!hop.contains(&name), "connection-specific field");
        count += 1;
    }
    assert!(count < limits.max_fields);
}

/// A request stream gives the same however it is cut.
pub fn request(data: &[u8]) {
    if let Some((settings, wire)) = Settings::take(data) {
        let limits = settings.limits();
        let whole = read(wire, limits, usize::MAX, usize::MAX);
        let credit = 1 + usize::from(settings.flags >> 2);
        assert_eq!(whole, read(wire, limits, settings.piece, credit));
    }
}

/// A field section within the limits is what the encoder writes for it.
pub fn qpack(data: &[u8]) {
    let Some((settings, block)) = Settings::take(data) else {
        return;
    };
    let limits = settings.limits();
    let mut fields = Fields::default();
    match qpack::decode(block, &limits, &mut fields) {
        Ok(()) => {}
        Err(DecodeError::TooLarge) => return,
        Err(DecodeError::Connection(error)) => {
            return assert_eq!(error.code, ruxyd_http3::code::QPACK_DECOMPRESSION_FAILED);
        }
    }
    assert!(block.len() as u64 <= limits.max_headers_frame);
    assert!(fields.len() <= limits.max_fields);
    let size: usize = fields.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
    assert!(size as u64 <= limits.max_field_section);
    let mut encoded = Vec::new();
    qpack::begin(&mut encoded);
    for (index, (name, value)) in fields.iter().enumerate() {
        if fields.is_sensitive(index) {
            qpack::literal_sensitive(&mut encoded, name, value, true);
        } else {
            qpack::field(&mut encoded, name, value);
        }
    }
    let wide = Limits {
        max_headers_frame: u64::MAX,
        ..limits
    };
    let mut again = Fields::default();
    qpack::decode(&encoded, &wide, &mut again).expect("the encoder's own section");
    assert_eq!(again, fields);
}

/// A unidirectional stream of the peer: what it announced, and its error.
fn uni(wire: &[u8], limits: Limits, piece: usize, fin: bool) -> (String, Option<ConnectionError>) {
    enum Stream {
        Type(UniStream),
        Control(ControlStream),
        Qpack(QpackStream),
    }
    let mut events = Vec::new();
    let mut kind = None;
    let mut stream = Stream::Type(UniStream::default());
    let mut error = None;
    let mut pieces = wire.chunks(piece).peekable();
    'stream: while let Some(mut data) = pieces.next() {
        let fin = fin && pieces.peek().is_none();
        if let Stream::Type(opening) = &mut stream {
            let (used, found) = opening.feed(data);
            assert!(used <= data.len());
            let Some(found) = found else {
                assert_eq!(used, data.len());
                continue;
            };
            data = &data[used..];
            kind = Some(found);
            stream = match found {
                UniKind::Control => Stream::Control(ControlStream::new(limits)),
                UniKind::QpackEncoder => Stream::Qpack(QpackStream::encoder()),
                UniKind::QpackDecoder => Stream::Qpack(QpackStream::decoder()),
                UniKind::Push | UniKind::Other(_) => break 'stream,
            };
        }
        let result = match &mut stream {
            Stream::Type(_) => unreachable!("replaced above"),
            Stream::Control(control) => control.feed(data, fin, &mut events),
            Stream::Qpack(qpack) => qpack.feed(data, fin),
        };
        if let Err(found) = result {
            error = Some(found);
            break;
        }
        assert!(!fin, "a critical stream has no end");
    }
    (format!("{kind:?} {events:?}"), error)
}

/// The peer's control and QPACK streams, however they are cut.
pub fn streams(data: &[u8]) {
    if let Some((settings, wire)) = Settings::take(data) {
        let limits = settings.limits();
        let fin = settings.flags & 4 != 0;
        assert_eq!(
            uni(wire, limits, usize::MAX, fin),
            uni(wire, limits, settings.piece, fin)
        );
    }
}

/// Values without a stream around them.
pub fn values(data: &[u8]) {
    if let Some((value, used)) = varint::decode(data) {
        assert!(value <= varint::MAX && used <= data.len());
        let mut encoded = Vec::new();
        varint::encode(value, &mut encoded);
        assert!(encoded.len() == varint::len(value) && encoded.len() <= used);
        assert_eq!(varint::decode(&encoded), Some((value, encoded.len())));
    }
    let priority = Priority::parse(data);
    assert!(priority.urgency <= 7);
    match Priority::parse_dictionary(data) {
        Some(parsed) => assert_eq!(parsed, priority),
        None => assert_eq!(priority, Priority::default()),
    }
}

fn section(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    qpack::begin(&mut block);
    for (name, value) in fields {
        qpack::field(&mut block, name.as_bytes(), value.as_bytes());
    }
    qpack::literal(&mut block, b"user-agent", b"fuzz");
    block
}

fn headers(block: &[u8]) -> Vec<u8> {
    let mut frame = HeadersFrame::with_capacity(block.len());
    frame.section().extend_from_slice(block);
    frame.finish()
}

/// The seeds are valid messages, so that the checks above see all of one.
pub fn seeds_are_whole() {
    for wire in request_seeds() {
        let request = read(&wire, Limits::default(), usize::MAX, usize::MAX);
        assert!(request.error.is_none() && !request.head.is_empty());
        assert_eq!(request.content.is_empty(), request.trailers.is_none());
    }
    for block in qpack_seeds() {
        let result = qpack::decode(&block, &Limits::default(), &mut Fields::default());
        assert_eq!(result, Ok(()));
    }
    for wire in stream_seeds() {
        let (_, error) = uni(&wire, Limits::default(), usize::MAX, false);
        assert_eq!(error, None, "{wire:x?}");
    }
    for value in value_seeds() {
        assert!(Priority::parse_dictionary(&value).is_some());
    }
}

/// Messages to start from, each for one check.
pub fn request_seeds() -> Vec<Vec<u8>> {
    let get = headers(&section(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "a"),
        (":path", "/x?y"),
    ]));
    let post = headers(&section(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "a"),
        (":path", "/"),
        ("content-length", "5"),
        ("cookie", "a=b"),
    ]));
    let connect = headers(&section(&[(":method", "CONNECT"), (":authority", "a:443")]));
    let mut trailers = Vec::new();
    qpack::begin(&mut trailers);
    qpack::literal(&mut trailers, b"x-sum", b"1");
    // DATA, a reserved frame (RFC 9114 section 7.2.8) and trailers.
    let upload = [
        &post[..],
        b"\x00\x03hel",
        b"\x21\x02..",
        b"\x00\x02lo",
        &headers(&trailers),
    ]
    .concat();
    vec![get, upload, connect]
}

pub fn qpack_seeds() -> Vec<Vec<u8>> {
    vec![
        section(&[(":method", "GET"), (":path", "/"), ("accept", "*/*")]),
        // A static name, and a literal name with a Huffman-coded value.
        b"\x00\x00\x51\x02/a\x23x-a\x81\x1f".to_vec(),
    ]
}

pub fn stream_seeds() -> Vec<Vec<u8>> {
    let settings = encode_settings(&Limits::default());
    let mut control = settings.clone();
    // GOAWAY, MAX_PUSH_ID and a priority update for stream 0.
    control.extend(b"\x07\x01\x04\x0d\x01\x05");
    varint::encode(0xf0700, &mut control);
    control.extend(b"\x04\x00u=1");
    vec![
        settings,
        control,
        b"\x02\x20".to_vec(),
        b"\x03\x44".to_vec(),
    ]
}

pub fn value_seeds() -> Vec<Vec<u8>> {
    let text = [&b"u=5, i"[..], b"u=3;a=\"b\", i=?0, x=(1 2.5 :YQ==:);q"];
    text.map(<[u8]>::to_vec).into()
}
