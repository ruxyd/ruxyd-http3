use super::*;
use crate::qpack;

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

#[test]
fn a_headers_frame_has_the_shortest_length_whatever_its_size() {
    for length in [0usize, 1, 63, 64, 16_383, 16_384, 70_000] {
        let section: Vec<u8> = (0..length).map(|n| n as u8).collect();
        let mut expected = Vec::new();
        varint::encode(HEADERS, &mut expected);
        varint::encode(length as u64, &mut expected);
        expected.extend_from_slice(&section);
        let mut frame = Vec::new();
        encode_headers(&section, &mut frame);
        assert_eq!(frame, expected, "{length}");
    }
}

#[test]
fn a_control_character_is_found_wherever_it_is() {
    for length in 0..40 {
        let clean = vec![b'a'; length];
        assert!(super::head::valid_value(&clean));
        for at in 0..length {
            for (byte, valid) in [(0u8, false), (0x1f, false), (0x7f, false), (0x80, true)] {
                let mut value = clean.clone();
                value[at] = byte;
                assert_eq!(
                    super::head::valid_value(&value),
                    valid,
                    "{byte} {at}/{length}"
                );
            }
        }
    }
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

fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut f = GET.to_vec();
    f.extend_from_slice(extra);
    f
}

#[test]
fn request_head_in_any_split() {
    let mut frame = Vec::new();
    // Unknown (grease) frame first: skipped.
    varint::encode(0x21, &mut frame);
    varint::encode(3, &mut frame);
    frame.extend_from_slice(b"abc");
    frame.extend_from_slice(&headers_frame(&with(&[
        ("accept", "*/*"),
        ("user-agent", "t"),
    ])));
    for split in 1..frame.len() {
        let mut p = RequestStream::new(Limits::default());
        assert!(
            p.feed(&frame[..split], false).unwrap().is_none(),
            "split {split}"
        );
        let head = p.feed(&frame[split..], false).unwrap().expect("head");
        assert_eq!(head.method(), b"GET");
        assert_eq!(head.path(), Some(&b"/static/1k.bin?x=1"[..]));
        assert_eq!(head.authority(), Some(&b"localhost"[..]));
        assert_eq!(head.field(b"accept"), Some(&b"*/*"[..]));
        assert_eq!(head.fields().count(), 2);
        // Later bytes (DATA, trailers) are not parsed.
        assert!(p.feed(b"\x00\x05hello", true).unwrap().is_none());
    }
}

#[test]
fn incomplete_and_unexpected_frames() {
    let frame = headers_frame(&GET);
    assert!(matches!(
        parse(&frame[..frame.len() - 1], true),
        Err(RequestError::Connection(e)) if e.code == code::H3_FRAME_ERROR
    ));
    assert!(matches!(parse(&[], true), Err(RequestError::Incomplete)));
    for kind in [0x00u8, 0x03, 0x04, 0x05, 0x07, 0x0d, 0x02, 0x06, 0x08, 0x09] {
        match parse(&[kind, 0x00], false) {
            Err(RequestError::Connection(e)) => {
                assert_eq!(e.code, code::H3_FRAME_UNEXPECTED, "{kind:#x}")
            }
            other => panic!("{kind:#x}: {other:?}"),
        }
    }
}

#[test]
fn headers_frame_bounds() {
    let limits = Limits {
        max_headers_frame: 64,
        ..Limits::default()
    };
    let mut frame = Vec::new();
    varint::encode(0x01, &mut frame);
    varint::encode(65, &mut frame);
    assert!(matches!(
        RequestStream::new(limits).feed(&frame, false),
        Err(RequestError::TooLarge)
    ));
    // Decoded size over the field section limit.
    let limits = Limits {
        max_field_section: 200,
        ..Limits::default()
    };
    let big = "v".repeat(100);
    let fields = with(&[("x-a", Box::leak(big.into_boxed_str()))]);
    assert!(matches!(
        RequestStream::new(limits).feed(&headers_frame(&fields), false),
        Err(RequestError::TooLarge)
    ));
    // Dynamic table reference in the block: connection error.
    let mut frame = Vec::new();
    encode_headers(&[0x01, 0x00], &mut frame);
    match parse(&frame, false) {
        Err(RequestError::Connection(e)) => assert_eq!(e.code, code::QPACK_DECOMPRESSION_FAILED),
        other => panic!("{other:?}"),
    }
}

#[test]
fn malformed_requests() {
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![(":scheme", "https"), (":authority", "a"), (":path", "/")],
        vec![(":method", "GET"), (":authority", "a"), (":path", "/")],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
        ],
        vec![(":method", "GET"), (":scheme", "https"), (":path", "/")],
        with(&[(":method", "GET")]),
        with(&[(":protocol", "websocket")]),
        vec![
            (":method", "GET"),
            ("accept", "*/*"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "/"),
        ],
        with(&[("Accept", "*/*")]),
        with(&[("bad name", "x")]),
        with(&[("x", "a\r\nb")]),
        with(&[("x", " padded")]),
        with(&[("x", "nul\0")]),
        with(&[("connection", "close")]),
        with(&[("transfer-encoding", "chunked")]),
        with(&[("upgrade", "h2c")]),
        with(&[("keep-alive", "5")]),
        with(&[("te", "gzip")]),
        with(&[("content-length", "abc")]),
        with(&[("content-length", "18446744073709551616")]),
        with(&[("content-length", "0"), ("content-length", "0")]),
        with(&[("host", "other")]),
        with(&[("host", "localhost"), ("host", "localhost")]),
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", ""),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", ""),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "x"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "*"),
        ],
        vec![
            (":method", "G T"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "/"),
        ],
        vec![(":method", "CONNECT"), (":authority", "a"), (":path", "/")],
        vec![(":method", "CONNECT")],
    ];
    for fields in cases {
        assert!(
            matches!(
                parse(&headers_frame(&fields), false),
                Err(RequestError::Malformed(_))
            ),
            "{fields:?}"
        );
    }
    // Accepted edge cases.
    for fields in [
        with(&[
            ("te", "trailers"),
            ("host", "localhost"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
        ]),
        vec![
            (":method", "OPTIONS"),
            (":scheme", "https"),
            (":authority", "a"),
            (":path", "*"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            ("host", "a"),
            (":path", "/"),
        ]
        .into_iter()
        .filter(|f| !f.0.starts_with(':') || f.0 != ":authority")
        .collect::<Vec<_>>(),
        vec![(":method", "CONNECT"), (":authority", "a:443")],
        with(&[("x", "tab\tinside")]),
    ] {
        // Pseudo-headers must precede regular ones; reorder host last.
        let mut fields = fields;
        fields.sort_by_key(|f| !f.0.starts_with(':'));
        assert!(
            parse(&headers_frame(&fields), false).unwrap().is_some(),
            "{fields:?}"
        );
    }
}

#[test]
fn control_stream_settings_and_errors() {
    let settings_frame = |payload: &[u8]| {
        let mut f = Vec::new();
        varint::encode(0x04, &mut f);
        varint::encode(payload.len() as u64, &mut f);
        f.extend_from_slice(payload);
        f
    };
    // Our own SETTINGS parse back (skip the stream type byte).
    let ours = encode_settings(&Limits::default());
    let mut c = ControlStream::new(Limits::default());
    let mut events = Vec::new();
    for b in &ours[1..] {
        c.feed(&[*b], false, &mut events).unwrap();
    }
    assert_eq!(
        events,
        vec![ControlEvent::Settings(Settings {
            max_field_section_size: Some(32768),
            ..Settings::default()
        })]
    );
    // GOAWAY, MAX_PUSH_ID, unknown frames afterwards.
    let mut more = encode_goaway(8);
    more.extend_from_slice(&[0x0d, 0x01, 0x05, 0x21, 0x02, 0xaa, 0xbb]);
    c.feed(&more, false, &mut events).unwrap();
    assert_eq!(events.last(), Some(&ControlEvent::GoAway(8)));
    let error = |bytes: &[u8], fin: bool| {
        let mut c = ControlStream::new(Limits::default());
        c.feed(bytes, fin, &mut Vec::new()).unwrap_err().code
    };
    assert_eq!(error(&encode_goaway(0), false), code::H3_MISSING_SETTINGS);
    let empty = settings_frame(&[]);
    let mut twice = empty.clone();
    twice.extend_from_slice(&empty);
    assert_eq!(error(&twice, false), code::H3_FRAME_UNEXPECTED);
    let mut data = empty.clone();
    data.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(error(&data, false), code::H3_FRAME_UNEXPECTED);
    assert_eq!(
        error(&settings_frame(&[0x02, 0x00]), false),
        code::H3_SETTINGS_ERROR
    );
    assert_eq!(
        error(&settings_frame(&[0x06, 0x01, 0x06, 0x02]), false),
        code::H3_SETTINGS_ERROR
    );
    assert_eq!(
        error(&settings_frame(&[0x08, 0x02]), false),
        code::H3_SETTINGS_ERROR
    );
    assert_eq!(error(&settings_frame(&[0x06]), false), code::H3_FRAME_ERROR);
    assert_eq!(error(&empty, true), code::H3_CLOSED_CRITICAL_STREAM);
    let mut huge = Vec::new();
    varint::encode(0x04, &mut huge);
    varint::encode(1 << 20, &mut huge);
    assert_eq!(error(&huge, false), code::H3_EXCESSIVE_LOAD);
}

#[test]
fn uni_stream_types() {
    for (bytes, kind) in [
        (&[0x00][..], UniKind::Control),
        (&[0x01][..], UniKind::Push),
        (&[0x02][..], UniKind::QpackEncoder),
        (&[0x03][..], UniKind::QpackDecoder),
        (&[0x40, 0x21][..], UniKind::Other(0x21)),
    ] {
        let mut u = UniStream::default();
        let mut got = None;
        for b in bytes {
            let (used, k) = u.feed(&[*b]);
            assert_eq!(used, 1);
            got = got.or(k);
        }
        assert_eq!(got, Some(kind));
    }
    // The type is consumed, the rest left for the stream's parser.
    let (used, kind) = UniStream::default().feed(&[0x00, 0x04, 0x00]);
    assert_eq!((used, kind), (1, Some(UniKind::Control)));
}

#[test]
fn qpack_streams_with_zero_capacity() {
    let mut enc = QpackStream::encoder();
    enc.feed(&[0x20], false).unwrap(); // capacity 0
    assert_eq!(
        QpackStream::encoder()
            .feed(&[0x21], false)
            .unwrap_err()
            .code,
        code::QPACK_ENCODER_STREAM_ERROR
    );
    assert_eq!(
        QpackStream::encoder()
            .feed(&[0xc0], false)
            .unwrap_err()
            .code,
        code::QPACK_ENCODER_STREAM_ERROR
    );
    assert_eq!(
        QpackStream::encoder()
            .feed(&[0x00], false)
            .unwrap_err()
            .code,
        code::QPACK_ENCODER_STREAM_ERROR
    );
    // A capacity split across feeds (5-bit prefix 31 + continuation) is
    // still checked once complete.
    let mut split = QpackStream::encoder();
    split.feed(&[0x3f], false).unwrap();
    assert_eq!(
        split.feed(&[0x01], false).unwrap_err().code,
        code::QPACK_ENCODER_STREAM_ERROR
    );
    assert_eq!(
        enc.feed(&[], true).unwrap_err().code,
        code::H3_CLOSED_CRITICAL_STREAM
    );
    let mut dec = QpackStream::decoder();
    dec.feed(&[0x44, 0x7f, 0x05], false).unwrap(); // stream cancellations
    assert_eq!(
        QpackStream::decoder()
            .feed(&[0x84], false)
            .unwrap_err()
            .code,
        code::QPACK_DECODER_STREAM_ERROR
    );
    assert_eq!(
        QpackStream::decoder()
            .feed(&[0x01], false)
            .unwrap_err()
            .code,
        code::QPACK_DECODER_STREAM_ERROR
    );
}

#[test]
fn qpack_instruction_storage_is_bounded_before_input_copy() {
    let mut encoder = QpackStream::encoder();
    assert_eq!(
        encoder
            .feed(&vec![0x20; 64 * 1024], false)
            .unwrap_err()
            .code,
        code::H3_EXCESSIVE_LOAD
    );
    assert_eq!(encoder.pending_len, 0);
    assert_eq!(encoder.pending.len(), 10);

    let mut decoder = QpackStream::decoder();
    let mut invalid = vec![0x80; 64 * 1024];
    invalid[0] = 0x7f;
    assert_eq!(
        decoder.feed(&invalid, false).unwrap_err().code,
        code::QPACK_DECODER_STREAM_ERROR
    );
    assert_eq!(decoder.pending_len, 10);
    assert_eq!(decoder.pending.len(), 10);

    // The same limit applies when the instruction arrives one byte at a time.
    let mut fragmented = QpackStream::decoder();
    fragmented.feed(&[0x7f], false).unwrap();
    for _ in 0..8 {
        fragmented.feed(&[0x80], false).unwrap();
    }
    assert_eq!(
        fragmented.feed(&[0x80], false).unwrap_err().code,
        code::QPACK_DECODER_STREAM_ERROR
    );
    assert_eq!(fragmented.pending_len, 10);
}

#[test]
fn server_frames() {
    let (header, n) = data_frame_header(70000);
    assert_eq!(&header[..n], &[0x00, 0x80, 0x01, 0x11, 0x70]);
    assert_eq!(encode_goaway(4), vec![0x07, 0x01, 0x04]);
    assert_eq!(
        encode_settings(&Limits::default()),
        vec![0x00, 0x04, 0x07, 0x06, 0x80, 0x00, 0x80, 0x00, 0x21, 0]
    );
}

#[test]
fn buffered_frame_lengths_are_checked_before_native_conversion() {
    assert_eq!(buffered_len(0, 0), Some(0));
    assert_eq!(buffered_len(4, 3), None);
    assert_eq!(
        buffered_len(isize::MAX as u64, u64::MAX),
        Some(isize::MAX as usize)
    );
    assert_eq!(buffered_len(isize::MAX as u64 + 1, u64::MAX), None);
    assert_eq!(buffered_len(u64::MAX, u64::MAX), None);
}

#[cfg(target_pointer_width = "32")]
#[test]
fn permissive_limits_do_not_truncate_wire_lengths_on_32_bit_targets() {
    let limits = Limits {
        max_headers_frame: u64::MAX,
        max_control_frame: u64::MAX,
        ..Limits::default()
    };
    for length in [isize::MAX as u64 + 1, u32::MAX as u64 + 1] {
        let mut headers = Vec::new();
        varint::encode(HEADERS, &mut headers);
        varint::encode(length, &mut headers);
        assert!(matches!(
            RequestStream::new(limits).feed(&headers, false),
            Err(RequestError::TooLarge)
        ));
        assert!(matches!(
            BodyStream::new(limits).next(&headers, 1),
            Err(RequestError::TooLarge)
        ));

        let mut settings = Vec::new();
        varint::encode(SETTINGS, &mut settings);
        varint::encode(length, &mut settings);
        assert_eq!(
            ControlStream::new(limits)
                .feed(&settings, false, &mut Vec::new())
                .unwrap_err()
                .code,
            code::H3_EXCESSIVE_LOAD
        );
    }
}

#[test]
fn priority_update_frames() {
    let mut control = ControlStream::new(Limits::default());
    let mut events = Vec::new();
    control
        .feed(
            &encode_settings(&Limits::default())[1..],
            false,
            &mut events,
        )
        .unwrap();
    let update = |kind: u64, id: u64, value: &[u8]| {
        let mut payload = Vec::new();
        varint::encode(id, &mut payload);
        payload.extend_from_slice(value);
        let mut frame = Vec::new();
        varint::encode(kind, &mut frame);
        varint::encode(payload.len() as u64, &mut frame);
        frame.extend_from_slice(&payload);
        frame
    };
    control
        .feed(&update(0xf0700, 8, b"u=0, i"), false, &mut events)
        .unwrap();
    assert_eq!(
        events.last(),
        Some(&ControlEvent::PriorityUpdate {
            stream_id: 8,
            priority: crate::Priority {
                urgency: 0,
                incremental: true
            }
        })
    );
    let error = |frame: Vec<u8>| {
        let mut c = ControlStream::new(Limits::default());
        let mut events = Vec::new();
        c.feed(
            &encode_settings(&Limits::default())[1..],
            false,
            &mut events,
        )
        .unwrap();
        c.feed(&frame, false, &mut events).unwrap_err().code
    };
    // Push element, unidirectional or server-initiated stream IDs.
    assert_eq!(error(update(0xf0701, 0, b"u=1")), code::H3_ID_ERROR);
    assert_eq!(error(update(0xf0700, 2, b"u=1")), code::H3_ID_ERROR);
    assert_eq!(error(update(0xf0700, 1, b"u=1")), code::H3_ID_ERROR);
    // Before SETTINGS it is the wrong first frame.
    let mut c = ControlStream::new(Limits::default());
    assert_eq!(
        c.feed(&update(0xf0700, 0, b"u=1"), false, &mut Vec::new())
            .unwrap_err()
            .code,
        code::H3_MISSING_SETTINGS
    );
    // On a request stream it is unexpected.
    let mut frame = Vec::new();
    varint::encode(0xf0700, &mut frame);
    varint::encode(0, &mut frame);
    match parse(&frame, false) {
        Err(RequestError::Connection(e)) => assert_eq!(e.code, code::H3_FRAME_UNEXPECTED),
        other => panic!("{other:?}"),
    }
}

#[test]
fn authority_scheme_and_target_grammar_precede_routing() {
    for authority in [
        "[:::]",
        "[12345::]",
        "[v1.]",
        "[vZ.addr]",
        "user@host",
        "host:abc",
        "[::1]x",
        "bad%2",
    ] {
        let mut fields = GET;
        fields[2].1 = authority;
        assert!(
            matches!(
                parse(&headers_frame(&fields), false),
                Err(RequestError::Malformed(_))
            ),
            "{authority}"
        );
    }
    for authority in [
        "[2001:db8::1]:443",
        "[v1.future:addr]:443",
        "example.test",
        "a%20b:443",
    ] {
        let mut fields = GET;
        fields[2].1 = authority;
        assert!(
            parse(&headers_frame(&fields), false).unwrap().is_some(),
            "{authority}"
        );
    }
    for path in ["/a?b=%", "/a?b=%0x", "/a#frag", "/a?b=é", "/a\\b"] {
        let mut fields = GET;
        fields[3].1 = path;
        assert!(
            matches!(
                parse(&headers_frame(&fields), false),
                Err(RequestError::Malformed(_))
            ),
            "{path}"
        );
    }
    for scheme in ["", "0https", "ht/tp", "h%74tp"] {
        let mut fields = GET;
        fields[1].1 = scheme;
        assert!(
            matches!(
                parse(&headers_frame(&fields), false),
                Err(RequestError::Malformed(_))
            ),
            "{scheme}"
        );
    }
    let mut fields = GET;
    fields[1].1 = "HTTPS";
    assert!(parse(&headers_frame(&fields), false).unwrap().is_some());
    for authority in ["example.test", "example.test:", "[::1]", ":443"] {
        assert!(matches!(
            parse(
                &headers_frame(&[(":method", "CONNECT"), (":authority", authority)]),
                false
            ),
            Err(RequestError::Malformed(_))
        ));
    }
    for authority in ["example.test:443", "[::1]:443"] {
        assert!(
            parse(
                &headers_frame(&[(":method", "CONNECT"), (":authority", authority)]),
                false
            )
            .unwrap()
            .is_some()
        );
    }
}

#[test]
fn field_count_includes_pseudo_fields_and_precedes_cookie_combining() {
    for count in [127, 128, 129] {
        let mut fields = GET.to_vec();
        fields.extend(std::iter::repeat_n(("cookie", "a=1"), count - fields.len()));
        let result = parse(&headers_frame(&fields), false);
        if count <= 128 {
            let head = result.unwrap().unwrap();
            assert_eq!(head.fields().count(), 1);
            assert_eq!(
                head.field(b"cookie").unwrap().split(|&b| b == b';').count(),
                count - GET.len()
            );
        } else {
            assert!(matches!(result, Err(RequestError::TooLarge)));
        }
    }
}

fn scalar_frame(kind: u64, value: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    varint::encode(value, &mut payload);
    let mut frame = Vec::new();
    varint::encode(kind, &mut frame);
    varint::encode(payload.len() as u64, &mut frame);
    frame.extend_from_slice(&payload);
    frame
}

#[test]
fn control_ids_are_monotonic_and_cancel_requires_a_promised_push() {
    for (first, second) in [
        (scalar_frame(GOAWAY, 8), scalar_frame(GOAWAY, 9)),
        (scalar_frame(MAX_PUSH_ID, 8), scalar_frame(MAX_PUSH_ID, 7)),
        (scalar_frame(MAX_PUSH_ID, 8), scalar_frame(CANCEL_PUSH, 1)),
    ] {
        let mut control = ControlStream::new(Limits::default());
        let mut events = Vec::new();
        control
            .feed(&[SETTINGS as u8, 0], false, &mut events)
            .unwrap();
        control.feed(&first, false, &mut events).unwrap();
        assert_eq!(
            control.feed(&second, false, &mut events).unwrap_err().code,
            code::H3_ID_ERROR
        );
    }
    let mut control = ControlStream::new(Limits::default());
    let mut events = Vec::new();
    control
        .feed(&[SETTINGS as u8, 0], false, &mut events)
        .unwrap();
    for value in [8, 8, 4, 0] {
        control
            .feed(&scalar_frame(GOAWAY, value), false, &mut events)
            .unwrap();
    }
}

#[test]
fn work_budget_is_shared_across_request_body_and_control_parsers() {
    let limits = Limits::default();
    let mut budget = crate::NoProgressBudget::default();
    let mut control = ControlStream::new(limits);
    control
        .feed_with_budget(&[SETTINGS as u8, 0], false, &mut Vec::new(), &mut budget)
        .unwrap();
    let unknown = [0x21, 0].repeat(crate::MAX_NO_PROGRESS_FRAMES / 2);
    RequestStream::new(limits)
        .feed_counted_with_budget(&unknown, false, &mut budget)
        .unwrap();
    let mut body = BodyStream::new(limits);
    body.next_with_budget(&unknown, 1, &mut budget).unwrap();
    assert_eq!(
        control
            .feed_with_budget(&[0x21, 0], false, &mut Vec::new(), &mut budget)
            .unwrap_err()
            .code,
        code::H3_EXCESSIVE_LOAD
    );
    // Real content makes progress; framing bytes and empty DATA do not.
    body.next_with_budget(&[DATA as u8, 1, b'x'], 1, &mut budget)
        .unwrap();
    body.next_with_budget(
        &[DATA as u8, 0].repeat(crate::MAX_NO_PROGRESS_FRAMES),
        1,
        &mut budget,
    )
    .unwrap();
    assert!(
        matches!(body.next_with_budget(&[DATA as u8, 0], 1, &mut budget), Err(RequestError::Connection(e)) if e.code == code::H3_EXCESSIVE_LOAD)
    );
}

#[test]
fn invalid_priority_update_does_not_replace_the_previous_signal() {
    let mut control = ControlStream::new(Limits::default());
    let mut events = Vec::new();
    control
        .feed(&[SETTINGS as u8, 0], false, &mut events)
        .unwrap();
    events.clear();
    for value in [b"u=1".as_slice(), b"u=7, unknown=("] {
        let mut payload = vec![0];
        payload.extend_from_slice(value);
        let mut frame = Vec::new();
        varint::encode(PRIORITY_UPDATE_REQUEST, &mut frame);
        varint::encode(payload.len() as u64, &mut frame);
        frame.extend_from_slice(&payload);
        control.feed(&frame, false, &mut events).unwrap();
    }
    assert_eq!(
        events,
        [ControlEvent::PriorityUpdate {
            stream_id: 0,
            priority: Priority {
                urgency: 1,
                incremental: false
            }
        }]
    );
}

#[test]
fn cookies_are_combined_before_generic_routing_and_keep_sensitive_property() {
    let mut b = block(&GET);
    qpack::literal(&mut b, b"x-first", b"kept");
    qpack::name_ref(&mut b, 5, b"");
    qpack::literal(&mut b, b"x-between", b"kept");
    qpack::name_ref_sensitive(&mut b, 5, b"a=1", true);
    let mut wire = Vec::new();
    encode_headers(&b, &mut wire);
    let head = parse(&wire, true).unwrap().unwrap();
    assert_eq!(head.field(b"cookie"), Some(b"; a=1".as_slice()));
    assert_eq!(
        head.fields().map(|(n, _)| n).collect::<Vec<_>>(),
        [b"x-first".as_slice(), b"cookie", b"x-between"]
    );
    assert!(
        head.fields_with_sensitive()
            .find(|(n, _, _)| *n == b"cookie")
            .unwrap()
            .2
    );
}

#[test]
fn te_trailers_keeps_its_case_insensitive_abnf_value_and_no_other_coding() {
    for value in ["trailers", "Trailers", "TRAILERS", "TrAiLeRs"] {
        let wire = headers_frame(&with(&[("te", value)]));
        for split in 0..wire.len() {
            let mut parser = RequestStream::new(Limits::default());
            assert!(parser.feed(&wire[..split], false).unwrap().is_none());
            let head = parser.feed(&wire[split..], false).unwrap().unwrap();
            assert_eq!(head.field(b"te"), Some(value.as_bytes()));
        }
    }
    for value in [
        "gzip",
        "trailers;q=1",
        "trailers, gzip",
        " trailERS",
        "trailers\t",
    ] {
        assert!(matches!(
            parse(&headers_frame(&with(&[("te", value)])), false),
            Err(RequestError::Malformed(_))
        ));
    }
}

/// RFC 3986 3.2: what is a host with an optional port, and what is not.
#[test]
fn authorities_follow_the_uri_grammar_and_agree_with_host() {
    let accepts = |authority: &str, host: Option<&str>| {
        let mut fields = vec![(":method", "GET"), (":scheme", "https"), (":path", "/")];
        fields.push((":authority", authority));
        fields.extend(host.map(|host| ("host", host)));
        match parse(&headers_frame(&fields), true) {
            Ok(head) => {
                let head = head.unwrap();
                assert_eq!(head.authority(), Some(authority.as_bytes()));
                assert_eq!(head.scheme(), Some(&b"https"[..]));
                true
            }
            Err(RequestError::Malformed(_)) => false,
            Err(other) => panic!("{authority}: {other:?}"),
        }
    };
    for authority in [
        "a.example",
        "a.example:",
        "a.example:443",
        "a%2Db",
        "[::1]",
        "[::1]:443",
        "[::ffff:192.0.2.1]",
        "[v1F.name:x]:1",
    ] {
        assert!(
            accepts(authority, None) && accepts(authority, Some(authority)),
            "{authority}"
        );
        assert!(!accepts(authority, Some("other.example")), "{authority}");
    }
    for authority in [
        "",
        ":443",
        "a%2",
        "a%",
        "a%2g",
        "a:4x",
        "a:1:2",
        "u@a",
        "a/",
        "[",
        "[]",
        "[::1",
        "[::1]x",
        "[::1]]",
        "[1::2::3]",
        "[v.a]",
        "[v1]",
        "[v1.]",
        "[v1.a",
        "[v1.a b]",
        "[vz.a]",
    ] {
        assert!(!accepts(authority, None), "{authority}");
    }
}

#[test]
fn settings_are_read_in_any_split_and_checked_one_by_one() {
    let read = |payload: &[u8], step: usize| {
        let mut wire = vec![SETTINGS as u8, payload.len() as u8];
        wire.extend_from_slice(payload);
        let mut control = ControlStream::new(Limits::default());
        assert_eq!(control.settings(), None);
        let mut events = Vec::new();
        for piece in wire.chunks(step) {
            control
                .feed(piece, false, &mut events)
                .map_err(|error| error.code)?;
        }
        assert_eq!(
            events,
            [ControlEvent::Settings(control.settings().unwrap())]
        );
        Ok(control.settings().unwrap())
    };
    for step in 1..=16 {
        // An unknown setting, both booleans, then the three that matter.
        let settings = read(
            &[
                0x21, 9, 0x08, 1, 0x33, 0, 0x01, 5, 0x06, 0x40, 0x99, 0x07, 3,
            ],
            step,
        );
        let expected = Settings {
            max_field_section_size: Some(0x99),
            qpack_max_table_capacity: 5,
            qpack_blocked_streams: 3,
        };
        assert_eq!(settings, Ok(expected));
    }
    for id in [0, 2, 3, 4, 5] {
        assert_eq!(read(&[id, 0], 9), Err(code::H3_SETTINGS_ERROR), "{id}");
    }
    for id in [0x08, 0x33] {
        assert_eq!(read(&[id, 2], 9), Err(code::H3_SETTINGS_ERROR), "{id}");
    }
}

#[test]
fn control_frames_are_exact_and_unknown_ones_skipped_in_any_split() {
    let run = |frames: &[&[u8]], step: usize| {
        let mut wire = vec![SETTINGS as u8, 0];
        wire.extend(frames.concat());
        let mut control = ControlStream::new(Limits::default());
        let mut events = Vec::new();
        for piece in wire.chunks(step) {
            control
                .feed(piece, false, &mut events)
                .map_err(|error| error.code)?;
        }
        Ok(events[1..].to_vec())
    };
    let push = scalar_frame(MAX_PUSH_ID, 700);
    let away = scalar_frame(GOAWAY, 700);
    for step in 1..=24 {
        let frames: [&[u8]; 6] = [&push, &[0x21, 3, 1, 2, 3], &push, &[0x21, 0], &away, &away];
        assert_eq!(
            run(&frames, step),
            Ok(vec![ControlEvent::GoAway(700); 2]),
            "{step}"
        );
    }
    for kind in [GOAWAY, MAX_PUSH_ID] {
        let kind = kind as u8;
        for frame in [&[kind, 0][..], &[kind, 1, 0x40], &[kind, 2, 1, 0]] {
            assert_eq!(run(&[frame], 9), Err(code::H3_FRAME_ERROR), "{frame:?}");
        }
    }
    // HTTP/2 frame types without an HTTP/3 meaning (RFC 9114 7.2.8).
    for kind in [0x02, 0x06, 0x08, 0x09] {
        assert_eq!(
            run(&[&[kind, 0]], 9),
            Err(code::H3_FRAME_UNEXPECTED),
            "{kind}"
        );
    }
}
