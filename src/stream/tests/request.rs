//! The HEADERS frame of a request, its fields and its target.
use super::*;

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
    // An empty line adds nothing.
    assert_eq!(head.field(b"cookie"), Some(b"a=1".as_slice()));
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

/// Joined like the others, an empty line would leave a value that ends in
/// white space: HTTP/2 calls it malformed (RFC 9113 section 8.2.1).
#[test]
fn empty_cookie_lines_add_nothing() {
    for (lines, expected) in [
        (&["a=1", ""][..], "a=1"),
        (&["a=1", "", "", "b=2", ""], "a=1; b=2"),
        (&["", ""], ""),
    ] {
        let fields: Vec<_> = lines.iter().map(|line| ("cookie", *line)).collect();
        let head = parse(&headers_frame(&with(&fields)), true)
            .unwrap()
            .unwrap();
        assert_eq!(
            head.field(b"cookie"),
            Some(expected.as_bytes()),
            "{lines:?}"
        );
    }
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

#[test]
fn the_declared_length_is_one_decimal_number() {
    let length = |fields: &[(&'static str, &'static str)]| {
        let result = parse(&headers_frame(&with(fields)), false);
        result.map(|head| head.unwrap().content_length())
    };
    assert_eq!(length(&[]).unwrap(), None);
    for (value, expected) in [("0", 0), ("007", 7), ("18446744073709551615", u64::MAX)] {
        assert_eq!(
            length(&[("content-length", value)]).unwrap(),
            Some(expected)
        );
    }
    for value in [
        "",
        "+1",
        "-1",
        "1a",
        "1 2",
        "5, 5",
        "0x5",
        "18446744073709551616",
    ] {
        let result = length(&[("content-length", value)]);
        assert!(matches!(result, Err(RequestError::Malformed(_))), "{value}");
    }
    for second in ["5", "6"] {
        let result = length(&[("content-length", "5"), ("content-length", second)]);
        assert!(
            matches!(result, Err(RequestError::Malformed(_))),
            "{second}"
        );
    }
}

#[test]
fn a_payload_is_copied_only_when_it_comes_in_parts() {
    let input = b"payload and more";
    for split in 0..=7 {
        let mut payload = Payload::new(7, 7).unwrap();
        let mut first = &input[..split];
        let whole = payload.take(&mut first);
        assert!(first.is_empty());
        if split == 7 {
            assert!(matches!(whole, Some(Cow::Borrowed(b"payload"))));
            continue;
        }
        assert_eq!(whole, None);
        let mut second = &input[split..];
        let whole = payload.take(&mut second).unwrap();
        assert_eq!(&*whole, b"payload");
        assert_eq!(matches!(whole, Cow::Borrowed(_)), split == 0);
        assert_eq!(second, b" and more");
    }
    let mut empty = Payload::new(0, 0).unwrap();
    assert!(matches!(
        empty.take(&mut &b"next"[..]),
        Some(Cow::Borrowed(b""))
    ));
    assert!(Payload::new(8, 7).is_none());
}
