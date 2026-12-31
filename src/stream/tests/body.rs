//! Content and trailers of a request.
use super::*;

fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    assert!(kind < 64 && payload.len() < 64);
    let mut out = vec![kind as u8, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

/// Runs the whole input through the parser in `step`-byte feeds with a
/// content credit of `limit` per call.
fn run(wire: &[u8], step: usize, limit: usize) -> Result<(Vec<u8>, usize), RequestError> {
    let mut body = BodyStream::new(Limits::default());
    let (mut content, mut trailers) = (Vec::new(), 0);
    for piece in wire.chunks(step) {
        let mut at = 0;
        loop {
            let (used, event) = body.next(&piece[at..], limit)?;
            at += used;
            match event {
                BodyEvent::Data(data) => content.extend_from_slice(data),
                BodyEvent::Trailers(fields) => trailers += fields.len(),
                BodyEvent::More if at == piece.len() => break,
                BodyEvent::More => unreachable!("credit is never zero here"),
            }
        }
    }
    body.finish()?;
    Ok((content, trailers))
}

#[test]
fn data_frames_in_any_split_with_unknown_frames_skipped() {
    let wire = [
        frame(DATA, b"hello "),
        frame(0x21, b"grease"),
        frame(DATA, b""),
        frame(DATA, b"world"),
    ]
    .concat();
    for step in 1..=wire.len() {
        for limit in [1, 3, 1000] {
            let (content, trailers) = run(&wire, step, limit).unwrap();
            assert_eq!((content.as_slice(), trailers), (&b"hello world"[..], 0));
        }
    }
    // No credit: frame headers are consumed, content is held back.
    let mut body = BodyStream::new(Limits::default());
    assert_eq!(body.next(&wire, 0).unwrap(), (2, BodyEvent::More));
    assert_eq!(body.next(&wire[2..], 0).unwrap(), (0, BodyEvent::More));
    assert_eq!(
        body.next(&wire[2..], 4).unwrap(),
        (4, BodyEvent::Data(b"hell"))
    );
}

#[test]
fn truncated_and_forbidden_frames_are_errors() {
    let data = frame(DATA, b"hello");
    for cut in 1..data.len() {
        assert!(
            matches!(run(&data[..cut], 2, 100), Err(RequestError::Connection(e)) if e.code == code::H3_FRAME_ERROR),
            "{cut}"
        );
    }
    for kind in [
        SETTINGS,
        GOAWAY,
        CANCEL_PUSH,
        MAX_PUSH_ID,
        PUSH_PROMISE,
        0x02,
        0x06,
    ] {
        assert!(
            matches!(
                run(&frame(kind, b"x"), 1, 100),
                Err(RequestError::Connection(e)) if e.code == code::H3_FRAME_UNEXPECTED
            ),
            "{kind}"
        );
    }
    // An undecodable trailer block is refused, never ignored.
    assert!(
        run(
            &[frame(DATA, b"a"), frame(HEADERS, b"\xff")].concat(),
            1,
            100
        )
        .is_err()
    );
    // A trailer block above the limit is refused before it is buffered.
    let mut body = BodyStream::new(Limits {
        max_headers_frame: 3,
        ..Limits::default()
    });
    assert!(matches!(
        body.next(&frame(HEADERS, b"12345"), 100),
        Err(RequestError::TooLarge)
    ));
}

#[test]
fn trailers_end_the_content_and_are_ordinary_fields() {
    let section = |name: &[u8], value: &[u8], sensitive| {
        let mut block = Vec::new();
        crate::qpack::begin(&mut block);
        crate::qpack::literal(&mut block, b"x-first", b"1");
        crate::qpack::literal_sensitive(&mut block, name, value, sensitive);
        frame(HEADERS, &block)
    };
    let content = frame(DATA, b"a");
    let good = [
        content.clone(),
        section(b"x-sum", b"2", true),
        frame(0x21, b"z"),
    ]
    .concat();
    for step in 1..=good.len() {
        assert_eq!(run(&good, step, 100).unwrap(), (b"a".to_vec(), 2), "{step}");
    }
    let mut body = BodyStream::new(Limits::default());
    let (used, event) = body.next(&good[content.len()..], 100).unwrap();
    let expected = [
        (b"x-first".to_vec(), b"1".to_vec()),
        (b"x-sum".to_vec(), b"2".to_vec()),
    ];
    assert_eq!(event, BodyEvent::Trailers(expected.to_vec()));
    assert_eq!(used, good.len() - content.len() - 3);
    assert_eq!(
        [0, 1, 2].map(|i| body.trailer_sensitive(i)),
        [false, true, false]
    );
    for (name, value) in [
        (&b""[..], &b"2"[..]),
        (b":status", b"200"),
        (b"connection", b"close"),
        (b"keep-alive", b"timeout=1"),
        (b"proxy-connection", b"close"),
        (b"transfer-encoding", b"chunked"),
        (b"upgrade", b"example"),
        (b"te", b"trailers"),
        (b"host", b"example.org"),
        (b"content-length", b"1"),
        (b"X-Sum", b"2"),
        (b"x-sum", b"2\r\nx: y"),
        (b"x-sum", b" 2"),
    ] {
        let wire = [content.clone(), section(name, value, false)].concat();
        assert!(
            matches!(run(&wire, 100, 100), Err(RequestError::Malformed(_))),
            "{name:?}"
        );
    }
    for late in [
        frame(DATA, b"b"),
        frame(DATA, b""),
        section(b"x-sum", b"2", false),
    ] {
        let result = run(&[&good[..], &late[..]].concat(), 100, 100);
        assert!(
            matches!(result, Err(RequestError::Connection(e)) if e.code == code::H3_FRAME_UNEXPECTED)
        );
    }
}
