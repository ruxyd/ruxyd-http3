use ruxyd_http3::{
    BodyEvent, BodyStream, HeadersFrame, Limits, RequestStream, data_frame_header, qpack,
};

fn main() {
    let limits = Limits::default();
    let mut head = HeadersFrame::with_capacity(128);
    qpack::begin(head.section());
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/echo"),
        ("content-length", "5"),
    ] {
        qpack::field(head.section(), name.as_bytes(), value.as_bytes());
    }
    let mut wire = head.finish();
    let (header, header_len) = data_frame_header(5);
    wire.extend_from_slice(&header[..header_len]);
    wire.extend_from_slice(b"hello");

    let mut request = RequestStream::new(limits);
    let mut body = BodyStream::new(limits);
    let mut head_complete = false;
    let mut declared_length = None;
    let mut content = Vec::new();
    for piece in wire.chunks(3) {
        let mut at = 0;
        if !head_complete {
            let (used, head) = request
                .feed_counted(piece, false)
                .expect("valid request head");
            at += used;
            if let Some(head) = head {
                assert_eq!(head.method(), b"POST");
                for (name, value) in head.fields() {
                    if name == b"content-length" {
                        // This example chooses to reject every duplicate.
                        assert!(declared_length.is_none(), "duplicate Content-Length");
                        assert!(!value.is_empty() && value.iter().all(u8::is_ascii_digit));
                        declared_length = Some(
                            std::str::from_utf8(value)
                                .unwrap()
                                .parse::<u64>()
                                .expect("bounded decimal Content-Length"),
                        );
                    }
                }
                head_complete = true;
            }
        }
        while head_complete && at < piece.len() {
            let (used, event) = body.next(&piece[at..], 2).expect("valid DATA frame");
            at += used;
            match event {
                BodyEvent::Data(bytes) => {
                    assert!(
                        content.len() + bytes.len() <= 8 * 1024,
                        "application body limit"
                    );
                    content.extend_from_slice(bytes);
                }
                BodyEvent::Trailers(_) => {}
                BodyEvent::More => assert_eq!(at, piece.len()),
            }
        }
    }
    assert!(head_complete);
    body.finish().expect("complete framing at QUIC FIN");
    // The embedding application checks aggregate content length.
    assert_eq!(declared_length, Some(content.len() as u64));
    assert_eq!(content, b"hello");
    println!("content={}", String::from_utf8_lossy(&content));
}
