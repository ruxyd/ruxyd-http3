//! Other unidirectional streams.
use super::*;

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
