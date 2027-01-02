//! Frames the server writes.
use super::*;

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
fn a_field_section_limit_beyond_any_integer_is_announced_as_the_largest() {
    let limits = Limits {
        max_field_section: u64::MAX,
        ..Limits::default()
    };
    let mut events = Vec::new();
    ControlStream::new(Limits::default())
        .feed(&encode_settings(&limits)[1..], false, &mut events)
        .unwrap();
    assert!(
        matches!(events[..], [ControlEvent::Settings(settings)]
            if settings.max_field_section_size == Some(varint::MAX)),
        "{events:?}"
    );
}
