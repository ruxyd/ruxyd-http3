//! The control stream: SETTINGS, GOAWAY, pushes and priorities.
use super::*;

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
fn a_frame_without_a_payload_is_complete_with_its_header() {
    let mut events = Vec::new();
    let mut control = ControlStream::new(Limits::default());
    control
        .feed(&[SETTINGS as u8, 0], false, &mut events)
        .unwrap();
    assert_eq!(events, [ControlEvent::Settings(Settings::default())]);
    // A GOAWAY needs an identifier: this error does not wait for more input.
    let error = control
        .feed(&[GOAWAY as u8, 0], false, &mut events)
        .unwrap_err();
    assert_eq!(error.code, code::H3_FRAME_ERROR);
}
