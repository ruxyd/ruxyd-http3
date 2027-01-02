//! Lengths and budgets shared by all streams.
use super::*;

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
    // Real content makes progress; framing bytes and empty DATA do not. Every
    // octet pays for one such frame, and not for all there were.
    for octets in [1, 20] {
        let mut content = vec![DATA as u8, octets];
        content.resize(content.len() + usize::from(octets), b'x');
        body.next_with_budget(&content, usize::from(octets), &mut budget)
            .unwrap();
        // The refused frame above counts too.
        let paid = usize::from(octets) - usize::from(octets == 1);
        body.next_with_budget(&[DATA as u8, 0].repeat(paid), 1, &mut budget)
            .unwrap();
    }
    assert!(
        matches!(body.next_with_budget(&[DATA as u8, 0], 1, &mut budget), Err(RequestError::Connection(e)) if e.code == code::H3_EXCESSIVE_LOAD)
    );
}
