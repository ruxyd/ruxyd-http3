use super::*;

#[test]
fn negative_base_is_rejected_and_never_indexed_is_preserved() {
    let limits = Limits::default();
    let mut fields = Fields::default();
    assert!(
        matches!(decode(&[0, 0x80], &limits, &mut fields), Err(DecodeError::Connection(e)) if e.code == code::QPACK_DECOMPRESSION_FAILED)
    );
    // Base is irrelevant to a static-only block, but it may not be negative.
    decode(&[0, 1], &limits, &mut fields).unwrap();
    let mut encoded = vec![0, 0];
    name_ref_sensitive(&mut encoded, 5, b"a=1", true);
    literal_sensitive(&mut encoded, b"x-secret", b"s", true);
    name_ref(&mut encoded, 5, b"b=2");
    decode(&encoded, &limits, &mut fields).unwrap();
    assert_eq!(fields.len(), 3);
    assert_eq!(
        (
            fields.is_sensitive(0),
            fields.is_sensitive(1),
            fields.is_sensitive(2)
        ),
        (true, true, false)
    );
    assert_eq!(fields.get(0), (b"cookie".as_slice(), b"a=1".as_slice()));
}

type Lines = Vec<(Vec<u8>, Vec<u8>)>;

fn decoded(block: &[u8]) -> Result<Lines, DecodeError> {
    let mut f = Fields::default();
    decode(block, &Limits::default(), &mut f)?;
    Ok(f.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect())
}

#[test]
fn static_table_spot_checks() {
    // RFC 9204 Appendix A.
    assert_eq!(STATIC[0], (&b":authority"[..], &b""[..]));
    assert_eq!(STATIC[1], (&b":path"[..], &b"/"[..]));
    assert_eq!(STATIC[17], (&b":method"[..], &b"GET"[..]));
    assert_eq!(STATIC[23], (&b":scheme"[..], &b"https"[..]));
    assert_eq!(
        STATIC[31],
        (&b"accept-encoding"[..], &b"gzip, deflate, br"[..])
    );
    assert_eq!(
        STATIC[52],
        (&b"content-type"[..], &b"text/html; charset=utf-8"[..])
    );
    assert_eq!(STATIC[83], (&b"alt-svc"[..], &b"clear"[..]));
    assert_eq!(STATIC[98], (&b"x-frame-options"[..], &b"sameorigin"[..]));
    for code in [
        103u16, 200, 304, 404, 503, 100, 204, 206, 302, 400, 403, 421, 425, 500,
    ] {
        let mut out = Vec::new();
        begin(&mut out);
        status(&mut out, code);
        let fields = decoded(&out).unwrap();
        assert_eq!(
            fields,
            vec![(b":status".to_vec(), code.to_string().into_bytes())]
        );
        // Indexes below 63 fit the 6-bit prefix; the rest take 2 bytes.
        assert!(out.len() <= 4, "{code} is a static reference");
    }
}

#[test]
fn rfc9204_b1_literal_with_name_reference() {
    // Appendix B.1: ":path: /index.html" with static name reference.
    let block = [
        0x00, 0x00, 0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d, 0x6c,
    ];
    assert_eq!(
        decoded(&block).unwrap(),
        vec![(b":path".to_vec(), b"/index.html".to_vec())]
    );
}

#[test]
fn round_trip_all_forms() {
    let mut out = Vec::new();
    begin(&mut out);
    status(&mut out, 200);
    status(&mut out, 299);
    field(&mut out, b"accept-ranges", b"bytes");
    field(&mut out, b"content-length", b"1024");
    field(&mut out, b"server", b"ruxyd");
    let fields = decoded(&out).unwrap();
    let expect: Vec<(Vec<u8>, Vec<u8>)> = [
        (":status", "200"),
        (":status", "299"),
        ("accept-ranges", "bytes"),
        ("content-length", "1024"),
        ("server", "ruxyd"),
    ]
    .iter()
    .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
    .collect();
    assert_eq!(fields, expect);
    // Long values exercise multi-byte prefix integers.
    let long = vec![b'a'; 300];
    let mut out = Vec::new();
    begin(&mut out);
    literal(&mut out, b"x-long", &long);
    assert_eq!(decoded(&out).unwrap()[0].1, long);
}

#[test]
fn huffman_literals_decode() {
    // Literal with literal name, both Huffman ("custom-key: custom-value").
    let mut block = vec![0x00, 0x00];
    let name = huffman::encode(b"custom-key");
    let value = huffman::encode(b"custom-value");
    block.push(0b0010_1000 | 7); // H=1, length >= 7 continues
    block.push((name.len() - 7) as u8);
    block.extend_from_slice(&name);
    block.push(0x80 | value.len() as u8);
    block.extend_from_slice(&value);
    assert_eq!(
        decoded(&block).unwrap(),
        vec![(b"custom-key".to_vec(), b"custom-value".to_vec())]
    );
}

#[test]
fn dynamic_references_fail() {
    for block in [
        &[0x01, 0x00][..],             // Required Insert Count 1
        &[0x00, 0x00, 0x80][..],       // indexed, dynamic (T=0)
        &[0x00, 0x00, 0x40, 0x00][..], // name reference, dynamic
        &[0x00, 0x00, 0x10][..],       // indexed post-base
        &[0x00, 0x00, 0x00][..],       // literal with post-base name
    ] {
        assert_eq!(decoded(block), Err(FAILED), "{block:x?}");
    }
}

#[test]
fn truncated_and_out_of_range_fail() {
    for block in [
        &[][..],
        &[0x00][..],
        &[0x00, 0x00, 0xc0 | 63, 0x80][..], // index continues past the end
        &[0x00, 0x00, 0xc0 | 63, 100][..],  // static index 163
        &[0x00, 0x00, 0x51, 0x0b, b'/'][..], // value shorter than its length
        &[0x00, 0x00, 0x51, 0x81, 0xff][..], // invalid Huffman (EOS)
        &[
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ][..], // overflow
    ] {
        assert_eq!(decoded(block), Err(FAILED), "{block:x?}");
    }
}

#[test]
fn limits_enforced() {
    let limits = Limits {
        max_field_section: 100,
        max_fields: 2,
        ..Limits::default()
    };
    let mut f = Fields::default();
    let mut out = Vec::new();
    begin(&mut out);
    literal(&mut out, b"a", &[b'x'; 70]);
    assert_eq!(decode(&out, &limits, &mut f), Err(DecodeError::TooLarge));
    let mut out = Vec::new();
    begin(&mut out);
    for _ in 0..3 {
        indexed(&mut out, 25);
    }
    assert_eq!(decode(&out, &limits, &mut f), Err(DecodeError::TooLarge));
}

#[test]
fn decoded_bytes_are_bounded_before_literal_append_or_expansion() {
    let limits = Limits {
        max_field_section: 40,
        ..Limits::default()
    };
    for huffman_value in [false, true] {
        let mut block = vec![0, 0];
        // A one-byte literal name leaves seven decoded value bytes.
        put_int(&mut block, 0x20, 3, 1);
        block.push(b'x');
        let value = vec![b'a'; 4096];
        let encoded = if huffman_value {
            huffman::encode(&value)
        } else {
            value
        };
        put_int(
            &mut block,
            if huffman_value { 0x80 } else { 0 },
            7,
            encoded.len() as u64,
        );
        block.extend_from_slice(&encoded);
        let mut fields = Fields::default();
        assert_eq!(
            decode(&block, &limits, &mut fields),
            Err(DecodeError::TooLarge)
        );
        assert!(fields.buf.len() <= 8);
        assert!(fields.is_empty());
    }

    // Both name and value contribute to the bound, including static names.
    let mut block = vec![0, 0];
    name_ref(&mut block, 0, b"example.test");
    let mut fields = Fields::default();
    assert_eq!(
        decode(&block, &limits, &mut fields),
        Err(DecodeError::TooLarge)
    );
    assert!(fields.buf.len() <= 8);
    let mut block = vec![0, 0];
    indexed(&mut block, 25);
    assert_eq!(
        decode(&block, &limits, &mut fields),
        Err(DecodeError::TooLarge)
    );
    assert!(fields.buf.len() <= 8);
}

#[test]
fn exact_decoded_boundary_and_direct_encoded_limit() {
    for huffman_value in [false, true] {
        let mut block = vec![0, 0];
        literal(&mut block, b"x", b"");
        block.pop(); // Replace the empty value with a seven-byte value.
        let value = b"aaaaaaa";
        let encoded = if huffman_value {
            huffman::encode(value)
        } else {
            value.to_vec()
        };
        put_int(
            &mut block,
            if huffman_value { 0x80 } else { 0 },
            7,
            encoded.len() as u64,
        );
        block.extend_from_slice(&encoded);
        let limits = Limits {
            max_field_section: 40,
            ..Limits::default()
        };
        let mut fields = Fields::default();
        decode(&block, &limits, &mut fields).unwrap();
        assert_eq!(fields.get(0), (&b"x"[..], &value[..]));
        let limits = Limits {
            max_headers_frame: block.len() as u64 - 1,
            ..limits
        };
        assert_eq!(
            decode(&block, &limits, &mut fields),
            Err(DecodeError::TooLarge)
        );
        assert!(fields.buf.is_empty());
        assert!(fields.is_empty());
    }
}

/// Our table capacity is zero, so every dynamic reference is an error. It
/// must never be read as the static entry of the same index.
#[test]
fn dynamic_references_are_never_taken_for_static_ones() {
    for (field, valid) in [
        (&[0b1101_0001][..], true),       // indexed, static 17
        (&[0b1001_0001], false),          // indexed, dynamic
        (&[0b0101_0001, 1, b'x'], true),  // static name 1
        (&[0b0100_0001, 1, b'x'], false), // dynamic name
        (&[0b0111_0001, 1, b'x'], true),  // static name 1, never indexed
        (&[0b0110_0001, 1, b'x'], false),
        (&[0b0001_0001], false),          // post-base, indexed
        (&[0b0000_0001, 1, b'x'], false), // post-base, name
    ] {
        let block = [&[0, 0], field].concat();
        assert_eq!(decoded(&block).is_ok(), valid, "{field:02x?}");
    }
    assert!(
        decoded(&[1, 0, 0b1101_0001]).is_err(),
        "required insert count"
    );
}

/// [`field`] with nothing prepared: the first entry with both, or else the
/// first with the name.
fn searched(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let with_name = STATIC.iter().position(|entry| entry.0 == name);
    match (STATIC.iter().position(|e| *e == (name, value)), with_name) {
        (Some(index), _) => indexed(&mut out, index),
        (None, Some(index)) => name_ref(&mut out, index, value),
        (None, None) => literal(&mut out, name, value),
    }
    out
}

#[test]
fn a_field_uses_the_entry_a_search_of_the_table_finds() {
    let changed = STATIC.iter().flat_map(|(name, _)| {
        let shorter = name[..name.len() - 1].to_vec();
        let mut other = name.to_vec();
        *other.last_mut().unwrap() ^= 1;
        [shorter, other, [name, &b"x"[..]].concat()]
    });
    let names: Vec<Vec<u8>> = STATIC
        .iter()
        .map(|entry| entry.0.to_vec())
        .chain(changed)
        .collect();
    let values = STATIC.iter().map(|entry| entry.1).chain([&b"other"[..]]);
    for name in names.iter().chain([&Vec::new(), &vec![b'a'; 300]]) {
        assert_eq!(
            name_index(name),
            STATIC.iter().position(|entry| entry.0 == name)
        );
        for value in values.clone() {
            let mut out = Vec::new();
            field(&mut out, name, value);
            assert_eq!(out, searched(name, value), "{name:?}: {value:?}");
        }
    }
    for code in 0..=1100u16 {
        let mut out = Vec::new();
        status(&mut out, code);
        let digits = format!("{:03}", code.min(999));
        assert_eq!(out, searched(b":status", digits.as_bytes()), "{code}");
    }
}
