//! Validated request heads.
use super::*;

/// A request head with field syntax and request pseudo-fields checked.
///
/// The caller validates other semantic fields, origin policy and that the
/// content has its declared length ([`Self::content_length`]). [`Self::field`]
/// returns only the first occurrence; use [`Self::fields`] for duplicates.
#[derive(Debug)]
pub struct Head {
    pub(super) fields: Fields,
    pub(super) method: usize,
    pub(super) scheme: Option<usize>,
    pub(super) authority: Option<usize>,
    pub(super) path: Option<usize>,
    /// Index of the first regular (non-pseudo) field.
    pub(super) regular: usize,
    content_length: Option<u64>,
}

/// RFC 9110 field-value: no CTLs but HTAB, no leading or trailing
/// whitespace.
pub(super) fn valid_value(value: &[u8]) -> bool {
    let ws = |b: &u8| *b == b' ' || *b == b'\t';
    without_controls(value) && !value.first().is_some_and(ws) && !value.last().is_some_and(ws)
}

/// No control characters but HTAB.
fn without_controls(mut value: &[u8]) -> bool {
    /// Bytes checked at once: the compiler uses vector instructions for an
    /// array of this size, which it does not for a slice.
    const BLOCK: usize = 16;
    fn clean<const N: usize>(bytes: &[u8; N]) -> bool {
        let mut found = false;
        for &b in bytes {
            found |= ((b < 0x20) & (b != b'\t')) | (b == 0x7f);
        }
        !found
    }
    while let Some((block, rest)) = value.split_first_chunk::<BLOCK>() {
        if !clean(block) {
            return false;
        }
        value = rest;
    }
    value.iter().all(|&b| clean(&[b]))
}

/// RFC 3986 host[:port], without userinfo. IP literals must parse as an
/// IPv6 address or the complete IPvFuture grammar, rather than merely
/// containing characters that could occur in an address.
fn valid_authority(value: &[u8], require_port: bool) -> bool {
    if value.is_empty() {
        return !require_port;
    }
    let (host, port) = if value.first() == Some(&b'[') {
        let Some(end) = value.iter().position(|&b| b == b']') else {
            return false;
        };
        let literal = &value[1..end];
        let ip = std::str::from_utf8(literal)
            .ok()
            .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok());
        let future = matches!(literal.first(), Some(b'v' | b'V'))
            && literal[1..]
                .iter()
                .position(|&b| b == b'.')
                .is_some_and(|dot| {
                    let (version, suffix) = literal[1..].split_at(dot);
                    let address = &suffix[1..];
                    !version.is_empty()
                        && version.iter().all(u8::is_ascii_hexdigit)
                        && !address.is_empty()
                        && address
                            .iter()
                            .all(|&b| unreserved(b) || sub_delim(b) || b == b':')
                });
        if !ip && !future {
            return false;
        }
        (None, &value[end + 1..])
    } else {
        let end = value.iter().position(|&b| b == b':').unwrap_or(value.len());
        (Some(&value[..end]), &value[end..])
    };
    if host.is_some_and(|host| host.is_empty() || !uri_bytes(host, |_| false)) {
        return false;
    }
    match port {
        [] => !require_port,
        [b':', digits @ ..] => {
            (!require_port || !digits.is_empty()) && digits.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// `:path` includes pchar, '/' and query '?'; `browser`: with
/// [`crate::Limits::browser_targets`].
fn valid_target(value: &[u8], browser: bool) -> bool {
    let end = value.iter().position(|&b| b == b'?').unwrap_or(value.len());
    let (path, query) = value.split_at(end);
    let valid = |part, query| {
        uri_bytes(part, |b| {
            matches!(b, b':' | b'@' | b'/' | b'?') || (browser && browser_byte(b, query))
        })
    };
    valid(path, false) && valid(query, true)
}

/// What [`crate::Limits::browser_targets`] adds. A path keeps its `\` and
/// its incomplete escapes refused: browsers send neither, and servers do not
/// agree on what they mean.
fn browser_byte(b: u8, query: bool) -> bool {
    matches!(b, b'[' | b']' | b'^' | b'|') || (query && b"%\\`{}".contains(&b))
}

/// Percent escapes must be complete in every URI component, unless `extra`
/// takes the `%`. A reg-name has no `extra` bytes.
fn uri_bytes(mut value: &[u8], extra: impl Fn(u8) -> bool) -> bool {
    while let Some((&b, rest)) = value.split_first() {
        if extra(b) {
            value = rest;
        } else if b == b'%' {
            if rest.len() < 2 || !rest[..2].iter().all(u8::is_ascii_hexdigit) {
                return false;
            }
            value = &rest[2..];
        } else if unreserved(b) || sub_delim(b) {
            value = rest;
        } else {
            return false;
        }
    }
    true
}

/// One or more digits (RFC 9110 section 8.6) whose value fits.
fn decimal(value: &[u8]) -> Option<u64> {
    let digits = value.iter().try_fold(0u64, |n, &b| {
        let digit = b.is_ascii_digit().then(|| u64::from(b - b'0'))?;
        n.checked_mul(10)?.checked_add(digit)
    });
    digits.filter(|_| !value.is_empty())
}

fn valid_scheme(value: &[u8]) -> bool {
    value.first().is_some_and(u8::is_ascii_alphabetic)
        && value
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

impl Head {
    pub(super) fn validate(
        mut fields: Fields,
        browser_targets: bool,
    ) -> Result<Self, RequestError> {
        use RequestError::Malformed;
        let mut method = None;
        let mut scheme = None;
        let mut authority = None;
        let mut path = None;
        let mut regular = None;
        let mut host = None;
        let mut content_length = None;
        let mut cookies = 0;
        for i in 0..fields.len() {
            let (name, value) = fields.get(i);
            if !valid_value(value) {
                return Err(Malformed("invalid field value"));
            }
            if let Some(pseudo) = name.strip_prefix(b":") {
                if regular.is_some() {
                    return Err(Malformed("pseudo-header after regular field"));
                }
                let slot = match pseudo {
                    b"method" => &mut method,
                    b"scheme" => &mut scheme,
                    b"authority" => &mut authority,
                    b"path" => &mut path,
                    _ => return Err(Malformed("unknown pseudo-header")),
                };
                if slot.replace(i).is_some() {
                    return Err(Malformed("duplicate pseudo-header"));
                }
                continue;
            }
            regular.get_or_insert(i);
            if name.is_empty() || !name.iter().all(|&b| is_tchar_lower(b)) {
                return Err(Malformed("invalid field name"));
            }
            match name {
                b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
                | b"upgrade" => return Err(Malformed("connection-specific field")),
                // TE's `trailers` ABNF token is case-insensitive (RFC 9110
                // §10.1.4 and RFC 5234 §2.3), unlike QPACK field names.
                b"te" if !value.eq_ignore_ascii_case(b"trailers") => {
                    return Err(Malformed("TE other than trailers"));
                }
                b"host" if host.replace(i).is_some() => {
                    return Err(Malformed("duplicate host"));
                }
                b"content-length" => {
                    let length = decimal(value).ok_or(Malformed("invalid content-length"))?;
                    if content_length.replace(length).is_some() {
                        return Err(Malformed("duplicate content-length"));
                    }
                }
                b"cookie" => cookies += 1,
                _ => {}
            }
        }
        let method = method.ok_or(Malformed("missing :method"))?;
        if !is_token(fields.get(method).1) {
            return Err(Malformed("invalid :method"));
        }
        let value = |i: Option<usize>| i.map(|i| fields.get(i).1);
        if [value(authority), value(host)]
            .into_iter()
            .flatten()
            .any(|v| !valid_authority(v, false))
        {
            return Err(Malformed("invalid authority"));
        }
        if matches!((value(authority), value(host)), (Some(a), Some(h)) if a != h) {
            return Err(Malformed(":authority differs from host"));
        }
        if fields.get(method).1 == b"CONNECT" {
            // Extended CONNECT (:protocol) is not enabled.
            if scheme.is_some() || path.is_some() || authority.is_none() {
                return Err(Malformed("CONNECT pseudo-headers"));
            }
            if !valid_authority(value(authority).unwrap(), true) {
                return Err(Malformed("CONNECT requires host and port"));
            }
        } else {
            let scheme_value = value(scheme).ok_or(Malformed("missing :scheme"))?;
            let path_value = value(path).ok_or(Malformed("missing :path"))?;
            if path_value.is_empty() {
                return Err(Malformed("empty :path"));
            }
            if path_value != b"*" && path_value[0] != b'/' {
                return Err(Malformed(":path not origin-form"));
            }
            if path_value == b"*" && fields.get(method).1 != b"OPTIONS" {
                return Err(Malformed("asterisk-form without OPTIONS"));
            }
            if path_value != b"*" && !valid_target(path_value, browser_targets) {
                return Err(Malformed("invalid :path URI"));
            }
            if !valid_scheme(scheme_value) {
                return Err(Malformed("invalid :scheme"));
            }
            if scheme_value.eq_ignore_ascii_case(b"http")
                || scheme_value.eq_ignore_ascii_case(b"https")
            {
                // Section 4.3.1: an authority is mandatory and not empty.
                match (value(authority), value(host)) {
                    (None, None) => return Err(Malformed("missing authority")),
                    (a, h) => {
                        if a.is_some_and(<[u8]>::is_empty) || h.is_some_and(<[u8]>::is_empty) {
                            return Err(Malformed("empty authority"));
                        }
                    }
                }
            }
        }
        // RFC 9114 section 4.2.1: generic HTTP applications (including
        // routing hooks) see one Cookie field. Count and byte limits were
        // already enforced on every original field, before combining.
        if cookies > 1 {
            fields.combine(b"cookie", cookies, b"; ");
        }
        Ok(Self {
            regular: regular.unwrap_or(fields.len()),
            content_length,
            fields,
            method,
            scheme,
            authority,
            path,
        })
    }

    pub fn method(&self) -> &[u8] {
        self.fields.get(self.method).1
    }

    pub fn scheme(&self) -> Option<&[u8]> {
        self.scheme.map(|i| self.fields.get(i).1)
    }

    pub fn authority(&self) -> Option<&[u8]> {
        self.authority.map(|i| self.fields.get(i).1)
    }

    /// Request target (path and query); `None` only for CONNECT.
    pub fn path(&self) -> Option<&[u8]> {
        self.path.map(|i| self.fields.get(i).1)
    }

    /// The value of Content-Length. A second line, a list or anything but
    /// digits that fit is malformed, so there is no other declared length.
    pub fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    /// Regular fields (no pseudo-headers), in order.
    pub fn fields(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        (self.regular..self.fields.len()).map(|i| self.fields.get(i))
    }

    /// The buffer every field lies in ([`Fields::buffer`]).
    pub fn buffer(&self) -> &[u8] {
        self.fields.buffer()
    }

    /// Regular fields and their QPACK never-indexed property. This property
    /// remains attached when an intermediary forwards or combines fields.
    pub fn fields_with_sensitive(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> + '_ {
        (self.regular..self.fields.len()).map(|i| {
            let (name, value) = self.fields.get(i);
            (name, value, self.fields.is_sensitive(i))
        })
    }

    /// First value of a regular field (names are lowercase).
    pub fn field(&self, name: &[u8]) -> Option<&[u8]> {
        self.fields().find(|(n, _)| *n == name).map(|(_, v)| v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_control_character_is_found_wherever_it_is() {
        for length in 0..40 {
            let clean = vec![b'a'; length];
            assert!(valid_value(&clean));
            for at in 0..length {
                for (byte, valid) in [(0u8, false), (0x1f, false), (0x7f, false), (0x80, true)] {
                    let mut value = clean.clone();
                    value[at] = byte;
                    assert_eq!(valid_value(&value), valid, "{byte} {at}/{length}");
                }
            }
        }
    }
}
