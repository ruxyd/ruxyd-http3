//! RFC 9218 priorities, parsed as a complete RFC 8941 Dictionary.

/// Urgency 0 (highest) to 7 (lowest) and incremental delivery preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    pub urgency: u8,
    pub incremental: bool,
}

impl Default for Priority {
    fn default() -> Self {
        Self {
            urgency: 3,
            incremental: false,
        }
    }
}

#[derive(Clone, Copy)]
enum Value {
    Integer(i64),
    Boolean(bool),
    Other,
}

/// A cursor only: unknown members and parameters are validated without
/// allocating or retaining their values. Every successful step consumes
/// input, including inner lists and quoted commas.
struct Parser<'a>(&'a [u8]);

impl<'a> Parser<'a> {
    fn take(&mut self, byte: u8) -> bool {
        if self.0.first() == Some(&byte) {
            self.0 = &self.0[1..];
            true
        } else {
            false
        }
    }

    fn spaces(&mut self) {
        while self.take(b' ') {}
    }

    fn ows(&mut self) {
        while matches!(self.0.first(), Some(b' ' | b'\t')) {
            self.0 = &self.0[1..];
        }
    }

    fn key(&mut self) -> Option<&'a [u8]> {
        if !matches!(self.0.first(), Some(b'a'..=b'z' | b'*')) {
            return None;
        }
        let n = self
            .0
            .iter()
            .take_while(|&&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*'))
            .count();
        let (key, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(key)
    }

    fn bare(&mut self) -> Option<Value> {
        match *self.0.first()? {
            b'?' => {
                self.0 = &self.0[1..];
                let b = *self.0.first()?;
                if !matches!(b, b'0' | b'1') {
                    return None;
                }
                self.0 = &self.0[1..];
                Some(Value::Boolean(b == b'1'))
            }
            b'-' | b'0'..=b'9' => {
                let negative = self.take(b'-');
                let n = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
                if n == 0 {
                    return None;
                }
                let integer = &self.0[..n];
                self.0 = &self.0[n..];
                if self.take(b'.') {
                    let fraction = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
                    if n > 12 || !(1..=3).contains(&fraction) {
                        return None;
                    }
                    self.0 = &self.0[fraction..];
                    Some(Value::Other)
                } else {
                    if n > 15 {
                        return None;
                    }
                    let value = integer
                        .iter()
                        .fold(0i64, |n, b| n * 10 + i64::from(b - b'0'));
                    Some(Value::Integer(if negative { -value } else { value }))
                }
            }
            b'"' => {
                self.0 = &self.0[1..];
                loop {
                    let b = *self.0.first()?;
                    self.0 = &self.0[1..];
                    match b {
                        b'"' => return Some(Value::Other),
                        b'\\' => {
                            if !matches!(self.0.first(), Some(b'"' | b'\\')) {
                                return None;
                            }
                            self.0 = &self.0[1..];
                        }
                        0x20..=0x7e => {}
                        _ => return None,
                    }
                }
            }
            b':' => {
                self.0 = &self.0[1..];
                let end = self.0.iter().position(|&b| b == b':')?;
                let encoded = &self.0[..end];
                let unpadded = encoded.iter().position(|&b| b == b'=').unwrap_or(end);
                if !encoded[..unpadded]
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
                    || !encoded[unpadded..].iter().all(|&b| b == b'=')
                    || encoded.len() - unpadded > 2
                    || unpadded % 4 == 1
                    || (unpadded < encoded.len() && (encoded.len() % 4 != 0 || unpadded % 4 < 2))
                {
                    return None;
                }
                self.0 = &self.0[end + 1..];
                Some(Value::Other)
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'*' => {
                let n = self
                    .0
                    .iter()
                    .take_while(|&&b| {
                        b.is_ascii_alphanumeric()
                            || matches!(
                                b,
                                b'!' | b'#'
                                    | b'$'
                                    | b'%'
                                    | b'&'
                                    | b'\''
                                    | b'*'
                                    | b'+'
                                    | b'-'
                                    | b'.'
                                    | b'^'
                                    | b'_'
                                    | b'`'
                                    | b'|'
                                    | b'~'
                                    | b':'
                                    | b'/'
                            )
                    })
                    .count();
                self.0 = &self.0[n..];
                Some(Value::Other)
            }
            _ => None,
        }
    }

    fn parameters(&mut self) -> Option<()> {
        while self.take(b';') {
            self.spaces();
            self.key()?;
            if self.take(b'=') {
                self.bare()?;
            }
        }
        Some(())
    }

    fn item(&mut self) -> Option<Value> {
        let value = self.bare()?;
        self.parameters()?;
        Some(value)
    }

    fn member(&mut self) -> Option<Value> {
        if !self.take(b'(') {
            return self.item();
        }
        self.spaces();
        if !self.take(b')') {
            loop {
                self.item()?;
                if self.take(b')') {
                    break;
                }
                if !self.take(b' ') {
                    return None;
                }
                self.spaces();
                if self.take(b')') {
                    break;
                }
            }
        }
        self.parameters()?;
        Some(Value::Other)
    }
}

impl Priority {
    /// Invalid dictionaries yield RFC 9218 defaults. Unknown members and
    /// parameters are ignored only after their complete syntax is checked.
    pub fn parse(value: &[u8]) -> Self {
        Self::parse_dictionary(value).unwrap_or_default()
    }

    /// Distinguishes an invalid update (which must not overwrite a previous
    /// priority) from a successful empty Dictionary.
    pub fn parse_dictionary(value: &[u8]) -> Option<Self> {
        let mut parser = Parser(value);
        let mut priority = Self::default();
        parser.spaces();
        if parser.0.is_empty() {
            return Some(priority);
        }
        loop {
            let key = parser.key()?;
            let value = if parser.take(b'=') {
                parser.member()?
            } else {
                parser.parameters()?;
                Value::Boolean(true)
            };
            match key {
                b"u" => {
                    priority.urgency = match value {
                        Value::Integer(u @ 0..=7) => u as u8,
                        _ => Self::default().urgency,
                    }
                }
                b"i" => priority.incremental = matches!(value, Value::Boolean(true)),
                _ => {}
            }
            parser.ows();
            if parser.0.is_empty() {
                return Some(priority);
            }
            if !parser.take(b',') {
                return None;
            }
            parser.ows();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(urgency: u8, incremental: bool) -> Priority {
        Priority {
            urgency,
            incremental,
        }
    }

    #[test]
    fn rfc9218_examples_and_defaults() {
        assert_eq!(Priority::parse(b"u=5, i"), p(5, true));
        assert_eq!(Priority::parse(b"u=0"), p(0, false));
        assert_eq!(Priority::parse(b"i"), p(3, true));
        assert_eq!(Priority::parse(b"i=?0, u=7"), p(7, false));
        assert_eq!(Priority::parse(b"i=?1"), p(3, true));
        assert_eq!(Priority::parse(b""), p(3, false));
        // Unknown members and parameters are ignored.
        assert_eq!(Priority::parse(b"u=1;x=2, foo=bar, i"), p(1, true));
        // Last instance wins.
        assert_eq!(Priority::parse(b"u=1, u=6"), p(6, false));
        // Leading zeros are a valid sf-integer.
        assert_eq!(Priority::parse(b"u=07"), p(7, false));
    }

    #[test]
    fn invalid_values_fall_back() {
        // Out of range or wrong type: that member is ignored.
        assert_eq!(Priority::parse(b"u=8, i"), p(3, true));
        assert_eq!(Priority::parse(b"u=-1"), p(3, false));
        assert_eq!(Priority::parse(b"u=?1"), p(3, false));
        assert_eq!(Priority::parse(b"u=2, i=1"), p(2, false));
        // Not a Dictionary: everything defaults.
        assert_eq!(Priority::parse(b"U=1"), p(3, false));
        assert_eq!(Priority::parse(b"u=1, , i"), p(3, false));
        assert_eq!(Priority::parse(b"1=1"), p(3, false));
        assert_eq!(Priority::parse(&[0xff, b'=', b'1']), p(3, false));
    }

    #[test]
    fn validates_unknown_members_parameters_and_quoted_delimiters() {
        for valid in [
            &b"u=1, x=\"a,b;c\", i"[..],
            b"u=1, x=(1;a=2 \"a,b\";z=?1);v=:YQ==:, i",
            b"u=1;x=foo:bar/baz, i",
            b"u=1, x=-12.123, y=:YWI=:, i",
            b"  u=1, x=123456789012345, i",
            b"u=1, x=123456789012.123, i",
            b"u=1, x=:YWJj:, y=::, i",
        ] {
            assert_eq!(
                Priority::parse_dictionary(valid),
                Some(p(1, true)),
                "{valid:?}"
            );
        }
        for invalid in [
            &b"u=1, x=("[..],
            b"u=1;=bad",
            b"u=1, x=\"unterminated",
            b"u=1, x=?2",
            b"u=1, x=(1,2)",
            b"u=1, x=:a:",
            b"u=1,",
            b"u=1, x=1.2345",
            b"u=1;x=",
            b"u=1, x=\"bad\\a\"",
            b"u=1, x=1234567890123456",
            b"u=1, x=1234567890123.1",
            b"u=1, x=1.",
            b"u=1, x=:YQ=:",
            b"u=1, x=:Y===:",
            b"u=1, x=:YWJj=:",
            b"u=1, x=:YWJjZ:",
            b"u=1, x=:Y=J=:",
        ] {
            assert_eq!(Priority::parse_dictionary(invalid), None, "{invalid:?}");
            assert_eq!(Priority::parse(invalid), Priority::default());
        }
        assert_eq!(Priority::parse_dictionary(b""), Some(Priority::default()));
    }
}
