//! field_codec: '|' inside one record field (2.5.5 plan H3).
//!
//! IRC allows '|' in nicks and channel names; our records are '|'-separated.
//! A name is written with '|' as "%7C", and '%' as "%25" only where it would
//! otherwise read as an escape (before 7C, 7c or 25).  Decoding turns %7C, %7c
//! and %25 back and keeps every other '%' as it is.  A value with no '|' and no
//! such '%' sequence is byte-identical either way, so older nodes and stored
//! values read the same.  Mirrors ircbot/field_codec.c.

use std::borrow::Cow;

fn is_esc(b: &[u8]) -> bool {
    b.len() >= 3
        && b[0] == b'%'
        && ((b[1] == b'7' && (b[2] == b'C' || b[2] == b'c')) || (b[1] == b'2' && b[2] == b'5'))
}

/// True when `s` holds something `escape` would change.
pub fn needs_escape(s: &str) -> bool {
    let b = s.as_bytes();
    (0..b.len()).any(|i| b[i] == b'|' || is_esc(&b[i..]))
}

/// raw -> field.  Borrowed when nothing needs escaping.
pub fn escape(s: &str) -> Cow<'_, str> {
    if !needs_escape(s) {
        return Cow::Borrowed(s);
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 6);
    let mut last = 0;
    for i in 0..b.len() {
        let rep = if b[i] == b'|' {
            "%7C"
        } else if is_esc(&b[i..]) {
            "%25"
        } else {
            continue;
        };
        out.push_str(&s[last..i]);
        out.push_str(rep);
        last = i + 1;
    }
    out.push_str(&s[last..]);
    Cow::Owned(out)
}

/// field -> raw.  Never longer than the input; any other '%' kept literal.
pub fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('%') {
        return Cow::Borrowed(s);
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        if is_esc(&b[i..]) {
            out.push_str(&s[last..i]);
            out.push(if b[i + 1] == b'7' { '|' } else { '%' });
            i += 3;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&s[last..]);
    Cow::Owned(out)
}

/// Decode `s` in place (C field_unescape_inplace).
pub fn unescape_inplace(s: &mut String) {
    if s.contains('%') {
        let d = unescape(s).into_owned();
        *s = d;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: &[&str] = &[
        "", "tn|bot", "%", "%7C", "%7c", "%25", "%2525", "a%%7C", "%|", "#100%",
    ];

    #[test]
    fn round_trip_and_no_pipe() {
        for c in CASES {
            let e = escape(c);
            assert!(!e.contains('|'), "{c:?} -> {e:?}");
            assert_eq!(unescape(&e), *c, "{c:?} -> {e:?}");
        }
    }

    #[test]
    fn exact_forms() {
        assert_eq!(escape("tn|bot"), "tn%7Cbot");
        assert_eq!(escape("%7C"), "%257C");
        assert_eq!(escape("%7c"), "%257c");
        assert_eq!(escape("%25"), "%2525");
        assert_eq!(escape("%2525"), "%252525");
        assert_eq!(escape("a%%7C"), "a%%257C");
        assert_eq!(escape("%|"), "%%7C");
        assert_eq!(unescape("%7c"), "|");
        assert_eq!(unescape("%41%"), "%41%");
    }

    #[test]
    fn identity_when_nothing_to_escape() {
        for c in ["", "%", "#100%", "nick", "*!*@host", "%41"] {
            assert!(!needs_escape(c));
            assert!(matches!(escape(c), Cow::Borrowed(_)));
            assert_eq!(escape(c), c);
            assert_eq!(unescape(c), c);
        }
    }

    #[test]
    fn unescape_never_longer() {
        for c in CASES {
            assert!(unescape(c).len() <= c.len());
            let mut s = c.to_string();
            unescape_inplace(&mut s);
            assert_eq!(s, unescape(c));
        }
    }
}
