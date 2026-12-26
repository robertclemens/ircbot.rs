//! C library string semantics the protocol code depends on.
//!
//! The bot exchanges '|'-delimited records and IRC lines with C peers
//! (irchub, older bots).  Their parsers are strtok_r / sscanf / strtoll, so
//! the helpers here reproduce those rules exactly: which tokens a strtok_r
//! walk yields, how many conversions an sscanf field-width format makes, and
//! where snprintf into a fixed buffer cuts a string.

use std::time::{SystemTime, UNIX_EPOCH};

/// A settable clock for the testnet's fuzz harnesses (feature `test-hooks`
/// only: never in a release, mkreleases refuses a hooked binary).  Set, it
/// is the one clock every reader here uses -- [`now`], and the millisecond
/// clocks built on [`testclock::ms`] -- so a Rust replay runs on the same
/// virtual time as the C harness's objcopy clock seam and the two can be
/// compared byte for byte.  Unset (the default) nothing changes.
#[cfg(feature = "test-hooks")]
pub mod testclock {
    use std::sync::atomic::{AtomicI64, Ordering};

    /// Milliseconds since the Unix epoch; i64::MIN = off (the real clock).
    static MS: AtomicI64 = AtomicI64::new(i64::MIN);

    /// Pin the clock at `ms` milliseconds since the epoch.
    pub fn set_ms(ms: i64) {
        MS.store(ms, Ordering::Relaxed);
    }

    /// Back to the real clock.
    pub fn off() {
        MS.store(i64::MIN, Ordering::Relaxed);
    }

    /// The pinned time in milliseconds, if the clock is pinned.
    pub fn ms() -> Option<i64> {
        match MS.load(Ordering::Relaxed) {
            i64::MIN => None,
            v => Some(v),
        }
    }
}

#[cfg(any(feature = "test-hooks", test))]
fn testclock_seconds(ms: i64) -> i64 {
    ms / 1000
}

/// The test hook of the clock check (feature `test-hooks` only, as C's
/// `IRC_TEST_HOOKS`): the integer in `.ircbot.test_clock` is the number of
/// seconds this bot's wall clock is stepped by (negative = back), looked at
/// once a second.  Every wall-clock read of the bot goes through [`now`] and
/// sees it, as every `time()` of the C bot does.
#[cfg(feature = "test-hooks")]
pub mod clockstep {
    use std::sync::Mutex;

    /// The file the testnet writes, in the bot's directory.
    pub const FILE: &str = ".ircbot.test_clock";

    /// One reader of a step file: the value is cached for the real second it
    /// was read in.
    pub struct Hook {
        path: String,
        checked: i64,
        step: i64,
    }

    impl Hook {
        pub const fn new(path: String) -> Self {
            Hook {
                path,
                checked: 0,
                step: 0,
            }
        }

        /// The step in seconds at real second `real`: the file is read again
        /// when the second changed; absent or not a number = 0 (`fscanf` of
        /// a leading integer, as C).
        pub fn step_at(&mut self, real: i64) -> i64 {
            if real != self.checked {
                self.checked = real;
                self.step = match std::fs::read(&self.path) {
                    Ok(b) => {
                        let b = &b[..b.len().min(64)];
                        let (v, used) = super::strtoll_bytes(b);
                        if used > 0 { v } else { 0 }
                    }
                    Err(_) => 0,
                };
            }
            self.step
        }
    }

    static HOOK: Mutex<Hook> = Mutex::new(Hook::new(String::new()));

    /// The step of this bot's clock in seconds.
    pub fn step(real: i64) -> i64 {
        let mut h = HOOK.lock().unwrap_or_else(|e| e.into_inner());
        if h.path.is_empty() {
            h.path = FILE.to_string();
        }
        h.step_at(real)
    }
}

/// time(NULL).
pub fn now() -> i64 {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = testclock::ms() {
        return testclock_seconds(ms);
    }
    let real = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    #[cfg(feature = "test-hooks")]
    let real = real.saturating_add(clockstep::step(real));
    real
}

/// strcasecmp(a, b) == 0 (ASCII case folding, as in the "C" locale).
pub fn eq_ic(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// 005 CASEMAPPING: which characters the server folds in nicks and channel
/// names.  No token = rfc1459 (the RFC's own rule); rfc8265 / rfc7613
/// (Unicode, PRECIS) are taken as ascii, right for every ASCII nick.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Casemap {
    Rfc1459 = 0,
    Strict = 1,
    Ascii = 2,
}

static CASEMAP: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The server's rule (one IRC link per bot, so one process-wide rule).
pub fn casemap() -> Casemap {
    match CASEMAP.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Casemap::Strict,
        2 => Casemap::Ascii,
        _ => Casemap::Rfc1459,
    }
}

pub fn set_casemap(m: Casemap) {
    CASEMAP.store(m as u8, std::sync::atomic::Ordering::Relaxed);
}

/// irc_tolower(): one byte folded under the server's CASEMAPPING.
pub fn irc_lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        return c.to_ascii_lowercase();
    }
    match (casemap(), c) {
        (Casemap::Ascii, _) => c,
        (_, b'[') => b'{',
        (_, b']') => b'}',
        (_, b'\\') => b'|',
        (Casemap::Rfc1459, b'~') => b'^',
        _ => c,
    }
}

/// irc_casecmp(a, b) == 0: nicks, channels and nick!user@host compared the
/// server's way; commands, keywords, hosts and hub names stay [`eq_ic`].
pub fn irc_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| irc_lower(x) == irc_lower(y))
}

/// irc_untrail(): drop the ':' that marks a line's trailing parameter
/// (" :x" -> " x") so a space split reads it like the others: a server may
/// send any last parameter that way ("MODE #c +o :nick", InspIRCd).  A
/// middle parameter never starts with ':', so only the marker goes.
pub fn irc_untrail(params: &str) -> std::borrow::Cow<'_, str> {
    if let Some(rest) = params.strip_prefix(':') {
        return std::borrow::Cow::Borrowed(rest);
    }
    match params.find(" :") {
        Some(i) => std::borrow::Cow::Owned(format!("{} {}", &params[..i], &params[i + 2..])),
        None => std::borrow::Cow::Borrowed(params),
    }
}

/// strncasecmp(s, prefix, strlen(prefix)) == 0.
pub fn starts_with_ic(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// What snprintf leaves in a `char[cap]`: at most cap-1 bytes, cut back to a
/// UTF-8 boundary so the result stays a valid str.
pub fn trunc(s: &str, cap: usize) -> &str {
    let max = cap.saturating_sub(1);
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Owned form of [`trunc`].
pub fn trunc_string(s: &str, cap: usize) -> String {
    trunc(s, cap).to_string()
}

/// The part of `s` before its first NUL -- what a C string handler sees.
pub fn until_nul(s: &str) -> &str {
    match s.find('\0') {
        Some(i) => &s[..i],
        None => s,
    }
}

fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// strtoll(s, &end, 10): leading white space, an optional sign, then digits.
/// Returns the value and the number of bytes consumed (0 when no digits were
/// found, like end == s).  Out-of-range values saturate, as glibc does.
pub fn strtoll(s: &str) -> (i64, usize) {
    strtoll_bytes(s.as_bytes())
}

fn strtoll_bytes(b: &[u8]) -> (i64, usize) {
    let mut i = 0;
    while i < b.len() && is_c_space(b[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: i64 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        let d = i64::from(b[i] - b'0');
        if !overflow {
            match v.checked_mul(10).and_then(|x| {
                if neg {
                    x.checked_sub(d)
                } else {
                    x.checked_add(d)
                }
            }) {
                Some(x) => v = x,
                None => overflow = true,
            }
        }
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    if overflow {
        v = if neg { i64::MIN } else { i64::MAX };
    }
    (v, i)
}

/// atoll(s).
pub fn atoll(s: &str) -> i64 {
    strtoll(s).0
}

/// atoi(s) (the long long result narrowed like a C cast).
pub fn atoi(s: &str) -> i32 {
    strtoll(s).0 as i32
}

/// A strtok_r walk over one string.  `next(delims)` skips leading delimiters
/// and returns the next token; `next("")` returns everything left (the
/// `strtok_r(NULL, "", &save)` idiom), or None when nothing is left.
pub struct Tok<'a> {
    rest: &'a str,
}

impl<'a> Tok<'a> {
    pub fn new(s: &'a str) -> Self {
        Tok { rest: until_nul(s) }
    }

    pub fn next(&mut self, delims: &str) -> Option<&'a str> {
        let is_delim = |c: char| delims.contains(c);
        let s = self.rest.trim_start_matches(is_delim);
        if s.is_empty() {
            self.rest = s;
            return None;
        }
        match s.find(is_delim) {
            Some(i) => {
                let dl = s[i..].chars().next().map_or(1, char::len_utf8);
                self.rest = &s[i + dl..];
                Some(&s[..i])
            }
            None => {
                self.rest = &s[s.len()..];
                Some(s)
            }
        }
    }

    /// strtok_r(NULL, "", &save).
    pub fn rest(&mut self) -> Option<&'a str> {
        self.next("")
    }

    /// The save pointer: what the walk has not consumed yet.
    pub fn remaining(&self) -> &'a str {
        self.rest
    }
}

/// A cursor implementing the sscanf directives the protocol code uses.
/// Each method is one directive; it returns None (and the caller stops
/// counting) where sscanf would stop with a matching failure.  The cursor
/// counts bytes, as C does: a width may stop inside a multibyte character.
/// The returned string is then cut back to a character boundary (what the
/// usscanf wrapper trims) but the cursor stays after every byte consumed.
pub struct Scan<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> Scan<'a> {
    /// Input is a C string: it ends at the first NUL.
    pub fn new(s: &'a str) -> Self {
        Scan {
            s: until_nul(s),
            pos: 0,
        }
    }

    fn rest(&self) -> &'a [u8] {
        &self.s.as_bytes()[self.pos..]
    }

    /// The `n` bytes at the cursor as an assigned string (cut back to a
    /// character boundary), and the cursor moved past all `n`.
    fn take(&mut self, n: usize) -> &'a str {
        let start = self.pos;
        let mut end = start + n;
        self.pos = end;
        while end > start && !self.s.is_char_boundary(end) {
            end -= 1;
        }
        if !self.s.is_char_boundary(start) {
            return "";
        }
        &self.s[start..end]
    }

    /// `%N[^set]`: one to N bytes, none of them in `excl`.
    pub fn set_not(&mut self, max: usize, excl: &[u8]) -> Option<&'a str> {
        let b = self.rest();
        let mut n = 0;
        while n < b.len() && n < max && !excl.contains(&b[n]) {
            n += 1;
        }
        if n == 0 {
            return None;
        }
        Some(self.take(n))
    }

    /// A literal byte in the format.
    pub fn lit(&mut self, c: u8) -> bool {
        if self.rest().first() == Some(&c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// `%lld` / `%d`.
    pub fn int(&mut self) -> Option<i64> {
        let (v, used) = strtoll_bytes(self.rest());
        if used == 0 {
            return None;
        }
        self.pos += used;
        Some(v)
    }
}

/// One sscanf directive.
#[derive(Clone, Copy)]
pub enum Fmt {
    /// `%N[^set]`
    Set(usize, &'static [u8]),
    /// a literal
    Lit(&'static str),
    /// `%d` / `%lld`
    Int,
}

/// One successful conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conv<'a> {
    S(&'a str),
    I(i64),
}

impl<'a> Conv<'a> {
    pub fn s(self) -> &'a str {
        match self {
            Conv::S(s) => s,
            Conv::I(_) => "",
        }
    }

    pub fn i(self) -> i64 {
        match self {
            Conv::I(v) => v,
            Conv::S(_) => 0,
        }
    }
}

/// sscanf: the conversions made before the first failure, in order (the
/// return value of sscanf is their count).
pub fn sscanf<'a>(input: &'a str, fmt: &[Fmt]) -> Vec<Conv<'a>> {
    let mut sc = Scan::new(input);
    let mut out = Vec::new();
    for d in fmt {
        match *d {
            Fmt::Set(max, excl) => match sc.set_not(max, excl) {
                Some(s) => out.push(Conv::S(s)),
                None => break,
            },
            Fmt::Lit(l) => {
                if !l.bytes().all(|b| sc.lit(b)) {
                    break;
                }
            }
            Fmt::Int => match sc.int() {
                Some(v) => out.push(Conv::I(v)),
                None => break,
            },
        }
    }
    out
}

/// Split on '|' into at most `max` fields; a trailing '|' yields an empty
/// field (config.c split_fields).
pub fn split_fields(s: &str, max: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = until_nul(s);
    while out.len() < max {
        match rest.find('|') {
            Some(i) => {
                out.push(&rest[..i]);
                rest = &rest[i + 1..];
            }
            None => {
                out.push(rest);
                break;
            }
        }
    }
    out
}

/// "8-4-4-4-12" hex UUID shape (config.c is_uuid_field).
pub fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Dashes in the UUID positions only (the looser check the hub-connect and
/// `m|` paths use).
pub fn has_uuid_dashes(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36 && b[8] == b'-' && b[13] == b'-' && b[18] == b'-' && b[23] == b'-'
}

/// Display columns of a UTF-8 string: continuation bytes do not advance.
pub fn display_width(s: &str) -> usize {
    s.chars().count()
}

/// Nick part of a mask (up to '!'), bounded to `cap`-1 bytes.
pub fn mask_nick(mask: &str, cap: usize) -> &str {
    let n = mask.find('!').unwrap_or(mask.len());
    trunc(&mask[..n], cap)
}

/// `%-*s`: left-justify in a field of `w` bytes.
pub fn pad_right(s: &str, w: usize) -> String {
    let mut out = String::from(s);
    while out.len() < w {
        out.push(' ');
    }
    out
}

#[cfg(test)]
mod tests {

    #[test]
    fn fractional_test_clock_truncates_toward_zero() {
        for (ms, seconds) in [(-1001, -1), (-999, 0), (-1, 0), (999, 0), (1001, 1)] {
            assert_eq!(super::testclock_seconds(ms), seconds);
        }
    }

    use super::*;

    #[test]
    fn strtok_matches_c() {
        let mut t = Tok::new("  a b  c");
        assert_eq!(t.next(" "), Some("a"));
        assert_eq!(t.next(" "), Some("b"));
        assert_eq!(t.rest(), Some(" c"));
        assert_eq!(t.next(" "), None);
        let mut t = Tok::new("nick!user@host");
        assert_eq!(t.next("!"), Some("nick"));
        assert_eq!(t.next("@"), Some("user"));
        assert_eq!(t.rest(), Some("host"));
        let mut t = Tok::new("server.only");
        assert_eq!(t.next("!"), Some("server.only"));
        assert_eq!(t.next("@"), None);
    }

    #[test]
    fn scan_field_widths() {
        let mut s = Scan::new("#chan|key|add|123");
        assert_eq!(s.set_not(64, b"|"), Some("#chan"));
        assert!(s.lit(b'|'));
        assert_eq!(s.set_not(30, b"|"), Some("key"));
        assert!(s.lit(b'|'));
        assert_eq!(s.set_not(15, b"|"), Some("add"));
        assert!(s.lit(b'|'));
        assert_eq!(s.int(), Some(123));
        let mut s = Scan::new("||add");
        assert_eq!(s.set_not(64, b"|"), None);
    }

    #[test]
    fn scan_width_inside_multibyte() {
        // "%1[^|]|%1[^|]" over "\u{e9}x|y": the width cuts the 2-byte char; C
        // still consumes the byte and counts the (trimmed, empty) assignment.
        let mut s = Scan::new("\u{e9}x|y");
        assert_eq!(s.set_not(1, b"|"), Some(""));
        // The cursor is inside the character: a literal matches bytes, no panic.
        assert!(!s.lit(b'|'));
        assert_eq!(s.set_not(1, b"|"), Some(""));
        assert_eq!(s.set_not(1, b"|"), Some("x"));
        assert!(s.lit(b'|'));
        assert_eq!(s.set_not(5, b"|"), Some("y"));
        let c = sscanf("\u{e9}x", &[Fmt::Set(1, b"|"), Fmt::Set(5, b"|")]);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0], Conv::S(""));
        // Continuation byte at the cursor start: a literal byte, then rest.
        let mut s = Scan::new("\u{e9}");
        assert_eq!(s.set_not(1, b"|"), Some(""));
        assert_eq!(s.set_not(4, b"|"), Some(""));
        assert_eq!(s.set_not(4, b"|"), None);
    }

    #[test]
    fn c_string_entry_points_stop_at_nul() {
        let mut s = Scan::new("ab\0cd|x");
        assert_eq!(s.set_not(64, b"|"), Some("ab"));
        assert!(!s.lit(b'|'));
        let mut t = Tok::new("a|b\0c|d");
        assert_eq!(t.next("|"), Some("a"));
        assert_eq!(t.rest(), Some("b"));
        assert_eq!(split_fields("a|b\0|c", 5), vec!["a", "b"]);
    }

    #[test]
    fn strtoll_rules() {
        assert_eq!(strtoll("  -42x"), (-42, 5));
        assert_eq!(strtoll("abc"), (0, 0));
        assert_eq!(atoll("99999999999999999999"), i64::MAX);
        assert_eq!(atoi("7000"), 7000);
    }

    #[test]
    fn trunc_on_boundary() {
        assert_eq!(trunc("abcdef", 4), "abc");
        assert_eq!(trunc("ab\u{e9}", 4), "ab");
        assert_eq!(trunc("ab", 10), "ab");
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn clock_step_file() {
        // the step file (a private path: the real one would move every test's clock)
        use super::clockstep::Hook;
        let dir = std::env::temp_dir().join(format!("bclk{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(".ircbot.test_clock");
        let mut h = Hook::new(f.to_str().unwrap().to_string());
        assert_eq!(h.step_at(100), 0); // absent = no step
        std::fs::write(&f, "600\n").unwrap();
        assert_eq!(h.step_at(100), 0); // looked at once a second
        assert_eq!(h.step_at(101), 600);
        std::fs::write(&f, "junk\n").unwrap(); // a garbled file is no step
        assert_eq!(h.step_at(101), 600);
        assert_eq!(h.step_at(102), 0);
        std::fs::write(&f, "  -90 trailing").unwrap();
        assert_eq!(h.step_at(103), -90);
        std::fs::write(&f, vec![b'9'; 5000]).unwrap(); // huge: no panic
        let _ = h.step_at(104);
        let _ = std::fs::remove_dir_all(&dir);
        // without the file the hook leaves the real second alone
        let real = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((super::now() - real).abs() <= 1);
    }
}
