//! Output send queue and pacing (sendq.c, modes.md section 10).
//!
//! Every line the bot sends to the IRC server goes through here
//! (`irc_printf` -> `send_line` -> [`enqueue`]).  A token bucket lets
//! `burst` lines out back to back and then one per `interval_ms` (both live in
//! `state.sendq`, from the D| setting `sendq` B:I, default SENDQ_DEF_BURST :
//! SENDQ_DEF_INTERVAL_MS) -- a bot answering a flood with a pile of KICK /
//! MODE lines is otherwise disconnected for "Excess Flood".  Interval 0 means
//! unpaced: every queued line is sent at once, with no credit gating; the
//! lanes, the protection dedupe and the MODE packing below still apply.
//!
//! Three lanes, always drained in this order:
//!   0 protocol    PONG, PING, registration (NICK USER PASS CAP), QUIT
//!   1 protection  MODE changes and KICK
//!   2 other       everything else (PRIVMSG, JOIN, WHO, ...)
//! Consecutive single-change MODE lines for one channel in lane 1 are packed
//! into one line, up to the server's 005 MODES= changes (default 3); KICKs go
//! one per line.  The queue holds at most MAX_SENDQ lines; when it is full
//! the oldest line of lane 2 is dropped (and, with lane 2 empty, the oldest
//! of lane 1 for a protocol or protection line, otherwise the new line
//! itself).  A protection line identical to one already queued is not queued
//! twice.
//!
//! A caller about to send several changes at once (a mode revert, one
//! enforcement pass) wraps them in [`hold`] / [`release`]: while held nothing
//! drains, so the MODE lines all wait in lane 1 and leave packed instead of
//! one change per line through the burst credit.
//!
//! No timer or thread of its own: [`drain`] runs from `enqueue` (credit is
//! usually there), from the main loop after every poll round, and the poll
//! timeout is shortened to the moment the next line may go ([`next_ms`]).

use std::sync::OnceLock;
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use crate::consts::*;
use crate::state::{BotState, S_CONNECTED, SendQ};
use crate::{irc_client, logm};

/// Monotonic milliseconds since the first call (the pinned test clock when
/// one is set: `test-hooks` builds only, see cstr::testclock).
pub fn mono_ms() -> i64 {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = crate::cstr::testclock::ms() {
        return ms;
    }
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX)
}

/// Drop everything and refill the burst.  Called when the link goes away, so
/// a new connection starts with a full bucket and an empty queue.
pub fn clear(state: &mut BotState) {
    let q = &mut state.sendq;
    for lane in &mut q.q {
        // wiped as they go: a line can carry a channel key (SQ-2)
        for mut l in lane.drain(..) {
            l.zeroize();
        }
    }
    q.total = 0;
    q.credit_ms = q.burst * q.interval_ms;
    q.last_ms = mono_ms();
}

/// New live limits (D| sendq changed).  Out-of-range values are clamped; the
/// stored credit is cut to the new cap, never raised.
pub fn set_limits(state: &mut BotState, burst: i64, interval_ms: i64) {
    let q = &mut state.sendq;
    q.burst = burst.clamp(SENDQ_MIN_BURST, SENDQ_MAX_BURST);
    q.interval_ms = interval_ms.clamp(SENDQ_MIN_INTERVAL_MS, SENDQ_MAX_INTERVAL_MS);
    let cap = q.burst * q.interval_ms;
    if q.credit_ms > cap {
        q.credit_ms = cap;
    }
}

fn refill(q: &mut SendQ) {
    let now = mono_ms();
    let cap = q.burst * q.interval_ms;
    if now > q.last_ms {
        q.credit_ms += now - q.last_ms;
    }
    q.last_ms = now;
    if q.credit_ms > cap {
        q.credit_ms = cap;
    }
}

/// sendq_next_ms(): -1 when nothing is queued, 0 when a line may go now,
/// else the milliseconds until credit allows the next one.  The main loop
/// uses it to shorten the poll timeout.
pub fn next_ms(state: &mut BotState) -> i64 {
    let q = &mut state.sendq;
    if q.total == 0 {
        return -1;
    }
    refill(q);
    if q.credit_ms >= q.interval_ms {
        return 0;
    }
    q.interval_ms - q.credit_ms
}

/// Is the line a MODE query (list or mode fetch) rather than a change?
fn mode_is_query(line: &[u8]) -> bool {
    let p = line.get(5..).unwrap_or(&[]); // after "MODE "
    let Some(sp) = p.iter().position(|&c| c == b' ') else {
        return true; // "MODE #chan"
    };
    let p = &p[sp + 1..];
    // "MODE #chan +b" with no argument lists the bans
    let sp2 = p.iter().position(|&c| c == b' ');
    let mlen = sp2.unwrap_or_else(|| p.iter().take_while(|&&c| c != b'\r' && c != b'\n').count());
    let no_arg = match sp2 {
        None => true,
        Some(i) => matches!(p.get(i + 1), None | Some(b'\r') | Some(b'\n')),
    };
    if no_arg {
        if mlen == 2 && matches!(p[1], b'b' | b'e' | b'I') {
            return true;
        }
        if mlen == 1 && matches!(p[0], b'b' | b'e' | b'I') {
            return true;
        }
    }
    false
}

/// SENDQ_LANE_* for a finished line.
fn lane_of(line: &[u8]) -> usize {
    let vl = line
        .iter()
        .take_while(|&&c| c != b' ' && c != b'\r' && c != b'\n')
        .count();
    let verb = &line[..vl];
    let is = |w: &str| verb.eq_ignore_ascii_case(w.as_bytes());
    if is("PONG") || is("PING") || is("NICK") || is("USER") || is("PASS") || is("QUIT") || is("CAP")
    {
        return SENDQ_LANE_PROTO;
    }
    if is("KICK") {
        return SENDQ_LANE_PROT;
    }
    if is("MODE") && line.get(4) == Some(&b' ') && !mode_is_query(line) {
        return SENDQ_LANE_PROT;
    }
    SENDQ_LANE_REST
}

/// The popped line is wiped when dropped: it can carry a channel key (JOIN
/// #c key, MODE +k) (SQ-2, C `line_free`).
fn lane_pop(q: &mut SendQ, lane: usize) -> Option<Zeroizing<Vec<u8>>> {
    let s = q.q[lane].pop_front()?;
    q.total -= 1;
    Some(Zeroizing::new(s))
}

/// Make room for one more line of `lane`.  False: the new line is the one to
/// drop.
fn make_room(state: &mut BotState, lane: usize) -> bool {
    let q = &mut state.sendq;
    if q.total < MAX_SENDQ {
        return true;
    }
    let victim = if !q.q[SENDQ_LANE_REST].is_empty() {
        SENDQ_LANE_REST
    } else if lane != SENDQ_LANE_REST && !q.q[SENDQ_LANE_PROT].is_empty() {
        SENDQ_LANE_PROT // the oldest protection line is the stale one
    } else {
        return false;
    };
    lane_pop(q, victim);
    q.dropped += 1;
    true
}

/// Where a cut of `s[..len]` must end so no UTF-8 character is split: `len`,
/// or the start of a trailing lead byte whose sequence runs past `len`.  C
/// `utf8_cut`.
fn utf8_cut(s: &[u8], len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let mut i = len - 1;
    let mut back = 0;
    while i > 0 && back < 3 && (s[i] & 0xC0) == 0x80 {
        i -= 1;
        back += 1;
    }
    let need = match s[i] {
        0xF0..=0xF7 => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    };
    if i + need > len { i } else { len }
}

/// The second of the last "line cut" debug note.
static CUT_SAID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// What a protection line is about, as (mode letter, argument) pairs: a MODE
/// line has one per mode letter without its sign and with its argument (`o a`,
/// `h a`, `k key`, `l`, `n`, `t`; a limit's value is not part of it), a KICK has one pair, its nick.  Two lines are about the same thing when
/// they share a channel and a pair; a packed `+ooo a b c` has three (BB-3).
fn about(l: &[u8]) -> (&[u8], Vec<(u8, &[u8])>) {
    let mut words = l.split(|&c| c == b' ').filter(|w| !w.is_empty());
    let (Some(verb), Some(chan)) = (words.next(), words.next()) else {
        return (l, Vec::new());
    };
    let head_end = chan.as_ptr() as usize - l.as_ptr() as usize + chan.len();
    let head = &l[..head_end];
    let Some(ms) = words.next() else {
        return (head, Vec::new());
    };
    if verb != b"MODE" {
        return (head, vec![(0, ms)]);
    }
    let mut pairs: Vec<(u8, &[u8])> = Vec::new();
    let mut plus = true;
    for &c in ms {
        if pairs.len() >= 16 {
            break;
        }
        match c {
            b'+' => plus = true,
            b'-' => plus = false,
            b'o' | b'v' | b'h' | b'b' | b'e' | b'I' | b'q' | b'a' | b'k' => {
                pairs.push((c, words.next().unwrap_or(&[])));
            }
            b'l' if plus => {
                let _ = words.next(); // the limit is replaced by the newest: not part of the subject
                pairs.push((c, &[]));
            }
            _ => pairs.push((c, &[])),
        }
    }
    if pairs.is_empty() {
        pairs.push((0, &[])); // "MODE #c" alone
    }
    (head, pairs)
}

fn same_subject(a: &[u8], b: &[u8]) -> bool {
    let (ha, pa) = about(a);
    let (hb, pb) = about(b);
    ha == hb && pa.iter().any(|p| pb.contains(p))
}

/// Queue one finished line (ends in CRLF).  Lane by verb: PONG / registration
/// -> proto, MODE changes / KICK -> protection, the rest -> other.  Drains at
/// once while credit lasts.  Returns len, or -1 when it had to be dropped.
pub fn enqueue(state: &mut BotState, line: &[u8]) -> i32 {
    let len = line.len();
    if len < 2 {
        return -1;
    }
    let lane = lane_of(line);

    // An IRC line is at most 512 bytes with CRLF; the server would cut it
    // there anyway.  Cutting here bounds what the queue can hold.
    let mut body = len - 2;
    if body > SENDQ_LINE_MAX {
        // never ends in half a UTF-8 character; one debug line, not a flood (SQ-1)
        body = utf8_cut(line, SENDQ_LINE_MAX);
        let nowt = crate::cstr::now();
        if CUT_SAID.swap(nowt, std::sync::atomic::Ordering::Relaxed) != nowt {
            let vl = line
                .iter()
                .take_while(|&&c| c != b' ' && c != b'\r' && c != b'\n')
                .count()
                .min(16);
            let verb = String::from_utf8_lossy(&line[..vl]).into_owned();
            logm!(
                state,
                L_DEBUG,
                "[SENDQ] A {} line over {} bytes was cut\n",
                verb,
                SENDQ_LINE_MAX
            );
        }
    }
    // The sweep asks for the same KICK / MODE again while the first is still
    // waiting for its turn: one copy in the queue is enough.  Only the NEWEST
    // line for the same channel and subject counts: `+o a`, `-o a`, `+o a` must
    // end as +o, so the third is not a copy of the first (BB-3).
    if lane == SENDQ_LANE_PROT {
        let same = state.sendq.q[lane]
            .iter()
            .rev()
            .find(|w| same_subject(&w[..w.len().saturating_sub(2)], &line[..body]));
        if let Some(w) = same
            && w.len() == body + 2
            && w[..body] == line[..body]
        {
            return len as i32;
        }
    }
    if !make_room(state, lane) {
        state.sendq.dropped += 1;
        let vl = line
            .iter()
            .take_while(|&&c| c != b' ' && c != b'\r' && c != b'\n')
            .count()
            .min(16);
        let verb = String::from_utf8_lossy(&line[..vl]).into_owned();
        logm!(
            state,
            L_INFO,
            "[SENDQ] Queue full; dropped a {} line\n",
            verb
        );
        return -1;
    }
    let mut copy = Vec::with_capacity(body + 2);
    copy.extend_from_slice(&line[..body]);
    copy.extend_from_slice(b"\r\n");
    state.sendq.q[lane].push_back(copy);
    state.sendq.total += 1;
    if state.sendq.hold == 0 {
        drain(state);
    }
    len as i32
}

/// sendq_hold(): queue only until the matching [`release`], so MODEs pack.
pub fn hold(state: &mut BotState) {
    state.sendq.hold += 1;
}

/// sendq_release(): the outermost release drains what the hold kept back.
/// It can write to the server and so drop the link, like any irc_printf.
pub fn release(state: &mut BotState) {
    if state.sendq.hold > 0 {
        state.sendq.hold -= 1;
        if state.sendq.hold == 0 {
            drain(state);
        }
    }
}

// ---- MODE packing -------------------------------------------------------------

struct ModeItem {
    chan: String,
    sign: u8,
    letter: u8,
    arg: String,
    has_arg: bool,
}

/// The argument may be a channel key (+k): wiped on every drop, including an
/// item parsed and then left behind at a `break` in take_protection.
impl Drop for ModeItem {
    fn drop(&mut self) {
        self.arg.zeroize();
    }
}

/// "MODE <chan> <+|-><letter> [arg]\r\n" for a letter we know the argument
/// rule of.  Anything else is sent as it stands.
fn mode_item_parse(line: &[u8]) -> Option<ModeItem> {
    if line.len() < 5 || !line[..5].eq_ignore_ascii_case(b"MODE ") {
        return None;
    }
    let p = &line[5..];
    let cl = p
        .iter()
        .take_while(|&&c| c != b' ' && c != b'\r' && c != b'\n')
        .count();
    if cl == 0 || cl >= MAX_CHAN || p.get(cl) != Some(&b' ') {
        return None;
    }
    let chan = std::str::from_utf8(&p[..cl]).ok()?.to_string();
    let p = &p[cl + 1..];
    let at = |i: usize| p.get(i).copied().unwrap_or(0);
    if (at(0) != b'+' && at(0) != b'-')
        || matches!(at(1), 0 | b'\r' | b'\n')
        || (at(2) != b' ' && at(2) != b'\r')
    {
        return None; // exactly one signed letter
    }
    let (sign, letter) = (at(0), at(1));
    let mut a = &p[2..];
    if a.first() == Some(&b' ') {
        a = &a[1..];
    }
    let al = a
        .iter()
        .take_while(|&&c| c != b' ' && c != b'\r' && c != b'\n')
        .count();
    if a.get(al) == Some(&b' ') {
        return None; // more than one argument
    }
    let needs = match letter {
        b'o' | b'v' | b'h' | b'b' | b'e' | b'I' | b'k' => true,
        b'l' => sign == b'+',
        b'i' | b'm' | b'n' | b'p' | b's' | b't' => false,
        _ => return None,
    };
    if needs != (al > 0) || al >= 300 {
        return None;
    }
    let arg = std::str::from_utf8(&a[..al]).ok()?.to_string();
    Some(ModeItem {
        chan,
        sign,
        letter,
        arg,
        has_arg: needs,
    })
}

/// Build the line to send from lane 1's head, packing following
/// single-change MODEs for the same channel.  Pops what it uses.  The result
/// ends in CRLF.
fn take_protection(state: &mut BotState) -> Option<Zeroizing<Vec<u8>>> {
    let lane = SENDQ_LANE_PROT;
    let limit = if state.isup.modes < 1 {
        ISUPPORT_MODES_DEFAULT
    } else {
        state.isup.modes.min(ISUPPORT_MODES_MAX)
    } as usize;
    let q = &mut state.sendq;
    let Some(first) = q.q[lane].front().and_then(|h| mode_item_parse(h)) else {
        return lane_pop(q, lane);
    };
    let mut est = 5 + first.chan.len() + 3 + first.arg.len() + 1;
    let mut items = vec![first];
    while items.len() < limit && items.len() < q.q[lane].len() {
        let Some(it) = mode_item_parse(&q.q[lane][items.len()]) else {
            break;
        };
        if !crate::cstr::irc_eq(&it.chan, &items[0].chan) {
            break;
        }
        let add = 2 + it.arg.len() + 1;
        if est + add > 400 {
            break;
        }
        est += add;
        items.push(it);
    }
    // Sized once from the estimate (C mallocs est + 16): the packed line,
    // keys included, never regrows and frees an unwiped copy.
    let mut out = Zeroizing::new(Vec::with_capacity(est + 16));
    out.extend_from_slice(b"MODE ");
    out.extend_from_slice(items[0].chan.as_bytes());
    out.push(b' ');
    let mut cur = 0u8;
    for it in &items {
        if it.sign != cur {
            out.push(it.sign);
            cur = it.sign;
        }
        out.push(it.letter);
    }
    for it in items.iter().filter(|it| it.has_arg) {
        out.push(b' ');
        out.extend_from_slice(it.arg.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    for _ in 0..items.len() {
        lane_pop(q, lane);
    }
    Some(out)
}

/// Write what credit allows; returns lines written now.
pub fn drain(state: &mut BotState) -> i32 {
    if state.sendq.total == 0 {
        return 0;
    }
    refill(&mut state.sendq);
    let mut sent = 0;
    while state.sendq.total > 0 && state.sendq.credit_ms >= state.sendq.interval_ms {
        if state.status & S_CONNECTED == 0 {
            clear(state);
            return sent;
        }
        let line = if !state.sendq.q[SENDQ_LANE_PROTO].is_empty() {
            lane_pop(&mut state.sendq, SENDQ_LANE_PROTO)
        } else if !state.sendq.q[SENDQ_LANE_PROT].is_empty() {
            take_protection(state)
        } else {
            lane_pop(&mut state.sendq, SENDQ_LANE_REST)
        };
        let Some(line) = line else { break };
        state.sendq.credit_ms -= state.sendq.interval_ms;
        if irc_client::write_raw(state, &line) < 0 {
            return sent; // write_raw disconnected and cleared the queue
        }
        sent += 1;
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lanes() {
        assert_eq!(lane_of(b"PONG :x\r\n"), SENDQ_LANE_PROTO);
        assert_eq!(lane_of(b"cap LS\r\n"), SENDQ_LANE_PROTO);
        assert_eq!(lane_of(b"KICK #c n :r\r\n"), SENDQ_LANE_PROT);
        assert_eq!(lane_of(b"MODE #c +o n\r\n"), SENDQ_LANE_PROT);
        assert_eq!(lane_of(b"MODE #c\r\n"), SENDQ_LANE_REST);
        assert_eq!(lane_of(b"MODE #c +b\r\n"), SENDQ_LANE_REST);
        assert_eq!(lane_of(b"MODE #c b\r\n"), SENDQ_LANE_REST);
        assert_eq!(lane_of(b"PRIVMSG #c :hi\r\n"), SENDQ_LANE_REST);
    }

    #[test]
    fn mode_items() {
        let it = mode_item_parse(b"MODE #c +o nick\r\n").unwrap();
        assert_eq!((it.sign, it.letter, it.arg.as_str()), (b'+', b'o', "nick"));
        assert!(mode_item_parse(b"MODE #c +ov a b\r\n").is_none());
        assert!(mode_item_parse(b"MODE #c +o\r\n").is_none());
        assert!(mode_item_parse(b"MODE #c -l\r\n").is_some());
        assert!(mode_item_parse(b"MODE #c +l\r\n").is_none());
        assert!(mode_item_parse(b"MODE #c +t\r\n").is_some());
    }

    fn kick(n: usize) -> Vec<u8> {
        format!("KICK #c nick{n} :r\r\n").into_bytes()
    }

    #[test]
    fn identical_protection_line_is_refused() {
        let mut st = BotState::for_test();
        enqueue(&mut st, &kick(1));
        enqueue(&mut st, &kick(1));
        assert_eq!(st.sendq.total, 1);
        enqueue(&mut st, &kick(2));
        assert_eq!(st.sendq.total, 2);
        // a prefix of a queued line is not the same line
        enqueue(&mut st, b"KICK #c nick1 :\r\n");
        assert_eq!(st.sendq.total, 3);
        // only the protection lane dedupes
        enqueue(&mut st, b"PRIVMSG #c :hi\r\n");
        enqueue(&mut st, b"PRIVMSG #c :hi\r\n");
        assert_eq!(st.sendq.total, 5);
    }

    /// BB-3 (fix1224b_bot_irc_probe): +o a, -o a, +o a: the third is not a copy of
    /// the first, only of the newest line for that channel and subject
    #[test]
    fn mode_flip_flop_is_not_a_duplicate() {
        let mut st = BotState::for_test();
        hold(&mut st);
        enqueue(&mut st, b"MODE #c +o a\r\n");
        enqueue(&mut st, b"MODE #c -o a\r\n");
        enqueue(&mut st, b"MODE #c +o a\r\n");
        assert_eq!(st.sendq.total, 3);
        enqueue(&mut st, b"MODE #c +o a\r\n"); // a real copy of the newest
        assert_eq!(st.sendq.total, 3);
        enqueue(&mut st, b"MODE #c +l 20\r\n");
        enqueue(&mut st, b"MODE #c -l\r\n");
        enqueue(&mut st, b"MODE #c +l 20\r\n");
        assert_eq!(st.sendq.total, 6);
        enqueue(&mut st, b"MODE #d +o a\r\n"); // another channel
        assert_eq!(st.sendq.total, 7);
    }

    /// R5 (second review): repeats of argument-less modes and of modes that share
    /// a subject stop again; a packed line shares pairs with single ones
    #[test]
    fn repeated_modes_stop_again() {
        let groups: [(&[&str], usize); 3] = [
            (
                &[
                    "MODE #c +n",
                    "MODE #c +t",
                    "MODE #c -k bad",
                    "MODE #c +k good",
                ],
                4,
            ),
            (&["MODE #c -o a", "MODE #c -h a"], 2),
            (&["MODE #c +ooo a b c"], 1),
        ];
        for (lines, want) in groups {
            let mut st = BotState::for_test();
            hold(&mut st);
            for _ in 0..20 {
                for l in lines {
                    enqueue(&mut st, format!("{l}\r\n").as_bytes());
                }
            }
            assert_eq!(st.sendq.total, want, "{lines:?}");
        }
        let mut st = BotState::for_test();
        hold(&mut st);
        for l in ["MODE #c +o b", "MODE #c -oo a b", "MODE #c +o b"] {
            enqueue(&mut st, format!("{l}\r\n").as_bytes());
        }
        assert_eq!(st.sendq.total, 3);
    }

    #[test]
    fn full_queue_drops_protection_only_when_lane_2_is_empty() {
        let mut st = BotState::for_test();
        // held: a slow run (Miri) would otherwise earn credit and drain lines
        hold(&mut st);
        for i in 0..MAX_SENDQ - 1 {
            enqueue(&mut st, &kick(i));
        }
        enqueue(&mut st, b"PRIVMSG #c :other\r\n");
        assert_eq!(st.sendq.total, MAX_SENDQ);
        // lane 2 has a line: it goes first
        enqueue(&mut st, &kick(1000));
        assert_eq!(st.sendq.q[SENDQ_LANE_REST].len(), 0);
        assert_eq!(st.sendq.q[SENDQ_LANE_PROT].len(), MAX_SENDQ);
        // lane 2 empty: the oldest protection line goes, for a protection line
        enqueue(&mut st, &kick(1001));
        assert_eq!(st.sendq.total, MAX_SENDQ);
        assert_eq!(st.sendq.q[SENDQ_LANE_PROT].front().unwrap(), &kick(1));
        assert_eq!(st.sendq.q[SENDQ_LANE_PROT].back().unwrap(), &kick(1001));
        // ... and for a protocol line
        enqueue(&mut st, b"PONG :x\r\n");
        assert_eq!(st.sendq.q[SENDQ_LANE_PROTO].len(), 1);
        assert_eq!(st.sendq.total, MAX_SENDQ);
        // a line for lane 2 is the one dropped when lane 2 is empty
        assert_eq!(enqueue(&mut st, b"PRIVMSG #c :late\r\n"), -1);
        assert_eq!(st.sendq.q[SENDQ_LANE_REST].len(), 0);
    }

    #[test]
    fn held_mode_changes_leave_packed() {
        let mut st = BotState::for_test();
        st.isup.modes = 4;
        hold(&mut st);
        for l in [
            "MODE #c +i\r\n",
            "MODE #c +n\r\n",
            "MODE #c -k old\r\n",
            "MODE #c +k new\r\n",
        ] {
            enqueue(&mut st, l.as_bytes());
        }
        assert_eq!(st.sendq.hold, 1);
        assert_eq!(st.sendq.total, 4);
        assert_eq!(
            &take_protection(&mut st).unwrap()[..],
            &b"MODE #c +in-k+k old new\r\n"[..]
        );
        assert_eq!(st.sendq.total, 0);
        release(&mut st);
        release(&mut st); // an extra release never goes below 0
        assert_eq!(st.sendq.hold, 0);
    }

    fn queue_privmsgs(st: &mut BotState, n: usize) {
        for i in 0..n {
            st.sendq.q[SENDQ_LANE_REST].push_back(format!("PRIVMSG #c :{i}\r\n").into_bytes());
            st.sendq.total += 1;
        }
    }

    #[test]
    fn set_limits_clamps_and_cuts_credit() {
        let mut st = BotState::for_test();
        assert_eq!((st.sendq.burst, st.sendq.interval_ms), (10, 100));
        st.sendq.credit_ms = 1000;
        set_limits(&mut st, 0, -5);
        assert_eq!((st.sendq.burst, st.sendq.interval_ms), (1, 0));
        assert_eq!(st.sendq.credit_ms, 0);
        set_limits(&mut st, 500, 99999);
        assert_eq!((st.sendq.burst, st.sendq.interval_ms), (100, 10000));
        assert_eq!(st.sendq.credit_ms, 0); // never raised
        st.sendq.credit_ms = 5_000_000;
        set_limits(&mut st, 2, 300);
        assert_eq!(st.sendq.credit_ms, 600);
    }

    #[test]
    fn clear_refills_to_cap() {
        let mut st = BotState::for_test();
        set_limits(&mut st, 4, 250);
        clear(&mut st);
        assert_eq!(st.sendq.credit_ms, 1000);
    }

    #[test]
    fn next_ms_values() {
        let mut st = BotState::for_test();
        assert_eq!(next_ms(&mut st), -1);
        queue_privmsgs(&mut st, 2);
        set_limits(&mut st, 10, 100);
        st.sendq.credit_ms = 100;
        st.sendq.last_ms = i64::MAX;
        assert_eq!(next_ms(&mut st), 0);
        st.sendq.credit_ms = 30;
        st.sendq.last_ms = i64::MAX; // no credit from the time this test takes
        assert_eq!(next_ms(&mut st), 70);
        set_limits(&mut st, 10, 0);
        st.sendq.credit_ms = 0;
        assert_eq!(next_ms(&mut st), 0);
    }

    #[test]
    fn interval_zero_is_ungated() {
        // No socket here: the first write fails and stops the drain, so one
        // line leaving at zero credit is the signal that nothing gates it.
        let mut st = BotState::for_test();
        queue_privmsgs(&mut st, 3);
        drain(&mut st);
        assert_eq!(st.sendq.total, 3); // interval 100, no credit: held
        set_limits(&mut st, 10, 0);
        drain(&mut st);
        assert_eq!(st.sendq.total, 2); // interval 0: popped without credit
    }
}
