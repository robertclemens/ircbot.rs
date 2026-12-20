//! Bot floods, the ignore table and quiet mode (botflood.c, irchub
//! docs/modes.md section 9.1).
//!
//!   cmd   per user record: sealed ~A2S commands about to run, PRIVMSG and
//!         DCC together.  Over N in the window: drop, with one "slow down"
//!         notice per window.  Over 3N: the user is ignored for ignoretime.
//!   msg   per host: PRIVMSG / NOTICE to the bot that are not commands --
//!         failed or malformed ~A2..., ~A2A, plain text.  Over N: host ignored.
//!   ctcp  per host: CTCP to the bot.  Over N: host ignored (no replies).
//!
//! Limits come from the D| record (`bflood cmd|msg|ctcp`, `ignoretime`) or the
//! built-ins 10:30, 5:60, 3:60 and 10 minutes (`chancfg::get_flood` / `get`).
//! Authorised sources (trusted bots, hosts matching an active usermask) are
//! never counted or ignored by host.  The ignore table holds MAX_IGNORES
//! entries and is never persisted or shared (D34).  When it is full and its
//! oldest entry is under a minute old -- many hosts at once, a botnet -- the
//! bot goes quiet for ignoretime: it answers no unauthorised source at all,
//! logged once per episode.  Windows are judged on arrival, no timers.
//!
//! 2.5.7 (review BF-3): every ignore added or lifted, and quiet mode, goes to
//! a 2.5.7 hub as CMD_BOT_FLOOD (the hub's `flood list`; `flood clear` comes
//! back as CMD_FLOOD_CLEAR); at link-up the bot sends "reset" and then its
//! live table.  An older hub still gets the "ignore" chan event.
//!
//! The tables are plain data in [`BotFlood`] (`BotState.flood`); everything
//! that needs no clock or setting from the state is a method of it, so the
//! counters can be tested on their own.

use crate::chancfg;
use crate::chanflood::{now_ms, src_host, window_hit};
use crate::consts::*;
use crate::state::{
    BotFlood, BotState, ChanStatus, CmdFlood, CsetId, FloodKind, FloodWindow, HostFlood,
};
use crate::{auth, hub_client, ircf, logm};

/// BF_OK / BF_DROP / BF_IGNORE / BF_IGNORE_NEW.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bf {
    /// Carry on.
    Ok,
    /// Drop this one (a command over its limit).
    Drop,
    /// Source ignored: drop silently.
    Ignore,
    /// cmd: ignored from now on (also an ignore).
    IgnoreNew,
}

/// What one command counted as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CmdStep {
    Ok,
    /// Over N; `notice` = the "slow down" notice is due (once per window).
    Drop {
        notice: bool,
    },
    /// Over 3N: the user is to be ignored (the window was reset).
    Flood3x,
    /// Held on the slot itself: the ignore table was full (BF-1).
    Blocked,
}

impl BotFlood {
    /// Quiet mode over?  Clears an expired episode.
    pub fn quiet_at(&mut self, now_ms: i64) -> bool {
        if self.quiet_until_ms != 0 && now_ms >= self.quiet_until_ms {
            self.quiet_until_ms = 0;
            self.quiet_logged = false;
        }
        self.quiet_until_ms != 0
    }

    /// Is `key` in the table and unexpired?
    pub fn ignore_find(&self, key: &str, now_ms: i64) -> bool {
        self.ignores
            .iter()
            .any(|e| !e.key.is_empty() && e.until_ms > now_ms && e.key == key)
    }

    /// Put `key` in the table for `ignore_ms`.  Err when it did not fit and
    /// quiet mode began; the bool says whether this is the episode's first
    /// (the one log line is due).
    pub fn ignore_add(&mut self, key: &str, now_ms: i64, ignore_ms: i64) -> Result<(), bool> {
        let (mut slot, mut oldest): (Option<usize>, Option<usize>) = (None, None);
        for i in 0..self.ignores.len() {
            if !self.ignores[i].key.is_empty() && self.ignores[i].until_ms <= now_ms {
                self.ignores[i].key.clear(); // expired
            }
            if !self.ignores[i].key.is_empty() && self.ignores[i].key == key {
                slot = Some(i); // already there: extend
                break;
            }
            if self.ignores[i].key.is_empty() {
                slot.get_or_insert(i);
            } else if oldest.is_none_or(|o| self.ignores[i].since_ms < self.ignores[o].since_ms) {
                oldest = Some(i);
            }
        }
        let i = match slot {
            Some(i) => i,
            None => {
                let Some(o) = oldest else { return Err(false) };
                if now_ms - self.ignores[o].since_ms <= QUIET_FILL_MS {
                    return Err(self.quiet_enter(now_ms, ignore_ms));
                }
                o // full, but the oldest has had its time: replace it
            }
        };
        let e = &mut self.ignores[i];
        if e.key != key {
            e.key = key.to_string();
            e.since_ms = now_ms;
        }
        e.until_ms = now_ms + ignore_ms;
        Ok(())
    }

    /// Quiet mode begins (or is extended): true when this episode's one log
    /// line is still to go out.
    fn quiet_enter(&mut self, now_ms: i64, ignore_ms: i64) -> bool {
        self.quiet_until_ms = now_ms + ignore_ms;
        let first = !self.quiet_logged;
        self.quiet_logged = true;
        first
    }

    /// The tracker slot of `host` (made if new).  A new host takes a free
    /// slot, else the slot idle longest once its windows (`hold_ms`) have
    /// expired (RBF-1).  None: every slot is live and the oldest was touched
    /// within QUIET_FILL_MS -- the caller starts quiet mode, as for a full
    /// ignore table.
    fn host_slot(&mut self, host: &str, now_ms: i64, hold_ms: i64) -> Option<usize> {
        let (mut free, mut oldest): (Option<usize>, Option<usize>) = (None, None);
        for i in 0..self.host_flood.len() {
            if self.host_flood[i].host.is_empty() {
                free.get_or_insert(i);
            } else if self.host_flood[i].host == host {
                self.host_flood[i].last_ms = now_ms;
                return Some(i);
            } else if oldest.is_none_or(|o| self.host_flood[i].last_ms < self.host_flood[o].last_ms)
            {
                oldest = Some(i);
            }
        }
        let i = match free {
            Some(i) => i,
            None => {
                let o = oldest?;
                let idle = now_ms - self.host_flood[o].last_ms;
                if idle < hold_ms && idle <= QUIET_FILL_MS {
                    return None;
                }
                o
            }
        };
        self.host_flood[i] = HostFlood {
            host: host.to_string(),
            last_ms: now_ms,
            ..HostFlood::default()
        };
        Some(i)
    }

    /// Count one msg (or ctcp) event from `host`: Some(true) when it tripped,
    /// None when the tracker is full of live hosts (quiet mode).  `hold_ms` is
    /// the longer of the msg and ctcp windows.
    pub fn host_hit(
        &mut self,
        host: &str,
        ctcp: bool,
        n: i32,
        s: i32,
        hold_ms: i64,
        now_ms: i64,
    ) -> Option<bool> {
        let i = self.host_slot(host, now_ms, hold_ms)?;
        let h = &mut self.host_flood[i];
        let w: &mut FloodWindow = if ctcp { &mut h.ctcp } else { &mut h.msg };
        Some(window_hit(w, n, s, now_ms))
    }

    /// The ignore table had no room: hold the user on the slot itself (BF-1).
    pub fn cmd_block(&mut self, uuid: &str, until_ms: i64) {
        if let Some(f) = self.cmd_flood.iter_mut().find(|f| f.uuid == uuid) {
            f.blocked_until_ms = until_ms;
        }
    }

    /// Count one command of the user record `uuid` against its n:s limit.
    pub fn cmd_count(&mut self, uuid: &str, n: i32, s: i32, now_ms: i64) -> CmdStep {
        let (mut slot, mut free, mut oldest): (Option<usize>, Option<usize>, Option<usize>) =
            (None, None, None);
        for (i, f) in self.cmd_flood.iter().enumerate() {
            if f.uuid.is_empty() {
                free.get_or_insert(i);
            } else if f.uuid == uuid {
                slot = Some(i);
                break;
            } else if oldest.is_none_or(|o| f.last_ms < self.cmd_flood[o].last_ms) {
                oldest = Some(i);
            }
        }
        let i = match slot.or(free).or(oldest) {
            Some(i) => i,
            None => return CmdStep::Ok,
        };
        if slot.is_none() {
            self.cmd_flood[i] = CmdFlood {
                uuid: uuid.to_string(),
                ..CmdFlood::default()
            };
        }
        let f = &mut self.cmd_flood[i];
        f.last_ms = now_ms;
        // ignored through the slot itself when the ignore table had no room (BF-1)
        if f.blocked_until_ms > now_ms {
            return CmdStep::Blocked;
        }
        if f.w.count <= 0 || now_ms - f.w.start_ms >= i64::from(s) * 1000 {
            f.w.start_ms = now_ms;
            f.w.count = 0;
            f.notified = false;
        }
        f.w.count += 1;
        if f.w.count > 3 * n {
            f.w.count = 0;
            f.notified = false;
            return CmdStep::Flood3x;
        }
        if f.w.count > n {
            let notice = !f.notified;
            f.notified = true;
            return CmdStep::Drop { notice };
        }
        CmdStep::Ok
    }
}

fn ignore_ms(state: &BotState) -> i64 {
    chancfg::get(state, None, CsetId::IgnoreTime) * 60000
}

/// A first managed channel we are in, to hang a console event on (a hub
/// older than 2.5.7, which reads no CMD_BOT_FLOOD).
fn emit_ignore(state: &mut BotState, target: &str, detail: &str) {
    let name = state
        .chans
        .iter()
        .find(|c| c.is_managed && c.status == ChanStatus::In)
        .map(|c| c.name.clone());
    if let Some(name) = name {
        hub_client::chan_event(state, &name, "ignore", target, detail);
    }
}

fn kind_word(k: u8) -> &'static str {
    match k {
        b'c' => "cmd",
        b'm' => "msg",
        b't' => "ctcp",
        _ => "quiet",
    }
}

/// The source an ignore key is reported as: the host, or for "u:<uuid>" the
/// user record's name (its uuid when the record is gone).
fn key_source(state: &BotState, key: &str) -> String {
    let Some(uuid) = key.strip_prefix("u:") else {
        return key.to_string();
    };
    state
        .user_records
        .iter()
        .take(MAX_USER_RECORDS)
        .find(|u| u.uuid == uuid && !u.name.is_empty())
        .map_or_else(|| uuid.to_string(), |u| u.name.clone())
}

/// An ignore added or extended: to a 2.5.7 hub as CMD_BOT_FLOOD, else (an
/// older hub) as the "ignore" chan event of `detail`.
#[allow(clippy::too_many_arguments)] // C flood_added
fn flood_added(
    state: &mut BotState,
    kind: u8,
    source: &str,
    n: i32,
    s: i32,
    since_ms: i64,
    until_ms: i64,
    detail: Option<&str>,
) {
    if state.flood.hub_link_v2 {
        hub_client::flood_report(state, kind_word(kind), source, n, s, since_ms, until_ms);
        return;
    }
    if let Some(d) = detail {
        emit_ignore(state, source, d);
    }
}

/// Quiet mode began or went on: the report to the hub, and the episode's one
/// log line.
fn quiet_note(state: &mut BotState, was_quiet: bool, first: bool, now: i64) {
    if state.flood.quiet_until_ms != 0 {
        if !was_quiet {
            state.flood.quiet_since_ms = now;
        }
        let (qs, qu) = (state.flood.quiet_since_ms, state.flood.quiet_until_ms);
        flood_added(
            state,
            b'q',
            "*",
            MAX_IGNORES as i32,
            (QUIET_FILL_MS / 1000) as i32,
            qs,
            qu,
            None,
        );
    }
    if first {
        logm!(
            state,
            L_INFO,
            "[FLOOD] Ignore table full within a minute: quiet mode for {} min, no replies to unauthorised sources\n",
            chancfg::get(state, None, CsetId::IgnoreTime)
        );
    }
}

/// Add `key` to the ignore table, with the kind and limit it tripped; the
/// one-per-episode log line and the quiet report when the table was full.
/// False when it did not fit (quiet mode began).
fn ignore_add(state: &mut BotState, key: &str, kind: u8, n: i32, s: i32, now: i64) -> bool {
    let ms = ignore_ms(state);
    let was_quiet = state.flood.quiet_until_ms != 0;
    match state.flood.ignore_add(key, now, ms) {
        Ok(()) => {
            if let Some(e) = state.flood.ignores.iter_mut().find(|e| e.key == key) {
                e.kind = kind;
                e.n = n;
                e.s = s;
            }
            true
        }
        Err(first) => {
            quiet_note(state, was_quiet, first, now);
            false
        }
    }
}

/// Shared body of msg / ctcp.
fn host_flood_at(
    state: &mut BotState,
    nuh: &str,
    authorised: bool,
    kind: FloodKind,
    now: i64,
) -> Bf {
    if authorised {
        return Bf::Ok;
    }
    let Some(host) = src_host(nuh) else {
        return Bf::Ok;
    };
    if state.flood.quiet_at(now) || state.flood.ignore_find(&host, now) {
        return Bf::Ignore;
    }
    let Some((n, s)) = chancfg::get_flood(state, None, kind) else {
        return Bf::Ok; // off
    };
    let ctcp = kind == FloodKind::BotCtcp;
    // the other kind's window length keeps a slot live too
    let other = if ctcp {
        FloodKind::BotMsg
    } else {
        FloodKind::BotCtcp
    };
    let os = chancfg::get_flood(state, None, other).map_or(0, |(_, os)| os);
    let hold_ms = i64::from(s.max(os)) * 1000;
    let was_quiet = state.flood.quiet_until_ms != 0;
    match state.flood.host_hit(&host, ctcp, n, s, hold_ms, now) {
        Some(true) => {}
        Some(false) => return Bf::Ok,
        None => {
            // tracker full of live hosts: quiet mode begins
            let first = state.flood.quiet_enter(now, ignore_ms(state));
            quiet_note(state, was_quiet, first, now);
            return Bf::Ignore;
        }
    }
    let what = if ctcp { "ctcp" } else { "msg" };
    let mins = chancfg::get(state, None, CsetId::IgnoreTime);
    logm!(
        state,
        L_INFO,
        "[FLOOD] {} flood ({}:{}) from {}: ignoring it for {} min\n",
        what,
        n,
        s,
        host,
        mins
    );
    let k = if ctcp { b't' } else { b'm' };
    if ignore_add(state, &host, k, n, s, now) {
        let (since, until) = ignore_span(state, &host, now);
        flood_added(
            state,
            k,
            &host,
            n,
            s,
            since,
            until,
            Some(&format!("{what} flood {n}:{s}, ignored {mins} min")),
        );
    }
    Bf::Ignore
}

/// Testable core of [`msg`] (now injected).
pub fn msg_at(state: &mut BotState, nuh: &str, authorised: bool, now: i64) -> Bf {
    host_flood_at(state, nuh, authorised, FloodKind::BotMsg, now)
}

/// Testable core of [`ctcp`].
pub fn ctcp_at(state: &mut BotState, nuh: &str, authorised: bool, now: i64) -> Bf {
    host_flood_at(state, nuh, authorised, FloodKind::BotCtcp, now)
}

/// Per-host flood for non-command PRIVMSG / NOTICE to the bot.  Authorised
/// sources are never counted.  `Bf::Ignore` = answer nothing.
pub fn msg(state: &mut BotState, nuh: &str) -> Bf {
    let a = auth::is_authorised(state, nuh, None);
    msg_at(state, nuh, a, now_ms())
}

/// Per-host flood for CTCP to the bot.
pub fn ctcp(state: &mut BotState, nuh: &str) -> Bf {
    let a = auth::is_authorised(state, nuh, None);
    ctcp_at(state, nuh, a, now_ms())
}

/// Is this source host ignored right now (no count)?
pub fn host_ignored(state: &mut BotState, nuh: &str) -> bool {
    let Some(host) = src_host(nuh) else {
        return false;
    };
    // the cheap lookups first; the auth glob only on a hit (BF-2)
    let now = now_ms();
    if !(state.flood.quiet_at(now) || state.flood.ignore_find(&host, now)) {
        return false;
    }
    !auth::is_authorised(state, nuh, None)
}

/// Testable core of [`cmd`]: the verdict and whether the "slow down" notice
/// is due.
pub fn cmd_at(state: &mut BotState, uuid: &str, name: &str, now: i64) -> (Bf, bool) {
    if uuid.is_empty() {
        return (Bf::Ok, false);
    }
    let key = format!("u:{uuid}");
    if state.flood.ignore_find(&key, now) {
        return (Bf::Ignore, false);
    }
    let Some((n, s)) = chancfg::get_flood(state, None, FloodKind::BotCmd) else {
        return (Bf::Ok, false);
    };
    match state.flood.cmd_count(uuid, n, s, now) {
        CmdStep::Ok => (Bf::Ok, false),
        CmdStep::Drop { notice } => (Bf::Drop, notice),
        CmdStep::Blocked => (Bf::Ignore, false),
        CmdStep::Flood3x => {
            let stored = ignore_add(state, &key, b'c', n, s, now);
            if !stored {
                let until = now + ignore_ms(state);
                state.flood.cmd_block(uuid, until);
            }
            if let Some(f) = state.flood.cmd_flood.iter_mut().find(|f| f.uuid == uuid) {
                f.blocked_since_ms = now;
                f.limit_n = n;
                f.limit_s = s;
            }
            logm!(
                state,
                L_INFO,
                "[FLOOD] WARNING: user {} is sending commands at over 3x the limit ({}:{}): ignored for {} min{}\n",
                name,
                n,
                s,
                chancfg::get(state, None, CsetId::IgnoreTime),
                if stored {
                    ""
                } else {
                    " (ignore table full: held on the user's own slot)"
                }
            );
            (Bf::IgnoreNew, false)
        }
    }
}

/// `flood cmd` for user record `who`, called for every sealed command about
/// to run.  `Bf::Drop` also sends the one "slow down" notice per window to
/// `nick`.
pub fn cmd(state: &mut BotState, who: usize, nick: &str) -> Bf {
    let Some(u) = state.user_records.get(who) else {
        return Bf::Ok;
    };
    let (uuid, name) = (u.uuid.clone(), u.name.clone());
    let (r, notice) = cmd_at(state, &uuid, &name, now_ms());
    if r == Bf::Drop && notice {
        ircf!(
            state,
            "PRIVMSG {} :Slow down: too many commands, some were dropped.\r\n",
            nick
        );
    }
    if r == Bf::IgnoreNew {
        let mins = chancfg::get(state, None, CsetId::IgnoreTime);
        let now = now_ms();
        let (since, until) = ignore_span(state, &format!("u:{uuid}"), now);
        let (n, s) = chancfg::get_flood(state, None, FloodKind::BotCmd).unwrap_or((0, 0));
        flood_added(
            state,
            b'c',
            &name,
            n,
            s,
            since,
            until,
            Some(&format!("command flood, ignored {mins} min")),
        );
    }
    r
}

/// since / until of a live ignore entry, else (now, now + ignoretime).
fn ignore_span(state: &BotState, key: &str, now: i64) -> (i64, i64) {
    state
        .flood
        .ignores
        .iter()
        .find(|e| !e.key.is_empty() && e.until_ms > now && e.key == key)
        .map_or((now, now + ignore_ms(state)), |e| (e.since_ms, e.until_ms))
}

/// The user record a `flood clear` source names: by name (case-blind) or uuid.
fn clear_user(state: &BotState, source: &str) -> Option<(String, String)> {
    state
        .user_records
        .iter()
        .take(MAX_USER_RECORDS)
        .find(|u| !u.uuid.is_empty() && (u.name.eq_ignore_ascii_case(source) || u.uuid == source))
        .map(|u| (u.uuid.clone(), u.name.clone()))
}

/// botflood_report_all() (BF-3): at link-up, "reset" then every live ignore
/// and quiet mode to the hub.
pub fn report_all(state: &mut BotState) {
    if !state.flood.hub_link_v2 {
        return;
    }
    let now = now_ms();
    // the hub is about to get "reset" and the whole table: a fresh report
    // budget, but at most once per window so a flapping link cannot refill it
    // on every link-up (RBF-2)
    let wall = crate::cstr::now();
    if wall - state.flood.replay_at >= FLOOD_REPORT_WINDOW_SECS {
        state.flood.replay_at = wall;
        state.flood.rep_window = wall;
        state.flood.rep_count = 0;
    }
    hub_client::flood_report(state, "reset", "*", 0, 0, 0, 0);
    let live: Vec<(u8, String, i32, i32, i64, i64)> = state
        .flood
        .ignores
        .iter()
        .filter(|e| !e.key.is_empty() && e.until_ms > now)
        .map(|e| {
            let k = if e.kind == 0 { b'm' } else { e.kind };
            (k, e.key.clone(), e.n, e.s, e.since_ms, e.until_ms)
        })
        .collect();
    for (k, key, n, s, since, until) in live {
        let src = key_source(state, &key);
        hub_client::flood_report(state, kind_word(k), &src, n, s, since, until);
    }
    // commands held on the user's own slot (the table had no room, BF-1)
    let held: Vec<(String, i32, i32, i64, i64)> = state
        .flood
        .cmd_flood
        .iter()
        .filter(|f| {
            !f.uuid.is_empty()
                && f.blocked_until_ms > now
                && !state.flood.ignore_find(&format!("u:{}", f.uuid), now)
        })
        .map(|f| {
            (
                f.uuid.clone(),
                f.limit_n,
                f.limit_s,
                f.blocked_since_ms,
                f.blocked_until_ms,
            )
        })
        .collect();
    for (uuid, n, s, since, until) in held {
        let src = key_source(state, &format!("u:{uuid}"));
        hub_client::flood_report(state, "cmd", &src, n, s, since, until);
    }
    if state.flood.quiet_at(now) {
        let (qs, qu) = (state.flood.quiet_since_ms, state.flood.quiet_until_ms);
        hub_client::flood_report(
            state,
            "quiet",
            "*",
            MAX_IGNORES as i32,
            (QUIET_FILL_MS / 1000) as i32,
            qs,
            qu,
        );
    }
}

/// 8-4-4-4-12 hex with dashes, as a user record's uuid.
fn uuid_shaped(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// botflood_clear() (BF-3, CMD_FLOOD_CLEAR): drop the ignores of a host or
/// user name, "*" all (and quiet mode ends).
pub fn clear(state: &mut BotState, source: &str) {
    if !hub_client::flood_src_ok(source) {
        return;
    }
    if source == "*" {
        state
            .flood
            .ignores
            .iter_mut()
            .for_each(|e| *e = Default::default());
        state
            .flood
            .host_flood
            .iter_mut()
            .for_each(|h| *h = Default::default());
        for f in state.flood.cmd_flood.iter_mut() {
            f.blocked_until_ms = 0;
            f.w.count = 0;
            f.notified = false;
        }
        state.flood.quiet_until_ms = 0;
        state.flood.quiet_logged = false;
        logm!(
            state,
            L_INFO,
            "[FLOOD] The hub cleared every ignore and quiet mode\n"
        );
        if state.flood.hub_link_v2 {
            hub_client::flood_report(state, "reset", "*", 0, 0, 0, 0);
        }
        return;
    }
    let now = now_ms();
    // C: the host copy holds FLOOD_HOST_MAX - 1 bytes (the source is ASCII)
    let host: String = source
        .to_ascii_lowercase()
        .chars()
        .take(FLOOD_HOST_MAX - 1)
        .collect();
    let user = clear_user(state, source);
    // a deleted user: its ignore key is u:<uuid> (RBF-3)
    let uuid_src = user.is_none() && uuid_shaped(source);
    let ukey = match &user {
        Some((u, _)) => Some(format!("u:{u}")),
        None if uuid_src => Some(format!("u:{source}")),
        None => None,
    };
    let mut dropped = 0;
    for i in 0..state.flood.ignores.len() {
        let e = &state.flood.ignores[i];
        if e.key.is_empty() || e.until_ms <= now {
            continue;
        }
        if e.key != host && ukey.as_deref() != Some(e.key.as_str()) {
            continue;
        }
        let (k, key) = (if e.kind == 0 { b'm' } else { e.kind }, e.key.clone());
        if state.flood.hub_link_v2 {
            let src = key_source(state, &key);
            hub_client::flood_report(state, kind_word(k), &src, 0, 0, 0, 0);
        }
        state.flood.ignores[i] = Default::default();
        dropped += 1;
    }
    for h in state.flood.host_flood.iter_mut() {
        if h.host == host {
            *h = Default::default();
        }
    }
    let user = user.or_else(|| uuid_src.then(|| (source.to_string(), source.to_string())));
    if let Some((uuid, name)) = user {
        let mut lift = false;
        for f in state.flood.cmd_flood.iter_mut() {
            if f.uuid.is_empty() || f.uuid != uuid {
                continue;
            }
            if f.blocked_until_ms > now {
                lift = dropped == 0;
                dropped += 1;
            }
            f.blocked_until_ms = 0;
            f.w.count = 0;
            f.notified = false;
        }
        if lift && state.flood.hub_link_v2 {
            hub_client::flood_report(state, "cmd", &name, 0, 0, 0, 0);
        }
    }
    logm!(
        state,
        L_INFO,
        "[FLOOD] The hub cleared the ignores of {}: {} dropped\n",
        source,
        dropped
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: i64 = 60000;

    fn hit(f: &mut BotFlood, host: &str, ctcp: bool, n: i32, s: i32, now: i64) -> bool {
        f.host_hit(host, ctcp, n, s, 60000, now).unwrap()
    }

    #[test]
    fn host_msg_trips_at_n_plus_one() {
        let mut f = BotFlood::default();
        // 5:60 -- five are fine, the sixth trips; the next window starts fresh
        for i in 0..5 {
            assert!(!hit(&mut f, "h.example", false, 5, 60, 1000 + i));
        }
        assert!(hit(&mut f, "h.example", false, 5, 60, 1005));
        assert!(!hit(&mut f, "h.example", false, 5, 60, 1006));
    }

    #[test]
    fn msg_and_ctcp_windows_are_separate() {
        let mut f = BotFlood::default();
        for i in 0..3 {
            assert!(!hit(&mut f, "h", false, 3, 60, i));
        }
        assert!(!hit(&mut f, "h", true, 3, 60, 10));
        assert!(hit(&mut f, "h", false, 3, 60, 11));
    }

    #[test]
    fn host_window_resets() {
        let mut f = BotFlood::default();
        for i in 0..3 {
            assert!(!hit(&mut f, "h", true, 3, 60, i));
        }
        // s seconds after the window opened: counting starts again
        assert!(!hit(&mut f, "h", true, 3, 60, 60000));
        for i in 1..3 {
            assert!(!hit(&mut f, "h", true, 3, 60, 60000 + i));
        }
        assert!(hit(&mut f, "h", true, 3, 60, 60003));
    }

    #[test]
    fn host_tracker_replaces_the_longest_idle_host() {
        let mut f = BotFlood::default();
        for i in 0..MAX_HOST_TRACK {
            hit(&mut f, &format!("h{i}"), false, 5, 60, 100 + i as i64);
        }
        // h0 is touched again, so h1 is the idle one (its window has expired)
        hit(&mut f, "h0", false, 5, 60, 70000);
        hit(&mut f, "new", false, 5, 60, 70001);
        assert!(f.host_flood.iter().any(|h| h.host == "h0"));
        assert!(f.host_flood.iter().any(|h| h.host == "new"));
        assert!(!f.host_flood.iter().any(|h| h.host == "h1"));
        // a replaced host comes back with a fresh window
        let i = f.host_flood.iter().position(|h| h.host == "new").unwrap();
        assert_eq!(f.host_flood[i].msg.count, 1);
    }

    #[test]
    fn cmd_drop_notice_and_3x_ignore() {
        let mut f = BotFlood::default();
        // 2:30 -- two pass, 3..6 are dropped (one notice), the 7th is 3x+1
        assert_eq!(f.cmd_count("u1", 2, 30, 0), CmdStep::Ok);
        assert_eq!(f.cmd_count("u1", 2, 30, 1), CmdStep::Ok);
        assert_eq!(f.cmd_count("u1", 2, 30, 2), CmdStep::Drop { notice: true });
        for t in 3..6 {
            assert_eq!(f.cmd_count("u1", 2, 30, t), CmdStep::Drop { notice: false });
        }
        assert_eq!(f.cmd_count("u1", 2, 30, 6), CmdStep::Flood3x);
        // the window was reset by the trip
        assert_eq!(f.cmd_count("u1", 2, 30, 7), CmdStep::Ok);
    }

    #[test]
    fn cmd_window_reset_rearms_the_notice() {
        let mut f = BotFlood::default();
        assert_eq!(f.cmd_count("u", 1, 10, 0), CmdStep::Ok);
        assert_eq!(f.cmd_count("u", 1, 10, 1), CmdStep::Drop { notice: true });
        assert_eq!(f.cmd_count("u", 1, 10, 10000), CmdStep::Ok);
        assert_eq!(
            f.cmd_count("u", 1, 10, 10001),
            CmdStep::Drop { notice: true }
        );
    }

    #[test]
    fn cmd_tracker_replaces_the_longest_idle_user() {
        let mut f = BotFlood::default();
        for i in 0..MAX_USER_RECORDS {
            f.cmd_count(&format!("u{i}"), 5, 30, 10 + i as i64);
        }
        f.cmd_count("u0", 5, 30, 500);
        f.cmd_count("fresh", 5, 30, 501);
        assert!(f.cmd_flood.iter().any(|c| c.uuid == "u0"));
        assert!(f.cmd_flood.iter().any(|c| c.uuid == "fresh"));
        assert!(!f.cmd_flood.iter().any(|c| c.uuid == "u1"));
    }

    #[test]
    fn ignore_expires_and_extends() {
        let mut f = BotFlood::default();
        assert_eq!(f.ignore_add("h", 1000, 10 * MIN), Ok(()));
        assert!(f.ignore_find("h", 1000 + 10 * MIN - 1));
        assert!(!f.ignore_find("h", 1000 + 10 * MIN));
        assert!(!f.ignore_find("other", 1000));
        // adding again extends the same entry, keeping its first-seen time
        assert_eq!(f.ignore_add("h", 5000, 10 * MIN), Ok(()));
        assert!(f.ignore_find("h", 1000 + 10 * MIN));
        assert_eq!(f.ignores.iter().filter(|e| e.key == "h").count(), 1);
        assert_eq!(
            f.ignores.iter().find(|e| e.key == "h").unwrap().since_ms,
            1000
        );
    }

    #[test]
    fn full_table_within_a_minute_goes_quiet_once() {
        let mut f = BotFlood::default();
        for i in 0..MAX_IGNORES {
            assert_eq!(
                f.ignore_add(&format!("h{i}"), 1000 + i as i64, 10 * MIN),
                Ok(())
            );
        }
        assert!(!f.quiet_at(5000));
        // the 65th host while the oldest entry is under a minute old
        assert_eq!(f.ignore_add("late", 5000, 10 * MIN), Err(true));
        assert!(f.quiet_at(5001));
        assert!(f.quiet_at(5000 + 10 * MIN - 1));
        // the episode logs once
        assert_eq!(f.ignore_add("later", 6000, 10 * MIN), Err(false));
        // quiet mode ends by the clock and re-arms the log line
        assert!(!f.quiet_at(6000 + 10 * MIN));
        assert!(!f.quiet_logged);
    }

    #[test]
    fn full_table_replaces_an_old_entry() {
        let mut f = BotFlood::default();
        for i in 0..MAX_IGNORES {
            assert_eq!(
                f.ignore_add(&format!("h{i}"), 1000 + i as i64, 60 * MIN),
                Ok(())
            );
        }
        // the oldest entry is over a minute old: replaced, no quiet mode
        let t = 1000 + QUIET_FILL_MS + 1;
        assert_eq!(f.ignore_add("late", t, 60 * MIN), Ok(()));
        assert!(!f.quiet_at(t));
        assert!(f.ignore_find("late", t));
        assert!(!f.ignore_find("h0", t));
        assert!(f.ignore_find("h1", t));
    }

    #[test]
    fn clear_drops_one_source_or_all() {
        // BF-3: no hub link here, so nothing is reported; the table changes
        let mut st = BotState::for_test();
        let now = now_ms();
        assert!(ignore_add(&mut st, "evil.example", b'm', 5, 60, now));
        assert!(ignore_add(&mut st, "other.example", b't', 3, 60, now));
        let e = st
            .flood
            .ignores
            .iter()
            .find(|e| e.key == "evil.example")
            .unwrap();
        assert_eq!((e.kind, e.n, e.s), (b'm', 5, 60));
        hit(&mut st.flood, "evil.example", false, 5, 60, now);
        // case-blind, the window goes too
        clear(&mut st, "EVIL.example");
        assert!(!st.flood.ignore_find("evil.example", now));
        assert!(st.flood.ignore_find("other.example", now));
        assert!(!st.flood.host_flood.iter().any(|h| h.host == "evil.example"));
        // a bad source changes nothing
        clear(&mut st, "a|b");
        clear(&mut st, "");
        assert!(st.flood.ignore_find("other.example", now));
        // all: every ignore, and quiet mode ends
        st.flood.quiet_until_ms = now + 10 * MIN;
        st.flood.quiet_logged = true;
        clear(&mut st, "*");
        assert!(!st.flood.ignore_find("other.example", now));
        assert!(!st.flood.quiet_at(now));
        assert!(!st.flood.quiet_logged);
    }

    #[test]
    fn expired_entries_make_room() {
        let mut f = BotFlood::default();
        for i in 0..MAX_IGNORES {
            assert_eq!(f.ignore_add(&format!("h{i}"), 100, MIN), Ok(()));
        }
        // a minute later every entry has expired: no quiet mode
        assert_eq!(f.ignore_add("x", 100 + MIN + 1, MIN), Ok(()));
        assert!(!f.quiet_at(100 + MIN + 1));
    }

    #[test]
    fn live_host_slots_are_not_evicted_rbf1() {
        let mut f = BotFlood::default();
        for i in 0..MAX_HOST_TRACK {
            assert_eq!(
                f.host_hit(&format!("h{i}"), false, 5, 60, MIN, 100 + i as i64),
                Some(false)
            );
        }
        // every window is live and the oldest was touched under a minute ago
        assert_eq!(f.host_hit("new", false, 5, 60, MIN, 5000), None);
        assert!(!f.host_flood.iter().any(|h| h.host == "new"));
        assert!(f.host_flood.iter().any(|h| h.host == "h0"));
        // a tracked host still counts
        assert_eq!(f.host_hit("h0", false, 5, 60, MIN, 5001), Some(false));
        // the oldest idle for a whole window (and over QUIET_FILL_MS): replaced
        assert_eq!(f.host_hit("new", false, 5, 60, 70000, 200000), Some(false));
        assert!(f.host_flood.iter().any(|h| h.host == "new"));
    }

    #[test]
    fn full_host_tracker_starts_quiet_mode_rbf1() {
        let mut st = BotState::for_test();
        let t = 10_000;
        for i in 0..MAX_HOST_TRACK {
            let nuh = format!("n!u@h{i}.example");
            assert_eq!(msg_at(&mut st, &nuh, false, t + i as i64), Bf::Ok);
        }
        assert!(!st.flood.quiet_at(t + 100));
        assert_eq!(
            msg_at(&mut st, "n!u@extra.example", false, t + 100),
            Bf::Ignore
        );
        assert!(st.flood.quiet_at(t + 101));
        assert!(st.flood.quiet_logged);
        // quiet: unauthorised sources get nothing, authorised ones carry on
        assert_eq!(
            ctcp_at(&mut st, "n!u@other.example", false, t + 102),
            Bf::Ignore
        );
        assert_eq!(ctcp_at(&mut st, "n!u@other.example", true, t + 102), Bf::Ok);
        assert_eq!(msg_at(&mut st, "n!u@other.example", true, t + 102), Bf::Ok);
    }

    #[test]
    fn cmd_at_flood_steps() {
        let mut st = BotState::for_test();
        let t = 1000;
        let u = "11111111-2222-3333-4444-555555555555";
        // 10:30 by default: ten fine, over that dropped, over 3x ignored
        for i in 0..10 {
            assert_eq!(cmd_at(&mut st, u, "bob", t + i), (Bf::Ok, false));
        }
        assert_eq!(cmd_at(&mut st, u, "bob", t + 10), (Bf::Drop, true));
        assert_eq!(cmd_at(&mut st, u, "bob", t + 11), (Bf::Drop, false));
        for i in 12..30 {
            cmd_at(&mut st, u, "bob", t + i);
        }
        assert_eq!(cmd_at(&mut st, u, "bob", t + 30).0, Bf::IgnoreNew);
        assert_eq!(cmd_at(&mut st, u, "bob", t + 31).0, Bf::Ignore);
        assert_eq!(cmd_at(&mut st, "", "x", t).0, Bf::Ok);
    }

    #[test]
    fn clear_lifts_a_deleted_users_ignore_and_held_slot_rbf3() {
        let mut st = BotState::for_test();
        let now = now_ms();
        let u = "11111111-2222-3333-4444-555555555555";
        // no user record: the key is u:<uuid>
        assert!(ignore_add(&mut st, &format!("u:{u}"), b'c', 10, 30, now));
        clear(&mut st, u);
        assert!(!st.flood.ignore_find(&format!("u:{u}"), now));
        // a held slot (the ignore table had no room) goes too
        let v = "99999999-2222-3333-4444-555555555555";
        st.flood.cmd_flood[0].uuid = v.to_string();
        st.flood.cmd_flood[0].blocked_until_ms = now + MIN;
        clear(&mut st, "not-a-uuid");
        assert!(st.flood.cmd_flood[0].blocked_until_ms > now);
        clear(&mut st, v);
        assert_eq!(st.flood.cmd_flood[0].blocked_until_ms, 0);
    }

    #[test]
    fn replay_resets_the_report_budget_once_per_window_rbf2() {
        let mut st = BotState::for_test();
        st.flood.hub_link_v2 = true;
        st.flood.rep_window = crate::cstr::now();
        st.flood.rep_count = FLOOD_REPORT_MAX;
        report_all(&mut st);
        assert_eq!(st.flood.rep_count, 0);
        // a second link-up inside the window does not refill it
        st.flood.rep_count = FLOOD_REPORT_MAX;
        report_all(&mut st);
        assert_eq!(st.flood.rep_count, FLOOD_REPORT_MAX);
    }
}
