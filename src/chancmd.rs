//! Bot commands for hubless networks (chancmd.c, irchub docs/modes.md
//! section 5.2):
//!
//!   chanmode <#c> [<modes> [args]|-]     = console `channel mode`
//!   chanset  <#c|default> [...]          = console `channel set`
//!   +ban <#c|*> <mask> [min|perm] [sticky] [reason] / -ban / bans
//!                                        = console `ban add/del/list`
//!
//! They write this bot's own C| / D| / B| (and the c| key) with LWW stamps,
//! through the same record codecs the hub's lines use (`chancfg::local_*`),
//! and apply at once: a connected hub gets the lines, the config is saved,
//! the channel sweeps run.  The dispatcher refuses them under opt 'h' like
//! chkey; this file asks `admin_change_refused` again, so nothing here runs
//! gated off.  Replies go out as PRIVMSG to the asker, which a ~A2S command
//! seals.  Every ban is checked against bots and authorised users first
//! (section 6.2).

use zeroize::Zeroizing;

use crate::consts::*;
use crate::cstr::{Tok, eq_ic, irc_eq, now, trunc_string};
use crate::state::{BotState, CS_COUNT, CsetId, FL_COUNT, FloodKind, lww_next_ts};
use crate::{chancfg, chanenf, chanlive, channel, hub_client, ircf};

fn say(state: &mut BotState, nick: &str, text: &str) {
    ircf!(state, "PRIVMSG {} :{}\r\n", nick, text);
}

fn refused(state: &mut BotState, nick: &str, cmd: &str) -> bool {
    if !chancfg::admin_change_refused(state) {
        return false;
    }
    ircf!(
        state,
        "PRIVMSG {} :Error: '{}' is disabled -- network is in hub-only-mutation mode (opt 'h'). Use the hub console.\r\n",
        nick,
        cmd
    );
    true
}

/// A managed channel by name (its index), or None (reply sent).
fn find_chan(state: &mut BotState, nick: &str, name: Option<&str>) -> Option<usize> {
    let Some(name) = name.filter(|n| n.starts_with(['#', '&']) && n.len() < MAX_CHAN) else {
        say(state, nick, "Error: give a channel name (#channel).");
        return None;
    };
    match channel::find(state, name).filter(|&ci| state.chans[ci].is_managed) {
        Some(ci) => Some(ci),
        None => {
            ircf!(
                state,
                "PRIVMSG {} :Error: {} is not in my channel list.\r\n",
                nick,
                name
            );
            None
        }
    }
}

// ---- chanmode ---------------------------------------------------------------------

/// The one channel-key check (review 2026-12-13 CG-2, C chan_key_valid): a
/// typed key, a key seen on IRC (channel.rs), a c| line from the hub
/// (hub_client.rs) and a c| line in the config file all pass it, so a stored
/// key never holds the field or line separators and is saved unescaped.
/// Also takes "" (no key) and one leading ':' that a 2.5.6 hub or file may
/// hold (`key_refresh` uses the key without it); `key_ok`, where a person
/// types a key, refuses it.
pub fn key_valid(k: &str) -> bool {
    k.is_empty() || key_ok(k.strip_prefix(':').unwrap_or(k))
}

/// Also used by the join command (commands.rs, review 2026-12-13 CM-5).
pub fn key_ok(k: &str) -> bool {
    !k.is_empty()
        && k.len() < MAX_KEY
        && !k.starts_with(':') // read as the parameter marker
        && k.bytes()
            .all(|c| c > 0x20 && c != 0x7f && c != b',' && c != b'|')
}

/// The result of parsing a mode string (section 3.2): `stored` is the C|
/// modes field ("+stnkl 20"), plus the key change.
#[derive(Debug, PartialEq, Eq)]
struct ParsedModes {
    stored: String,
    key: Option<String>,
    key_clear: bool,
}

/// `modes` = the letters token; `args` = the rest, consumed left to right by
/// +k and +l.
fn parse_modes(modes: &str, args: &[&str]) -> Result<ParsedModes, String> {
    let mut seen = [false; 128];
    let mut letters = String::new();
    let mut sign: Option<char> = None;
    let mut ai = 0usize;
    let mut limit = 0i64;
    let (mut plus_s, mut plus_p) = (false, false);
    let mut key: Option<String> = None;
    let mut key_clear = false;
    // CK-3: `-k` takes an argument (the old key, as IRC clients type it) only
    // when there is exactly one more argument than +k / +l need; it is
    // ignored (the bot clears whatever key is set).  So `-k+l 5` is limit 5
    // and `-k+l old 5` is too.
    let mut need = 0usize;
    let mut add_pre = true;
    for m in modes.chars() {
        if m == '+' || m == '-' {
            add_pre = m == '+';
        } else if add_pre && (m == 'k' || m == 'l') {
            need += 1;
        }
    }
    let minus_k_arg = args.len() == need + 1;
    let mut adding = true;
    for m in modes.chars() {
        if m == '+' || m == '-' {
            adding = m == '+';
            continue;
        }
        if !"imnpstkl".contains(m) {
            return Err(format!(
                "'{m}' is not a channel mode I manage (i m n p s t k l)"
            ));
        }
        if seen[m as usize & 0x7f] {
            return Err(format!("'{m}' given twice"));
        }
        seen[m as usize & 0x7f] = true;
        if letters.len() + 3 >= 40 {
            return Err("mode string too long".into());
        }
        let want = if adding { '+' } else { '-' };
        if sign != Some(want) {
            letters.push(want);
            sign = Some(want);
        }
        letters.push(m);
        if adding && m == 's' {
            plus_s = true;
        }
        if adding && m == 'p' {
            plus_p = true;
        }
        if m == 'k' {
            if adding {
                match args.get(ai).filter(|a| key_ok(a)) {
                    Some(k) => {
                        key = Some((*k).to_string());
                        ai += 1;
                    }
                    None => {
                        return Err(format!(
                            "+k needs a key (1..{} bytes, no space, comma or control character)",
                            MAX_KEY - 1
                        ));
                    }
                }
            } else {
                key_clear = true;
                if minus_k_arg && ai < args.len() {
                    ai += 1; // the old key: not needed
                }
            }
        } else if m == 'l' && adding {
            let Some(a) = args.get(ai) else {
                return Err("+l needs a limit (1..99999)".into());
            };
            ai += 1;
            // strtol: an optional sign, then digits and nothing else
            let digits = a.strip_prefix(['+', '-']).unwrap_or(a);
            let v =
                (a.len() <= 5 && !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()))
                    .then(|| a.parse::<i64>().ok())
                    .flatten()
                    .filter(|v| (1..=99999).contains(v));
            match v {
                Some(v) => limit = v,
                None => return Err("the limit must be 1..99999".into()),
            }
        }
    }
    if letters.is_empty() {
        return Err("no modes given".into());
    }
    if ai != args.len() {
        return Err("wrong number of arguments for the modes".into());
    }
    if plus_s && plus_p {
        return Err("+s and +p together are refused".into());
    }
    let stored = if limit > 0 {
        format!("{letters} {limit}")
    } else {
        letters
    };
    if stored.len() > C_MODES_MAX {
        return Err("mode string too long".into());
    }
    Ok(ParsedModes {
        stored,
        key,
        key_clear,
    })
}

fn show_modes(state: &mut BotState, nick: &str, ci: usize) {
    let c = &state.chans[ci];
    let line = format!(
        "{}: stored modes {}{}, key {}, {}",
        c.name,
        chancfg::get_modes(state, Some(c)),
        if c.cfg_active && c.cfg_ts > 0 && !c.cfg_modes.is_empty() {
            ""
        } else {
            " (default)"
        },
        if c.key.is_empty() { "none" } else { "set" },
        if chancfg::get(state, Some(c), CsetId::EnforceModes) != 0 {
            "+enforcemodes"
        } else {
            "-enforcemodes"
        }
    );
    say(state, nick, crate::cstr::trunc(&line, 256));
}

/// `chanmode <#channel> [<modes> [args]|-]`; `args` is the argument line.
pub fn chanmode(state: &mut BotState, nick: &str, args: Option<&str>) {
    if refused(state, nick, "chanmode") {
        return;
    }
    let mut t = Tok::new(args.unwrap_or(""));
    let Some(name) = t.next(" ") else {
        say(
            state,
            nick,
            "Syntax: chanmode <#channel> [<modes> [args]|-]",
        );
        return;
    };
    let Some(ci) = find_chan(state, nick, Some(name)) else {
        return;
    };
    let Some(modes) = t.next(" ") else {
        show_modes(state, nick, ci);
        return;
    };
    let mut av: Vec<&str> = Vec::new();
    while let Some(tk) = t.next(" ") {
        if av.len() >= 8 {
            say(state, nick, "Error: too many arguments.");
            return;
        }
        av.push(tk);
    }

    let parsed = if modes == "-" && av.is_empty() {
        // back to the network default
        ParsedModes {
            stored: String::new(),
            key: None,
            key_clear: false,
        }
    } else {
        match parse_modes(modes, &av) {
            Ok(p) => p,
            Err(e) => {
                ircf!(state, "PRIVMSG {} :Error: bad mode: {}.\r\n", nick, e);
                return;
            }
        }
    };
    let stored = parsed.stored;

    // An admin's key is c|'s (compared with c|'s own key, learned or not).
    let mut key_changed = false;
    let old_key = Zeroizing::new(state.chans[ci].ckey.clone());
    let c = &mut state.chans[ci];
    // vs c|'s own key, not the key in use: an admin's +k X equal to the learned
    // key must still become the stored one (review CK-2)
    if let Some(k) = parsed
        .key
        .as_deref()
        .filter(|k| c.ckey != *k || c.l_ts > c.timestamp)
    {
        c.ckey = k.to_string();
        key_changed = true;
    } else if parsed.key_clear && !(c.key.is_empty() && c.ckey.is_empty()) {
        // -k also drops a stored key an operator's -k already made stale
        c.ckey.clear();
        key_changed = true;
    }
    let settings = state.chans[ci].cfg_settings.clone();
    if !chancfg::local_c(state, ci, &stored, &settings) {
        state.chans[ci].ckey = old_key.to_string();
        say(state, nick, "Error: could not store the modes.");
        return;
    }
    if key_changed {
        let c = &mut state.chans[ci];
        c.timestamp = lww_next_ts(c.timestamp.max(c.l_ts));
        crate::channel::key_refresh(c);
        hub_client::push_config(state);
    }
    drop(old_key);

    let shown = if stored.is_empty() {
        "network default"
    } else {
        &stored
    };
    let name = state.chans[ci].name.clone();
    if state.chans[ci].status == crate::state::ChanStatus::In && state.chans[ci].i_am_opped {
        let (r, sum) = chanlive::apply_stored(state, ci);
        let sum = if r < 0 {
            "could not apply".to_string()
        } else {
            trunc_string(&sum, 64)
        };
        ircf!(
            state,
            "PRIVMSG {} :{}: modes stored ({}) and applied: {}.\r\n",
            nick,
            name,
            shown,
            sum
        );
    } else {
        ircf!(
            state,
            "PRIVMSG {} :{}: modes stored ({}); not applied, I am not opped there.\r\n",
            nick,
            name,
            shown
        );
    }
    // parse_modes appends an argument only for an active +l.
    if stored.contains(' ') && chancfg::get(state, state.chans.get(ci), CsetId::DynamicLimit) != 0 {
        say(
            state,
            nick,
            "Warning: +dynamiclimit is on and overrides the fixed limit.",
        );
    }
}

// ---- chanset ----------------------------------------------------------------------

/// The `chanset` listing as rows; `ci` None = the network default.
fn settings_rows(state: &BotState, ci: Option<usize>) -> Vec<String> {
    let net = ci.is_none();
    let c = ci.map(|i| &state.chans[i]);
    let mut rows = Vec::new();
    let mut row = String::new();
    for i in 0..CS_COUNT + FL_COUNT {
        let Some(name) = chancfg::item_name(i, net) else {
            continue;
        };
        let val = if i < CS_COUNT {
            chancfg::get(state, c, CsetId::ALL[i]).to_string()
        } else {
            match chancfg::get_flood(state, c, FloodKind::ALL[i - CS_COUNT]) {
                Some((n, s)) => format!("{n}:{s}"),
                None => "off".to_string(),
            }
        };
        let src = ['b', 'n', 'c'][usize::from(chancfg::item_source(state, c, i))];
        let item = format!("{name}={val}({src})  ");
        if row.len() + item.len() >= 360 {
            rows.push(std::mem::take(&mut row));
        }
        row.push_str(&item);
    }
    if !row.is_empty() {
        rows.push(row);
    }
    rows
}

fn show_settings(state: &mut BotState, nick: &str, ci: Option<usize>) {
    let rows = settings_rows(state, ci);
    let what = ci.map_or("default".to_string(), |i| state.chans[i].name.clone());
    ircf!(
        state,
        "PRIVMSG {} :Settings for {} (c = channel, n = network default, b = built-in):\r\n",
        nick,
        what
    );
    for r in rows {
        say(state, nick, &r);
    }
}

/// `chanset <#channel|default> [+opt -opt ...] [<name> <value|default>]
/// [flood <type> <N:S|off|default>]`.
pub fn chanset(state: &mut BotState, nick: &str, args: Option<&str>) {
    if refused(state, nick, "chanset") {
        return;
    }
    let mut t = Tok::new(args.unwrap_or(""));
    let Some(name) = t.next(" ") else {
        say(
            state,
            nick,
            "Syntax: chanset <#channel|default> [+opt -opt ...] [<name> <value|default>] [flood <type> <N:S|off|default>]",
        );
        return;
    };
    let net = eq_ic(name, "default");
    let ci = if net {
        None
    } else {
        match find_chan(state, nick, Some(name)) {
            Some(ci) => Some(ci),
            None => return,
        }
    };
    let Some(first) = t.next(" ") else {
        show_settings(state, nick, ci);
        return;
    };

    let mut sets = match ci {
        Some(ci) => state.chans[ci].cfg_settings.clone(),
        None => state.net_settings.clone(),
    };
    let mut edits = 0;
    let mut tok = Some(first);
    while let Some(tk) = tok {
        let item: String;
        let val: &str;
        if tk.starts_with(['+', '-']) && tk.len() > 1 {
            item = tk[1..].to_string();
            val = if tk.starts_with('+') { "1" } else { "0" };
            if !chancfg::setting_is_flag(&item) {
                ircf!(
                    state,
                    "PRIVMSG {} :Error: '{}' is not an on/off option; give it a value.\r\n",
                    nick,
                    item
                );
                return;
            }
        } else if eq_ic(tk, "key") {
            say(
                state,
                nick,
                "Error: the key moved: use chanmode <#channel> +k <key>.",
            );
            return;
        } else if tk == "flood" {
            let typ = t.next(" ");
            let v = t.next(" ");
            let Some((typ, v)) = typ.zip(v).filter(|(a, _)| a.len() <= 8) else {
                say(state, nick, "Syntax: flood <type> <N:S|off|default>");
                return;
            };
            let bot = matches!(typ, "cmd" | "msg" | "ctcp");
            // "ctcp" is both a channel and a bot flood: on `default` the
            // channel one is `flood ctcp`, the bot one `flood bot ctcp` is
            // not offered -- cmd and msg are unambiguous, ctcp picks the
            // channel flood.
            let pre = if net && bot && typ != "ctcp" {
                "bflood"
            } else {
                "flood"
            };
            item = format!("{pre} {typ}");
            val = v;
        } else if tk == "bflood" && net {
            let typ = t.next(" ");
            let v = t.next(" ");
            let Some((typ, v)) = typ.zip(v).filter(|(a, _)| a.len() <= 8) else {
                say(
                    state,
                    nick,
                    "Syntax: bflood <cmd|msg|ctcp> <N:S|off|default>",
                );
                return;
            };
            item = format!("bflood {typ}");
            val = v;
        } else {
            item = tk.to_string();
            let Some(v) = t.next(" ") else {
                ircf!(
                    state,
                    "PRIVMSG {} :Error: '{}' needs a value.\r\n",
                    nick,
                    item
                );
                return;
            };
            val = v;
        }
        if let Err(why) = chancfg::settings_edit(&mut sets, D_SETTINGS_MAX + 1, net, &item, val) {
            ircf!(state, "PRIVMSG {} :Error: {}.\r\n", nick, why);
            return;
        }
        edits += 1;
        tok = t.next(" ");
    }
    if edits == 0 {
        return;
    }
    let ok = match ci {
        None => {
            let modes = state.net_modes.clone();
            chancfg::local_d(state, &modes, &sets)
        }
        Some(ci) => {
            let modes = state.chans[ci].cfg_modes.clone();
            chancfg::local_c(state, ci, &modes, &sets)
        }
    };
    if !ok {
        say(state, nick, "Error: could not store the settings.");
        return;
    }
    let what = ci.map_or("default".to_string(), |i| state.chans[i].name.clone());
    ircf!(
        state,
        "PRIVMSG {} :{}: {} setting{} changed (now: {}).\r\n",
        nick,
        what,
        edits,
        if edits == 1 { "" } else { "s" },
        if sets.is_empty() {
            "all built-in"
        } else {
            &sets
        }
    );
}

// ---- bans ---------------------------------------------------------------------------

fn mask_ok(m: &str) -> bool {
    m.len() >= 5
        && m.len() <= BAN_MASK_MAX
        && !m.contains('|')
        && m.find('!').is_some_and(|b| m[b..].contains('@'))
}

/// Chan "*" (Some(None)) or a managed channel (Some(Some(ci))); None = a
/// reply was sent.
fn ban_target(state: &mut BotState, nick: &str, name: &str) -> Option<Option<usize>> {
    if name == "*" {
        return Some(None);
    }
    find_chan(state, nick, Some(name)).map(Some)
}

fn user_name(state: &BotState, who: usize) -> String {
    state
        .user_records
        .get(who)
        .map_or_else(|| "admin".to_string(), |u| u.name.clone())
}

/// `+ban <#channel|*> <nick!user@host> [<minutes>|perm] [sticky] [reason]`.
pub fn ban_add(state: &mut BotState, nick: &str, who: usize, args: Option<&str>) {
    if refused(state, nick, "+ban") {
        return;
    }
    let mut t = Tok::new(args.unwrap_or(""));
    let chan = t.next(" ");
    let mask = chan.and_then(|_| t.next(" "));
    let (Some(chan), Some(mask)) = (chan, mask) else {
        say(
            state,
            nick,
            "Syntax: +ban <#channel|*> <nick!user@host> [<minutes>|perm] [sticky] [reason]",
        );
        return;
    };
    let Some(target) = ban_target(state, nick, chan) else {
        return;
    };
    if !mask_ok(mask) {
        say(
            state,
            nick,
            "Error: the mask must look like nick!user@host (wildcards allowed).",
        );
        return;
    }

    // optional: minutes|perm, then sticky, then the reason is the rest
    let mut expires = 0i64;
    let mut sticky = false;
    let mut p = t.remaining().trim_start_matches(' ');
    let rest_len = p.len();
    let wl = p.find(' ').unwrap_or(p.len());
    if wl > 0 && wl < 16 {
        let w = &p[..wl];
        if w == "perm" {
            p = &p[wl..];
        } else if w.bytes().all(|c| c.is_ascii_digit()) && wl <= 6 {
            let mins: i64 = w.parse().unwrap_or(0);
            if !(1..=525_600).contains(&mins) {
                say(state, nick, "Error: minutes must be 1..525600 (or perm).");
                return;
            }
            expires = now() + mins * 60;
            p = &p[wl..];
        }
    }
    // A first word that starts with a digit but is no duration ("60m",
    // "1440000") was meant as one: refuse, never a silent permanent ban (CK-1).
    if wl > 0 && p.len() == rest_len && p.as_bytes()[0].is_ascii_digit() {
        say(
            state,
            nick,
            "Error: minutes must be 1..525600 or perm (whole number, no suffix).",
        );
        return;
    }
    p = p.trim_start_matches(' ');
    let wl = p.find(' ').unwrap_or(p.len());
    if wl == 6 && &p[..6] == "sticky" {
        sticky = true;
        p = &p[wl..];
    }
    let reason = p.trim_start_matches(' ');

    // section 6.2: never a bot or an authorised user
    let verdict = match target {
        Some(ci) => chanenf::ban_allowed_why(state, Some(ci), mask),
        None => (0..state.chans.len())
            .filter(|&k| state.chans[k].is_managed)
            .try_for_each(|k| chanenf::ban_allowed_why(state, Some(k), mask))
            .and_then(|()| chanenf::ban_allowed_why(state, None, mask)),
    };
    if let Err(hit) = verdict {
        ircf!(
            state,
            "PRIVMSG {} :Refused: {} would hit {} -- a bot or an authorised user is never banned.\r\n",
            nick,
            mask,
            trunc_string(&hit, 128)
        );
        return;
    }
    let cn = target.map_or("*".to_string(), |ci| state.chans[ci].name.clone());
    let setter = user_name(state, who);
    if !chancfg::local_ban(
        state,
        &cn,
        mask,
        expires,
        if sticky { "s" } else { "" },
        &setter,
        reason,
        false,
    ) {
        say(
            state,
            nick,
            "Error: ban not stored (list full or bad value).",
        );
        return;
    }
    ircf!(
        state,
        "PRIVMSG {} :Ban added: {} {} ({}{}).\r\n",
        nick,
        cn,
        mask,
        if expires != 0 { "timed" } else { "permanent" },
        if sticky { ", sticky" } else { "" }
    );
}

/// `-ban <#channel|*> <nick!user@host>`.
pub fn ban_del(state: &mut BotState, nick: &str, who: usize, args: Option<&str>) {
    if refused(state, nick, "-ban") {
        return;
    }
    let mut t = Tok::new(args.unwrap_or(""));
    let chan = t.next(" ");
    let mask = chan.and_then(|_| t.next(" "));
    let (Some(chan), Some(mask)) = (chan, mask) else {
        say(state, nick, "Syntax: -ban <#channel|*> <nick!user@host>");
        return;
    };
    let Some(target) = ban_target(state, nick, chan) else {
        return;
    };
    let cn = target.map_or("*".to_string(), |ci| state.chans[ci].name.clone());
    let setter = user_name(state, who);
    if chancfg::ban_get(state, &cn, mask).is_none()
        || !chancfg::local_ban(state, &cn, mask, 0, "", &setter, "", true)
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: no ban {} on {}.\r\n",
            nick,
            mask,
            cn
        );
        return;
    }
    ircf!(state, "PRIVMSG {} :Ban removed: {} {}.\r\n", nick, cn, mask);
}

const BANS_ROWS: usize = 30;

/// `bans [#channel]`.
pub fn bans(state: &mut BotState, nick: &str, args: Option<&str>) {
    let chan = Tok::new(args.unwrap_or("")).next(" ");
    let t = now();
    let mut rows: Vec<String> = Vec::new();
    let mut total = 0usize;
    for b in &state.cfg_bans {
        if !b.active {
            continue;
        }
        if chan.is_some_and(|c| !irc_eq(&b.chan, c) && b.chan != "*") {
            continue;
        }
        if b.expires != 0 && b.expires <= t {
            continue;
        }
        total += 1;
        if rows.len() >= BANS_ROWS {
            continue;
        }
        let left = if b.expires != 0 {
            format!("{}m", (b.expires - t + 59) / 60)
        } else {
            "perm".to_string()
        };
        rows.push(format!(
            "{} {} {}{} by {}{}{}",
            b.chan,
            b.mask,
            left,
            if b.flags.contains('s') { " sticky" } else { "" },
            b.setter,
            if b.reason.is_empty() { "" } else { ": " },
            b.reason
        ));
    }
    let shown = rows.len();
    for r in rows {
        say(state, nick, &r);
    }
    if total == 0 {
        say(state, nick, "No network bans.");
    } else if total > shown {
        ircf!(
            state,
            "PRIVMSG {} :... and {} more.\r\n",
            nick,
            total - shown
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minus_k_takes_the_old_key_only_when_spare() {
        let p = parse_modes("-k", &["old"]).unwrap();
        assert!(p.key_clear);
        let p = parse_modes("-k", &[]).unwrap();
        assert!(p.key_clear);
        let p = parse_modes("-k+l", &["5"]).unwrap();
        assert!(p.key_clear && p.stored.ends_with(" 5"), "{}", p.stored);
        let p = parse_modes("-k+l", &["old", "5"]).unwrap();
        assert!(p.key_clear && p.stored.ends_with(" 5"), "{}", p.stored);
        let p = parse_modes("+l-k", &["7", "old"]).unwrap();
        assert!(p.key_clear && p.stored.ends_with(" 7"), "{}", p.stored);
        assert!(parse_modes("-k+l", &["a", "b", "5"]).is_err());
        assert!(parse_modes("+i", &["x"]).is_err());
    }

    /// CG-2: the one key check -- "" is no key; the separators never pass.
    #[test]
    fn key_valid_one_check() {
        assert!(key_valid(""));
        assert!(key_valid("s3cret%41"));
        for bad in ["a|b", "a b", "a,b", "a\nb", "a\u{7f}"] {
            assert!(!key_valid(bad), "{bad:?}");
        }
        assert!(!key_valid(&"k".repeat(MAX_KEY)));
    }

    #[test]
    fn modes_plain() {
        assert_eq!(parse_modes("+nt", &[]).unwrap().stored, "+nt");
        assert_eq!(parse_modes("+nt-s", &[]).unwrap().stored, "+nt-s");
        assert_eq!(parse_modes("-i+m", &[]).unwrap().stored, "-i+m");
    }

    #[test]
    fn modes_key_and_limit_left_to_right() {
        let p = parse_modes("+ntkl", &["sekrit", "20"]).unwrap();
        assert_eq!(p.stored, "+ntkl 20");
        assert_eq!(p.key.as_deref(), Some("sekrit"));
        assert!(!p.key_clear);
        let p = parse_modes("+nt-k", &[]).unwrap();
        assert!(p.key_clear);
        assert_eq!(p.stored, "+nt-k");
    }

    #[test]
    fn modes_errors() {
        assert!(
            parse_modes("+x", &[])
                .unwrap_err()
                .contains("not a channel mode")
        );
        assert_eq!(parse_modes("+nn", &[]).unwrap_err(), "'n' given twice");
        assert_eq!(parse_modes("+", &[]).unwrap_err(), "no modes given");
        assert!(
            parse_modes("+k", &[])
                .unwrap_err()
                .starts_with("+k needs a key")
        );
        assert!(parse_modes("+k", &["a,b"]).is_err());
        assert_eq!(
            parse_modes("+l", &[]).unwrap_err(),
            "+l needs a limit (1..99999)"
        );
        assert_eq!(
            parse_modes("+l", &["0"]).unwrap_err(),
            "the limit must be 1..99999"
        );
        assert_eq!(
            parse_modes("+l", &["100000"]).unwrap_err(),
            "the limit must be 1..99999"
        );
        assert_eq!(
            parse_modes("+l", &["5x"]).unwrap_err(),
            "the limit must be 1..99999"
        );
        assert_eq!(parse_modes("+l", &["+5"]).unwrap().stored, "+l 5");
        assert_eq!(
            parse_modes("+n", &["extra"]).unwrap_err(),
            "wrong number of arguments for the modes"
        );
        assert_eq!(
            parse_modes("+sp", &[]).unwrap_err(),
            "+s and +p together are refused"
        );
        assert!(parse_modes("+s-p", &[]).is_ok());
    }

    #[test]
    fn ban_mask_shape() {
        assert!(mask_ok("a!b@c.d"));
        assert!(mask_ok("*!*@*.example.com"));
        assert!(!mask_ok("a!b"));
        assert!(!mask_ok("a@b!c"));
        assert!(!mask_ok("a!b@c|d"));
        assert!(!mask_ok("!@"));
    }

    #[test]
    fn key_rules() {
        assert!(key_ok("sekrit"));
        assert!(!key_ok(""));
        assert!(!key_ok("a b"));
        assert!(!key_ok("a|b"));
        assert!(!key_ok(&"k".repeat(MAX_KEY)));
        assert!(key_ok(&"k".repeat(MAX_KEY - 1)));
    }

    #[test]
    fn bc6_typed_key_refuses_a_colon_stored_key_is_used_without_it() {
        assert!(!key_ok(":foo"));
        assert!(key_ok("fo:o") && key_ok("foo"));
        assert!(key_valid("") && key_valid(":foo") && key_valid("foo"));
        assert!(!key_valid(":") && !key_valid("::foo"));
        let mut c = crate::state::Chan {
            ckey: ":foo".into(),
            ..Default::default()
        };
        crate::channel::key_refresh(&mut c);
        assert_eq!((c.key.as_str(), c.ckey.as_str()), ("foo", ":foo"));
    }
}
