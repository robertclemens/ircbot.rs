//! One line from the IRC server (irc_parser.c).

use crate::botflood::{self, Bf};
use crate::consts::*;
use crate::cstr::{Tok, eq_ic, irc_eq, now, starts_with_ic, trunc, trunc_string};
use crate::state::{BotState, ChanReq, ChanStatus, M_I, M_K, RosterEntry, S_AUTHED};
use crate::{
    auth, bot_comms, chanenf, chanflood, chanlive, channel, commands, crypto, dcc, hub_client,
    irc_client, ircf, logm, pool,
};

/// MODE on a channel: our own op state (with immediate re-read on deop),
/// roster op flags, the key and +i.
/// True when a managed channel's learned key / +k+i changed (K|, to be
/// pushed).
fn handle_mode_change(state: &mut BotState, channel: &str, modes: &str, args: &str) -> bool {
    let Some(ci) = channel::find(state, channel) else {
        return false;
    };
    // What this MODE shows of the key and +k/+i: learned (K|) at the end.
    let mut seen_key = zeroize::Zeroizing::new(state.chans[ci].key.clone());
    let mut seen_modes = state.chans[ci].modes;
    // Only a MODE that sets or clears k or i is something seen: anything else
    // would stamp this bot's own (possibly stale) copy of the key as learned.
    let mut touched = false;
    // Live modes, key, limit, ban list and halfop/voice flags (chanlive.rs).
    // The C copy of the arguments exists because its tokeniser works in
    // place; here a copy is not needed, but the same 1024-byte bound holds.
    if args.len() < 1024 {
        chanlive::apply(state, ci, modes, args, false);
    }
    // modes.md section 3.3: under +enforcemodes with a k in the stored modes
    // the key is the bots', so a key someone sets or clears is not learned.
    let key_managed = chanenf::key_managed(state, ci);
    let mut adding = true;
    let mut toks = Tok::new(args);
    let mut current_arg = toks.next(" ");

    for mode in modes.chars() {
        match mode {
            '+' => {
                adding = true;
                continue;
            }
            '-' => {
                adding = false;
                continue;
            }
            _ => {}
        }
        // Which modes take an argument is the server's (005 PREFIX +
        // CHANMODES): a hardcoded list let a server's own modes (+q, +j,
        // +f...) shift every later argument (review 2026-10-25 #17, as C).
        let has_arg = mode.is_ascii() && state.isup.mode_has_arg(mode as u8, adding);
        match mode {
            'o' if has_arg && current_arg.is_some() => {
                let arg = current_arg.unwrap_or_default();
                if irc_eq(arg, &state.current_nick) {
                    let me = state.current_nick.clone();
                    let c = &mut state.chans[ci];
                    c.i_am_opped = adding;
                    if let Some(r) = c.roster.iter_mut().find(|r| irc_eq(&r.nick, &me)) {
                        r.is_op = adding;
                    }
                    if adding {
                        c.enf_dirty = true; // chanenf.rs sweep
                        c.enf_ops_check = true;
                        c.op_request_pending = false;
                        c.op_request_retry_count = 0;
                        logm!(state, L_INFO, "[INFO] I am now OP in {}\n", channel);
                    } else {
                        // Deopped: re-read the channel before choosing a
                        // helper (the roster was not refreshed while we
                        // held ops); the 315 handler sends the request.
                        logm!(
                            state,
                            L_INFO,
                            "[INFO] I was DEOPPED in {}. Refreshing roster to find a trusted op.\n",
                            channel
                        );
                        if !state.chans[ci].op_request_pending {
                            state.chans[ci].roster.clear();
                            let name = state.chans[ci].name.clone();
                            ircf!(state, "WHO {}\r\n", name);
                            if let Some(c) = state.chans.get_mut(ci) {
                                c.last_who_request = now();
                            }
                        }
                    }
                } else if let Some(r) = state.chans[ci]
                    .roster
                    .iter_mut()
                    .find(|r| irc_eq(&r.nick, arg))
                {
                    r.is_op = adding;
                    logm!(
                        state,
                        L_DEBUG,
                        "[DEBUG] Roster update: {} is_op={} in {}\n",
                        arg,
                        adding as i32,
                        channel
                    );
                }
            }
            'k' => {
                if key_managed {
                    // the mode job puts the stored key back; learn nothing
                } else if adding {
                    if let Some(arg) = current_arg {
                        if arg.len() >= MAX_KEY {
                            // a cut key is no key: never stored, saved or handed to other bots (BB-2)
                            logm!(
                                state,
                                L_INFO,
                                "[MODE] The key of {} is {} bytes, more than this bot keeps ({}); not learned\n",
                                channel,
                                arg.len(),
                                MAX_KEY - 1
                            );
                        } else {
                            *seen_key = trunc_string(arg, MAX_KEY);
                            seen_modes |= M_K;
                            touched = true;
                        }
                    }
                } else {
                    // -k clears the key regardless of its argument.
                    seen_key.clear();
                    seen_modes &= !M_K;
                    touched = true;
                }
            }
            'i' => {
                touched = true;
                if adding {
                    seen_modes |= M_I;
                } else {
                    seen_modes &= !M_I;
                }
            }
            _ => {}
        }
        if has_arg && current_arg.is_some() {
            current_arg = toks.next(" ");
        }
    }
    // Learned, never existence: the c| stamp stays, so a delete this MODE
    // races is not undone (an unmanaged channel learns nothing).
    let c = &mut state.chans[ci];
    touched && c.is_managed && channel::learn(c, &seen_key, seen_modes)
}

/// Record our own hostmask -- only ever from our 352 entry or our JOIN
/// echo, both strings the server shows OTHER clients verbatim.  Pushes to
/// the hub only when the value actually changes.
fn update_own_hostmask(state: &mut BotState, mask: &str) -> bool {
    if mask.is_empty() || state.actual_hostname == mask {
        return false;
    }
    state.actual_hostname = trunc_string(mask, MAX_MASK_LEN);
    state.actual_hostname_ts = now();
    logm!(
        state,
        L_INFO,
        "[INFO] My hostmask is now: {}\n",
        state.actual_hostname
    );
    if state.hub_connected && state.hub_authenticated {
        hub_client::sync_hostmask(state);
        return true;
    }
    false
}

/// `WHO <nick>`: answered by a 352 carrying the nick!ident@host other
/// clients are shown.
fn request_own_hostmask(state: &mut BotState) {
    if !state.current_nick.is_empty() {
        let n = state.current_nick.clone();
        ircf!(state, "WHO {}\r\n", n);
    }
}

/// The trailing parameter ("... :text"), or all of params if there is none.
fn irc_trailing(params: &str) -> &str {
    if let Some(rest) = params.strip_prefix(':') {
        return rest;
    }
    match params.find(" :") {
        Some(i) => &params[i + 2..],
        None => params,
    }
}

/// Second whitespace token of params (the channel of most numerics).
fn second_tok(params: &str) -> Option<&str> {
    let mut t = Tok::new(params);
    t.next(" ");
    t.next(" ")
}

pub fn handle_line(state: &mut BotState, line: &str) {
    if let Some(rest) = line.strip_prefix("PING :") {
        ircf!(state, "PONG :{}\r\n", rest);
        state.last_pong_time = now();
        state.pong_pending = false;
        return;
    }
    let line = trunc(line, MAX_BUFFER);

    let (prefix, rest) = match line.strip_prefix(':') {
        Some(r) => match r.find(' ') {
            Some(i) => (Some(&r[..i]), &r[i + 1..]),
            None => return,
        },
        None => (None, line),
    };
    let Some(sp) = rest.find(' ') else { return };
    let command = &rest[..sp];
    let params = &rest[sp + 1..];

    if command == "PONG" {
        state.last_pong_time = now();
        state.pong_pending = false;
        return;
    }
    // "PING token" (no colon) and ":server PING :token" (a prefix): the fast
    // path above only knows "PING :token", and an unanswered ping times out.
    if command == "PING" {
        ircf!(state, "PONG :{}\r\n", irc_trailing(params));
        state.last_pong_time = now();
        state.pong_pending = false;
        return;
    }
    if command == "004"
        && let Some(server_name) = second_tok(params)
    {
        state.actual_server_name = trunc_string(server_name, 256);
    }

    match command {
        "001" => {
            on_welcome(state, params);
            pool::netcheck_arm(state);
            state.irc_attempt_ok = true;
            pool::link_note(state, "up", None);
        }
        // End of MOTD (or none): the 005 lines are in, so the network is
        // known.
        "376" | "422" => pool::netcheck_end_of_motd(state),
        "433" | "432" | "437" => on_nick_refused(state, command, params),
        // ERR_YOUREBANNEDCREEP / ERR_NOPERMFORHOST: recorded; classified
        // when the link drops.
        "465" | "463" => irc_client::note_refusal(state, irc_trailing(params), true),
        "ERROR" => irc_client::note_refusal(state, irc_trailing(params), false),
        // RPL_ISON "<me> :nick nick ..." -- the link proof's question
        "303" => {
            if let Some((_, rest)) = params.split_once(' ') {
                pool::netproof_ison(state, rest);
            }
        }
        // RPL_WHOISUSER "<me> <nick> <user> <host> * :real" -- a link proof's
        "311" => {
            let mut t = Tok::new(params);
            t.next(" ");
            if let (Some(n), Some(u), Some(h)) = (t.next(" "), t.next(" "), t.next(" ")) {
                pool::netproof_whois_user(state, n, u, h);
            }
        }
        // RPL_WHOISSERVER "<me> <nick> <server> :info" -- a link proof answer
        "312" => {
            let mut t = Tok::new(params);
            t.next(" ");
            if let (Some(n), Some(srv)) = (t.next(" "), t.next(" ")) {
                pool::netproof_whois_server(state, n, srv);
            }
        }
        "474" => on_lockout(state, params, ChanReq::Unban),
        "475" => on_lockout(state, params, ChanReq::Key),
        // RPL_ISUPPORT: MODES, MAXLIST, PREFIX, CHANMODES for the send queue
        // and the mode parser.
        "005" => {
            if params.len() < 1024 {
                chanlive::isupport_parse(state, params);
            }
        }
        // RPL_CHANNELMODEIS / RPL_CREATIONTIME: live state only.
        "324" | "329" => chanlive::numeric(state, command, params),
        // RPL_NOTOPIC / RPL_TOPIC / RPL_TOPICWHOTIME: for `channel who`
        "331" | "332" | "333" => chanlive::numeric(state, command, params),
        // "<chan> :<new topic>"
        "TOPIC" if params.len() < 1024 => {
            if let Some(p) = prefix {
                let (chan, text) = match params.find(' ') {
                    Some(sp) => (&params[..sp], &params[sp + 1..]),
                    None => (params, ""),
                };
                let text = text.strip_prefix(':').unwrap_or(text);
                chanlive::topic_set(state, chan, p, text);
            }
        }
        "367" => {
            chanlive::numeric(state, command, params); // our own ban list copy
            let mut t = Tok::new(params);
            t.next(" ");
            if let (Some(ch), Some(mask)) = (t.next(" "), t.next(" ")) {
                channel::unban_note_ban(state, ch, mask);
            }
        }
        "368" => {
            chanlive::numeric(state, command, params);
            if let Some(ch) = second_tok(params) {
                channel::unban_finish(state, ch);
            }
        }
        "405" => {
            // ERR_TOOMANYCHANNELS: stop retrying this channel.
            if let Some(ch) = second_tok(params)
                && let Some(ci) = channel::find(state, ch)
            {
                state.chans[ci].join_disabled = true;
                state.chans[ci].out_why = "disabled".to_string();
                logm!(
                    state,
                    L_INFO,
                    "[405] Channel limit reached, disabling join retry: {}\n",
                    ch
                );
            }
        }
        // ERR_CHANNELISFULL: +l reached; the join retry keeps trying, the
        // reason is only shown (bot show).
        "471" => {
            if let Some(ch) = second_tok(params)
                && let Some(ci) = channel::find(state, ch)
            {
                state.chans[ci].out_why = "full".to_string();
            }
        }
        "473" => {
            if let Some(ch) = second_tok(params)
                && let Some(ci) = channel::find(state, ch)
            {
                state.chans[ci].out_why = "invite".to_string();
            }
            if let Some(ch) = second_tok(params)
                && let Some(ci) = channel::find(state, ch).filter(|&ci| state.chans[ci].is_managed)
            {
                logm!(
                    state,
                    L_INFO,
                    "[473] Channel {} is invite-only, requesting invite\n",
                    ch
                );
                channel::access_request(state, ci, ChanReq::Invite);
            }
        }
        "MODE" => on_mode(state, prefix, params),
        "352" => on_who_reply(state, params),
        "396" => {
            if let Some(host) = second_tok(params) {
                // Only a signal that our mask moved: re-ask, never splice.
                logm!(
                    state,
                    L_INFO,
                    "[INFO] Displayed host changed to {}; re-checking my mask\n",
                    host
                );
                request_own_hostmask(state);
            }
        }
        "315" => on_end_of_who(state, params),
        "PRIVMSG" => {
            if let Some(p) = prefix {
                on_privmsg(state, p, params);
            }
        }
        "NOTICE" => {
            if let Some(p) = prefix {
                on_notice(state, p, params);
            }
        }
        "JOIN" => {
            if let Some(p) = prefix {
                on_join(state, p, params);
            }
        }
        "PART" => {
            if let Some(p) = prefix {
                let nick = Tok::new(p).next("!");
                if let Some(n) = nick.filter(|n| !irc_eq(n, &state.current_nick)) {
                    let pc = params.strip_prefix(':').unwrap_or(params);
                    let pc = pc.split(' ').next().unwrap_or("");
                    if !pc.is_empty() && pc.len() < MAX_CHAN {
                        chanenf::on_part(state, pc, n);
                    }
                }
                // our own PART only (see JOIN)
                if nick.is_some_and(|n| irc_eq(n, &state.current_nick)) {
                    let chan_name = params.strip_prefix(':').unwrap_or(params);
                    let chan_name = chan_name.split(' ').next().unwrap_or("");
                    if let Some(ci) = channel::find(state, chan_name) {
                        let c = &mut state.chans[ci];
                        c.status = ChanStatus::Out;
                        c.roster.clear();
                        c.i_am_opped = false;
                        chanlive::live_reset(c);
                        logm!(state, L_DEBUG, "[IRC] Parted channel {}\n", chan_name);
                    }
                }
            }
        }
        "KICK" => {
            let mut t = Tok::new(params);
            let (ch, kicked) = (t.next(" "), t.next(" "));
            if let (Some(ch), Some(kicked)) = (ch, kicked) {
                chanenf::on_kick(state, ch, prefix, kicked);
            }
            if let (Some(ch), Some(kicked)) = (ch, kicked)
                && irc_eq(kicked, &state.current_nick)
                && let Some(ci) = channel::find(state, ch)
            {
                state.chans[ci].status = ChanStatus::Out;
                state.chans[ci].out_why = "kicked".to_string();
                state.chans[ci].i_am_opped = false;
                chanlive::live_reset(&mut state.chans[ci]);
            }
        }
        "QUIT" => {
            if let Some(qnick) = prefix.and_then(|p| Tok::new(p).next("!")) {
                chanenf::on_quit(state, qnick);
                crate::dcc::note_quit(state, qnick);
            }
        }
        "NICK" => {
            if let Some(p) = prefix {
                on_nick(state, p, params);
            }
        }
        _ => {}
    }
}

fn on_welcome(state: &mut BotState, params: &str) {
    state.status |= S_AUTHED;
    irc_client::note_registered(state);
    channel::join_gate_irc_up(state); // no JOIN until our mask is known
    // 001's first parameter is the nick the server actually registered.
    let srv_nick = params.split(' ').next().unwrap_or("");
    // Registered under anything but the target nick is news for the hub even
    // when current_nick already says so: a 433 during registration switches
    // current_nick to the fallback without a push, and a hub link that came
    // up before that has only the target.
    if srv_nick.len() >= MAX_NICK {
        irc_client::nick_overlong(state, srv_nick);
        request_own_hostmask(state);
        return;
    }
    if !srv_nick.is_empty() {
        state.overlong_nick.clear();
        state.overlong_since = 0;
    }
    let renamed = state.current_nick != srv_nick;
    if !srv_nick.is_empty()
        && srv_nick.len() < MAX_NICK
        && (renamed || !irc_eq(srv_nick, &state.target_nick))
    {
        if renamed {
            logm!(
                state,
                L_INFO,
                "[INFO] Server registered me as {} (was {})\n",
                srv_nick,
                if state.current_nick.is_empty() {
                    "unset"
                } else {
                    state.current_nick.as_str()
                }
            );
        }
        state.current_nick = srv_nick.to_string();
        state.current_nick_ts = now();
        if state.hub_connected && state.hub_authenticated {
            let (n, ts) = (state.current_nick.clone(), state.current_nick_ts);
            hub_client::push_delta(state, "n", &n, ts);
        }
    }
    // The mask in the 001 text is a self-directed greeting: ask instead.
    request_own_hostmask(state);
}

fn on_nick_refused(state: &mut BotState, command: &str, params: &str) {
    // "<me> <nick> :<reason>"; a 437 can name a channel instead.
    let mut t = Tok::new(params);
    t.next(" ");
    let refused = t.next(" ");
    if refused.is_some_and(|r| chanlive::is_channel(state, r)) {
        return;
    }
    // 432 is final for that nick on this server: stop re-sending it.
    if let Some(r) = refused
        && command == "432"
        && irc_eq(r, &state.target_nick)
        && !irc_eq(&state.nick_refused, r)
    {
        state.nick_refused = state.target_nick.clone();
        logm!(
            state,
            L_INFO,
            "[INFO] Server refuses nick '{}' (432: {}); not retrying it here. Pick another with chnick.\n",
            state.target_nick,
            irc_trailing(t.remaining())
        );
    }
    // Not registered yet: without an accepted nick there is no 001.  Under a
    // nick over 9 bytes (10b), the target refused: take an alternate.
    if state.status & S_AUTHED == 0 || !state.overlong_nick.is_empty() {
        irc_client::generate_new_nick(state);
    }
}

/// 474 / 475: ask the mesh to lift the ban or hand us the current key.
fn on_lockout(state: &mut BotState, params: &str, kind: ChanReq) {
    let Some(ch) = second_tok(params) else { return };
    let Some(ci) = channel::find(state, ch) else {
        return;
    };
    state.chans[ci].status = ChanStatus::Out;
    state.chans[ci].out_why = if matches!(kind, ChanReq::Unban) {
        "banned"
    } else {
        "key"
    }
    .to_string();
    if state.chans[ci].is_managed {
        match kind {
            ChanReq::Unban => logm!(
                state,
                L_INFO,
                "[474] Banned from {}, requesting unban\n",
                ch
            ),
            _ => logm!(
                state,
                L_INFO,
                "[475] Bad key for {}, requesting current key\n",
                ch
            ),
        }
        channel::access_request(state, ci, kind);
    }
}

fn on_mode(state: &mut BotState, prefix: Option<&str>, params: &str) {
    // "MODE #c +o :nick" / "MODE #c :+nt"
    let params = crate::cstr::irc_untrail(params);
    let mut t = Tok::new(&params);
    let target = t.next(" ");
    let modes = t.next(" ");
    let args = t.rest().unwrap_or("");
    let (Some(target), Some(modes)) = (target, modes) else {
        return;
    };
    if !chanlive::is_channel(state, target) {
        return;
    }
    let learned = handle_mode_change(state, target, modes, args);
    // The enforcement pass sees the same arguments; an oversized set is
    // skipped (fail closed).
    if args.len() < 1024 {
        chanenf::on_mode(state, target, prefix, modes, args);
    }
    // Key / invite-only changes go to the hub (K|), and to our own config:
    // with no hub to echo them back, a key we learned and saved must not
    // outlive a -k.
    if learned && let Some(ci) = channel::find(state, target) {
        state.chans[ci].enf_pending = true; // cleared once a hub has it (D43)
        hub_client::push_channel(state, ci);
        crate::config::write_with_state_pass(state);
    }
}

fn on_who_reply(state: &mut BotState, params: &str) {
    let mut t = Tok::new(params);
    t.next(" ");
    let chan_name = t.next(" ");
    let ident = t.next(" ");
    let host = t.next(" ");
    t.next(" ");
    let nick = t.next(" ");
    let modes = t.next(" ");
    let (Some(chan_name), Some(ident), Some(host), Some(nick), Some(modes)) =
        (chan_name, ident, host, nick, modes)
    else {
        return;
    };
    // PREFIX (005) names the op / halfop / voice symbols this server uses;
    // '@' when it does not name an op (IP-3).
    let prefix_sym = |letter: char| {
        let is = &state.isup;
        is.prefix_modes
            .find(letter)
            .and_then(|i| is.prefix_syms.as_bytes().get(i).copied())
            .is_some_and(|sym| modes.as_bytes().contains(&sym))
    };
    let is_op = if state.isup.prefix_modes.contains('o') {
        prefix_sym('o')
    } else {
        modes.contains('@')
    };
    let (is_halfop, is_voice) = (prefix_sym('h'), prefix_sym('v'));
    let is_me = irc_eq(nick, &state.current_nick);

    // An invite waiting on this nick's live mask (channel::invite_check_*).
    channel::invite_check_who(state, nick, ident, host);

    // Self-mask capture first: the reply to `WHO <nick>` has "*" as channel.
    if is_me {
        // a cut mask is worse than none: never stored or pushed (review IP-1)
        let self_mask = format!("{nick}!{ident}@{host}");
        if self_mask.len() < MAX_MASK_LEN {
            let pushed = update_own_hostmask(state, &self_mask);
            channel::join_gate_own_mask(state, &self_mask, pushed);
        }
    }
    let Some(ci) = channel::find(state, chan_name) else {
        return;
    };
    let c = &mut state.chans[ci];
    // Own op status even when the roster is full.
    let mut newly_opped = false;
    if is_me {
        newly_opped = is_op && !c.i_am_opped;
        c.i_am_opped = is_op;
        // an op whose MODE line we missed: act on it as on the MODE
        if newly_opped {
            c.op_request_pending = false;
            c.op_request_retry_count = 0;
        }
    }
    // add, or replace the entry a JOIN already made (chanenf.rs keeps the
    // roster current between WHOs)
    let who = format!("{nick}!{ident}@{host}");
    if who.len() < MAX_MASK_LEN {
        chanenf::roster_set(c, nick, &who, is_op, is_halfop, is_voice);
    }
    if newly_opped {
        let name = state.chans[ci].name.clone();
        logm!(
            state,
            L_INFO,
            "[INFO] I am now OP in {} (seen in WHO)\n",
            name
        );
    }
}

/// 315 (end of WHO): if we are not opped, pick a random trusted op from the
/// fresh roster and ask it -- via the hub when it has a UUID, else ~B2.
fn on_end_of_who(state: &mut BotState, params: &str) {
    let Some(ch) = second_tok(params) else { return };
    // end of `WHO <nick>`: a nick no 352 answered for is not on IRC
    if !chanlive::is_channel(state, ch) {
        channel::invite_check_end(state, ch);
    }
    let Some(ci) = channel::find(state, ch) else {
        return;
    };
    let (name, roster_len) = (state.chans[ci].name.clone(), state.chans[ci].roster.len());
    logm!(
        state,
        L_INFO,
        "[INFO] Roster for {} updated with {} users.\n",
        name,
        roster_len
    );
    state.chans[ci].enf_dirty = true; // chanenf.rs sweep
    state.chans[ci].enf_ops_check = true;
    state.chans[ci].who_done = true; // the member list is complete

    if state.chans[ci].i_am_opped {
        state.chans[ci].op_request_pending = false;
        state.chans[ci].op_request_retry_count = 0;
        return;
    }

    let now = now();
    let c = &state.chans[ci];
    if c.op_request_pending && now - c.last_op_request_time < 60 {
        return;
    }
    // Reset the retry counter after 5 minutes of no attempts.
    if c.op_request_retry_count >= 5 && now - c.last_op_request_time > 300 {
        logm!(
            state,
            L_INFO,
            "[INFO] Resetting retry counter for {} after timeout.\n",
            name
        );
        state.chans[ci].op_request_retry_count = 0;
    }
    if state.chans[ci].op_request_retry_count >= 5 {
        logm!(
            state,
            L_INFO,
            "[INFO] Gave up requesting ops in {} after {} attempts.\n",
            name,
            state.chans[ci].op_request_retry_count
        );
        return;
    }

    // IP-4 (review 2026-12-13): only an op can help, so only the ops are
    // looked up among the trusted bots (and logged): not every member, and
    // not the whole trusted list, on every 315 while we wait for ops.
    logm!(
        state,
        L_DEBUG,
        "[OP-REQ] Scanning {} roster entries for trusted ops ({} trusted bots)\n",
        roster_len,
        state.trusted_bots.len()
    );
    let mut helpers: Vec<RosterEntry> = Vec::new();
    for entry in state.chans[ci].roster.iter().filter(|e| e.is_op) {
        let trusted = auth::is_trusted_bot(state, &entry.hostmask);
        logm!(
            state,
            L_DEBUG,
            "[OP-REQ] Op {} ({}): {}\n",
            entry.nick,
            entry.hostmask,
            if trusted {
                "a trusted bot"
            } else {
                "not a trusted bot"
            }
        );
        if trusted {
            helpers.push(entry.clone());
        }
    }

    if helpers.is_empty() {
        logm!(
            state,
            L_DEBUG,
            "[OP-REQ] No trusted ops in roster. trusted_bot_count={}, roster_count={}\n",
            state.trusted_bots.len(),
            roster_len
        );
        // Not a failed attempt: back-date so the WHO retry comes in ~30 s.
        let c = &mut state.chans[ci];
        c.op_request_pending = true;
        c.last_op_request_time = now - 30;
        return;
    }

    let chosen = helpers[crypto::random_index(helpers.len())].clone();
    state.chans[ci].last_op_request_time = now;
    state.chans[ci].op_request_pending = true;

    if now - state.last_op_request_sent >= OP_REQUEST_MIN_INTERVAL {
        // The hub's election picks a bot that can (linked, opped, +bitch) and
        // answers ok / none / denied (channel::own_*).
        let sent_via_hub = channel::own_op_request(state, ci);
        if sent_via_hub {
            logm!(
                state,
                L_INFO,
                "[OP-REQ] Need ops in {} ({} trusted ops here): asked the hub's election (attempt {})\n",
                name,
                helpers.len(),
                state.chans[ci].op_request_retry_count + 1
            );
        }
        if !sent_via_hub {
            let why = if state.hub_authenticated {
                "hub request not sent"
            } else {
                "no hub"
            };
            logm!(
                state,
                L_INFO,
                "[B2-FAILBACK] op for {} via {} ({})\n",
                name,
                chosen.nick,
                why
            );
            bot_comms::send_to_host(
                state,
                &chosen.hostmask,
                &chosen.nick,
                &format!("OPME {name}"),
            );
        }
        state.last_op_request_sent = now;
        if let Some(c) = state.chans.get_mut(ci) {
            c.op_request_retry_count += 1;
        }
    } else {
        // Another channel just asked.  Book the next free slot instead of
        // sitting out the 60 s pending timeout: back-date the request so
        // channel_manager's timeout re-WHOs this channel the moment its slot
        // opens.  Slots are MIN_INTERVAL + 1 apart so the WHO round trip
        // cannot land a request inside the previous one's window.
        let slot =
            (state.last_op_request_sent + OP_REQUEST_MIN_INTERVAL).max(state.op_request_next_slot);
        state.op_request_next_slot = slot + OP_REQUEST_MIN_INTERVAL + 1;
        state.chans[ci].last_op_request_time = slot - 61;
        logm!(
            state,
            L_DEBUG,
            "[OP-REQ] Rate limited in {}; retry in {}s (attempt {} pending)\n",
            name,
            slot - now,
            state.chans[ci].op_request_retry_count + 1
        );
    }
}

fn on_privmsg(state: &mut BotState, prefix: &str, params: &str) {
    let mut pt = Tok::new(prefix);
    let nick = pt.next("!");
    let user = pt.next("@");
    let host = pt.rest();
    let mut t = Tok::new(params);
    let dest = t.next(" ");
    let message = t.rest().map(|m| m.strip_prefix(':').unwrap_or(m));
    let (Some(nick), Some(dest), Some(message)) = (nick, dest, message) else {
        return;
    };

    if chanlive::is_channel(state, dest) {
        // text to a channel: only the flood counters look at it
        if let (Some(u), Some(h)) = (user, host) {
            chanflood::on_text(state, dest, nick, u, h, message);
        }
        return;
    }
    if !irc_eq(dest, &state.current_nick) {
        return;
    }
    let src_nuh = match (user, host) {
        (Some(u), Some(h)) => Some(format!("{nick}!{u}@{h}")).filter(|n| n.len() < MAX_MASK_LEN),
        _ => None,
    };
    let mb = message.as_bytes();
    if mb.len() >= 2 && mb[0] == 0x01 && mb[mb.len() - 1] == 0x01 {
        logm!(state, L_CTCP, "[CTCP] ({}) {}\n", nick, message);
        // ctcp flood (section 9.1): an ignored host, or quiet mode, gets no answer
        if let Some(n) = &src_nuh
            && botflood::ctcp(state, n) != Bf::Ok
        {
            return;
        }
        let ctcp = &message[1..message.len() - 1];
        if starts_with_ic(ctcp, "DCC ") {
            // Only ever the reply to this bot's own passive offer.
            if user.is_some() && host.is_some() && irc_eq(dest, &state.current_nick) {
                dcc::handle_ctcp(state, src_nuh.as_deref().unwrap_or(""), ctcp);
            }
        } else if eq_ic(ctcp, "VERSION") {
            ircf!(
                state,
                "NOTICE {} :\x01VERSION {}\x01\r\n",
                nick,
                VERSION_RESPONSE
            );
        } else if starts_with_ic(ctcp, "PING ") {
            ircf!(state, "NOTICE {} :\x01{}\x01\r\n", nick, ctcp);
        }
    } else {
        commands::handle_private_message(
            state,
            nick,
            user.unwrap_or("(null)"),
            host.unwrap_or("(null)"),
            dest,
            message,
        );
    }
}

/// NOTICEs were never read; now they only feed the flood counters.
fn on_notice(state: &mut BotState, prefix: &str, params: &str) {
    if !prefix.contains('!') {
        return;
    }
    let mut pt = Tok::new(prefix);
    let nick = pt.next("!");
    let user = pt.next("@");
    let host = pt.rest();
    let mut t = Tok::new(params);
    let dest = t.next(" ");
    let message = t.rest().map(|m| m.strip_prefix(':').unwrap_or(m));
    let (Some(nick), Some(user), Some(host), Some(dest), Some(message)) =
        (nick, user, host, dest, message)
    else {
        return;
    };
    if chanlive::is_channel(state, dest) {
        chanflood::on_text(state, dest, nick, user, host, message);
    } else if irc_eq(dest, &state.current_nick) && !message.starts_with('\x01') {
        // IP-2: every client's NOTICE counts, a nick ending in "Serv" too:
        // the bot uses no services, so ignoring one costs nothing (servers
        // carry no '!' and never get here)
        let src_nuh = format!("{nick}!{user}@{host}");
        if src_nuh.len() < MAX_MASK_LEN {
            botflood::msg(state, &src_nuh);
        }
    }
}

fn on_join(state: &mut BotState, prefix: &str, params: &str) {
    // Our own JOIN echo's prefix is the mask the channel was shown -- the
    // earliest exact value.  A prefix that does not fit is not stored.
    let join_mask_ok = !prefix.is_empty() && prefix.len() < MAX_MASK_LEN;
    let nick = Tok::new(prefix).next("!");
    let Some(nick) = nick else { return };
    if join_mask_ok
        && irc_eq(nick, &state.current_nick)
        && prefix.contains('!')
        && prefix.contains('@')
    {
        update_own_hostmask(state, prefix);
    }
    // Our own JOIN: current_nick is what the server knows us as (001, NICK).
    // Whoever holds target_nick while we run on a fallback is someone else.
    if !irc_eq(nick, &state.current_nick) {
        // someone else joined: keep the roster (and the enforcement) current
        if join_mask_ok {
            let jc = params.strip_prefix(':').unwrap_or(params);
            let jc = jc.split(' ').next().unwrap_or("");
            if !jc.is_empty() && jc.len() < MAX_CHAN {
                chanenf::on_join(state, jc, prefix);
            }
        }
        return;
    }
    // The channel is the first word (extended-join adds account and realname).
    let chan_name = params.strip_prefix(':').unwrap_or(params);
    let chan_name = chan_name.split(' ').next().unwrap_or("");
    let Some(ci) = channel::find(state, chan_name) else {
        return;
    };
    if !state.chans[ci].is_managed {
        // Removed while this JOIN was on its way: the newest command wins.
        let name = state.chans[ci].name.clone();
        logm!(
            state,
            L_INFO,
            "[INFO] {} was removed while joining; parting\n",
            name
        );
        ircf!(state, "PART {} :Channel removed\r\n", name);
        if let Some(c) = state.chans.get_mut(ci) {
            c.status = ChanStatus::Out;
        }
    } else {
        let c = &mut state.chans[ci];
        c.status = ChanStatus::In;
        c.out_why.clear();
        c.roster.clear();
        c.i_am_opped = false;
        chanlive::live_reset(c);
        c.last_who_request = now();
        let name = c.name.clone();
        ircf!(state, "WHO {}\r\n", name);
        chanlive::request(state, ci); // 324 modes and the 367 ban list
    }
}

/// RIP-1: an overlong server-given nick is stored cut to MAX_MEMBER_NICK - 1
/// bytes, so our own rename-back echo (old = the full nick) cannot equal it.
/// It is ours when the stored nick is that cut form, the echo's old nick
/// starts with it, and the new nick is the one we asked for (target_nick).
fn overlong_echo_is_ours(state: &BotState, old: &str, new_nick: &str) -> bool {
    let cut = state.overlong_nick.len();
    cut == MAX_MEMBER_NICK - 1
        && old.len() > cut
        && old
            .get(..cut)
            .is_some_and(|h| irc_eq(h, &state.overlong_nick))
        && irc_eq(new_nick, &state.target_nick)
}

fn on_nick(state: &mut BotState, prefix: &str, params: &str) {
    let old = Tok::new(prefix).next("!");
    let new_nick = params.strip_prefix(':').unwrap_or(params);
    // "NICK new extra": the nick is one word (IP-5)
    let new_nick = new_nick.split(' ').next().unwrap_or("");
    let Some(old) = old else { return };
    chanenf::on_nick(state, old, new_nick);
    crate::dcc::note_nick(
        state,
        old,
        new_nick,
        prefix.split_once('!').map_or("", |(_, h)| h),
    );
    let me = irc_eq(old, &state.current_nick)
        || (!state.overlong_nick.is_empty() && irc_eq(old, &state.overlong_nick))
        || overlong_echo_is_ours(state, old, new_nick);
    if !me {
        return;
    }
    if new_nick.len() >= MAX_NICK {
        irc_client::nick_overlong(state, new_nick); // 10b: never clipped
        return;
    }
    state.overlong_nick.clear();
    state.overlong_since = 0;
    state.current_nick = new_nick.to_string();
    state.current_nick_ts = now();
    if state.hub_connected && state.hub_authenticated {
        let (n, ts) = (state.current_nick.clone(), state.current_nick_ts);
        hub_client::push_delta(state, "n", &n, ts);
    }
    // Our mask changed in its nick half: ask, let the 352 supply it.
    request_own_hostmask(state);
    if irc_eq(&state.current_nick, &state.target_nick) {
        state.nick_generation_attempt = 0;
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    /// BB-2 (fix1224b_bot_irc_probe): a key too long to keep is not learned cut
    #[test]
    fn a_key_over_the_limit_is_not_learned() {
        let mut s = BotState::for_test();
        let ci = crate::channel::add(&mut s, "#c").unwrap();
        s.chans[ci].is_managed = true;
        let long = "0123456789012345678901234567890123456789";
        assert!(!handle_mode_change(&mut s, "#c", "+k", long));
        assert!(s.chans[ci].key.is_empty());
        let ok = "012345678901234567890123456789"; // 30 bytes
        assert!(handle_mode_change(&mut s, "#c", "+k", ok));
        assert_eq!(s.chans[ci].key, ok);
    }
}
