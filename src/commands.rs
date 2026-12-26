//! Admin/oper commands over the passwordless transport (commands.c,
//! irchub/docs/passwordless.md 4):
//!
//!   ~A2A <sig_b64> <ts>:<nonce>   auth request, Ed25519-signed
//!   ~A2K <b64(eph|iv|ct|tag)>     NOTICE reply: this bot's pubkey, sealed to
//!                                 the user's X25519 key
//!   ~A2  <b64(eph|iv|ct|tag)>     command, sealed to this bot's X25519 key
//!                                 with the user's static key mixed in
//!   ~A2S <b64(...)>               the same, asking for sealed replies
//!   ~A2R <b64(iv|ct|tag)>         a reply to a ~A2S command
//!
//! Every context string is LABEL "\0" lc(botnick) "\0" lc(user nick) ...,
//! so a frame is only valid for one bot and one sender nick.

use zeroize::Zeroizing;

use crate::botflood::{self, Bf};
use crate::consts::*;
use crate::crypto::{self, Key32};
use crate::cstr::{Tok, atoi, display_width, eq_ic, irc_eq, now, pad_right, trunc, trunc_string};
use crate::state::{
    A2rPark, ActivityQuery, ActqKind, BotState, ChanStatus, MaskRecord, S_CONNECTED, S_DIE,
    TrustedBot, UserRecord, has_control_bytes, is_rfc_nick, is_valid_bot_nick, lww_next_ts,
};
use crate::{
    access, auth, bot_comms, chancfg, chancmd, channel, config, dcc, hub_client, irc_client, ircf,
    logm, pool, updater,
};

// ---- Reply helpers ---------------------------------------------------------------

/// Rows a list reply may print: capped on IRC (every row goes through the
/// paced send queue), everything over DCC.
fn reply_row_cap(state: &BotState) -> usize {
    if state.dcc_reply.is_some() {
        usize::MAX
    } else {
        BOT_STATUS_MAX_LINES
    }
}

fn reply_rows_omitted(state: &mut BotState, nick: &str, omitted: usize, what: &str) {
    if omitted > 0 {
        ircf!(
            state,
            "PRIVMSG {} :| (+{} more {} not shown -- ask over 'dcc' for the full list)\r\n",
            nick,
            omitted,
            what
        );
    }
}

fn say(state: &mut BotState, nick: &str, text: &str) {
    ircf!(state, "PRIVMSG {} :{}\r\n", nick, text);
}

const RULE: &str = "+----------------------------------------------------------------------------";
const FOOT: &str = "`----------------------------------------------------------------------------";

fn gm_time(ts: i64, fmt: &str) -> String {
    match jiff::Timestamp::from_second(ts) {
        Ok(t) => t.strftime(fmt).to_string(),
        Err(_) => "invalid".into(),
    }
}

fn last_seen_str(ts: i64) -> String {
    if ts == 0 {
        "never".into()
    } else {
        gm_time(ts, "%Y-%m-%d %H:%M:%S UTC")
    }
}

/// "0d 16h 31m 55s" since `since`.
fn fmt_elapsed(since: i64) -> String {
    let mut d = now() - since;
    if since <= 0 || d < 0 {
        d = 0;
    }
    format!(
        "{}d {}h {}m {}s",
        d / 86400,
        (d % 86400) / 3600,
        (d % 3600) / 60,
        d % 60
    )
}

/// "3d4h", "16h31m", "45s": two units for the bot tree.
fn tree_fmt_uptime(secs: i64) -> String {
    if secs <= 0 {
        return "-".into();
    }
    let (d, h, m, s) = (
        secs / 86400,
        (secs % 86400) / 3600,
        (secs % 3600) / 60,
        secs % 60,
    );
    if d != 0 {
        format!("{d}d{h}h")
    } else if h != 0 {
        format!("{h}h{m}m")
    } else if m != 0 {
        format!("{m}m{s}s")
    } else {
        format!("{s}s")
    }
}

// ---- The 'bots' table ----------------------------------------------------------------

const BOTS_NAME_COL_MIN: usize = 19;
const BOTS_NAME_COL_MAX: usize = 48;
const BOTS_VERSION_COL_MIN: usize = 12;
const BOTS_UPTIME_COL_MIN: usize = 13;
const BOTS_COL_GAP: usize = 2;

struct BotsRow {
    name: String,
    version: String,
    uptime: String,
    server: String,
}

/// The version cell: the version with the code base after it, "2.4.0 (rs)".
/// A node whose hub did not report a code base shows the bare version.
fn bots_fmt_version(version: &str, variant: &str) -> String {
    let v = if version.is_empty() { "-" } else { version };
    if variant.is_empty() {
        v.to_string()
    } else {
        format!("{v} ({variant})")
    }
}

/// A node is the last child at its level when no later row shares its depth
/// before a shallower one appears; 'd' rows are a flat tail.
fn tree_is_last(state: &BotState, i: usize) -> bool {
    let d = state.bot_tree[i].depth;
    for r in &state.bot_tree[i + 1..] {
        if r.kind == 'd' || r.depth < d {
            return true;
        }
        if r.depth == d {
            return false;
        }
    }
    true
}

fn tree_has_children(state: &BotState, i: usize) -> bool {
    match state.bot_tree.get(i + 1) {
        Some(r) if r.kind != 'd' => r.depth > state.bot_tree[i].depth,
        _ => false,
    }
}

/// Box-drawing prefix for one row; last_at[a] says whether the ancestor at
/// level a was the last of its siblings.
fn tree_prefix(depth: i32, last_at: &[bool], is_last: bool, has_kids: bool) -> String {
    if depth <= 0 {
        return String::new();
    }
    let mut out = String::new();
    for a in 1..depth as usize {
        out.push_str(if last_at.get(a).copied().unwrap_or(false) {
            "  "
        } else {
            "\u{2502} "
        });
    }
    out.push_str(if is_last { "\u{2514}" } else { "\u{251c}" });
    out.push('\u{2500}');
    out.push_str(if has_kids { "\u{252c}" } else { "\u{2500}" });
    out.push(' ');
    out
}

fn bots_tree_row(
    state: &BotState,
    i: usize,
    last_at: &mut [bool; MAX_TREE_DEPTH as usize + 1],
) -> BotsRow {
    let r = &state.bot_tree[i];
    let is_last = tree_is_last(state, i);
    if r.depth >= 0 && (r.depth as usize) < last_at.len() {
        last_at[r.depth as usize] = is_last;
    }
    let prefix = tree_prefix(r.depth, last_at, is_last, tree_has_children(state, i));
    let label = if r.kind == 'h' {
        format!(
            "{}{}",
            if r.name.is_empty() {
                "(hub)"
            } else {
                r.name.as_str()
            },
            if r.online { "" } else { " (unlinked)" }
        )
    } else if r.name.is_empty() {
        "(unnamed)".to_string()
    } else {
        // a bot's nick travels escaped (plan H3)
        crate::field_codec::unescape(&r.name).into_owned()
    };
    // A hub that sends the node's start time leaves the uptime to us (a
    // clock skew past it is "-", not a negative).  An older hub stamped the
    // uptime when it pushed, so a live node has been up that much longer by
    // now.  An unlinked hub has no uptime at all.
    let t = now();
    let age = (t - state.bot_tree_ts).max(0);
    let up = if r.kind == 'h' && !r.online {
        0
    } else if r.has_started {
        if r.started > 0 { t - r.started } else { 0 }
    } else {
        r.uptime.saturating_add(age)
    };
    BotsRow {
        name: format!("{prefix}{}", trunc(&label, TREE_NAME_MAX + 32)),
        version: bots_fmt_version(&r.version, &r.variant),
        uptime: tree_fmt_uptime(up),
        server: if r.kind == 'h' {
            "(hub)".into()
        } else if r.server.is_empty() {
            "-".into()
        } else {
            r.server.clone()
        },
    }
}

fn bots_self_row(state: &BotState) -> BotsRow {
    BotsRow {
        name: if state.current_nick.is_empty() {
            "me".into()
        } else {
            state.current_nick.clone()
        },
        version: bots_fmt_version(BOT_VERSION, BOT_UPDATE_VARIANT),
        uptime: tree_fmt_uptime(now() - state.bot_start_time),
        server: if state.status & S_CONNECTED != 0 && !state.actual_server_name.is_empty() {
            trunc_string(&state.actual_server_name, TREE_SERVER_MAX + 1)
        } else {
            "-".into()
        },
    }
}

fn bots_trusted_row(state: &BotState, i: usize) -> BotsRow {
    let bnick = state.trusted_bots[i].nick();
    let prefix = tree_prefix(1, &[], i + 1 == state.trusted_bots.len(), false);
    BotsRow {
        name: format!(
            "{}{}",
            prefix,
            if bnick.is_empty() { "(unnamed)" } else { bnick }
        ),
        version: "-".into(),
        uptime: "-".into(),
        server: "-".into(),
    }
}

fn bots_widen(c: &BotsRow, cols: &mut (usize, usize, usize)) {
    cols.0 = cols
        .0
        .max((display_width(&c.name) + BOTS_COL_GAP).min(BOTS_NAME_COL_MAX));
    cols.1 = cols.1.max(display_width(&c.version) + BOTS_COL_GAP);
    cols.2 = cols.2.max(display_width(&c.uptime) + BOTS_COL_GAP);
}

/// Spaces taking a cell of width w out to col, never fewer than the gap.
fn bots_pad(col: usize, w: usize, cap: usize) -> String {
    let n = if w + BOTS_COL_GAP <= col {
        col - w
    } else {
        BOTS_COL_GAP
    };
    " ".repeat(n.min(cap - 1))
}

fn bots_emit(state: &mut BotState, nick: &str, c: &BotsRow, cols: (usize, usize, usize)) {
    let p1 = bots_pad(cols.0, display_width(&c.name), BOTS_NAME_COL_MAX + 1);
    let p2 = bots_pad(
        cols.1,
        display_width(&c.version),
        TREE_VERSION_MAX + 1 + BOTS_COL_GAP + 1,
    );
    let p3 = bots_pad(cols.2, display_width(&c.uptime), 32 + BOTS_COL_GAP + 1);
    ircf!(
        state,
        "PRIVMSG {} :| {}{}{}{}{}{}{}\r\n",
        nick,
        c.name,
        p1,
        c.version,
        p2,
        c.uptime,
        p3,
        c.server
    );
}

// ---- CMD-log redaction -----------------------------------------------------------------

/// Commands whose arguments may be logged; bit i flags argument i+1 as a
/// secret.  A verb missing from the list is logged without its name or
/// arguments (a typo can put anything anywhere).
const LOGGABLE_CMDS: &[(&str, u32)] = &[
    ("+admin", 0),
    ("+oper", 0),
    ("chkey", 0),
    ("die", 0),
    ("jump", 0),
    ("join", 0),
    ("part", 0),
    ("op", 0),
    ("invite", 0),
    ("+bot", 0),
    ("-bot", 0),
    ("status", 0),
    ("givenick", 0),
    ("chnick", 0),
    ("setlog", 0),
    ("getlog", 0),
    ("admins", 0),
    ("opers", 0),
    ("match", 0),
    ("-admin", 0),
    ("-oper", 0),
    ("+usermask", 0),
    ("-usermask", 0),
    ("+server", 0),
    ("-server", 0),
    ("update", 0),
    ("+hub", 0),
    ("-hub", 0),
    ("rekey", 0),
    ("help", 0),
    ("dcc", 0),
    ("servers", 0),
    ("bots", 0),
    ("chanmode", 0),
    ("chanset", 0),
    ("+ban", 0),
    ("-ban", 0),
    ("bans", 0),
    ("chattr", 0),
    ("chanoper", 0),
    ("unban", 0),
    ("key", 0),
];
const REDACT_MASK: &str = "********";

fn log_user_command(
    state: &BotState,
    tag: &str,
    who: usize,
    user_host: &str,
    command: &str,
    args: [Option<&str>; 3],
) {
    let mut line = String::new();
    let cap = MAX_LOG_LINE_LEN - 1;
    let mut append = |s: &str| {
        for ch in s.chars() {
            if line.len() + ch.len_utf8() > cap {
                break;
            }
            line.push(ch);
        }
    };
    append(state.user_records.get(who).map_or("?", |u| u.name.as_str()));
    append(" (");
    append(user_host);
    append(if state.dcc_reply.is_some() {
        " via DCC): "
    } else {
        "): "
    });
    match LOGGABLE_CMDS.iter().find(|(n, _)| eq_ic(command, n)) {
        None => append("unrecognized command (not logged)"),
        Some((name, secret)) => {
            append(name);
            for (i, a) in args.iter().enumerate() {
                let Some(a) = a else { break };
                append(" ");
                append(if secret & (1 << i) != 0 {
                    REDACT_MASK
                } else {
                    a
                });
            }
        }
    }
    logm!(state, L_CMD, "[{}] {}\n", tag, line);
}

// ---- The passwordless transport ------------------------------------------------------

/// ASCII-lowercase copy; None unless 0 < len < cap.
fn lc_copy(s: &str, cap: usize) -> Option<String> {
    (!s.is_empty() && s.len() < cap).then(|| s.to_ascii_lowercase())
}

/// label "\0" lc(botnick) "\0" lc(usernick) [ "\0" extra ], None when it
/// would not fit a buffer of `cap` bytes.
fn a2_context(
    cap: usize,
    label: &str,
    botnick: &str,
    usernick: &str,
    extra: Option<&str>,
) -> Option<Vec<u8>> {
    let b = lc_copy(botnick, A2_NICK_MAX)?;
    let u = lc_copy(usernick, A2_NICK_MAX)?;
    let mut out = Vec::new();
    out.extend_from_slice(label.as_bytes());
    out.push(0);
    out.extend_from_slice(b.as_bytes());
    out.push(0);
    out.extend_from_slice(u.as_bytes());
    if let Some(e) = extra {
        out.push(0);
        out.extend_from_slice(e.as_bytes());
    }
    (!out.is_empty() && out.len() < cap).then_some(out)
}

/// ~A2A: verify the signed auth request and answer with the ~A2K lockbox.
/// Silent on the wire for every failure (no oracle for which masks exist).
fn a2_handle_auth(state: &mut BotState, nick: &str, user_host: &str, dest: &str, arg: &str) {
    // arg = "<sig_b64:88> <ts>:<nonce:16 hex>"
    if arg.find(' ') != Some(88) {
        logm!(state, L_CMD, "[CMD] ~A2A from {}: malformed\n", user_host);
        return;
    }
    let sig_b64 = &arg[..88];
    let tsn = &arg[89..];
    if tsn.len() >= 40 {
        logm!(state, L_CMD, "[CMD] ~A2A from {}: malformed\n", user_host);
        return;
    }
    // Validate "<ts>:<nonce>" with the envelope parser and a dummy command.
    let probe = format!("{tsn}:x");
    let Some((ts, nonce, _)) = bot_comms::envelope_parse(&probe).filter(|(_, _, d)| *d == "x")
    else {
        logm!(
            state,
            L_CMD,
            "[CMD] ~A2A from {}: bad ts/nonce\n",
            user_host
        );
        return;
    };
    let now = now();
    if (now - ts).abs() > A2_TS_SKEW {
        logm!(
            state,
            L_CMD,
            "[CMD] ~A2A from {}: timestamp skew {}s\n",
            user_host,
            now - ts
        );
        return;
    }
    let sig = crypto::b64_decode(sig_b64);
    let msg = a2_context(256, A2A_LABEL, dest, nick, Some(tsn));
    let (Some(sig), Some(msg)) = (sig.filter(|s| s.len() == 64), msg) else {
        logm!(state, L_CMD, "[CMD] ~A2A from {}: malformed\n", user_host);
        return;
    };

    let cands = auth::user_candidates(state, user_host);
    let who = cands.iter().copied().find(|&(ui, _)| {
        crypto::pubkey_b64_decode(&state.user_records[ui].pubkey_b64)
            .is_some_and(|p| crypto::ed25519_verify(&crypto::pub_halves(&p).0, &msg, &sig))
    });
    let Some((who, who_mask)) = who else {
        logm!(
            state,
            L_CMD,
            "[CMD] ~A2A from {}: no matching key verified ({} candidate{})\n",
            user_host,
            cands.len(),
            if cands.len() == 1 { "" } else { "s" }
        );
        return;
    };
    if state.admin_nonces.seen(nonce, now) {
        logm!(state, L_CMD, "[CMD] ~A2A replay from {}\n", user_host);
        return;
    }
    state.admin_nonces.record(nonce, now);
    let name = state.user_records[who].name.clone();
    if now - state.user_records[who].last_auth_reply < A2_AUTH_REPLY_MIN_INTERVAL
        || now - state.last_auth_reply_any < A2_AUTH_REPLY_GLOBAL_INTERVAL
    {
        logm!(
            state,
            L_CMD,
            "[CMD] ~A2A from {} ({}): throttled\n",
            name,
            user_host
        );
        return;
    }
    if !state.self_pub_set {
        logm!(state, L_CMD, "[CMD] ~A2A: this bot has no identity key\n");
        return;
    }
    // Lockbox: our public key, sealed anonymously to the user's X25519 key
    // and bound to this request's ts:nonce.
    let frame = a2_context(256, A2K_LABEL, dest, nick, Some(tsn)).and_then(|aad| {
        let upub = crypto::pubkey_b64_decode(&state.user_records[who].pubkey_b64)?;
        crypto::seal(
            None,
            &crypto::pub_halves(&upub).1,
            A2K_LABEL,
            &aad,
            &state.self_pub,
        )
    });
    let Some(frame) = frame else {
        logm!(state, L_CMD, "[CMD] ~A2A: sealing the lockbox failed\n");
        return;
    };
    state.user_records[who].last_auth_reply = now;
    state.last_auth_reply_any = now;
    auth::mark_used(state, Some(who), Some(who_mask), now);
    ircf!(
        state,
        "NOTICE {} :~A2K {}\r\n",
        nick,
        crypto::b64_encode(&frame)
    );
    logm!(
        state,
        L_CMD,
        "[CMD] ~A2A: {} ({}) authenticated; key sent\n",
        name,
        user_host
    );
}

/// An opened sealed command: who sent it, the command text, and (for ~A2S)
/// the reply key.
struct Opened {
    who: usize,
    cmd: Zeroizing<String>,
    rk: Option<Key32>,
}

/// ~A2S: try the key of every record whose usermask matches the sender; the
/// one whose tag verifies is the sender.  Every reply is sealed (CM-8: the
/// plain-reply ~A2 frame is refused since 2.5.7).  `only_uuid` (a DCC
/// chat's owner) limits that to one record.  None: logged, silent on wire.
fn a2_open_command(
    state: &mut BotState,
    nick: &str,
    user_host: &str,
    dest: &str,
    only_uuid: Option<&str>,
    b64: &str,
) -> Option<Opened> {
    let (tag, label) = ("~A2S", A2S_LABEL);
    if b64.len() > A2_B64_MAX {
        logm!(
            state,
            L_CMD,
            "[CMD] {} from {}: oversized\n",
            tag,
            user_host
        );
        return None;
    }
    let aad = a2_context(160, label, dest, nick, None);
    let frame = crypto::b64_decode(b64);
    let (Some(aad), Some(frame)) = (aad, frame.filter(|f| f.len() >= SEAL_OVERHEAD)) else {
        logm!(
            state,
            L_CMD,
            "[CMD] {} from {}: malformed\n",
            tag,
            user_host
        );
        return None;
    };
    if !state.self_pub_set {
        logm!(
            state,
            L_CMD,
            "[CMD] {} from {}: malformed\n",
            tag,
            user_host
        );
        return None;
    }

    let cands = auth::user_candidates(state, user_host);
    let mut opened = None;
    if !cands.is_empty()
        && let Some((_ed, x)) = hub_client::bot_key_decode(state)
    {
        let (_, self_x) = crypto::pub_halves(&state.self_pub);
        for &(ui, mi) in &cands {
            let u = &state.user_records[ui];
            if only_uuid.is_some_and(|o| o != u.uuid) {
                continue;
            }
            let Some(upub) = crypto::pubkey_b64_decode(&u.pubkey_b64) else {
                continue;
            };
            let (_, ux) = crypto::pub_halves(&upub);
            if let Some(r) =
                crypto::open_rk(&x, &self_x, Some(&ux), label, &aad, &frame, Some(A2R_LABEL))
            {
                opened = Some((ui, mi, r));
                break;
            }
        }
    }
    let Some((who, who_mask, (pt, rk))) = opened else {
        logm!(
            state,
            L_CMD,
            "[CMD] {} from {}: did not open for any matching key ({} candidate{})\n",
            tag,
            user_host,
            cands.len(),
            if cands.len() == 1 { "" } else { "s" }
        );
        return None;
    };
    // Reject, don't repair: a CR/LF in an argument would split into a
    // second IRC command.
    if has_control_bytes(&pt) {
        logm!(
            state,
            L_CMD,
            "[CMD] {} from {}: control character in command; dropped\n",
            tag,
            user_host
        );
        return None;
    }
    let text = Zeroizing::new(String::from_utf8_lossy(&pt).into_owned());
    drop(pt);
    let Some((ts, nonce, cmd)) = bot_comms::envelope_parse(&text) else {
        logm!(
            state,
            L_CMD,
            "[CMD] {} from {}: bad envelope\n",
            tag,
            user_host
        );
        return None;
    };
    let now = now();
    if (now - ts).abs() > A2_TS_SKEW {
        logm!(
            state,
            L_CMD,
            "[CMD] {} from {}: timestamp skew {}s\n",
            tag,
            user_host,
            now - ts
        );
        return None;
    }
    if state.admin_nonces.seen(nonce, now) {
        logm!(state, L_CMD, "[CMD] {} replay from {}\n", tag, user_host);
        return None;
    }
    state.admin_nonces.record(nonce, now);
    auth::mark_used(state, Some(who), Some(who_mask), now);
    let u = &state.user_records[who];
    logm!(
        state,
        L_DEBUG,
        "[CMD_DEBUG] {} verified: User='{}' Type={}\n",
        tag,
        u.name,
        u.typ
    );
    Some(Opened {
        who,
        cmd: Zeroizing::new(cmd.to_string()),
        rk,
    })
}

/// Split, screen and dispatch one opened command line.
fn run_user_command(state: &mut BotState, nick: &str, user_host: &str, who: usize, cmd_line: &str) {
    // The commands that take a free-form tail get the whole argument line,
    // copied before the first three arguments are cut off. +admin and
    // +oper read their fourth argument (flags or channels) from this tail.
    let argline: Option<Zeroizing<String>> = {
        const TAILED: [&str; 7] = [
            "chanmode", "chanset", "+ban", "-ban", "bans", "+admin", "+oper",
        ];
        let cl = cmd_line.trim_start_matches(' ');
        let vl = cl.find(' ').unwrap_or(cl.len());
        let a = cl[vl..].trim_start_matches(' ');
        (TAILED.iter().any(|t| eq_ic(&cl[..vl], t)) && a.len() < SEAL_MAX_PLAINTEXT + 1)
            .then(|| Zeroizing::new(a.to_string()))
    };
    let mut t = Tok::new(cmd_line);
    let command = t.next(" ");
    let args = [t.next(" "), t.next(" "), t.next(" ")];
    let typ = state.user_records[who].typ;
    let Some(command) = command else {
        logm!(
            state,
            L_CMD,
            "[CMD_DEBUG] Empty command from {}.\n",
            user_host
        );
        return;
    };
    if typ != 'a' && typ != 'o' {
        logm!(state, L_CMD, "[CMD_DEBUG] Auth failed for {}.\n", user_host);
        return;
    }
    let is_admin = typ == 'a';
    // flood cmd (section 9.1): per user record, PRIVMSG and DCC together
    if botflood::cmd(state, who, nick) != Bf::Ok {
        let name = state.user_records[who].name.clone();
        logm!(
            state,
            L_CMD,
            "[CMD] Command from {} ({}) dropped: flood limit\n",
            name,
            user_host
        );
        return;
    }
    // Every stored value lands in a '|'-delimited record, where a '|' would
    // shift the fields after it.
    if std::iter::once(Some(command))
        .chain(args)
        .flatten()
        .chain(argline.as_ref().map(|l| l.as_str()))
        .any(|s| s.contains('|'))
    {
        let name = state.user_records[who].name.clone();
        logm!(
            state,
            L_CMD,
            "[CMD] '|' in command from {} ({}); dropped\n",
            name,
            user_host
        );
        say(state, nick, "Error: '|' is not allowed in commands.");
        return;
    }
    log_user_command(
        state,
        if is_admin { "CMD_ADMIN" } else { "CMD_OP" },
        who,
        user_host,
        command,
        args,
    );
    let a = Args {
        a1: args[0],
        a2: args[1],
        a3: args[2],
        line: argline.as_ref().map(|l| l.as_str()),
    };
    if eq_ic(command, "chkey")
        && a.a1
            .is_some_and(|arg| crate::chanlive::is_channel(state, arg))
        && user_by_name(state, a.a1).is_some()
    {
        say(
            state,
            nick,
            "Error: ambiguous chkey target; rename the user or use chanmode.",
        );
        return;
    }
    let fails = crate::config::save_failures();
    if is_admin {
        admin_command(state, nick, user_host, who, command, a);
    } else {
        oper_command(state, nick, user_host, who, command, a);
    }
    // BA-2: a command that confirmed a change whose save failed says so, here
    // once for every command (the change holds until a restart)
    if crate::config::save_failures() != fails && !eq_ic(command, "rekey") {
        let why = crate::config::save_why();
        ircf!(
            state,
            "PRIVMSG {} :Warning: the change could not be saved to disk ({}); it holds until the bot restarts, saving is retried.\r\n",
            nick,
            why
        );
    }
}

/// Run an opened command; for ~A2S its replies to `nick` are sealed under
/// `rk` while it runs, and the reply state is wiped afterwards either way.
fn a2_dispatch(
    state: &mut BotState,
    nick: &str,
    user_host: &str,
    botnick: &str,
    who: usize,
    cmd_line: &str,
    rk: Option<Key32>,
) {
    if let Some(rk) = rk {
        let aad = a2_context(A2_NICK_MAX * 2 + 16, A2R_LABEL, botnick, nick, None);
        let Some(aad) = aad.filter(|_| nick.len() < A2_NICK_MAX) else {
            logm!(
                state,
                L_CMD,
                "[CMD] ~A2S from {}: no reply context; dropped\n",
                user_host
            );
            state.a2r.clear();
            return;
        };
        state.a2r.key.set(&rk);
        drop(rk);
        state.a2r.aad = aad;
        state.a2r.nick.clear();
        state.a2r.nick.push_str(nick);
        state.a2r.seq = 0;
        state.a2r.active = true;
    }
    run_user_command(state, nick, user_host, who, cmd_line);
    state.a2r.clear();
}

pub fn handle_private_message(
    state: &mut BotState,
    nick: &str,
    user: &str,
    host: &str,
    dest: &str,
    message: &str,
) {
    if !irc_eq(dest, &state.current_nick) {
        return;
    }
    let user_host = trunc_string(&format!("{nick}!{user}@{host}"), 256);
    logm!(state, L_MSG, "[MSG] ({}): {}\n", user_host, message);

    // Trusted-bot commands (~B2).
    if bot_comms::handle_privmsg(state, nick, &user_host, message) {
        return;
    }
    // Admin/oper: ~A2A auth, ~A2S commands (CM-8: a plain-reply ~A2 frame is
    // refused).  Anything else is dropped.
    // Section 9.1: a host the msg / ctcp flood ignores (or quiet mode) gets
    // nothing from here on -- no auth reply, no command.  Authorised hosts
    // never are.
    if botflood::host_ignored(state, &user_host) {
        return;
    }
    if let Some(arg) = message.strip_prefix("~A2A ") {
        // not a command: counts against the host's msg flood
        if botflood::msg(state, &user_host) != Bf::Ok {
            return;
        }
        a2_handle_auth(state, nick, &user_host, dest, arg);
        return;
    }
    let opened = if let Some(b64) = message.strip_prefix("~A2S ") {
        a2_open_command(state, nick, &user_host, dest, None, b64)
    } else {
        if message.starts_with("~A2 ") {
            logm!(
                state,
                L_CMD,
                "[CMD] ~A2 from {} refused: commands must ask for sealed replies (~A2S) since 2.5.7\n",
                user_host
            );
        }
        None
    };
    // Nothing past this point may run for an unauthenticated sender.
    match opened {
        Some(o) => a2_dispatch(state, nick, &user_host, dest, o.who, &o.cmd, o.rk),
        None => {
            // plain text, a retired frame (~A2 too), or a ~A2S that did not
            // open: all count against the host's msg flood
            botflood::msg(state, &user_host);
            logm!(state, L_CMD, "[CMD_DEBUG] Auth failed for {}.\n", user_host);
        }
    }
}

/// One line from open DCC chat `i`: only a sealed frame from the admin who
/// opened the chat runs; false means the chat must be closed.
pub fn handle_dcc_line(state: &mut BotState, i: usize, line: &str) -> bool {
    let (name, uh, nick, botnick, uuid) = {
        let s = &state.dcc[i];
        (
            s.name.clone(),
            s.user_host.clone(),
            s.nick.clone(),
            s.botnick.clone(),
            s.uuid.clone(),
        )
    };
    // CM-8: only ~A2S; a plain-reply ~A2 frame ends the chat like any other
    // line that is not a sealed command
    let Some(b64) = line.strip_prefix("~A2S ") else {
        logm!(
            state,
            L_CMD,
            "[CMD] DCC line from {} ({}) is not a sealed command (~A2S)\n",
            name,
            uh
        );
        return false;
    };
    // Same checks as PRIVMSG, with the chat's owner as the only key and the
    // chat's nicks as the context.  A record demoted since ends the chat.
    let opened = a2_open_command(state, &nick, &uh, &botnick, Some(&uuid), b64);
    let Some(o) = opened.filter(|o| state.user_records[o.who].typ == 'a') else {
        return false;
    };
    state.dcc[i].last_active = now();
    state.dcc_reply = Some(i);
    a2_dispatch(state, &nick, &uh, &botnick, o.who, &o.cmd, o.rk);
    if state.dcc_reply == Some(i) {
        state.dcc_reply = None;
    }
    true
}

// ---- Key helpers ------------------------------------------------------------------------

/// Fingerprint of a user's key for listings, or "(no key)".
fn user_key_fp(u: &UserRecord) -> String {
    match crypto::pubkey_b64_decode(&u.pubkey_b64).filter(|_| u.has_pubkey) {
        Some(p) => crypto::key_fingerprint(&p),
        None => "(no key)".into(),
    }
}

/// A user public-key argument: canonical 88-char key, held by no other
/// active user.  `me` is the record being re-keyed.
fn user_key_arg_ok(
    state: &mut BotState,
    nick: &str,
    key: Option<&str>,
    me: Option<usize>,
    cmdname: &str,
) -> bool {
    let Some(key) = key.filter(|k| crypto::pubkey_b64_decode(k).is_some()) else {
        ircf!(
            state,
            "PRIVMSG {} :Error: {} needs the user's public key — the 88-char contents of their <ts>_<name>.public.b64. Ask them for it; 'help {}' shows how they make one.\r\n",
            nick,
            cmdname,
            cmdname
        );
        return false;
    };
    let owner = state
        .user_records
        .iter()
        .enumerate()
        .find(|(i, o)| Some(*i) != me && o.is_active && o.has_pubkey && o.pubkey_b64 == key)
        .map(|(_, o)| o.name.clone());
    if let Some(owner) = owner {
        ircf!(
            state,
            "PRIVMSG {} :Error: that key already belongs to '{}'. Each user needs their own keypair.\r\n",
            nick,
            owner
        );
        return false;
    }
    true
}

fn set_user_key(state: &mut BotState, ui: usize, key: &str) {
    let u = &mut state.user_records[ui];
    u.pubkey_b64 = key.to_string();
    u.has_pubkey = true;
    u.timestamp = lww_next_ts(u.timestamp);
    u.last_auth_reply = 0;
    config::write_with_state_pass(state);
    hub_client::push_admin_delta(state);
}

fn help_keypair(state: &mut BotState, nick: &str) {
    const LINES: &[&str] = &[
        "<pubkey> is the user's 88-char public key. The user makes a keypair on their own machine, keeps the .private.b64 (chmod 600) for their IRC script, and sends you only the .public.b64 contents:",
        "  keygen <name>     (ircbot/utils/keygen or irchub/bin/keygen; writes <YYYYMMDDHHMMSS>_<name>.private.b64 and .public.b64)",
        "  or with openssl 1.1.1+:  umask 077; openssl genpkey -algorithm ED25519 -out ed.pem; openssl genpkey -algorithm X25519 -out x.pem",
        "  (openssl pkey -in ed.pem -outform DER | tail -c 32; openssl pkey -in x.pem -outform DER | tail -c 32) | openssl base64 -A > NAME.private.b64",
        "  (openssl pkey -in ed.pem -pubout -outform DER | tail -c 32; openssl pkey -in x.pem -pubout -outform DER | tail -c 32) | openssl base64 -A > NAME.public.b64",
        "  shred -u ed.pem x.pem    (or rm -f; the .pem files hold the private key)",
    ];
    for l in LINES {
        say(state, nick, l);
    }
}

fn help_auth(state: &mut BotState, nick: &str) {
    const LINES: &[&str] = &[
        "Admins and opers sign in with their Curve25519 key; there are no passwords. Use a client script from ircbot/utils (irssi, hexchat, weechat, mIRC via bot-auth.exe, or the bot-auth CLI) pointed at your .private.b64.",
        "On the first command to a bot the script sends a signed ~A2A request; the bot answers with a ~A2K notice carrying its public key (the script shows its fingerprint). Commands then travel sealed as ~A2S frames and the bot's replies come back sealed too (~A2R); the script shows them decrypted, marked with a lock.",
        "Compare that fingerprint once with this bot's 'status' or the hub console's 'bot list'. After a bot 'rekey', run /botforget <bot> so the script fetches the new key.",
    ];
    for l in LINES {
        say(state, nick, l);
    }
}

// ---- Dispatch ------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Args<'a> {
    a1: Option<&'a str>,
    a2: Option<&'a str>,
    a3: Option<&'a str>,
    /// The whole argument line, for the commands with a free-form tail
    /// (chanmode, chanset, +ban, -ban, bans, +admin, +oper).
    line: Option<&'a str>,
}

/// Commands refused locally under opt 'h' (hub-only mutations).  +hub/-hub
/// are bot-local connection settings and stay allowed.
const HUB_ONLY_CMDS: &[&str] = &[
    "+admin",
    "-admin",
    "+oper",
    "-oper",
    "chattr",
    "chanoper",
    "+usermask",
    "-usermask",
    "+bot",
    "-bot",
    "join",
    "part",
    "chkey",
    "chanmode",
    "chanset",
    "+ban",
    "-ban", // modes.md 5.2
];

// ---- Admin flags (irchub docs/plans/2026-10-16_user_flags_plan.md §2) ----
/// The flag each admin command needs on a bot ('a' passes every check).
/// 'x' = the target user's role decides (+a for an admin, +o for an oper).
/// Not listed = none: views, help, and dcc (a DCC chat only carries
/// commands, each checked here).  C `BOT_CMD_FLAGS`.
const BOT_CMD_FLAGS: &[(&str, char)] = &[
    ("die", 'b'),
    ("jump", 'b'),
    ("+bot", 'b'),
    ("-bot", 'b'),
    ("givenick", 'b'),
    ("chnick", 'b'),
    ("rekey", 'b'),
    ("+server", 's'),
    ("-server", 's'),
    ("join", 'c'),
    ("part", 'c'),
    ("op", 'c'),
    ("invite", 'c'),
    ("unban", 'c'),
    ("key", 'c'),
    ("chanmode", 'c'),
    ("chanset", 'c'),
    ("+ban", 'c'),
    ("-ban", 'c'),
    ("+hub", 'h'),
    ("-hub", 'h'),
    ("setlog", 'h'),
    ("getlog", 'h'),
    ("update", 'u'),
    ("+admin", 'a'),
    ("-admin", 'a'),
    ("chattr", 'a'),
    ("+oper", 'o'),
    ("-oper", 'o'),
    ("chanoper", 'o'),
    ("+usermask", 'x'),
    ("-usermask", 'x'),
    ("chkey", 'x'),
];

fn bot_flag_word(f: char) -> &'static str {
    match f {
        'a' => "full admin",
        'b' => "bots",
        'c' => "channels",
        'h' => "hub",
        'o' => "opers",
        's' => "servers",
        'u' => "upgrades",
        _ => "?",
    }
}

/// An active user record by name.
fn user_by_name(state: &BotState, name: Option<&str>) -> Option<usize> {
    let name = name?;
    state
        .user_records
        .iter()
        .position(|u| u.is_active && eq_ic(&u.name, name))
}

/// The flag this command line needs from admin `who`, '\0' for none (a
/// view, your own key, or a target that does not exist).  C `bot_cmd_flag`.
fn bot_cmd_flag(state: &BotState, who: usize, command: &str, arg1: Option<&str>) -> char {
    let f = BOT_CMD_FLAGS
        .iter()
        .rev()
        .find(|(n, _)| eq_ic(command, n))
        .map_or('\0', |(_, f)| *f);
    if eq_ic(command, "chnick") {
        // a rename of a user record follows the target's role like 'x'; a
        // bot's own nick or a trusted bot stays +b
        return match arg1
            .filter(|a| !irc_eq(&state.target_nick, a))
            .and_then(|a| user_by_name(state, Some(a)))
        {
            None => f,
            Some(i) if state.user_records[i].typ == 'a' => 'a',
            Some(_) => 'o',
        };
    }
    if f != 'x' {
        return f;
    }
    if eq_ic(command, "chkey") {
        if arg1.is_some_and(|a| crate::chanlive::is_channel(state, a)) {
            return 'c'; // chkey #chan <key>
        }
        if arg1.is_some_and(|a| eq_ic(a, &state.user_records[who].name)) {
            return '\0'; // your own key
        }
    }
    match user_by_name(state, arg1) {
        None => '\0',
        Some(i) if state.user_records[i].typ == 'a' => 'a',
        Some(_) => 'o',
    }
}

/// Whether admin `who` holds the flag (or +a).
fn bot_has_flag(state: &BotState, who: usize, f: char) -> bool {
    f == '\0' || access::user_has_flag(state, &state.user_records[who].uuid, f)
}

/// Plan R2: whether `uuid` is the last live admin holding +a.
fn last_full_admin(state: &BotState, uuid: &str) -> bool {
    access::user_flags(state, uuid).contains('a')
        && !state.user_records.iter().any(|u| {
            u.is_active
                && u.typ == 'a'
                && u.uuid != uuid
                && access::user_flags(state, &u.uuid).contains('a')
        })
}

/// help (admin): the commands this admin may run here, by row; opt 'h'
/// hides the ones that must go through the hub console.  C
/// `help_admin_list`.
fn help_admin_list(state: &mut BotState, nick: &str, who: usize) {
    const ROWS: &[&[&str]] = &[
        &[
            "die", "jump", "op", "invite", "unban", "key", "join", "part", "status", "givenick",
            "chnick",
        ],
        &[
            "+server", "-server", "servers", "bots", "admins", "opers", "match", "dcc",
        ],
        &[
            "+admin",
            "-admin",
            "chattr",
            "+oper",
            "-oper",
            "chanoper",
            "+usermask",
            "-usermask",
            "chkey",
        ],
        &["+bot", "-bot", "+hub", "-hub", "rekey"],
        &["chanmode", "chanset", "+ban", "-ban", "bans"],
        &["setlog", "getlog", "update", "help"],
    ];
    let hub_only = state.is_opt_set(OPT_HUB_ONLY_MUTATIONS);
    for row in ROWS {
        let mut line = String::new();
        for &c in *row {
            if hub_only && HUB_ONLY_CMDS.contains(&c) {
                continue;
            }
            let f = BOT_CMD_FLAGS
                .iter()
                .find(|(n, _)| *n == c)
                .map_or('\0', |(_, f)| *f);
            let ok = if f == 'x' {
                c == "chkey" || bot_has_flag(state, who, 'a') || bot_has_flag(state, who, 'o')
            } else {
                bot_has_flag(state, who, f)
            };
            if !ok {
                continue;
            }
            if !line.is_empty() {
                line.push_str(", ");
            }
            line.push_str(c);
        }
        if !line.is_empty() {
            let l = format!(" |   {line}");
            say(state, nick, &l);
        }
    }
    if hub_only {
        say(
            state,
            nick,
            " |   (hub-only-mutation mode: users, masks, keys, channels via the hub console)",
        );
    }
    let fl = access::user_flags(state, &state.user_records[who].uuid).to_string();
    let l = format!(
        " |   your flags: {}{}",
        if fl.is_empty() { "" } else { "+" },
        if fl.is_empty() {
            "none (views only)"
        } else {
            &fl
        }
    );
    say(state, nick, &l);
}

/// op / invite / unban / key for an admin (+c, checked by the gate) or an
/// oper on a channel it is bound to (user_flags plan U7/U8, §4.2).  This bot
/// acts when it can; otherwise the hub's channel-request election is asked,
/// and with no hub every trusted bot over ~B2.  key never needs anyone.  C
/// `user_chan_command`.
///
/// CM-2: the nick op/invite must act on.  Typed on IRC it is the sender; in a
/// DCC chat it is the owner's nick as tracked since the offer
/// (dcc::note_nick), refused (None) when that is unknown (QUIT / a NICK not
/// followed) or when a channel roster shows that nick under another
/// user@host.  C `chat_target_nick`.
fn chat_target_nick(state: &BotState, nick: &str) -> Option<String> {
    let Some(di) = state.dcc_reply else {
        return Some(nick.to_string());
    };
    let s = &state.dcc[di];
    if !s.cur_known {
        return None;
    }
    let want = s
        .user_host
        .split_once('!')
        .map_or(&*s.user_host, |(_, h)| h);
    for c in &state.chans {
        for r in &c.roster {
            if !irc_eq(&r.nick, &s.cur_nick) {
                continue;
            }
            let have = r.hostmask.split_once('!').map_or(&*r.hostmask, |(_, h)| h);
            if !irc_eq(have, want) {
                return None;
            }
        }
    }
    Some(s.cur_nick.clone())
}

fn user_chan_command(
    state: &mut BotState,
    nick: &str,
    user_host: &str,
    who: usize,
    kind: &str,
    arg1: Option<&str>,
) {
    let Some(arg1) = arg1.filter(|a| !a.is_empty()) else {
        let l = format!("Syntax: {kind} <#channel>");
        say(state, nick, &l);
        return;
    };
    let chan = chan_arg(state, arg1);
    if !access::chan_name_ok(&chan) {
        ircf!(
            state,
            "PRIVMSG {} :Error: '{}' is not a channel.\r\n",
            nick,
            arg1
        );
        return;
    }
    let (typ, uuid, name) = {
        let u = &state.user_records[who];
        (u.typ, u.uuid.clone(), u.name.clone())
    };
    if typ == 'o' && !access::user_chan_ok(state, &uuid, Some(&chan)) {
        ircf!(
            state,
            "PRIVMSG {} :Error: you have no access to {}.\r\n",
            nick,
            chan
        );
        logm!(
            state,
            L_CMD,
            "[CMD] {} refused '{} {}': not bound to it\n",
            name,
            kind,
            chan
        );
        return;
    }
    let Some(ci) = channel::find(state, &chan).filter(|&ci| state.chans[ci].is_managed) else {
        ircf!(
            state,
            "PRIVMSG {} :Error: {} is not a managed channel.\r\n",
            nick,
            chan
        );
        return;
    };
    if kind == "key" {
        let key = state.chans[ci].key.clone();
        if key.is_empty() {
            ircf!(
                state,
                "PRIVMSG {} :No key is stored for {}.\r\n",
                nick,
                chan
            );
        } else {
            ircf!(state, "PRIVMSG {} :Key for {}: {}\r\n", nick, chan, key);
        }
        return;
    }
    let mut tn = nick.to_string(); // who op / invite act on
    if kind == "op" || kind == "invite" {
        match chat_target_nick(state, nick) {
            Some(t) => tn = t,
            None => {
                ircf!(
                    state,
                    "PRIVMSG {} :Error: I cannot tell which IRC nick is yours any more (it changed or quit since this chat opened); send '{} {}' by PRIVMSG instead.\r\n",
                    nick,
                    kind,
                    chan
                );
                logm!(
                    state,
                    L_CMD,
                    "[CMD] {} refused '{} {}' from DCC: owner nick unknown\n",
                    name,
                    kind,
                    chan
                );
                return;
            }
        }
    }
    let can = state.chans[ci].status == ChanStatus::In && state.chans[ci].i_am_opped;
    if can {
        match kind {
            "op" => {
                ircf!(state, "MODE {} +o {}\r\n", chan, tn);
            }
            "invite" => {
                ircf!(state, "INVITE {} {}\r\n", tn, chan);
                ircf!(state, "PRIVMSG {} :Inviting you to {}\r\n", nick, chan);
            }
            _ => {
                channel::access_service(
                    state,
                    "",
                    crate::state::ChanReq::Unban,
                    &chan,
                    None,
                    Some(user_host),
                    None,
                );
                ircf!(
                    state,
                    "PRIVMSG {} :Lifting the bans on {} that match you.\r\n",
                    nick,
                    chan
                );
            }
        }
        return;
    }
    // Escalate: the hub (one elected bot does it), else the trusted bots
    if hub_client::send_user_chan_request(state, kind, &chan, &uuid, &tn, user_host) {
        ircf!(
            state,
            "PRIVMSG {} :I am not opped in {}; asked the network.\r\n",
            nick,
            chan
        );
        return;
    }
    bot_comms::user_chan_fallback(state, kind, &chan, &tn, user_host, &uuid);
    ircf!(
        state,
        "PRIVMSG {} :I am not opped in {}; asked the other bots.\r\n",
        nick,
        chan
    );
}

/// help op / invite / unban / key (admins and opers alike).  C
/// `help_user_chan`.
fn help_user_chan(state: &mut BotState, nick: &str, cmd: &str) {
    let l = if eq_ic(cmd, "op") {
        "Syntax: op <#channel> - Get operator status on a channel (asks the network if this bot is not opped there)."
    } else if eq_ic(cmd, "invite") {
        "Syntax: invite <#channel> - Invite yourself to a channel (asks the network if this bot is not opped there)."
    } else if eq_ic(cmd, "unban") {
        "Syntax: unban <#channel> - Lift the bans on a channel that match you (asks the network if this bot is not opped there)."
    } else {
        "Syntax: key <#channel> - The channel's key, sent to you (sealed, as every reply)."
    };
    say(state, nick, l);
    say(
        state,
        nick,
        "  Admins: needs +c.  Opers: the channels you are bound to (help shows them).",
    );
}

fn chan_arg(state: &BotState, arg: &str) -> String {
    if arg.starts_with(['#', '&']) || crate::chanlive::is_channel(state, arg) {
        arg.to_owned()
    } else {
        format!("#{arg}")
    }
}

fn admin_command(
    state: &mut BotState,
    nick: &str,
    user_host: &str,
    who: usize,
    command: &str,
    a: Args<'_>,
) {
    if state.is_opt_set(OPT_HUB_ONLY_MUTATIONS)
        && let Some(c) = HUB_ONLY_CMDS.iter().find(|c| eq_ic(command, c))
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: '{}' is disabled — network is in hub-only-mutation mode (opt 'h'). Use the hub console.\r\n",
            nick,
            c
        );
        return;
    }
    // admin flags (plan R4): every command this bot runs is checked here
    let need = bot_cmd_flag(state, who, command, a.a1);
    if !bot_has_flag(state, who, need) {
        ircf!(
            state,
            "PRIVMSG {} :Error: '{}' needs +{} ({}).\r\n",
            nick,
            command,
            need,
            bot_flag_word(need)
        );
        let name = state.user_records[who].name.clone();
        logm!(
            state,
            L_CMD,
            "[CMD] {} refused '{}': needs +{}\n",
            name,
            command,
            need
        );
        return;
    }
    let cmd = command.to_ascii_lowercase();
    match cmd.as_str() {
        "die" => {
            ircf!(state, "QUIT :Sayonara.\r\n");
            state.status |= S_DIE;
        }
        "dcc" => {
            if state.dcc_reply.is_some() {
                say(state, nick, "You are already in a DCC chat with me.");
            } else {
                dcc::offer(state, nick, user_host, who);
            }
        }
        "jump" => cmd_jump(state, nick, a),
        "join" => cmd_join(state, nick, a),
        "part" => {
            let Some(arg1) = a.a1 else {
                say(state, nick, "Syntax: part <#channel>");
                return;
            };
            let name = chan_arg(state, arg1);
            if !crate::chancfg::valid_chan_name(&name) {
                ircf!(
                    state,
                    "PRIVMSG {} :Error: {} is not a channel name.\r\n",
                    nick,
                    trunc_string(arg1, 65)
                );
                return;
            }
            if let Some(ci) = channel::find(state, &name) {
                // Soft delete: tombstone rather than remove.
                let c = &mut state.chans[ci];
                c.is_managed = false;
                c.timestamp = lww_next_ts(c.timestamp.max(c.l_ts));
                channel::learned_forget(c); // what it saw goes with it (no tombstone)
                let ts = c.timestamp;
                // its oper bindings go too, at the same stamp (user_flags U6)
                crate::access::chan_cascade(state, &name, ts);
                logm!(
                    state,
                    L_DEBUG,
                    "[PART-OP] Channel {}: soft delete ts={}\n",
                    name,
                    ts
                );
                ircf!(state, "PART {}\r\n", name);
                config::write_with_state_pass(state);
            } else {
                ircf!(
                    state,
                    "PRIVMSG {} :Error: Channel {} is not in my list.\r\n",
                    nick,
                    name
                );
            }
        }
        "op" | "invite" | "unban" | "key" => {
            user_chan_command(state, nick, user_host, who, cmd.as_str(), a.a1)
        }
        "+bot" => cmd_add_bot(state, nick, a),
        "-bot" => cmd_del_bot(state, nick, a),
        "status" => cmd_status(state, nick),
        "givenick" => {
            ircf!(
                state,
                "PRIVMSG {} :You have about {} seconds to retrieve.\r\n",
                nick,
                NICK_TAKE_TIME
            );
            irc_client::generate_new_nick(state);
            state.nick_release_time = now();
        }
        "chnick" => cmd_chnick(state, nick, a),
        "setlog" => {
            let Some(arg1) = a.a1 else {
                let cap = state.log.max_size;
                ircf!(
                    state,
                    "PRIVMSG {} :Syntax: setlog <loglevel> [maxbytes] :: LOGLEVELS: 0=NONE,15=INFO,63=DEBUG :: log file is {} bytes max\r\n",
                    nick,
                    cap
                );
                return;
            };
            // Digits only: the level is a 6-bit mask, the size a byte count.
            let digits = |s: &str, max: usize| {
                !s.is_empty() && s.len() <= max && s.bytes().all(|c| c.is_ascii_digit())
            };
            let size = match a.a2 {
                None => Some(state.log.max_size),
                Some(s) if digits(s, 10) => s.parse::<u64>().ok(),
                Some(_) => None,
            };
            if !digits(arg1, 2) || atoi(arg1) as u32 > LOG_LEVEL_MAX {
                ircf!(
                    state,
                    "PRIVMSG {} :Invalid log level. Give a mask from 0 to {}.\r\n",
                    nick,
                    LOG_LEVEL_MAX
                );
            } else if let Some(sz) =
                size.filter(|v| (BOT_LOG_SIZE_MIN..=BOT_LOG_SIZE_MAX).contains(v))
            {
                let lvl = atoi(arg1);
                state.log.level = lvl as u32;
                state.log.max_size = sz;
                ircf!(
                    state,
                    "PRIVMSG {} :Log level set to {}, log file {} bytes max.\r\n",
                    nick,
                    lvl,
                    sz
                );
                config::write_with_state_pass(state);
            } else {
                ircf!(
                    state,
                    "PRIVMSG {} :Invalid log size. Give bytes from {} to {}.\r\n",
                    nick,
                    BOT_LOG_SIZE_MIN,
                    BOT_LOG_SIZE_MAX
                );
            }
        }
        "getlog" => cmd_getlog(state, nick, a),
        "admins" => activity_run(state, nick, ActqKind::Admins, ""),
        "opers" => activity_run(state, nick, ActqKind::Opers, ""),
        "match" => match a.a1 {
            Some(arg1) => activity_run(state, nick, ActqKind::Match, arg1),
            None => say(state, nick, "Syntax: match <name|*>"),
        },
        "+admin" | "+oper" => cmd_add_user(state, nick, cmd == "+admin", a),
        "chattr" => cmd_chattr(state, nick, a),
        "chanoper" => cmd_chanoper(state, nick, a),
        "-admin" | "-oper" => cmd_del_user(state, nick, if cmd == "-admin" { 'a' } else { 'o' }, a),
        "+usermask" => cmd_add_usermask(state, nick, a),
        "-usermask" => cmd_del_usermask(state, nick, a),
        "bots" => cmd_bots(state, nick, a),
        "servers" => cmd_servers(state, nick),
        // Hub-managed: an S| add pushed to the hub's pool (refused under opt
        // h).  Standalone: the local s| list.  pool.rs, plan §5.5.
        "+server" => {
            let Some(arg1) = a.a1 else {
                say(
                    state,
                    nick,
                    "Syntax: +server <irc.server.net[:port]> [verify|noverify]",
                );
                return;
            };
            let mut tlsw = None;
            if let Some(w) = a.a2.filter(|w| !w.is_empty()) {
                if ["verify", "noverify", "off"]
                    .iter()
                    .any(|k| w.eq_ignore_ascii_case(k))
                {
                    tlsw = Some(w);
                } else {
                    say(
                        state,
                        nick,
                        "Syntax: +server <irc.server.net[:port]> [verify|noverify] (no word = plain text)",
                    );
                    return;
                }
            }
            // the C reason buffer (err[256])
            match pool::servers_add_tls(state, arg1, tlsw) {
                Ok(()) => {
                    let to = if state.hubs.is_empty() {
                        "server list and saved config"
                    } else {
                        "hub's pool"
                    };
                    ircf!(
                        state,
                        "PRIVMSG {} :Added server '{}' to the {}, tls {}{}.\r\n",
                        nick,
                        arg1,
                        to,
                        tlsw.unwrap_or("off"),
                        if tlsw.is_some() {
                            // a 2.5.6 hub drops the J| record: only this bot keeps it
                            if !state.hubs.is_empty() && !state.flood.hub_link_v2 {
                                " (kept on this bot only: the hub is 2.5.6)"
                            } else {
                                ""
                            }
                        } else {
                            " (plain text; add verify or noverify for TLS)"
                        }
                    );
                }
                Err(e) => {
                    ircf!(state, "PRIVMSG {} :Error: {}.\r\n", nick, trunc(&e, 256));
                }
            }
        }
        "-server" => {
            let Some(arg1) = a.a1 else {
                say(state, nick, "Syntax: -server <server[:port]|uuid>");
                return;
            };
            // the C reason buffer (err[320])
            match pool::servers_del(state, arg1) {
                Ok(()) => {
                    let from = if state.hubs.is_empty() {
                        "server list and saved config"
                    } else {
                        "hub's pool"
                    };
                    ircf!(
                        state,
                        "PRIVMSG {} :Removed server '{}' from the {}.\r\n",
                        nick,
                        arg1,
                        from
                    );
                }
                Err(e) => {
                    ircf!(state, "PRIVMSG {} :Error: {}.\r\n", nick, trunc(&e, 320));
                }
            }
        }
        // In-place 'update' is for standalone bots only.  A hub-configured bot
        // is upgraded by its hub (console-initiated rolling upgrade), never
        // via an IRC/DCC command.  The hub-driven path calls
        // updater::perform_upgrade() directly and is NOT gated here.
        "update" if !state.hubs.is_empty() => say(
            state,
            nick,
            "Updates are hub-managed on this bot; run upgrades from the hub console. \
In-place 'update' is only available on standalone (hub-less) bots.",
        ),
        "update" => match a.a1 {
            Some(v) => updater::perform_upgrade(state, nick, v),
            None => updater::check_for_updates(state, nick),
        },
        "+hub" => cmd_add_hub(state, nick, a),
        "-hub" => cmd_del_hub(state, nick, a),
        "rekey" => cmd_rekey(state, nick),
        "chanmode" => chancmd::chanmode(state, nick, a.line),
        "chanset" => chancmd::chanset(state, nick, a.line),
        "+ban" => chancmd::ban_add(state, nick, who, a.line),
        "-ban" => chancmd::ban_del(state, nick, who, a.line),
        "bans" => chancmd::bans(state, nick, a.line),
        "chkey" if a.a1.is_some_and(|x| crate::chanlive::is_channel(state, x)) => {
            // chkey #chan <key>: kept as chanmode #chan +k <key> (modes.md 5.2)
            let kargs =
                a.a1.zip(a.a2)
                    .map(|(c, k)| Zeroizing::new(format!("{c} +k {k}")))
                    .filter(|k| k.len() < MAX_CHAN + MAX_KEY + 8);
            match kargs {
                Some(k) => chancmd::chanmode(state, nick, Some(k.as_str())),
                None => {
                    ircf!(
                        state,
                        "PRIVMSG {} :Syntax: chkey <#channel> <key>\r\n",
                        nick
                    );
                }
            }
        }
        "chkey" => {
            let (Some(arg1), Some(arg2)) = (a.a1, a.a2) else {
                say(state, nick, "Syntax: chkey <name> <pubkey>");
                return;
            };
            let Some(ui) = state
                .user_records
                .iter()
                .position(|u| u.is_active && eq_ic(&u.name, arg1))
            else {
                ircf!(
                    state,
                    "PRIVMSG {} :Error: user '{}' not found.\r\n",
                    nick,
                    arg1
                );
                return;
            };
            if !user_key_arg_ok(state, nick, Some(arg2), Some(ui), "chkey") {
                return;
            }
            set_user_key(state, ui, arg2);
            let (name, fp) = (
                state.user_records[ui].name.clone(),
                user_key_fp(&state.user_records[ui]),
            );
            ircf!(
                state,
                "PRIVMSG {} :Key for {} changed (key {}). They must use the new private key from now on.\r\n",
                nick,
                name,
                fp
            );
        }
        "help" => admin_help(state, nick, who, a.a1),
        _ => {
            ircf!(
                state,
                "PRIVMSG {} :Unknown command '{}' (try help)\r\n",
                nick,
                command
            );
        }
    }
}

/// jump_host_split(): `jump`'s host of "host[:port]" or "[v6][:port]", and
/// whether a port follows.  A bracketed host keeps its brackets, as the pool
/// and the dial list hold it.
fn jump_host_split(s: &str) -> (&str, bool) {
    let cut = if s.starts_with('[') {
        s.find("]:").map(|i| i + 1)
    } else {
        s.rfind(':')
    };
    match cut {
        Some(i) => (&s[..i], true),
        None => (s, false),
    }
}

fn cmd_jump(state: &mut BotState, nick: &str, a: Args<'_>) {
    let Some(arg1) = a.a1 else {
        // the help says "the next server": hub-managed, the load-based pick
        // would take the first free slot again, usually the one just left (BB-7)
        if !state.hubs.is_empty()
            && !pool::local_fallback(state)
            && let Some(nx) = pool::next_slot(state, now())
        {
            state.current_server_index = nx;
            state.jump_slot1 = nx + 1;
            state.jump_why = "jump";
        }
        ircf!(state, "QUIT :Jumping servers...\r\n");
        irc_client::disconnect(state);
        return;
    };
    // Jump to a named server: host:port as listed when a port is given
    // (servers on one host differ by port), else the first slot of that host
    // whatever its port.
    let (arg_host, arg_port) = jump_host_split(trunc(arg1, 256));
    let target = if arg_port {
        state.server_list.iter().position(|s| eq_ic(arg1, s))
    } else {
        state
            .server_list
            .iter()
            .position(|s| eq_ic(arg_host, jump_host_split(trunc(s, 256)).0))
    };
    let Some(idx) = target else {
        let jparsed = if state.hubs.is_empty() {
            None
        } else {
            crate::pool_rec::hostport_parse(arg1)
        };
        // host only: a pool entry on that host at any port (nightly
        // 2026-12-01: a new entry not yet in the order was taken for an
        // outside host and dialed on the default ports)
        if let Some((jh, jp)) = &jparsed
            && crate::pool::entry_outside_order(state, jh, if arg_port { *jp } else { 0 })
        {
            // a pool server the hubs' order leaves out: maxperhost, or the
            // order naming it is not here yet
            ircf!(
                state,
                "PRIVMSG {} :Error: {} is not in my server order (maxperhost for this host, \
                 or a new server: try again in a few seconds).\r\n",
                nick,
                arg1
            );
            return;
        }
        if jparsed.is_some() {
            // Hub-managed: an operator override to a host outside the pool,
            // dialed once and not added to it (plan §5.6).
            state.jump_once = trunc_string(arg1, crate::pool_rec::POOL_HOST_MAX + 8);
            ircf!(state, "QUIT :Jumping to {}...\r\n", arg1);
            irc_client::disconnect(state);
            state.last_irc_attempt = 0;
            return;
        }
        ircf!(
            state,
            "PRIVMSG {} :Error: Server '{}' not in list.\r\n",
            nick,
            arg1
        );
        return;
    };
    // An explicit jump overrides any ban/throttle hold on the target.
    let held = irc_client::server_block_desc(state, idx);
    if !held.is_empty() {
        let srv = state.server_list[idx].clone();
        logm!(
            state,
            L_INFO,
            "[BAN] {}: hold ({}) cleared by jump.\n",
            srv,
            held
        );
    }
    irc_client::server_block_clear(state, idx);
    state.current_server_index = idx;
    // hub-managed: the load-based pick would ignore the cursor
    state.jump_slot1 = idx + 1;
    state.jump_why = "jump";
    ircf!(state, "QUIT :Jumping to {}...\r\n", arg1);
    irc_client::disconnect(state);
}

fn cmd_join(state: &mut BotState, nick: &str, a: Args<'_>) {
    let Some(arg1) = a.a1 else {
        say(state, nick, "Syntax: join <#channel>");
        return;
    };
    // a cut name must not pass as a different, shorter channel (CM-5)
    let name = chan_arg(state, arg1);
    if name.len() >= MAX_CHAN || !crate::chancfg::valid_chan_name(&name) {
        ircf!(
            state,
            "PRIVMSG {} :Error: {} is not a channel name.\r\n",
            nick,
            trunc_string(arg1, 65)
        );
        return;
    }
    if a.a2.is_some_and(|k| !crate::chancmd::key_ok(k)) {
        ircf!(
            state,
            "PRIVMSG {} :Error: that is not a usable channel key.\r\n",
            nick
        );
        return;
    }
    let found = channel::find(state, &name);
    if found.is_some_and(|ci| state.chans[ci].is_managed) {
        ircf!(
            state,
            "PRIVMSG {} :Error: Channel {} is already in my list.\r\n",
            nick,
            name
        );
        return;
    }
    // Past any stamp this channel had (a part in this same second).
    let prev_ts = found.map_or(0, |ci| state.chans[ci].timestamp);
    let Some(ci) = found.or_else(|| channel::add(state, &name)) else {
        say(state, nick, "Error: no room for another channel.");
        return;
    };
    let c = &mut state.chans[ci];
    if let Some(k) = a.a2 {
        c.ckey = trunc_string(k, MAX_KEY);
    }
    c.is_managed = true;
    c.timestamp = lww_next_ts(prev_ts.max(c.l_ts));
    channel::key_refresh(c);
    let ts = c.timestamp;
    logm!(
        state,
        L_DEBUG,
        "[JOIN] Channel {}: re-enabled ts={}\n",
        name,
        ts
    );
    config::write_with_state_pass(state); // pushes to the hub as well
    ircf!(
        state,
        "PRIVMSG {} :JOIN {} and saving config file.\r\n",
        nick,
        arg1
    );
}

fn cmd_add_bot(state: &mut BotState, nick: &str, a: Args<'_>) {
    if !state.hubs.is_empty() {
        say(
            state,
            nick,
            "Error: Bot management disabled when hub is configured. Bot additions/deletions must be performed on the hub.",
        );
        return;
    }
    // +bot <nick!user@host> <uuid> <pubkey>, all from the other bot's status.
    let (Some(mask), Some(uuid), Some(key)) = (a.a1, a.a2, a.a3) else {
        say(
            state,
            nick,
            "Syntax: +bot <nick!user@host> <uuid> <pubkey> - copy the UUID and Pubkey lines from that bot's 'status'.",
        );
        return;
    };
    // the escaped mask must fit as the loader reads it (review RCG-1)
    if crate::field_codec::escape(mask).len() >= MAX_MASK_LEN
        || !mask.contains('!')
        || !mask.contains('@')
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: mask must be nick!user@host (max {} chars).\r\n",
            nick,
            MAX_MASK_LEN - 1
        );
        return;
    }
    if !crate::cstr::is_uuid(uuid) {
        ircf!(
            state,
            "PRIVMSG {} :Error: '{}' is not a bot UUID.\r\n",
            nick,
            uuid
        );
        return;
    }
    let Some(pub_key) = crypto::pubkey_b64_decode(key) else {
        say(
            state,
            nick,
            "Error: pubkey must be the bot's 88-char public key (Pubkey line of its 'status').",
        );
        return;
    };
    if uuid == state.bot_uuid {
        say(state, nick, "Error: that is this bot.");
        return;
    }
    if state
        .trusted_bots
        .iter()
        .any(|t| eq_ic(&t.mask, mask) || eq_ic(&t.uuid, uuid))
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: Trusted bot '{}' already exists (same mask or UUID). Remove it with -bot first.\r\n",
            nick,
            mask
        );
        return;
    }
    if state.trusted_bots.len() >= MAX_TRUSTED_BOTS {
        say(state, nick, "Error: trusted bot list is full.");
        return;
    }
    state.trusted_bots.push(TrustedBot {
        mask: mask.to_string(),
        uuid: uuid.to_string(),
        pub_key,
        has_pub: true,
        ts: now(),
    });
    config::write_with_state_pass(state);
    ircf!(
        state,
        "PRIVMSG {} :Added trusted bot: {} (key {})\r\n",
        nick,
        mask,
        crypto::key_fingerprint(&pub_key)
    );
}

fn cmd_del_bot(state: &mut BotState, nick: &str, a: Args<'_>) {
    if !state.hubs.is_empty() {
        say(
            state,
            nick,
            "Error: Bot management disabled when hub is configured. Bot additions/deletions must be performed on the hub.",
        );
        return;
    }
    let Some(mask) = a.a1 else {
        say(state, nick, "Syntax: -bot <nick*!*user@hostmask.com>");
        return;
    };
    match state.trusted_bots.iter().position(|t| eq_ic(&t.mask, mask)) {
        Some(i) => {
            state.trusted_bots.remove(i);
            config::write_with_state_pass(state);
            ircf!(state, "PRIVMSG {} :Removed trusted bot: {}\r\n", nick, mask);
        }
        None => {
            ircf!(
                state,
                "PRIVMSG {} :Error: no trusted bot with mask '{}' (see 'status').\r\n",
                nick,
                mask
            );
        }
    }
}

/// Join entries with ", " into a line of at most cap-1 bytes, adding each
/// separator and entry only while it fits (the C fixed-buffer rules).
/// The bytes, and how many entries did not fit (BB-4: said, never silent).
fn join_bounded_cut(entries: &[String], cap: usize) -> (Vec<u8>, usize) {
    let mut buf: Vec<u8> = Vec::new();
    let mut cut = 0;
    for e in entries {
        let e = e.as_bytes();
        if !buf.is_empty() && buf.len() + 2 + e.len() < cap - 1 {
            buf.extend_from_slice(b", ");
        }
        if buf.len() + e.len() < cap - 1 {
            buf.extend_from_slice(e);
        } else {
            cut += 1;
        }
    }
    (buf, cut)
}

/// Comma-list of trusted-bot nicks wrapped at `cw` columns.
fn emit_bot_names(state: &mut BotState, nick: &str) {
    const TRUST_MAX: usize = 100;
    const PFX1: &str = "| Bots   : ";
    const PFX2: &str = "|          ";
    const CW: usize = 66;
    let names: Vec<String> = state
        .trusted_bots
        .iter()
        .take(TRUST_MAX)
        .map(|t| t.nick().to_string())
        .collect();
    let mut line = String::new();
    let mut first = true;
    for n in names {
        let need = if line.is_empty() {
            n.len()
        } else {
            n.len() + 2
        };
        if !line.is_empty() && line.len() + need > CW {
            ircf!(
                state,
                "PRIVMSG {} :{}{}\r\n",
                nick,
                if first { PFX1 } else { PFX2 },
                line
            );
            first = false;
            line.clear();
        }
        if !line.is_empty() {
            line.push_str(", ");
        }
        line.push_str(&n);
    }
    if !line.is_empty() {
        ircf!(
            state,
            "PRIVMSG {} :{}{}\r\n",
            nick,
            if first { PFX1 } else { PFX2 },
            line
        );
    }
    if state.trusted_bots.len() > TRUST_MAX {
        ircf!(
            state,
            "PRIVMSG {} :|          ...and {} more\r\n",
            nick,
            state.trusted_bots.len() - TRUST_MAX
        );
    }
}

fn cmd_status(state: &mut BotState, nick: &str) {
    let uptime = if state.bot_start_time > 0 {
        fmt_elapsed(state.bot_start_time)
    } else {
        "N/A".into()
    };
    // Network: the name the server reported, with the configured port.
    let prev = state
        .current_server_index
        .checked_sub(1)
        .and_then(|i| state.server_list.get(i))
        .cloned();
    let srv = if !state.actual_server_name.is_empty() {
        let port = prev
            .as_deref()
            .and_then(|s| s.rfind(':').map(|c| atoi(&s[c + 1..])))
            .unwrap_or(0);
        if port > 0 {
            format!("{}:{}", state.actual_server_name, port)
        } else {
            state.actual_server_name.clone()
        }
    } else if let Some(p) = prev {
        p
    } else {
        "N/A".into()
    };
    let srv = trunc_string(&srv, 300);
    let conn = if state.status & S_CONNECTED != 0 {
        if state.connection_time > 0 {
            format!("CONNECTED {}", fmt_elapsed(state.connection_time))
        } else {
            "CONNECTED".into()
        }
    } else {
        "DISCONNECTED".into()
    };
    let admins = state
        .user_records
        .iter()
        .filter(|u| u.is_active && u.typ == 'a')
        .count();
    let opers = state
        .user_records
        .iter()
        .filter(|u| u.is_active && u.typ == 'o')
        .count();
    let tls = state.irc.as_ref().is_some_and(|c| c.is_tls());

    ircf!(
        state,
        "PRIVMSG {} :| ircbot {} status\r\n",
        nick,
        BOT_VERSION
    );
    ircf!(state, "PRIVMSG {} :{}\r\n", nick, RULE);
    ircf!(
        state,
        "PRIVMSG {} :| Identity : {} (Target: {}) | UUID: {}\r\n",
        nick,
        state.current_nick,
        state.target_nick,
        if state.bot_uuid.is_empty() {
            "none"
        } else {
            state.bot_uuid.as_str()
        }
    );
    if state.self_pub_set {
        let (pb, fp) = (
            crypto::b64_encode(&state.self_pub),
            crypto::key_fingerprint(&state.self_pub),
        );
        ircf!(
            state,
            "PRIVMSG {} :| Pubkey   : {} (fp {})\r\n",
            nick,
            pb,
            fp
        );
    } else {
        say(state, nick, "| Pubkey   : NONE (re-run -setup)");
    }
    ircf!(state, "PRIVMSG {} :| Uptime   : {}\r\n", nick, uptime);
    ircf!(
        state,
        "PRIVMSG {} :| Network  : {} ({}, TLS: {})\r\n",
        nick,
        srv,
        conn,
        {
            // the setting of the server it is on, then what the link really is
            let cs = state
                .irc_server_idx
                .and_then(|i| state.server_list.get(i).cloned());
            let (ch, cp) = match cs.as_deref() {
                Some(cs) => match cs.rfind(':') {
                    Some(c) => (
                        trunc_string(&cs[..c], 255),
                        if cs.len() > c + 1 {
                            atoi(&cs[c + 1..])
                        } else {
                            6667
                        },
                    ),
                    None => (trunc_string(cs, 255), 6667),
                },
                None => (String::new(), 6667),
            };
            let cur = pool::slot_tls(state, state.irc_server_idx, &ch, cp);
            let setting = if cs.is_some() {
                pool::slot_tls_word(&cur)
            } else {
                "?"
            };
            if !tls {
                format!("NO, tls {setting}")
            } else if state.irc_tls_verified {
                format!("YES (verified), tls {setting}")
            } else {
                format!("YES (UNVERIFIED: {}), tls {setting}", state.irc_tls_why)
            }
        }
    );

    if state.server_list.len() > 1 {
        say(
            state,
            nick,
            "+-[ Servers ]---------------------------------------------------------------",
        );
        let entries: Vec<String> = (0..state.server_list.len())
            .map(|i| {
                let is_cur = state.current_server_index > 0
                    && i == state.current_server_index - 1
                    && state.status & S_CONNECTED != 0;
                let held = irc_client::server_block_desc(state, i);
                let e = format!(
                    "{}{}{}{}{}",
                    if is_cur { "*" } else { " " },
                    state.server_list[i],
                    if held.is_empty() { "" } else { " (" },
                    held,
                    if held.is_empty() { "" } else { ")" }
                );
                trunc_string(&e, 200)
            })
            .collect();
        // Wrapped at 68 columns; the separator and the entry are one unit, so a
        // line never ends in ", " and never runs past the IRC line limit (CM-10).
        const SRV_LINE: usize = 260;
        let mut line = String::new();
        for e in &entries {
            if !line.is_empty() && line.len() + 2 + e.len() > 68 {
                ircf!(state, "PRIVMSG {} :| {},\r\n", nick, line);
                line.clear();
            }
            if !line.is_empty() {
                line.push_str(", ");
            }
            if line.len() + e.len() < SRV_LINE - 1 {
                line.push_str(e);
            }
        }
        if !line.is_empty() {
            ircf!(state, "PRIVMSG {} :| {}\r\n", nick, line);
        }
    }

    say(
        state,
        nick,
        "+-[ Channels ]---------------------------------------------------------------",
    );
    let mut ins = Vec::new();
    let mut outs = Vec::new();
    for c in state.chans.iter().filter(|c| c.is_managed) {
        if c.status == ChanStatus::In {
            ins.push(trunc_string(
                &format!("{}{}", if c.i_am_opped { "@" } else { "" }, c.name),
                128,
            ));
        } else {
            outs.push(c.name.clone());
        }
    }
    let (in_buf, in_cut) = join_bounded_cut(&ins, 800);
    let (out_buf, out_cut) = join_bounded_cut(&outs, 400);
    if in_buf.is_empty() {
        say(state, nick, "| (IN)  (none)");
    } else {
        // Wrap at 68 columns, backing up to the last ", ".
        const CW: usize = 68;
        let mut p = 0usize;
        let mut first = true;
        while p < in_buf.len() {
            let mut n = (in_buf.len() - p).min(CW);
            if p + n < in_buf.len() {
                let seg = &in_buf[p..p + n];
                let mut back = n;
                while back > 0 && !(seg[back - 1] == b' ' && back > 1 && seg[back - 2] == b',') {
                    back -= 1;
                }
                if back > 0 {
                    n = back;
                }
            }
            let seg = String::from_utf8_lossy(&in_buf[p..p + n]).into_owned();
            ircf!(
                state,
                "PRIVMSG {} :{}{}\r\n",
                nick,
                if first { "| (IN)  " } else { "|        " },
                seg
            );
            first = false;
            p += n;
        }
    }
    if !out_buf.is_empty() {
        ircf!(
            state,
            "PRIVMSG {} :| (OUT) {}\r\n",
            nick,
            String::from_utf8_lossy(&out_buf)
        );
    }
    // a cut list never passes for a whole one (BB-4)
    if in_cut + out_cut > 0 {
        ircf!(
            state,
            "PRIVMSG {} :| (+{} more channels not shown)\r\n",
            nick,
            in_cut + out_cut
        );
    }

    say(
        state,
        nick,
        "+-[ Access Control ]---------------------------------------------------------",
    );
    ircf!(
        state,
        "PRIVMSG {} :| Admins : {:<4}  Ops: {}\r\n",
        nick,
        admins,
        opers
    );

    if !state.hubs.is_empty() {
        say(
            state,
            nick,
            "+-[ Hub Config ]-------------------------------------------------------------",
        );
        if state.hub_connected && !state.current_hub.is_empty() {
            let hub = state.current_hub.clone();
            if state.hub_connect_time > 0 && state.hub_authenticated {
                let up = fmt_elapsed(state.hub_connect_time);
                ircf!(
                    state,
                    "PRIVMSG {} :| Hub    : {} (CONNECTED {})\r\n",
                    nick,
                    hub,
                    up
                );
            } else {
                ircf!(
                    state,
                    "PRIVMSG {} :| Hub    : {} (CONNECTED)\r\n",
                    nick,
                    hub
                );
            }
        } else {
            say(state, nick, "| Hub    : DISCONNECTED");
        }
        let mut hubs_line = String::new();
        let mut hubs_cut = 0;
        for h in &state.hubs {
            let sep = if hubs_line.is_empty() { "" } else { ", " };
            if hubs_line.len() + sep.len() + h.addr.len() < 299 {
                hubs_line.push_str(sep);
                hubs_line.push_str(&h.addr);
            } else {
                hubs_cut += 1;
            }
        }
        ircf!(state, "PRIVMSG {} :| Hubs   : {}\r\n", nick, hubs_line);
        if hubs_cut > 0 {
            ircf!(
                state,
                "PRIVMSG {} :| (+{} more hubs not shown)\r\n",
                nick,
                hubs_cut
            );
        }
        if state.trusted_bots.is_empty() {
            say(state, nick, "| Bots   : (none)");
        } else {
            emit_bot_names(state, nick);
        }
        say(state, nick, FOOT);
    } else if !state.trusted_bots.is_empty() {
        say(
            state,
            nick,
            "+-[ Bots ]-------------------------------------------------------------------",
        );
        emit_bot_names(state, nick);
        say(state, nick, FOOT);
    } else {
        say(state, nick, FOOT);
    }
}

fn cmd_chnick(state: &mut BotState, nick: &str, a: Args<'_>) {
    let (Some(old), Some(new)) = (a.a1, a.a2) else {
        say(state, nick, "Syntax: chnick <oldnick> <newnick>");
        return;
    };
    let renaming_user =
        !irc_eq(&state.target_nick, old) && user_by_name(state, Some(old)).is_some();
    if renaming_user && !crate::chanlive::valid_new_user_name(state, new) {
        say(state, nick, "Error: invalid user name.");
        return;
    }
    if !renaming_user && !is_valid_bot_nick(new) {
        ircf!(
            state,
            "PRIVMSG {} :Error: New nick too long (max {} chars).\r\n",
            nick,
            MAX_NICK - 1
        );
        return;
    }
    // Names are unique across bots, admins and opers.
    if state
        .user_records
        .iter()
        .any(|u| u.is_active && eq_ic(&u.name, new))
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: Name '{}' already in use.\r\n",
            nick,
            new
        );
        return;
    }
    if irc_eq(&state.target_nick, new) {
        ircf!(
            state,
            "PRIVMSG {} :Error: Name '{}' already in use by this bot.\r\n",
            nick,
            new
        );
        return;
    }
    if state.trusted_bots.iter().any(|t| irc_eq(t.nick(), new)) {
        ircf!(
            state,
            "PRIVMSG {} :Error: Name '{}' already in use by a bot.\r\n",
            nick,
            new
        );
        return;
    }
    // A bot's new name is its IRC nick, so it must be one the ircd takes.
    let rfc_err = |state: &mut BotState| {
        ircf!(
            state,
            "PRIVMSG {} :Error: '{}' is not a valid IRC nick: a letter or one of []\\`_^{{}} first, then letters, digits, those or '-'.\r\n",
            nick,
            new
        );
    };
    // This bot's own target nick.
    if irc_eq(&state.target_nick, old) {
        if !is_rfc_nick(new) {
            rfc_err(state);
            return;
        }
        state.target_nick = new.to_string();
        state.current_nick_ts = now();
        config::write_with_state_pass(state);
        let ts = state.current_nick_ts;
        hub_client::push_delta(state, "n", new, ts);
        ircf!(
            state,
            "PRIVMSG {} :This bot's nick changed to '{}' and saved.\r\n",
            nick,
            new
        );
        return;
    }
    // An admin or oper.
    if let Some(ui) = state
        .user_records
        .iter()
        .position(|u| u.is_active && eq_ic(&u.name, old))
    {
        if state.is_opt_set(OPT_HUB_ONLY_MUTATIONS) {
            ircf!(
                state,
                "PRIVMSG {} :Error: renaming a user is disabled - network is in hub-only-mutation mode (opt 'h'). Use the hub console.\r\n",
                nick
            );
            return;
        }
        let u = &mut state.user_records[ui];
        u.name = new.to_string();
        u.timestamp = lww_next_ts(u.timestamp);
        config::write_with_state_pass(state);
        hub_client::push_admin_delta(state);
        ircf!(
            state,
            "PRIVMSG {} :User '{}' renamed to '{}'.\r\n",
            nick,
            old,
            new
        );
        return;
    }
    // A trusted bot.
    if let Some(ti) = state
        .trusted_bots
        .iter()
        .position(|t| irc_eq(t.nick(), old))
    {
        if !is_rfc_nick(new) {
            rfc_err(state);
            return;
        }
        let mask = &state.trusted_bots[ti].mask;
        let newmask = match mask.find('!') {
            Some(b) => format!("{}{}", new, &mask[b..]),
            None => new.to_string(),
        };
        if crate::field_codec::escape(&newmask).len() >= MAX_MASK_LEN {
            say(state, nick, "Error: resulting mask too long.");
            return;
        }
        // Notify first: the SETNICK is addressed by the old nick.
        bot_comms::send_command(state, old, &format!("SETNICK {new}"));
        if let Some(tb) = state.trusted_bots.get_mut(ti) {
            tb.mask = newmask;
            tb.ts = now();
        }
        config::write_with_state_pass(state);
        ircf!(
            state,
            "PRIVMSG {} :Bot '{}' renamed to '{}' and notified.\r\n",
            nick,
            old,
            new
        );
        return;
    }
    ircf!(
        state,
        "PRIVMSG {} :Error: No bot/admin/oper named '{}' found.\r\n",
        nick,
        old
    );
}

fn cmd_getlog(state: &mut BotState, nick: &str, a: Args<'_>) {
    let Some(level) = a.a1 else {
        ircf!(
            state,
            "PRIVMSG {} :Syntax: getlog <level> [lines]. Levels are 'msg' 'ctcp' 'info' 'cmd' 'raw' 'debug'. Default: {}. Max: {}.\r\n",
            nick,
            DEFAULT_LOG_LINES,
            MAX_LOG_LINES
        );
        return;
    };
    let names = ["msg", "ctcp", "info", "cmd", "raw", "debug"];
    let Some(bi) = names.iter().position(|n| eq_ic(level, n)) else {
        ircf!(
            state,
            "PRIVMSG {} :Error: Unknown log level '{}'.\r\n",
            nick,
            level
        );
        return;
    };
    let mut show = DEFAULT_LOG_LINES;
    if let Some(n) = a.a2 {
        show = atoi(n);
        if show <= 0 {
            show = DEFAULT_LOG_LINES;
        }
        if show > MAX_LOG_LINES {
            ircf!(
                state,
                "PRIVMSG {} :Warning: Line count capped at {}.\r\n",
                nick,
                MAX_LOG_LINES
            );
            show = MAX_LOG_LINES;
        }
    }
    let matches = state.log.ring_entries(bi);
    let print = matches.len().min(show as usize);
    let start = matches.len() - print;
    ircf!(
        state,
        "PRIVMSG {} :--- Start of Log ({}) - Showing last {} of {} lines --- \r\n",
        nick,
        level,
        print,
        matches.len()
    );
    for line in matches[start..].iter().rev() {
        ircf!(state, "PRIVMSG {} :{}\r\n", nick, line);
    }
    ircf!(
        state,
        "PRIVMSG {} :--- End of Log ({}) --- \r\n",
        nick,
        level
    );
}

// ---- admins / opers / match: network-wide activity -----------------------------
// The command asks the hub for its last-seen / last-used times
// (CMD_ACTIVITY_QUERY) and is parked until the answer, or
// ACTIVITY_QUERY_TIMEOUT, whichever comes first; the IRC loop keeps running
// meanwhile.  The hub's times are max-merged into the local records, so every
// row shows max(hub, local); with no hub or no answer, the local times.

fn activity_render(state: &mut BotState, nick: &str, kind: ActqKind, arg: &str) {
    match kind {
        ActqKind::Match => cmd_match(state, nick, arg),
        ActqKind::Admins => cmd_list_users(state, nick, 'a'),
        ActqKind::Opers => cmd_list_users(state, nick, 'o'),
    }
}

/// Ask the hub and park the command.  False when it must be answered now:
/// no hub, no free slot, or nothing the hub could add.
fn activity_park(state: &mut BotState, nick: &str, kind: ActqKind, arg: &str) -> bool {
    if !state.hub_authenticated
        || state.hub.is_none()
        || state.activity_queries.len() >= MAX_ACTIVITY_QUERIES
        || nick.len() >= A2_NICK_MAX
        || arg.len() >= 64
    {
        return false;
    }
    let what = match kind {
        ActqKind::Admins | ActqKind::Opers => "users".to_string(),
        ActqKind::Match if arg == "*" => "masks|*".to_string(),
        ActqKind::Match => {
            // A trusted bot, or unknown: local only.
            let Some(u) = state
                .user_records
                .iter()
                .find(|u| u.is_active && eq_ic(&u.name, arg))
            else {
                return false;
            };
            format!("masks|{}", u.uuid)
        }
    };
    let mut rnd = [0u8; 8];
    if !crypto::random_bytes(&mut rnd) {
        return false;
    }
    let id: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    if !hub_client::send_activity_query(state, &format!("{id}|{what}")) {
        return false;
    }
    // A ~A2S command's reply key, copied into a free locked slot (fewer than
    // MAX_ACTIVITY_QUERIES are parked); wiped when the command is answered.
    let Some(key_slot) = (0..MAX_ACTIVITY_QUERIES)
        .find(|&s| !state.activity_queries.iter().any(|q| q.a2r.key_slot == s))
    else {
        return false;
    };
    state.a2r_park_keys[key_slot].set(&state.a2r.key);
    let a2r = A2rPark {
        active: state.a2r.active,
        key_slot,
        aad: state.a2r.aad.clone(),
        nick: state.a2r.nick.clone(),
        seq: state.a2r.seq,
    };
    let dcc = state.dcc_reply.map(|i| (i, state.dcc[i].dcc_token));
    logm!(state, L_DEBUG, "[ACTIVITY] query {} sent ({})\n", id, what);
    state.activity_queries.push(ActivityQuery {
        id,
        kind,
        arg: arg.to_string(),
        nick: nick.to_string(),
        dcc,
        a2r,
        deadline: now() + ACTIVITY_QUERY_TIMEOUT,
    });
    true
}

fn activity_run(state: &mut BotState, nick: &str, kind: ActqKind, arg: &str) {
    if !activity_park(state, nick, kind, arg) {
        activity_render(state, nick, kind, arg);
    }
}

/// Answer a parked command in the context it arrived in, then drop it (its
/// reply key slot is wiped).  A command from a DCC chat that has closed
/// since is dropped unanswered.
fn activity_finish(state: &mut BotState, q: ActivityQuery) {
    let dcc_gone = q.dcc.is_some_and(|(i, tok)| {
        state.dcc[i].phase != dcc::DccPhase::Open || state.dcc[i].dcc_token != tok
    });
    if dcc_gone {
        state.a2r_park_keys[q.a2r.key_slot].wipe();
        return;
    }
    // The parked key and the live one trade locked buffers (no copy), and
    // trade back after; the slot is wiped either way.
    let slot = q.a2r.key_slot;
    std::mem::swap(&mut state.a2r.key, &mut state.a2r_park_keys[slot]);
    let saved_active = std::mem::replace(&mut state.a2r.active, q.a2r.active);
    let saved_aad = std::mem::replace(&mut state.a2r.aad, q.a2r.aad);
    let saved_nick = std::mem::replace(&mut state.a2r.nick, q.a2r.nick);
    let saved_seq = std::mem::replace(&mut state.a2r.seq, q.a2r.seq);
    let saved_dcc = std::mem::replace(&mut state.dcc_reply, q.dcc.map(|(i, _)| i));
    activity_render(state, &q.nick, q.kind, &q.arg);
    std::mem::swap(&mut state.a2r.key, &mut state.a2r_park_keys[slot]);
    state.a2r.active = saved_active;
    state.a2r.aad = saved_aad;
    state.a2r.nick = saved_nick;
    state.a2r.seq = saved_seq;
    state.dcc_reply = saved_dcc;
    state.a2r_park_keys[slot].wipe();
}

/// Max-merge one hub-reported time into a local one (in memory only: the
/// next config flush persists it along with anything else).
fn activity_merge(slot: &mut i64, ts_s: &str, t: i64) {
    let Ok(ts) = ts_s.parse::<i64>() else { return };
    if ts > 0 && ts <= t + ACTIVITY_MAX_FUTURE && ts > *slot {
        *slot = ts;
    }
}

/// CMD_ACTIVITY_REPLY: `<req_id>|<more>` then `a|uuid|ts` / `m|uuid|mask|ts`.
pub fn activity_reply(state: &mut BotState, payload: &str) {
    let mut lines = payload.split('\n');
    let Some((id, more)) = lines.next().and_then(|h| h.split_once('|')) else {
        return;
    };
    let more = more != "0";
    if id.len() > ACTIVITY_REQ_ID_MAX {
        return;
    }
    let Some(qi) = state.activity_queries.iter().position(|q| q.id == id) else {
        return; // timed out already, or not ours
    };
    let t = now();
    for line in lines {
        // uuid is field 1; the time is always the last field, so a mask may
        // hold a '|' of its own.
        let b = line.as_bytes();
        let Some(last) = line.rfind('|') else {
            continue;
        };
        if b.len() < 2 + 36 + 2 || b[1] != b'|' || last < 2 + 36 {
            continue;
        }
        let Some(uuid) = line.get(2..38) else {
            continue;
        };
        let ts = &line[last + 1..];
        if b[0] == b'a' && last == 38 {
            for u in state.user_records.iter_mut().filter(|u| u.uuid == uuid) {
                activity_merge(&mut u.last_seen, ts, t);
            }
        } else if b[0] == b'm' && b[38] == b'|' && last > 39 {
            let mask = &line[39..last];
            for m in state
                .mask_records
                .iter_mut()
                .filter(|m| m.uuid == uuid && eq_ic(&m.mask, mask))
            {
                activity_merge(&mut m.last_used, ts, t);
            }
        }
    }
    if !more {
        let q = state.activity_queries.remove(qi);
        activity_finish(state, q);
    }
}

/// Answer, from local times, every parked command the hub did not.
pub fn activity_tick(state: &mut BotState, t: i64) {
    while let Some(qi) = state.activity_queries.iter().position(|q| t >= q.deadline) {
        let q = state.activity_queries.remove(qi);
        logm!(
            state,
            L_DEBUG,
            "[ACTIVITY] query {}: no hub answer, showing local times\n",
            q.id
        );
        activity_finish(state, q);
    }
}

fn cmd_list_users(state: &mut BotState, nick: &str, typ: char) {
    let what = if typ == 'a' { "admins" } else { "opers" };
    let name_w = state
        .user_records
        .iter()
        .filter(|u| u.typ == typ)
        .map(|u| u.name.len())
        .fold(8, usize::max);
    ircf!(
        state,
        "PRIVMSG {} :| ircbot {} {}\r\n",
        nick,
        BOT_VERSION,
        what
    );
    say(state, nick, RULE);
    let cap = reply_row_cap(state);
    let (mut shown, mut omitted) = (0usize, 0usize);
    let rows: Vec<String> = state
        .user_records
        .iter()
        .filter(|u| u.typ == typ)
        .map(|u| {
            // user_flags plan U9: an admin's flags, an oper's channels
            let acc = if typ == 'a' {
                let fl = access::user_flags(state, &u.uuid);
                if fl.is_empty() {
                    "(no flags)".to_string()
                } else {
                    format!("+{fl}")
                }
            } else {
                let cl = access::user_chans(state, &u.uuid, 256);
                if cl.is_empty() {
                    "(no channels)".to_string()
                } else {
                    cl
                }
            };
            format!(
                "| {}  {}  key {}  (last seen: {}){}",
                pad_right(&u.name, name_w),
                acc,
                user_key_fp(u),
                last_seen_str(u.last_seen),
                if u.is_active { "" } else { " [deleted]" }
            )
        })
        .collect();
    for r in rows {
        if shown >= cap {
            omitted += 1;
            continue;
        }
        say(state, nick, &r);
        shown += 1;
    }
    if shown == 0 {
        ircf!(state, "PRIVMSG {} :| (no {})\r\n", nick, what);
    }
    reply_rows_omitted(state, nick, omitted, what);
    say(state, nick, FOOT);
}

fn cmd_match(state: &mut BotState, nick: &str, arg1: &str) {
    let all = arg1 == "*";
    ircf!(
        state,
        "PRIVMSG {} :| ircbot {} match{}\r\n",
        nick,
        BOT_VERSION,
        if all { " *" } else { "" }
    );
    say(state, nick, RULE);
    let cap = reply_row_cap(state);
    let (mut shown, mut omitted) = (0usize, 0usize);
    let users: Vec<UserRecord> = state
        .user_records
        .iter()
        .filter(|u| (all || eq_ic(&u.name, arg1)) && u.is_active)
        .cloned()
        .collect();
    for u in users {
        let masks: Vec<MaskRecord> = state
            .mask_records
            .iter()
            .filter(|m| m.is_active && m.uuid == u.uuid)
            .cloned()
            .collect();
        if shown >= cap {
            omitted += 1 + masks.len();
            continue;
        }
        ircf!(
            state,
            "PRIVMSG {} :| [{}] {}  key {}  (last seen: {})\r\n",
            nick,
            u.typ,
            pad_right(&u.name, 20),
            user_key_fp(&u),
            last_seen_str(u.last_seen)
        );
        shown += 1;
        for m in masks {
            if shown >= cap {
                omitted += 1;
                continue;
            }
            ircf!(
                state,
                "PRIVMSG {} :|   {}  (last used: {})\r\n",
                nick,
                m.mask,
                last_seen_str(m.last_used)
            );
            shown += 1;
        }
    }
    // No user by that name: maybe a trusted bot.
    if shown == 0
        && !all
        && let Some(tb) = state
            .trusted_bots
            .iter()
            .find(|t| irc_eq(t.nick(), arg1))
            .cloned()
    {
        ircf!(
            state,
            "PRIVMSG {} :| [b] {}  (last seen: {})\r\n",
            nick,
            pad_right(tb.nick(), 20),
            last_seen_str(tb.ts)
        );
        if !tb.mask.is_empty() {
            ircf!(state, "PRIVMSG {} :|   mask: {}\r\n", nick, tb.mask);
        }
        if !tb.uuid.is_empty() {
            ircf!(state, "PRIVMSG {} :|   uuid: {}\r\n", nick, tb.uuid);
        }
        if tb.has_pub {
            ircf!(
                state,
                "PRIVMSG {} :|   key : {}\r\n",
                nick,
                crypto::key_fingerprint(&tb.pub_key)
            );
        } else {
            say(state, nick, "|   key : (none on file)");
        }
        let hub = if state.hub_connected && !state.current_hub.is_empty() {
            state.current_hub.clone()
        } else {
            "none".into()
        };
        ircf!(state, "PRIVMSG {} :|   hub : {}\r\n", nick, hub);
        shown += 1;
    }
    if shown == 0 && !all {
        ircf!(state, "PRIVMSG {} :| unknown user: {}\r\n", nick, arg1);
    }
    reply_rows_omitted(state, nick, omitted, "records");
    say(state, nick, FOOT);
}

/// A channel-bound oper also reserves a wildcard tombstone.
fn oper_bindings_fit(existing: usize, chans: &[String]) -> bool {
    existing + chans.len() + usize::from(chans[0] != "*") <= MAX_CHAN_BINDS
}

/// +admin|+oper <name> <pubkey> <nick!user@host>: the user makes their own
/// keypair and hands over only the public half.
fn cmd_add_user(state: &mut BotState, nick: &str, add_admin: bool, a: Args<'_>) {
    let what = if add_admin { "+admin" } else { "+oper" };
    // the 4th word (user_flags plan U4/U5): an admin's flags, an oper's
    // channels -- required, no default
    let acc = a
        .line
        .unwrap_or("")
        .split(' ')
        .filter(|w| !w.is_empty())
        .nth(3)
        .map(|w| trunc_string(w, 16 * MAX_CHAN + 16)) // 16 whole channel names (BB-5)
        .unwrap_or_default();
    let (Some(name), Some(key), Some(mask), false) = (a.a1, a.a2, a.a3, acc.is_empty()) else {
        ircf!(
            state,
            "PRIVMSG {} :Syntax: {} <name> <pubkey> <nick!user@host> {} - <pubkey> is the user's 88-char public key. Ask them for it; 'help {}' shows how they make one.\r\n",
            nick,
            what,
            if add_admin {
                "<+a|flags>"
            } else {
                "<*|#chan,#chan>"
            },
            what
        );
        let l = format!(
            "  {}",
            if add_admin {
                "flags: +a = full admin, or letters of what they may change: b bots, c channels, h hub, o opers, u upgrades (e.g. +chu)"
            } else {
                "channels: * = every channel, or #a,#b (they may op, invite, unban, key there)"
            }
        );
        say(state, nick, &l);
        return;
    };
    let mut flags = String::new();
    let mut chans: Vec<String> = Vec::new();
    if add_admin {
        match access::flags_edit("", &acc) {
            Some(f) if !f.is_empty() => flags = f,
            _ => {
                say(
                    state,
                    nick,
                    "Error: flags are +a (full admin) or letters from bchosu (e.g. +chu).",
                );
                return;
            }
        }
    } else {
        let mut bad = false;
        for t in acc.split(',').filter(|t| !t.is_empty()) {
            if chans.iter().any(|c| irc_eq(c, t)) {
                continue;
            }
            if !access::chan_name_ok(t) || chans.len() >= 16 {
                bad = true;
                break;
            }
            chans.push(t.to_string());
        }
        let star = chans.iter().any(|c| c == "*");
        if bad || chans.is_empty() || (star && chans.len() > 1) {
            say(
                state,
                nick,
                "Error: channels are * (every channel) or up to 16 of #a,#b.",
            );
            return;
        }
    }
    if name.len() > 63 {
        say(state, nick, "Error: name too long (max 63).");
        return;
    }
    if !crate::chanlive::valid_new_user_name(state, name) {
        say(state, nick, "Error: invalid user name.");
        return;
    }
    let name_clash = irc_eq(&state.target_nick, name)
        || state.trusted_bots.iter().any(|tb| irc_eq(tb.nick(), name));
    if name_clash {
        ircf!(
            state,
            "PRIVMSG {} :Error: name '{}' is a bot's nick.\r\n",
            nick,
            name
        );
        return;
    }
    // escaped length, as the loader reads it (RCG-4)
    if !mask.contains('!')
        || !mask.contains('@')
        || crate::field_codec::escape(mask).len() >= MAX_MASK_LEN
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: mask must be nick!user@host (max {} chars)\r\n",
            nick,
            MAX_MASK_LEN - 1
        );
        return;
    }
    if state
        .user_records
        .iter()
        .any(|u| u.is_active && eq_ic(&u.name, name))
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: name '{}' already exists.\r\n",
            nick,
            name
        );
        return;
    }
    if !user_key_arg_ok(state, nick, Some(key), None, what) {
        return;
    }
    if state.user_records.len() >= MAX_USER_RECORDS {
        say(state, nick, "Error: user record table full.");
        return;
    }
    if state.mask_records.len() >= MAX_USER_MASKS {
        say(state, nick, "Error: mask table full.");
        return;
    }
    if (add_admin && state.uflag_records.len() >= MAX_USER_FLAGS)
        || (!add_admin && !oper_bindings_fit(state.uchan_records.len(), &chans))
    {
        say(state, nick, "Error: flag / channel table full.");
        return;
    }
    let Some(uuid) = crypto::gen_uuid_v4() else {
        say(state, nick, "Error: RNG failure.");
        return;
    };
    let now = now();
    let u = UserRecord {
        uuid: uuid.clone(),
        name: name.to_string(),
        pubkey_b64: key.to_string(),
        has_pubkey: true,
        typ: if add_admin { 'a' } else { 'o' },
        is_active: true,
        timestamp: now,
        ..UserRecord::default()
    };
    let fp = user_key_fp(&u);
    state.user_records.push(u);
    state.mask_records.push(MaskRecord {
        uuid: uuid.clone(),
        mask: mask.to_string(),
        is_active: true,
        last_used: 0,
        timestamp: now,
        act_pending: 0,
    });
    // flags / bindings at the user's own stamp; a channel-bound oper also
    // gets its "*" del (access::migrate must never make it global)
    if add_admin {
        access::uflag_put(state, &uuid, &flags, now);
    } else {
        for c in &chans {
            access::uchan_put(state, &uuid, c, true, now);
        }
        if chans[0] != "*" {
            access::uchan_put(state, &uuid, "*", false, now);
        }
    }
    config::write_with_state_pass(state);
    hub_client::push_admin_delta(state);
    let acc_shown = if add_admin {
        format!("flags +{flags}")
    } else {
        access::user_chans(state, &uuid, 512)
    };
    ircf!(
        state,
        "PRIVMSG {} :{} '{}' added with mask {} (key {}), {}{}\r\n",
        nick,
        if add_admin { "Admin" } else { "Oper" },
        name,
        mask,
        fp,
        if add_admin { "" } else { "channels " },
        acc_shown
    );
}

/// chattr <name> <+x-y|letters>: an admin's flags (needs +a).  C `chattr`.
fn cmd_chattr(state: &mut BotState, nick: &str, a: Args<'_>) {
    let (Some(name), Some(spec)) = (a.a1, a.a2) else {
        say(
            state,
            nick,
            "Syntax: chattr <name> <+x-y|letters> - e.g. chattr dana +b-u, chattr dana +a",
        );
        return;
    };
    let Some(ti) = user_by_name(state, Some(name)).filter(|&i| state.user_records[i].typ == 'a')
    else {
        ircf!(
            state,
            "PRIVMSG {} :Error: no admin called '{}' (an oper has channels: chanoper).\r\n",
            nick,
            name
        );
        return;
    };
    let (tuuid, tname) = (
        state.user_records[ti].uuid.clone(),
        state.user_records[ti].name.clone(),
    );
    let old = access::user_flags(state, &tuuid).to_string();
    let Some(nw) = access::flags_edit(&old, spec).filter(|f| !f.is_empty()) else {
        say(
            state,
            nick,
            "Error: flags are +a (full admin) or letters from bchosu; +x-y changes some.",
        );
        return;
    };
    if !nw.contains('a') && last_full_admin(state, &tuuid) {
        ircf!(
            state,
            "PRIVMSG {} :Error: '{}' is the last full admin (+a); make another admin +a first.\r\n",
            nick,
            tname
        );
        return;
    }
    if old == nw {
        ircf!(
            state,
            "PRIVMSG {} :{} already has +{}.\r\n",
            nick,
            tname,
            nw
        );
        return;
    }
    let ts = access::next_ts(state, &tuuid);
    if !access::uflag_put(state, &tuuid, &nw, ts) {
        say(state, nick, "Error: flag table full.");
        return;
    }
    config::write_with_state_pass(state);
    hub_client::push_admin_delta(state);
    ircf!(
        state,
        "PRIVMSG {} :{}: +{} -> +{}\r\n",
        nick,
        tname,
        old,
        nw
    );
}

/// chanoper add|del <#chan|*> <oper> (needs +o).  C `chanoper`.
fn cmd_chanoper(state: &mut BotState, nick: &str, a: Args<'_>) {
    let add = a.a1.is_some_and(|x| eq_ic(x, "add"));
    let (Some(act), Some(chan), Some(oper)) = (a.a1, a.a2, a.a3) else {
        say(
            state,
            nick,
            "Syntax: chanoper add|del <#chan|*> <oper> - * = every channel; add * drops the channels, add #c drops *, del * removes all",
        );
        return;
    };
    if !add && !eq_ic(act, "del") {
        say(
            state,
            nick,
            "Syntax: chanoper add|del <#chan|*> <oper> - * = every channel; add * drops the channels, add #c drops *, del * removes all",
        );
        return;
    }
    let Some(ti) = user_by_name(state, Some(oper)).filter(|&i| state.user_records[i].typ == 'o')
    else {
        ircf!(
            state,
            "PRIVMSG {} :Error: no oper called '{}' (an admin has flags: chattr).\r\n",
            nick,
            oper
        );
        return;
    };
    if !access::chan_name_ok(chan) {
        say(
            state,
            nick,
            "Error: a channel is #name, or * for every channel.",
        );
        return;
    }
    let (tuuid, tname) = (
        state.user_records[ti].uuid.clone(),
        state.user_records[ti].name.clone(),
    );
    let live =
        access::uchan_find(state, &tuuid, chan).is_some_and(|i| state.uchan_records[i].is_active);
    let any_live = access::user_chan_count(state, &tuuid).0 > 0;
    let star = chan == "*";
    if !add && (if star { !any_live } else { !live }) {
        ircf!(
            state,
            "PRIVMSG {} :Error: {} has no {}.\r\n",
            nick,
            tname,
            if star { "channels" } else { chan }
        );
        return;
    }
    if add && live && (star || !access::user_chan_ok(state, &tuuid, None)) {
        ircf!(
            state,
            "PRIVMSG {} :{} already has {}.\r\n",
            nick,
            tname,
            chan
        );
        return;
    }
    if access::chan_change(state, &tuuid, add, chan).is_none() {
        say(state, nick, "Error: channel binding table full.");
        return;
    }
    config::write_with_state_pass(state);
    hub_client::push_admin_delta(state);
    let cl = access::user_chans(state, &tuuid, 512);
    ircf!(
        state,
        "PRIVMSG {} :{}: channels now {}\r\n",
        nick,
        tname,
        if cl.is_empty() {
            "none (no channel access)"
        } else if cl == "*" {
            "* (every channel)"
        } else {
            &cl
        }
    );
}

fn cmd_del_user(state: &mut BotState, nick: &str, typ: char, a: Args<'_>) {
    let what = if typ == 'a' { "admin" } else { "oper" };
    let Some(name) = a.a1 else {
        ircf!(state, "PRIVMSG {} :Syntax: -{} <name>\r\n", nick, what);
        return;
    };
    let Some(ui) = state
        .user_records
        .iter()
        .position(|u| u.is_active && u.typ == typ && eq_ic(&u.name, name))
    else {
        ircf!(
            state,
            "PRIVMSG {} :Error: {} '{}' not found.\r\n",
            nick,
            what,
            name
        );
        return;
    };
    if typ == 'a' && last_full_admin(state, &state.user_records[ui].uuid) {
        ircf!(
            state,
            "PRIVMSG {} :Error: '{}' is the last full admin (+a); make another admin +a first.\r\n",
            nick,
            name
        );
        return;
    }
    let u = &mut state.user_records[ui];
    u.is_active = false;
    u.timestamp = lww_next_ts(u.timestamp);
    let uuid = u.uuid.clone();
    for m in state.mask_records.iter_mut().filter(|m| m.uuid == uuid) {
        m.is_active = false;
        m.timestamp = lww_next_ts(m.timestamp);
    }
    config::write_with_state_pass(state);
    hub_client::push_admin_delta(state);
    ircf!(
        state,
        "PRIVMSG {} :{} '{}' and all their masks removed.\r\n",
        nick,
        if typ == 'a' { "Admin" } else { "Oper" },
        name
    );
}

fn cmd_add_usermask(state: &mut BotState, nick: &str, a: Args<'_>) {
    let (Some(name), Some(mask)) = (a.a1, a.a2) else {
        say(state, nick, "Syntax: +usermask <name> <nick!user@host>");
        return;
    };
    // escaped length, as the loader reads it (RCG-4)
    if !mask.contains('!')
        || !mask.contains('@')
        || crate::field_codec::escape(mask).len() >= MAX_MASK_LEN
    {
        ircf!(
            state,
            "PRIVMSG {} :Error: mask must contain ! and @ (max {} chars)\r\n",
            nick,
            MAX_MASK_LEN - 1
        );
        return;
    }
    let Some(ui) = state
        .user_records
        .iter()
        .position(|u| u.is_active && eq_ic(&u.name, name))
    else {
        ircf!(
            state,
            "PRIVMSG {} :Error: user '{}' not found.\r\n",
            nick,
            name
        );
        return;
    };
    let uuid = state.user_records[ui].uuid.clone();
    let mut tomb = None;
    for (i, m) in state.mask_records.iter().enumerate() {
        if m.uuid != uuid || !eq_ic(&m.mask, mask) {
            continue;
        }
        if m.is_active {
            say(state, nick, "Error: mask already exists.");
            return;
        }
        tomb = Some(i);
    }
    if let Some(i) = tomb {
        // Revive the tombstone past its stamp so the add cannot tie the remove.
        let m = &mut state.mask_records[i];
        m.is_active = true;
        m.timestamp = lww_next_ts(m.timestamp);
    } else {
        if state.mask_records.len() >= MAX_USER_MASKS {
            say(state, nick, "Error: mask table full.");
            return;
        }
        state.mask_records.push(MaskRecord {
            uuid,
            mask: mask.to_string(),
            is_active: true,
            last_used: 0,
            timestamp: now(),
            act_pending: 0,
        });
    }
    config::write_with_state_pass(state);
    hub_client::push_admin_delta(state);
    ircf!(
        state,
        "PRIVMSG {} :Mask {} added to {}\r\n",
        nick,
        mask,
        name
    );
}

fn cmd_del_usermask(state: &mut BotState, nick: &str, a: Args<'_>) {
    let (Some(name), Some(mask)) = (a.a1, a.a2) else {
        say(state, nick, "Syntax: -usermask <name> <mask>");
        return;
    };
    let Some(ui) = state
        .user_records
        .iter()
        .position(|u| u.is_active && eq_ic(&u.name, name))
    else {
        ircf!(
            state,
            "PRIVMSG {} :Error: user '{}' not found.\r\n",
            nick,
            name
        );
        return;
    };
    let uuid = state.user_records[ui].uuid.clone();
    let Some(mi) = state
        .mask_records
        .iter()
        .position(|m| m.is_active && m.uuid == uuid && eq_ic(&m.mask, mask))
    else {
        ircf!(
            state,
            "PRIVMSG {} :Error: mask '{}' not found for {}.\r\n",
            nick,
            mask,
            name
        );
        return;
    };
    let m = &mut state.mask_records[mi];
    m.is_active = false;
    m.timestamp = lww_next_ts(m.timestamp);
    config::write_with_state_pass(state);
    hub_client::push_admin_delta(state);
    ircf!(
        state,
        "PRIVMSG {} :Mask {} removed from {}\r\n",
        nick,
        mask,
        name
    );
}

/// bots -- the mesh as this bot sees it: the hub-pushed tree (cached, so
/// the reply can still be sealed), or the trusted bots when there is none.
fn cmd_bots(state: &mut BotState, nick: &str, a: Args<'_>) {
    if a.a1.is_some() {
        say(state, nick, "Syntax: bots");
        return;
    }
    let have_tree = state.bot_tree_ts != 0 && !state.bot_tree.is_empty();
    ircf!(
        state,
        "PRIVMSG {} :| ircbot {} bots  [ version,  uptime,  irc server ]\r\n",
        nick,
        BOT_VERSION
    );
    say(state, nick, RULE);

    // Two passes over the same rows: size the columns, then print.  The hub
    // tree prints whole; the trusted-bot fallback keeps the row cap.
    let mut cols = (BOTS_NAME_COL_MIN, BOTS_VERSION_COL_MIN, BOTS_UPTIME_COL_MIN);
    let cap = reply_row_cap(state);
    let mut rows_omitted = 0;
    for pass in 0..2 {
        let mut last_at = [false; MAX_TREE_DEPTH as usize + 1];
        let mut shown = 0usize;
        if have_tree {
            for i in 0..state.bot_tree.len() {
                if state.bot_tree[i].kind == 'd' {
                    continue; // offline: listed below
                }
                let row = bots_tree_row(state, i, &mut last_at);
                if pass == 0 {
                    bots_widen(&row, &mut cols);
                } else {
                    bots_emit(state, nick, &row, cols);
                }
            }
            continue;
        }
        let row = bots_self_row(state);
        if pass == 0 {
            bots_widen(&row, &mut cols);
        } else {
            bots_emit(state, nick, &row, cols);
        }
        shown += 1;
        for i in 0..state.trusted_bots.len() {
            if shown >= cap {
                if pass == 1 {
                    rows_omitted += 1;
                }
                continue;
            }
            let row = bots_trusted_row(state, i);
            if pass == 0 {
                bots_widen(&row, &mut cols);
            } else {
                bots_emit(state, nick, &row, cols);
            }
            shown += 1;
        }
        if pass == 1 && state.trusted_bots.is_empty() {
            say(state, nick, "| (no other bots known)");
        }
    }
    reply_rows_omitted(state, nick, rows_omitted, "bots");

    // Disconnected bots, one message.
    if have_tree {
        let mut offline = String::new();
        let (mut listed, mut omitted) = (0, 0);
        for r in state.bot_tree.iter().filter(|r| r.kind == 'd') {
            let ts = if r.uptime <= 0 {
                "never".to_string()
            } else {
                gm_time(r.uptime, "%Y-%m-%d %H:%M UTC")
            };
            let w = format!(
                "{}{} ({})",
                if offline.is_empty() { "" } else { ", " },
                if r.name.is_empty() {
                    std::borrow::Cow::Borrowed("(unnamed)")
                } else {
                    crate::field_codec::unescape(&r.name) // escaped on the wire (plan H3)
                },
                ts
            );
            if offline.len() + w.len() >= 420 {
                omitted += 1;
                continue;
            }
            offline.push_str(&w);
            listed += 1;
        }
        if listed > 0 || omitted > 0 {
            if omitted > 0 {
                ircf!(
                    state,
                    "PRIVMSG {} :| Disconnected: {} (+{} more)\r\n",
                    nick,
                    offline,
                    omitted
                );
            } else {
                ircf!(state, "PRIVMSG {} :| Disconnected: {}\r\n", nick, offline);
            }
        }
        let age = now() - state.bot_tree_ts;
        if age > BOT_TREE_STALE_AFTER {
            ircf!(
                state,
                "PRIVMSG {} :| (hub last refreshed this {} ago)\r\n",
                nick,
                tree_fmt_uptime(age)
            );
        }
    } else if !state.hubs.is_empty() {
        say(
            state,
            nick,
            "| (no hub tree yet -- showing trusted bots only)",
        );
    }
    say(state, nick, FOOT);
}

/// Every configured server and its port.  The live link is irc_server_idx
/// (current_server_index is the rotation cursor, already past it).
fn cmd_servers(state: &mut BotState, nick: &str) {
    let split = |s: &str| -> (String, String) {
        match s.rfind(':') {
            Some(c) if c + 1 < s.len() => (trunc_string(&s[..c], 256), s[c + 1..].to_string()),
            _ => (trunc_string(s, 256), "default".to_string()),
        }
    };
    let host_w = state
        .server_list
        .iter()
        .map(|s| s.rfind(':').unwrap_or(s.len()))
        .fold(8, usize::max);
    let up = state.status & S_CONNECTED != 0;
    let connected_idx = if up { state.irc_server_idx } else { None };
    let next_idx = if connected_idx.is_none() {
        Some(if state.current_server_index < state.server_list.len() {
            state.current_server_index
        } else {
            0
        })
    } else {
        None
    };
    ircf!(
        state,
        "PRIVMSG {} :| ircbot {} servers ({})\r\n",
        nick,
        BOT_VERSION,
        if pool::local_fallback(state) {
            "local list, until the hub's pool arrives"
        } else if state.hubs.is_empty() {
            "local list"
        } else {
            "hub pool"
        }
    );
    say(state, nick, RULE);
    let mut shown = 0;
    let mut total = state.server_list.len();
    let cap = reply_row_cap(state); // a DCC chat gets every row (BB-4)
    for i in 0..state.server_list.len().min(cap) {
        let (host, port) = split(&state.server_list[i]);
        let marker = if Some(i) == connected_idx {
            "*"
        } else if Some(i) == next_idx {
            ">"
        } else {
            " "
        };
        let held = irc_client::server_block_desc(state, i);
        let note = if held.is_empty() {
            String::new()
        } else {
            format!("  [{held}]")
        };
        let pnum = match state.server_list[i].rfind(':') {
            Some(c) if c + 1 < state.server_list[i].len() => atoi(&state.server_list[i][c + 1..]),
            _ => 6667,
        };
        let stl = pool::slot_tls(state, Some(i), &host, pnum);
        ircf!(
            state,
            "PRIVMSG {} :| {} {}  port {} tls {}{}\r\n",
            nick,
            marker,
            pad_right(&host, host_w),
            pad_right(&port, 7),
            pad_right(pool::slot_tls_word(&stl), 9),
            note
        );
        shown += 1;
    }
    if !state.hubs.is_empty() && !pool::local_fallback(state) {
        // Pool entries the dial list leaves out, and the dormant local list.
        let unlisted = pool::unlisted(state, MAX_POOL_SERVERS);
        total += unlisted.len() + state.local_servers.len();
        for i in unlisted {
            if shown >= cap {
                break;
            }
            if pool::entry_is_eligible(&state.pool[i]) {
                let s = state.pool[i].s.clone();
                ircf!(
                    state,
                    "PRIVMSG {} :|   {}  port {}  [not in this bot's server order]\r\n",
                    nick,
                    pad_right(&s.host, host_w),
                    pad_right(&s.port.to_string(), 7)
                );
                shown += 1;
                continue;
            }
            let s = state.pool[i].s.clone();
            ircf!(
                state,
                "PRIVMSG {} :|   {}  port {}  [{}{}{}]\r\n",
                nick,
                pad_right(&s.host, host_w),
                pad_right(&s.port.to_string(), 7),
                crate::pool_rec::state_name(s.state),
                if s.seen.is_empty() { "" } else { ": " },
                s.seen
            );
            shown += 1;
        }
        for l in state.local_servers.clone() {
            if shown >= cap {
                break;
            }
            ircf!(
                state,
                "PRIVMSG {} :|   {}  local (unused: hub-managed)\r\n",
                nick,
                pad_right(&l, host_w)
            );
            shown += 1;
        }
        if state.server_list.is_empty() {
            let t = if state.pool_known {
                "| no usable server in the pool: waiting for one"
            } else {
                "| no server pool from the hub yet"
            };
            say(state, nick, t);
        }
    }
    reply_rows_omitted(state, nick, total.saturating_sub(shown), "servers");
    if shown == 0 && state.hubs.is_empty() {
        say(state, nick, "| (no servers configured)");
    } else if connected_idx.is_some() {
        say(state, nick, "| '*' connected, [..] on hold");
    } else {
        say(state, nick, "| not connected; '>' tried next, [..] on hold");
    }
    say(state, nick, FOOT);
}

/// +hub <host:port> <pubkey-b64>: the hub's 88-char combined public key
/// (./irchub -id, hub show); its first 32 bytes are pinned.  Required.
/// The 44-char Ed25519 half alone is still taken: it is what the bot's own
/// h| lines hold, so a decrypted .ircbot.cnf can be restored from.
fn cmd_add_hub(state: &mut BotState, nick: &str, a: Args<'_>) {
    let (Some(addr), Some(key)) = (a.a1, a.a2) else {
        say(state, nick, "Syntax: +hub <host:port> <pubkey-b64>");
        return;
    };
    // HOST:PORT, the port whole-string digits 1..65535, the address fits (CM-9)
    let port_ok = addr.rfind(':').is_some_and(|c| {
        let p = &addr[c + 1..];
        c > 0
            && p.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u64>().is_ok_and(|v| (1..=65535).contains(&v))
            && addr.len() < 256
    });
    if !port_ok {
        say(
            state,
            nick,
            "Error: address must be HOST:PORT (e.g. hub.example.com:7000).",
        );
        return;
    }
    if state.hubs.iter().any(|h| eq_ic(&h.addr, addr)) {
        ircf!(
            state,
            "PRIVMSG {} :Error: Hub '{}' already exists. Remove it with -hub first to change its key.\r\n",
            nick,
            addr
        );
        return;
    }
    // The key is validated before the capacity check, so a malformed key is
    // named as such even on a full list.
    let Some(dec) = crypto::b64_decode(key).filter(|d| d.len() == 32 || d.len() == HUB_KEY_RAW_LEN)
    else {
        say(
            state,
            nick,
            "Error: pubkey must be the hub's 88-char public key (./irchub -id or hub show on that hub), or the 44-char key of an h| line in this bot's config.",
        );
        return;
    };
    if state.hubs.len() >= MAX_HUBS {
        say(state, nick, "Error: Hub list is full.");
        return;
    }
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(&dec[..32]);
    state.hubs.push(crate::state::HubEntry {
        addr: addr.to_string(),
        ed_pub,
        ed_pub_set: true,
        pub64: <[u8; HUB_KEY_RAW_LEN]>::try_from(&dec[..]).ok(),
        ..Default::default()
    });
    // The first hub: hub-managed from now on, so the dial list is the pool
    // (none yet: it stays on its current server, plan D13).
    if state.hubs.len() == 1 {
        pool::servers_rebuild(state);
    }
    config::write_with_state_pass(state); // pushes: its hl| list changed
    ircf!(
        state,
        "PRIVMSG {} :Added Hub: {} (pubkey pinned)\r\n",
        nick,
        addr
    );
    // Not connected to any hub yet: try the new one now.
    if state.hub.is_none() {
        state.last_hub_connect_attempt = 0;
        hub_client::connect(state);
    }
}

fn cmd_del_hub(state: &mut BotState, nick: &str, a: Args<'_>) {
    let Some(addr) = a.a1 else {
        say(state, nick, "Syntax: -hub <host:port>");
        return;
    };
    let Some(i) = state.hubs.iter().position(|h| eq_ic(&h.addr, addr)) else {
        ircf!(
            state,
            "PRIVMSG {} :Error: Hub '{}' not found.\r\n",
            nick,
            addr
        );
        return;
    };
    let mut is_current = state.hub_connected && state.current_hub == addr;
    // A dial in flight to this entry carries a copy of its pinned key: tear
    // it down too (review 2026-12-13 CM-7).
    if !is_current && state.hub_dial_idx == Some(i) && (state.hub_connecting || state.hub.is_some())
    {
        is_current = true;
    }
    if is_current {
        ircf!(
            state,
            "PRIVMSG {} :Disconnecting from current hub: {}\r\n",
            nick,
            addr
        );
        hub_client::disconnect(state);
    }
    let mut gone = state.hubs.remove(i);
    zeroize::Zeroize::zeroize(&mut gone.ed_pub);
    if let Some(p) = gone.pub64.as_mut() {
        zeroize::Zeroize::zeroize(p);
    }
    // the per-index state moves with the array (CM-7)
    for j in i..MAX_HUBS - 1 {
        state.hub_net_refused[j] = state.hub_net_refused[j + 1];
    }
    state.hub_net_refused[MAX_HUBS - 1] = 0;
    {
        let low: u32 = if i > 0 { (1u32 << i) - 1 } else { 0 };
        state.hub_tried = (state.hub_tried & low) | ((state.hub_tried >> 1) & !low);
    }
    state.hub_dial_idx = match state.hub_dial_idx {
        Some(d) if d == i => None,
        Some(d) if d > i => Some(d - 1),
        d => d,
    };
    // The last hub gone: the bot is standalone and keeps the servers it knew
    // -- the usable pool becomes its s| list (plan §5.1, Q4).
    if state.hubs.is_empty() {
        pool::go_hubless(state);
    }
    config::write_with_state_pass(state); // pushes: its hl| list changed
    ircf!(state, "PRIVMSG {} :Removed Hub: {}\r\n", nick, addr);
    if state.hubs.is_empty() {
        let n = state.local_servers.len();
        ircf!(
            state,
            "PRIVMSG {} :Now standalone: {} local server{}.\r\n",
            nick,
            n,
            if n == 1 { "" } else { "s" }
        );
    }
    if is_current && !state.hubs.is_empty() {
        say(state, nick, "Reconnecting to another hub...");
        state.last_hub_connect_attempt = 0;
        hub_client::connect(state);
    } else if is_current {
        say(state, nick, "No other hubs available to connect to.");
    }
}

/// Rotate this bot's identity keypair without changing its UUID. The current
/// authenticated session authorizes pushing the new public key to the hub.
///
/// On a 2.5.7 link the new key is saved as pending (kn|). The bot uses it
/// after the hub confirms storage with CMD_REKEY_ACK. A disconnect before
/// confirmation is resolved at the next login.
///
/// On a 2.5.6 link the bot commits the new private key after sending the
/// public key. If the link drops before the hub stores it, an operator
/// can repair the hub's record from the hub console.
fn cmd_rekey(state: &mut BotState, nick: &str) {
    if state.hubs.is_empty() {
        say(state, nick, "Error: no hub configured; nothing to rekey.");
        return;
    }
    if !state.hub_authenticated || state.hub.is_none() {
        say(
            state,
            nick,
            "Error: not authenticated to a hub. Rekey needs an active session so the new key is pushed under the old one. Try again once connected.",
        );
        return;
    }
    // 2.5.7 hub link (review 2026-12-13 CM-4): the new key is saved as
    // pending (kn|) and used only once the hub's CMD_REKEY_ACK says it stores
    // it (hub_client::rekey_*).  A 2.5.6 hub (no ack; this path goes in
    // 2.5.8) takes the old order below: push, then commit.
    if hub_client::link_takes_rekey_ack(state) {
        match hub_client::rekey_start(state, nick) {
            Some(hub_client::RekeyStart::Sent) => {
                let pp = crypto::combined_pub_from_priv(state.hub_key_pending_raw.get());
                let (fp, me) = (crypto::key_fingerprint(&pp), state.current_nick.clone());
                ircf!(
                    state,
                    "PRIVMSG {} :New key {} sent to the hub; it is used once the hub confirms it (you are told here). Clients then re-auth (/botforget {}).\r\n",
                    nick,
                    fp,
                    me
                );
            }
            other => {
                let why = match other {
                    Some(hub_client::RekeyStart::Busy) => {
                        "a rekey is already waiting for the hub's confirmation"
                    }
                    Some(hub_client::RekeyStart::NoSave) => {
                        "the new key could not be saved to the config file"
                    }
                    Some(hub_client::RekeyStart::NoPush) => {
                        "failed to push the new pubkey to the hub"
                    }
                    _ => "keypair generation failed",
                };
                ircf!(
                    state,
                    "PRIVMSG {} :Error: {}; key left UNCHANGED.\r\n",
                    nick,
                    why
                );
            }
        }
        return;
    }
    let Some((new_priv, new_pub)) = crypto::generate_combined_keypair() else {
        say(state, nick, "Error: keypair generation failed.");
        return;
    };
    let new_pub_b64 = crypto::b64_encode(&new_pub);
    if !hub_client::push_delta(state, "pub", &new_pub_b64, now()) {
        say(
            state,
            nick,
            "Error: failed to push new pubkey to hub; key left UNCHANGED.",
        );
        return;
    }
    state.hub_key_raw.set(&new_priv);
    // Written in place over the old key's text (C secure_wipe + usnprintf).
    crate::state::key_b64_set(&mut state.hub_key, &new_priv);
    hub_client::self_pub_refresh(state);
    // an older pending key (kn|) of a 2.5.7 link must not outlive this one: the
    // next v2 login would push and promote it over the key announced here
    hub_client::rekey_clear(state);
    if !config::write_with_state_pass(state) {
        ircf!(
            state,
            "PRIVMSG {} :WARNING: the new key could NOT be saved to the config file; a restart would come back on the OLD key while the hub holds the new one. Fix the disk problem; an operator can repair the key from the hub console.\r\n",
            nick
        );
        logm!(
            state,
            L_INFO,
            "[HUB] Rekey: config write FAILED; this key is not on disk\n"
        );
    }
    let (fp, me) = (
        crypto::key_fingerprint(&new_pub),
        state.current_nick.clone(),
    );
    ircf!(
        state,
        "PRIVMSG {} :\u{2713} Rekeyed (new key {}). New pubkey pushed to hub; reconnecting with new key. Clients must re-auth (/botforget {}).\r\n",
        nick,
        fp,
        me
    );
    logm!(
        state,
        L_INFO,
        "[HUB] Rekey: generated new identity, pushed new pub to hub, reconnecting.\n"
    );
    hub_client::disconnect(state);
    state.last_hub_connect_attempt = 0;
    hub_client::connect(state);
}

fn help_header(state: &mut BotState, nick: &str) {
    ircf!(
        state,
        "PRIVMSG {} : | {} {} help\r\n",
        nick,
        BOT_NAME,
        BOT_VERSION
    );
    ircf!(state, "PRIVMSG {} : {}\r\n", nick, RULE);
    say(state, nick, " | ");
}

fn help_footer(state: &mut BotState, nick: &str) {
    say(state, nick, " |");
    ircf!(state, "PRIVMSG {} : {}\r\n", nick, FOOT);
}

fn admin_help(state: &mut BotState, nick: &str, who: usize, topic: Option<&str>) {
    let Some(t) = topic else {
        help_header(state, nick);
        help_admin_list(state, nick, who);
        say(
            state,
            nick,
            " |   'help auth' explains how clients sign in with their key",
        );
        help_footer(state, nick);
        return;
    };
    let lower = t.to_ascii_lowercase();
    let text: &str = match lower.as_str() {
        "die" => "Syntax: die - Kills the bot process.",
        "jump" => {
            "Syntax: jump [server] - Jump to the next IRC server, or to a specific server by hostname (port-independent match). Servers that banned or throttled the bot are skipped; naming one clears its hold and retries it now."
        }
        "op" | "invite" | "unban" | "key" => {
            help_user_chan(state, nick, &lower);
            return;
        }
        "status" => "Syntax: status - Show bot status.",
        "givenick" => {
            "Syntax: givenick - Temporarily changes the bot nick to an alternate. Will try to regain primary nick after 20 seconds until it accomplishes the task."
        }
        "chnick" => {
            "Syntax: chnick <oldnick> <newnick> - Renames a bot, admin, or oper. Nicks must be unique across all types. For bots, propagates the change via hub mesh."
        }
        "+server" => {
            "Syntax: +server <irc.network.net:6667> [verify|noverify] - Add another irc server to the bot's server list. Port not required. No word = plain text on any port; verify = TLS with the certificate checked, noverify = TLS, any certificate."
        }
        "-server" => {
            "Syntax: -server <irc.network.net:6667> - Removes a server from the bot's server list. Specify server as it is listed in 'status' command."
        }
        "servers" => {
            "Syntax: servers - List every configured IRC server and its port. '*' marks the one we are on, '>' the one selected, and [..] a ban or throttle hold."
        }
        "bots" => {
            say(
                state,
                nick,
                "Syntax: bots - Draw the bot tree: this bot's hub at the root, peer hubs beneath it, each hub's bots under it.",
            );
            "  Every row shows version with its code base (2.4.0 (c) or 2.4.0 (rs)), uptime and IRC server (hubs show '(hub)'). Bots that are known but offline are listed last with their last-seen time. With no hub, all trusted bots list on one branch."
        }
        "admins" => "Syntax: admins - List all admins.",
        "opers" => "Syntax: opers - List all opers.",
        "+admin" => {
            say(
                state,
                nick,
                "Syntax: +admin <name> <pubkey> <nick!user@host> <+a|flags> - Add a named admin with a first usermask and their flags (needs +a). Name must be unique across admins and opers.",
            );
            say(
                state,
                nick,
                "  flags: +a = full admin; else the letters of what they may change: b bots, c channels, h hub, o opers, u upgrades. e.g. +admin dana <key> dana!*@* +chu",
            );
            help_keypair(state, nick);
            return;
        }
        "chattr" => {
            "Syntax: chattr <name> <+x-y|letters> - Change an admin's flags (needs +a): +b-u adds b and removes u, chu or +a replaces them all. The last +a admin keeps +a."
        }
        "chanoper" => {
            "Syntax: chanoper add|del <#chan|*> <oper> - Give an oper a channel or take it away (needs +o). * = every channel; add * drops the channels, add #c drops *, del * removes all."
        }
        "-admin" => "Syntax: -admin <name> - Remove admin and all their masks.",
        "+oper" => {
            say(
                state,
                nick,
                "Syntax: +oper <name> <pubkey> <nick!user@host> <*|#chan,#chan> - Add a named oper with a first usermask and their channels (needs +o). Opers may use op, invite, unban, key on their channels, chkey (own key) and help.",
            );
            help_keypair(state, nick);
            return;
        }
        "-oper" => "Syntax: -oper <name> - Remove oper and all their masks.",
        "+usermask" => "Syntax: +usermask <name> <mask> - Add a usermask to admin or oper.",
        "-usermask" => {
            "Syntax: -usermask <name> <mask> - Remove a specific usermask from admin or oper."
        }
        "chkey" => {
            say(
                state,
                nick,
                "Syntax: chkey <name> <pubkey> - Replace the public key of a named admin or oper (UUID and usermasks are kept). Opers may only change their own key.",
            );
            help_keypair(state, nick);
            return;
        }
        "chanmode" => {
            "Syntax: chanmode <#channel> [<modes> [args]|-] - Show, set or reset the channel's stored modes (i m n p s t k l). +k takes a key and +l a limit (1..99999) as arguments, left to right; '-' goes back to the network default (built-in +nt). The modes are applied once if this bot is opped; with +enforcemodes the bots keep them. chkey <#channel> <key> is chanmode <#channel> +k <key>."
        }
        "chanset" => {
            say(
                state,
                nick,
                "Syntax: chanset <#channel|default> [+opt -opt ...] [<name> <value|default>] [flood <type> <N:S|off|default>] - Show or change channel settings.",
            );
            say(
                state,
                nick,
                "  On/off options take +name or -name; the others take a value or 'default' (inherit again); a flood takes N:S (more than N in S seconds), off or default. Only unauthorised members are acted on, by an opped bot. Setting (built-in default): what it does --",
            );
            let mut i = 0;
            while let Some((def, what)) = chancfg::item_help(i) {
                if let Some(name) = chancfg::item_name(i, true) {
                    let net_only = chancfg::item_name(i, false).is_none();
                    let tag = if net_only { " [default only]" } else { "" };
                    say(state, nick, &format!("  {name} ({def}){tag}: {what}"));
                }
                i += 1;
            }
            return;
        }
        "+ban" => {
            "Syntax: +ban <#channel|*> <nick!user@host> [<minutes>|perm] [sticky] [reason] - Add a network ban (permanent unless a time is given; '*' = every channel). Refused if the mask would hit a bot or an authorised user."
        }
        "-ban" => "Syntax: -ban <#channel|*> <nick!user@host> - Remove a network ban.",
        "bans" => {
            "Syntax: bans [#channel|*] - List the network bans (all, or one channel's plus the '*' ones)."
        }
        "auth" => {
            help_auth(state, nick);
            return;
        }
        "dcc" => {
            say(
                state,
                nick,
                "Syntax: dcc - Open a DCC chat with this bot for long replies. The bot never accepts connections: it sends a passive offer and connects out to the port your client opens, so open your client's DCC port range in your firewall and set its DCC address to your public IP.",
            );
            "Commands in the chat are still sealed: while it is open, the client script seals what you type there (and /botcmd <bot> <command>) and the replies come back there; anything unsealed closes it. A command sent by PRIVMSG is still answered by PRIVMSG. Admins only."
        }
        "match" => "Syntax: match <name|*> - Show all records for a user, or * for all users.",
        "+bot" => {
            "Syntax: +bot <nick!user@host> <uuid> <pubkey> - Standalone bots only (hub-managed bots get peers from the hub): trust another bot for encrypted bot-to-bot commands. Copy the UUID and Pubkey from that bot's 'status' (or run ./ircbot -id on its host). The mask should be the one the network shows for it."
        }
        "-bot" => {
            "Syntax: -bot <nick*!*user@hostmask.com> - Removes a bot from the known bot list as shown in the 'status' command."
        }
        "setlog" => {
            "Syntax: setlog <loglevel> [maxbytes] - Set loglevel for output to a log file, and optionally its size cap. 0=NONE,15=INFO,63=DEBUG."
        }
        "getlog" => {
            ircf!(
                state,
                "PRIVMSG {} :Syntax: getlog <loglevel> [lines]. Get latest logs for requested loglevel. Levels are 'msg' 'ctcp' 'info' 'cmd' 'raw' 'debug'. Default number of lines: {}. Max number of lines: {}.\r\n",
                nick,
                DEFAULT_LOG_LINES,
                MAX_LOG_LINES
            );
            return;
        }
        "update" => {
            "Syntax: update without argument shows available versions. Run with update <ver> to download/compile/and update bot binary."
        }
        "join" => "Syntax: join <#channel> - Joins a channel.",
        "part" => "Syntax: part <#channel> - Parts a channel.",
        "+hub" => {
            "Syntax: +hub <host:port> <pubkey-b64> - Add a hub and pin its public key (the 88-char public key line of hub show in that hub's console, or of ./irchub -id on its host)."
        }
        "-hub" => "Syntax: -hub <host:port> - Remove a configured hub.",
        "rekey" => {
            "Syntax: rekey - Generate a new Curve25519 identity keypair locally, push the new public key to the hub, and reconnect. UUID is unchanged. Requires an active hub session. Clients holding the old key must re-auth (/botforget <bot>)."
        }
        _ => {
            ircf!(
                state,
                "PRIVMSG {} :No help available for command '{}'.\r\n",
                nick,
                t
            );
            return;
        }
    };
    say(state, nick, text);
}

fn oper_command(
    state: &mut BotState,
    nick: &str,
    user_host: &str,
    who: usize,
    command: &str,
    a: Args<'_>,
) {
    // an oper: op / invite / unban / key on the channels it is bound to
    // (user_flags plan U7), chkey for its own key, help
    let lower = command.to_ascii_lowercase();
    if matches!(lower.as_str(), "op" | "invite" | "unban" | "key") {
        user_chan_command(state, nick, user_host, who, &lower, a.a1);
    } else if eq_ic(command, "chkey") {
        // Own key only, and refused under opt 'h' like every local mutation
        // of a hub-authoritative record.
        if state.is_opt_set(OPT_HUB_ONLY_MUTATIONS) {
            say(
                state,
                nick,
                "Error: 'chkey' is disabled — network is in hub-only-mutation mode (opt 'h'). Ask a hub admin.",
            );
            return;
        }
        let (Some(name), Some(key)) = (a.a1, a.a2) else {
            say(state, nick, "Syntax: chkey <yourname> <pubkey>");
            return;
        };
        if !eq_ic(&state.user_records[who].name, name) {
            say(state, nick, "Error: opers may only change their own key.");
            return;
        }
        if !user_key_arg_ok(state, nick, Some(key), Some(who), "chkey") {
            return;
        }
        set_user_key(state, who, key);
        let fp = user_key_fp(&state.user_records[who]);
        ircf!(
            state,
            "PRIVMSG {} :Your key has been changed (key {}). Use the new private key from now on.\r\n",
            nick,
            fp
        );
    } else if eq_ic(command, "help") {
        match a.a1 {
            None => {
                help_header(state, nick);
                say(state, nick, " |   op, invite, unban, key, chkey, help");
                let cl = access::user_chans(state, &state.user_records[who].uuid, 256);
                let l = format!(
                    " |   your channels: {}",
                    if cl.is_empty() {
                        "none"
                    } else if cl == "*" {
                        "every channel"
                    } else {
                        &cl
                    }
                );
                say(state, nick, &l);
                help_footer(state, nick);
            }
            Some(t)
                if eq_ic(t, "op") || eq_ic(t, "invite") || eq_ic(t, "unban") || eq_ic(t, "key") =>
            {
                help_user_chan(state, nick, t)
            }
            Some(t) if eq_ic(t, "chkey") => {
                say(
                    state,
                    nick,
                    "Syntax: chkey <yourname> <pubkey> - Replace your own public key.",
                );
                help_keypair(state, nick);
            }
            Some(t) if eq_ic(t, "auth") => help_auth(state, nick),
            Some(t) if eq_ic(t, "help") => say(
                state,
                nick,
                "Syntax: help [command] - Show available commands.",
            ),
            Some(t) => {
                ircf!(
                    state,
                    "PRIVMSG {} :No help available for command '{}'.\r\n",
                    nick,
                    t
                );
            }
        }
    }
    // Other oper commands (including admin-only verbs) get no reply, so
    // opers cannot use them to discover admin commands (CM-12, test_20).
}

#[cfg(test)]
mod tests {
    #[test]
    fn oper_binding_capacity_reserves_only_required_slots() {
        assert!(oper_bindings_fit(MAX_CHAN_BINDS - 1, &["*".into()]));
        assert!(!oper_bindings_fit(MAX_CHAN_BINDS - 1, &["#chan".into()]));
        assert!(oper_bindings_fit(MAX_CHAN_BINDS - 2, &["#chan".into()]));
        assert!(!oper_bindings_fit(MAX_CHAN_BINDS, &["*".into()]));
    }

    #[test]
    fn bad_flags_reply_lists_all_partial_admin_flags() {
        let mut state = BotState::for_test();
        state.status |= S_CONNECTED;
        crate::sendq::hold(&mut state);
        state.user_records.push(UserRecord {
            typ: 'a',
            name: "tester".into(),
            uuid: "admin".into(),
            is_active: true,
            ..Default::default()
        });
        cmd_chattr(
            &mut state,
            "tester",
            Args {
                a1: Some("tester"),
                a2: Some("+z"),
                a3: None,
                line: None,
            },
        );
        let reply = state.sendq.q[SENDQ_LANE_REST].pop_back().unwrap();
        assert_eq!(reply, format!("PRIVMSG tester :Error: flags are +a (full admin) or letters from {}; +x-y changes some.\r\n", USER_FLAG_LETTERS.trim_start_matches('a')).as_bytes());
        cmd_add_user(
            &mut state,
            "tester",
            true,
            Args {
                a1: Some("new"),
                a2: Some("testkey"),
                a3: Some("n!u@h"),
                line: Some("new testkey n!u@h +z"),
            },
        );
        let reply = state.sendq.q[SENDQ_LANE_REST].pop_back().unwrap();
        assert_eq!(reply, format!("PRIVMSG tester :Error: flags are +a (full admin) or letters from {} (e.g. +chu).\r\n", USER_FLAG_LETTERS.trim_start_matches('a')).as_bytes());
    }

    use super::*;

    /// DL-11 (fix1224_bot_rekey_probe): a legacy rekey (a 2.5.6 hub link, no ack)
    /// that commits drops an older pending key left by a 2.5.7 link
    #[test]
    fn legacy_rekey_drops_an_older_pending_key() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        c.set_nonblocking(true).unwrap();
        let mut st = BotState::for_test();
        st.retired = true; // no config on disk
        st.hubs.push(crate::state::HubEntry {
            addr: "hub.example:7000".into(),
            ed_pub: [0; 32],
            ed_pub_set: true,
            pub64: None,
            auth_mode: crate::state::HubAuthMode::Legacy,
            fallback_logged: false,
        });
        st.hub_dial_idx = Some(0);
        st.hub_authenticated = true;
        st.hub = Some(crate::hub_client::HubConn::test_link(
            mio::net::TcpStream::from_std(c),
            mio::Token(77),
        ));
        let (cur, _) = crypto::generate_combined_keypair().unwrap();
        st.hub_key_raw.set(&cur);
        let (old, _) = crypto::generate_combined_keypair().unwrap();
        crate::state::key_b64_set(&mut st.hub_key_pending, &old);
        st.hub_key_pending_raw.set(&old);
        assert!(crate::hub_client::rekey_pub_set(&mut st));
        st.rekey_sent_at = now() - 100;
        st.rekey_pushes = 1;
        assert!(!crate::hub_client::link_takes_rekey_ack(&st));
        cmd_rekey(&mut st, "admin");
        assert!(
            st.hub_key_raw.get()[..] != cur[..],
            "the legacy path committed a new key"
        );
        assert!(st.hub_key_pending.as_str().is_empty() && st.hub_key_pending_raw.is_zero());
        assert!(st.rekey_pub.is_empty() && st.rekey_sent_at == 0 && st.rekey_pushes == 0);
    }

    /// DL-05 (fix1224b_bot_hub_probe note): `+server <name> verify` on a bot linked
    /// to a 2.5.6 hub says the setting is kept on this bot only; a 2.5.7 link does not
    #[test]
    fn plus_server_word_notes_a_legacy_hub() {
        for v2 in [false, true] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            c.set_nonblocking(true).unwrap();
            let mut st = BotState::for_test();
            st.current_nick = "Bot".into();
            st.status |= S_CONNECTED;
            st.retired = true; // no config on disk
            crate::sendq::hold(&mut st);
            st.hubs.push(crate::state::HubEntry {
                addr: "hub.example:7000".into(),
                ed_pub: [0; 32],
                ed_pub_set: true,
                pub64: None,
                auth_mode: crate::state::HubAuthMode::V2,
                fallback_logged: false,
            });
            st.hub_dial_idx = Some(0);
            st.hub_authenticated = true;
            st.pool_hub_seen = true;
            st.flood.hub_link_v2 = v2;
            st.hub = Some(crate::hub_client::HubConn::test_link(
                mio::net::TcpStream::from_std(c),
                mio::Token(78),
            ));
            st.user_records.push(UserRecord {
                typ: 'a',
                name: "tester".into(),
                uuid: "11111111-1111-4111-8111-111111111111".into(),
                is_active: true,
                ..Default::default()
            });
            st.uflag_records.push(crate::state::UflagRecord {
                uuid: st.user_records[0].uuid.clone(),
                flags: "a".into(),
                timestamp: 1,
            });
            run_user_command(
                &mut st,
                "tester",
                "tester!u@host",
                0,
                "+server irc.new.example:6697 verify",
            );
            let reply = String::from_utf8(st.sendq.q[SENDQ_LANE_REST].pop_back().unwrap().to_vec())
                .unwrap();
            assert!(
                reply.contains("Added server 'irc.new.example:6697' to the hub's pool, tls verify"),
                "{reply}"
            );
            assert_eq!(
                reply.contains("kept on this bot only: the hub is 2.5.6"),
                !v2,
                "{reply}"
            );
        }
    }

    /// D2: new account names use the same grammar for add and rename.
    #[test]
    fn account_names_and_channel_aliases_follow_isupport() {
        let mut st = BotState::for_test();
        st.current_nick = "Bot".into();
        st.target_nick = "Bot".into();
        st.status |= S_CONNECTED;
        st.retired = true; // Exercise dispatch without writing an instance config.
        crate::sendq::hold(&mut st);
        for (typ, name, uuid) in [
            ('a', "tester", "11111111-1111-4111-8111-111111111111"),
            ('o', "&legacy", "22222222-2222-4222-8222-222222222222"),
        ] {
            st.user_records.push(UserRecord {
                typ,
                name: name.into(),
                uuid: uuid.into(),
                is_active: true,
                ..Default::default()
            });
        }
        st.uflag_records.push(crate::state::UflagRecord {
            uuid: st.user_records[0].uuid.clone(),
            flags: "a".into(),
            timestamp: 1,
        });

        assert!(crate::chanlive::valid_new_user_name(&st, "+new"));
        for (line, channels) in [
            ("CHANTYPES=+", "+"),
            ("CHANTYPES=++", "+"),
            ("CHANTYPES=", ""),
            ("-CHANTYPES", "#&"),
            ("CHANTYPES=+#&", "+#&"),
        ] {
            crate::irc_parser::handle_line(&mut st, &format!(":server 005 Bot {line} :supported"));
            assert_eq!(st.isup.chantypes, channels);
        }
        assert!(!crate::chanlive::valid_new_user_name(&st, "+new"));
        for (command, reply) in [
            ("chnick &legacy *", "Error: invalid user name."),
            ("chnick &legacy +new", "Error: invalid user name."),
            ("+admin +new testkey n!u@h +a", "Error: invalid user name."),
            ("+oper #new testkey n!u@h *", "Error: invalid user name."),
            (
                "chkey &legacy testkey",
                "Error: ambiguous chkey target; rename the user or use chanmode.",
            ),
            (
                "chkey +here testkey",
                "Error: give a channel name (#channel).",
            ),
            ("join +here", "Error: +here is not a channel name."),
            (
                "chnick &legacy new-long-account",
                "User '&legacy' renamed to 'new-long-account'.",
            ),
        ] {
            st.flood = Default::default();
            run_user_command(&mut st, "tester", "tester!u@host", 0, command);
            assert_eq!(
                st.sendq.q[SENDQ_LANE_REST].pop_back().unwrap(),
                format!("PRIVMSG tester :{reply}\r\n").as_bytes(),
            );
            st.sendq.total -= 1;
        }
        assert_eq!(st.user_records[1].name, "new-long-account");
        assert!(st.chans.is_empty());
        // A legacy account survives a server's changing channel declaration.
        st.user_records[1].name = "&legacy".into();
        crate::irc_parser::handle_line(&mut st, ":server 005 Bot CHANTYPES=# :supported");
        st.flood = Default::default();
        run_user_command(
            &mut st,
            "tester",
            "tester!u@host",
            0,
            "chkey &legacy testkey",
        );
        assert_eq!(st.sendq.q[SENDQ_LANE_REST].pop_back().unwrap(),
            "PRIVMSG tester :Error: chkey needs the user's public key — the 88-char contents of their <ts>_<name>.public.b64. Ask them for it; 'help chkey' shows how they make one.\r\n".as_bytes());
        st.sendq.total -= 1;
        assert!(!st.user_records[1].has_pubkey);
        crate::chanlive::isupport_reset(&mut st);
        assert!(crate::chanlive::valid_new_user_name(&st, "+new"));
    }

    /// RCG-1: `+bot` checks the escaped mask length, as the loader does.
    #[test]
    fn plus_bot_refuses_escaped_too_long_mask() {
        let mut st = BotState::for_test();
        // 160 raw bytes (< 256) but 264 once "%25" is escaped
        let mask = format!("n!u@{}", "%25".repeat(52));
        assert!(mask.len() < MAX_MASK_LEN);
        let a = Args {
            a1: Some(&mask),
            a2: Some("11111111-2222-3333-4444-555555555555"),
            a3: Some("x"),
            line: None,
        };
        cmd_add_bot(&mut st, "adm", a);
        assert!(st.trusted_bots.is_empty());
        assert!(crate::config::serialize(&st).is_some());
    }

    #[test]
    fn context_bytes() {
        let c = a2_context(160, A2S_LABEL, "Bot", "Admin", None).unwrap();
        assert_eq!(c, b"ircbot-A2S-v1\0bot\0admin".to_vec());
        let c = a2_context(256, A2A_LABEL, "b", "u", Some("1:00")).unwrap();
        assert_eq!(c, b"ircbot-A2A-v1\0b\0u\x001:00".to_vec());
        assert!(a2_context(160, A2S_LABEL, "", "x", None).is_none());
    }

    #[test]
    fn tree_prefixes() {
        assert_eq!(tree_prefix(0, &[], true, false), "");
        assert_eq!(
            tree_prefix(1, &[], true, false),
            "\u{2514}\u{2500}\u{2500} "
        );
        assert_eq!(
            tree_prefix(2, &[false, false], false, true),
            "\u{2502} \u{251c}\u{2500}\u{252c} "
        );
        assert_eq!(tree_fmt_uptime(59), "59s");
        assert_eq!(tree_fmt_uptime(90061), "1d1h");
    }

    #[test]
    fn bounded_join() {
        let v = vec!["#a".to_string(), "#b".to_string()];
        assert_eq!(join_bounded_cut(&v, 800).0, b"#a, #b".to_vec());
        assert_eq!(join_bounded_cut(&v, 800).1, 0);
        // BB-4: what does not fit is counted, so the list can say so
        let many: Vec<String> = (0..64).map(|i| format!("#channel-number-{i:02}")).collect();
        let (buf, cut) = join_bounded_cut(&many, 800);
        assert!(cut > 0 && cut < 64 && buf.len() < 800);
        assert_eq!(
            String::from_utf8(buf).unwrap().matches("#channel-").count() + cut,
            64
        );
    }

    /// BB-5 (fix1224b_bot_irc_probe): a long channel list is bound whole, never cut
    #[test]
    fn plus_oper_long_channel_list_keeps_whole_names() {
        let mut state = BotState::for_test();
        state.retired = true;
        let list: String = (0..12)
            .map(|i| format!("#secret-project-channel-with-a-long-name-{i:02}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(list.len() > 511);
        let (_, pb) = crypto::generate_combined_keypair().unwrap();
        let key = crypto::b64_encode(&pb);
        let line = format!("bob {key} bob!*@* {list}");
        cmd_add_user(
            &mut state,
            "adm",
            false,
            Args {
                a1: Some("bob"),
                a2: Some(&key),
                a3: Some("bob!*@*"),
                line: Some(&line),
            },
        );
        let whole = state
            .uchan_records
            .iter()
            .filter(|r| {
                r.chan
                    .starts_with("#secret-project-channel-with-a-long-name-")
            })
            .inspect(|r| assert_eq!(r.chan.len(), 43, "a cut piece: {}", r.chan))
            .count();
        assert_eq!(whole, 12);
    }
}
