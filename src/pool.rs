//! The bot side of the hub's IRC server pool (2.5.4): pool.c, rule for rule.
//!
//! Plan: irchub/docs/plans/2026-10-29_server_pool_plan.md §5.  A hub-managed
//! bot (hubs non-empty) dials only from the pool the hub sends (N|/S| lines,
//! cached in the .cnf); its local s| lines are dormant.  A standalone bot
//! dials its local s| list.  Either way irc_client::connect works over
//! server_list, which [`servers_rebuild`] fills from the right source.

use sha2::{Digest, Sha256};

use crate::consts::*;
use crate::cstr::{eq_ic, now, trunc};
use crate::pool_rec::{
    self, POOL_DEFAULT_NET, POOL_S_LINE_MAX, POOL_TLS_DEFAULT_PORT, POOL_UUID_LEN, PoolNet,
    PoolSrv, PoolState, PoolTls, PoolTlsMode,
};
use crate::state::{
    BotState, PoolEntry, PoolTlsRec, S_CONNECTED, ServerBlock, ServerBlockKind, SlotTls,
    lww_next_ts,
};
use crate::{config, hub_client, irc_client, ircf, logm};

// ---- records -------------------------------------------------------------

fn find(state: &BotState, uuid: &str) -> Option<usize> {
    state.pool.iter().position(|e| e.s.uuid == uuid)
}

// ---- J| / j| (2.5.7): a server's TLS setting -------------------------------

fn tlsrec_find<'a>(a: &'a [PoolTlsRec], uuid: &str) -> Option<&'a PoolTlsRec> {
    a.iter().find(|r| r.t.uuid == uuid)
}

/// Put one record: a new one needs room (`cap`); with `newer_only` an older
/// stamp than the held one is ignored (still true).
fn tlsrec_put(a: &mut Vec<PoolTlsRec>, cap: usize, t: &PoolTls, ts: i64, newer_only: bool) -> bool {
    match a.iter_mut().find(|r| r.t.uuid == t.uuid) {
        Some(e) => {
            if newer_only && ts < e.ts {
                return true;
            }
            e.t = t.clone();
            e.ts = ts;
        }
        None => {
            if a.len() >= cap {
                return false;
            }
            a.push(PoolTlsRec { t: t.clone(), ts });
        }
    }
    true
}

/// The hub's config carried N|/S| lines: drop the cached pool first.
pub fn clear(state: &mut BotState) {
    state.pool_tls.clear();
    state.pool.clear();
    state.pool_net = PoolNet::default();
    state.pool_net_ts = 0;
    state.pool_known = false;
}

/// 2026-12-23: a config from a 2.5.6 hub has N|/S| but never J|, so replacing
/// the pool must not empty the cached TLS settings: this copy is taken before
/// `clear` ...
pub fn tls_keep_begin(state: &BotState) -> Vec<PoolTlsRec> {
    state.pool_tls.clone()
}

/// ... and puts back those of servers still in the new pool (never over a J|
/// that arrived).
pub fn tls_keep_end(state: &mut BotState, kept: Vec<PoolTlsRec>) {
    for r in kept {
        let live = find(state, &r.t.uuid).is_some_and(|i| !state.pool[i].s.deleted);
        if !live || tlsrec_find(&state.pool_tls, &r.t.uuid).is_some() {
            continue;
        }
        if state.pool_tls.len() >= MAX_POOL_SERVERS + MAX_POOL_TOMBS {
            break;
        }
        state.pool_tls.push(r);
    }
}

/// "<value>|<ts>": the value and the stamp; None without a stamp.
fn split_ts(data: &str, cap: usize) -> Option<(&str, i64)> {
    let bar = data.rfind('|')?;
    if bar >= cap {
        return None;
    }
    let tail = &data[bar + 1..];
    // digits only (no sign, no leading space) and no overflow (PL-5)
    if tail.is_empty() || !tail.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let v: i64 = tail.parse().ok()?;
    Some((&data[..bar], v))
}

/// j|<J value>|<ts> (.cnf only): the setting of a local server (hubless, or a
/// hub's dormant s| list), keyed by the derived uuid of host:port.
pub fn local_tls_ingest(state: &mut BotState, data: &str) -> bool {
    let Some((value, ts)) = split_ts(data, pool_rec::POOL_J_LINE_MAX) else {
        return false;
    };
    let Some(t) = pool_rec::tls_parse(value) else {
        return false;
    };
    tlsrec_put(&mut state.local_tls, MAX_SERVERS, &t, ts, false)
}

/// I| / U| (2.5.7 PL-2, HP-1): computed by this link's hub, kept in memory
/// only (never in the .cnf: config::write has no line for them).  An I| that
/// changes is logged; the proof ([`netproof_ok`]) reads it.  C
/// `pool_ingest_volatile`.
pub fn ingest_volatile(state: &mut BotState, tag: u8, data: &str) -> bool {
    let Some((value, _ts)) = split_ts(data, pool_rec::POOL_I_LINE_MAX) else {
        return false;
    };
    if tag == b'U' {
        let Some(u) = pool_rec::unplaced_parse(value) else {
            return false;
        };
        state.pool_unplaced = u;
        state.pool_unplaced_known = true;
        return true;
    }
    if tag != b'I' {
        return false;
    }
    let Some(a) = pool_rec::addr_parse(value) else {
        return false;
    };
    let same = state.hub_addr_known && a == state.hub_addr;
    state.hub_addr = a;
    state.hub_addr_known = true;
    if !same {
        let txt = addr_text(&state.hub_addr);
        logm!(
            state,
            L_INFO,
            "[POOL] The hub knows me at {}: a network proof must see one of these\n",
            txt
        );
    }
    true
}

/// An I| as log text: "<ip> (<name>), IRC source <src|none> (<name>)", then
/// ", hub public ip <pub> (<name>)" when the hub offers it (PL-2).
pub fn addr_text(a: &pool_rec::PoolAddr) -> String {
    let paren = |n: &str| {
        if n.is_empty() {
            String::new()
        } else {
            format!(" ({n})")
        }
    };
    let mut t = format!(
        "{}{}, IRC source {}{}",
        a.ip,
        paren(&a.ip_name),
        if a.src.is_empty() { "none" } else { &a.src },
        paren(&a.src_name)
    );
    // PL-2: a private hub link also offers the hub's public ip
    if !a.pub_ip.is_empty() {
        t.push_str(&format!(
            ", hub public ip {}{}",
            a.pub_ip,
            paren(&a.pub_name)
        ));
    }
    t
}

/// Why an empty order is empty, for the log (2.5.7 HP-1; U|, else legacy).
pub fn order_empty_why(state: &BotState) -> &'static str {
    if !state.pool_unplaced_known {
        return "unplaced, no server has room under maxperhost";
    }
    if state.pool_unplaced {
        "unplaced (no server under maxperhost)"
    } else {
        "waiting for a seat (every server of my order is at maxperhost for this host for now)"
    }
}

/// Store one N|, S| or R| line's data ("<value>|<ts>"); false if malformed.
pub fn ingest_line(state: &mut BotState, tag: u8, data: &str) -> bool {
    // the longest of N|/S|/R|
    let Some((value, ts)) = split_ts(data, pool_rec::POOL_R_LINE_MAX) else {
        return false;
    };
    if tag == b'R' {
        // The hubs' server order for this bot: computed, so no stamp to
        // compare; the newest one wins (a pool refresh that does not carry
        // one leaves it).
        let Some(o) = pool_rec::order_parse(value) else {
            return false;
        };
        state.pool_order = o;
        state.pool_order_known = true;
        return true;
    }
    if tag == b'N' {
        let Some(n) = pool_rec::net_parse(value) else {
            return false;
        };
        if n.net_id != POOL_DEFAULT_NET {
            return true; // v1: one network
        }
        if state.pool_known && ts < state.pool_net_ts {
            return true;
        }
        state.pool_net = n;
        state.pool_net_ts = ts;
        state.pool_known = true;
        return true;
    }
    if tag == b'J' {
        // a newer or equal stamp replaces: the hub already settled any tie
        let Some(t) = pool_rec::tls_parse(value) else {
            return false;
        };
        return tlsrec_put(
            &mut state.pool_tls,
            MAX_POOL_SERVERS + MAX_POOL_TOMBS,
            &t,
            ts,
            true,
        );
    }
    if tag != b'S' {
        return false;
    }
    let Some(s) = pool_rec::srv_parse(value) else {
        return false;
    };
    let i = match find(state, &s.uuid) {
        Some(i) => {
            if ts < state.pool[i].ts {
                return true;
            }
            i
        }
        None => {
            if state.pool.len() >= MAX_POOL_SERVERS + MAX_POOL_TOMBS {
                return false;
            }
            state.pool.push(PoolEntry::default());
            state.pool.len() - 1
        }
    };
    let e = &mut state.pool[i];
    e.s = s;
    e.ts = ts;
    true
}

/// The pool as .cnf lines (N|, then S|); None if it did not fit
/// POOL_RECORDS_MAX (the C buffer) or a record would not format.
pub fn format_lines(state: &BotState) -> Option<String> {
    let mut out = String::new();
    if state.pool_known {
        let v = pool_rec::net_format(&state.pool_net)?;
        out.push_str(&format!("N|{}|{}\n", v, state.pool_net_ts));
    }
    for e in &state.pool {
        let v = pool_rec::srv_format(&e.s)?;
        out.push_str(&format!("S|{}|{}\n", v, e.ts));
    }
    for (tag, a) in [('J', &state.pool_tls), ('j', &state.local_tls)] {
        for r in a {
            let v = pool_rec::tls_format(&r.t)?;
            out.push_str(&format!("{tag}|{}|{}\n", v, r.ts));
        }
    }
    if state.pool_order_known {
        let mut o = state.pool_order.clone();
        let v = pool_rec::order_format(&mut o)?;
        out.push_str(&format!("R|{v}|0\n"));
    }
    (out.len() < POOL_RECORDS_MAX).then_some(out)
}

fn entry_eligible(e: &PoolEntry) -> bool {
    !e.s.deleted && e.s.state == PoolState::Ok && e.s.net_id == POOL_DEFAULT_NET
}

/// Usable pool entries: live, state ok, in POOL_DEFAULT_NET.
pub fn eligible_count(state: &BotState) -> usize {
    state.pool.iter().filter(|e| entry_eligible(e)).count()
}

// ---- dial list -----------------------------------------------------------

/// The dial string of an entry: always "host:port" (every entry has one).
fn entry_dial(s: &PoolSrv) -> String {
    format!("{}:{}", s.host, s.port)
}

/// Rendezvous score of (this bot, entry): with no R| order from the hubs,
/// every bot orders the pool its own way, so bots still spread out.
fn hrw(bot_uuid: &str, entry_uuid: &str) -> u64 {
    let d = Sha256::digest(format!("{bot_uuid}|{entry_uuid}").as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_be_bytes(b)
}

/// Eligible entries (pool indexes) in this bot's dial order: with an R|
/// order from the hubs, the entries it names in its order and no others
/// (2.5.5: the order keeps the host under maxperhost; a server added since
/// waits for the next order, and an empty order leaves the bot off IRC);
/// without one, every entry in HRW order.
fn ranked(state: &BotState) -> Vec<usize> {
    let mut r: Vec<(usize, u64)> = state
        .pool
        .iter()
        .enumerate()
        .filter(|(_, e)| entry_eligible(e))
        .filter_map(|(i, e)| {
            let score = if state.pool_order_known {
                let at = state.pool_order.ids.iter().position(|id| *id == e.s.uuid)?;
                u64::MAX - at as u64
            } else {
                hrw(&state.bot_uuid, &e.s.uuid) >> 1
            };
            Some((i, score))
        })
        .collect();
    r.sort_by(|x, y| {
        y.1.cmp(&x.1)
            .then_with(|| state.pool[x.0].s.uuid.cmp(&state.pool[y.0].s.uuid))
    });
    r.into_iter().map(|(i, _)| i).collect()
}

fn dial_count(list: &[String], dial: &str) -> usize {
    list.iter().filter(|d| eq_ic(d, dial)).count()
}

/// Slot identity across rebuilds: two pool slots by uuid, two local slots by
/// dial string.  A local slot and a pool slot (the hub's first pool landing
/// while the bot is on, or dialing, a local s| server) are the same server
/// only when their host:port is identical and names exactly one slot on each
/// side; anything else is no match, never a guess.
fn slot_same(
    uuid_a: &str,
    dial_a: &str,
    list_a: &[String],
    uuid_b: &str,
    dial_b: &str,
    list_b: &[String],
) -> bool {
    if !uuid_a.is_empty() && !uuid_b.is_empty() {
        return uuid_a == uuid_b;
    }
    if !eq_ic(dial_a, dial_b) {
        return false;
    }
    if uuid_a.is_empty() && uuid_b.is_empty() {
        return true;
    }
    dial_count(list_a, dial_a) == 1 && dial_count(list_b, dial_b) == 1
}

/// The rebuild's idle line: unplaced (2.5.5, an empty order) or idle_text.
fn rebuild_idle_text(state: &BotState) -> String {
    if state.pool_known && state.pool_order_known && state.pool_order.ids.is_empty() {
        format!(
            "[POOL] Network {POOL_DEFAULT_NET}: {}; off IRC until the hubs give an order\n",
            order_empty_why(state)
        )
    } else {
        idle_text(state)
    }
}

fn idle_text(state: &BotState) -> String {
    if state.pool_known {
        format!("[POOL] Network {POOL_DEFAULT_NET}: no usable server, waiting for one\n")
    } else {
        "[POOL] Waiting for the hub's server pool before connecting to IRC\n".to_string()
    }
}

/// A hub-managed bot that has never held a pool entry (a standalone bot just
/// given +hub, a hand-made .cnf): it dials its own s| list until a hub sends
/// S| lines, so a hub it cannot reach never keeps it off IRC (pool plan Q2).
/// Any S| at all, a tombstone included (an admin's server del ... force),
/// ends it for good.
pub fn local_fallback(state: &BotState) -> bool {
    !state.hubs.is_empty() && state.pool.is_empty() && !state.local_servers.is_empty()
}

/// Rebuild server_list from the pool or the local list, keeping holds and
/// the live slot; logs once when a hub-managed bot has nothing to dial.
pub fn servers_rebuild(state: &mut BotState) {
    // Old slots, to carry holds and the live link over.
    let old_dial = std::mem::take(&mut state.server_list);
    let old_uuid = std::mem::take(&mut state.dial_uuid);
    let old_n = old_dial.len();
    let old_block: Vec<ServerBlock> = state.server_blocks.iter().take(old_n).cloned().collect();
    // The live link's slot: registered, or still dialing / registering (an R|
    // order can land then, and the slot must survive it).
    // 2.5.5: a dial in flight too (no `irc` yet): a pool landing then left
    // the link with no slot for good (nightly 2026-11-27).
    let live_old = if state.status & S_CONNECTED != 0
        || state.irc.is_some()
        || crate::irc_client::dialing(state)
    {
        state.irc_server_idx.filter(|&i| i < old_n)
    } else {
        None
    };
    // A pending `jump <server>` names a slot: follow its server, not its index.
    let jump_old = state.jump_slot1.checked_sub(1).filter(|&j| j < old_n);

    let mut list = Vec::new();
    let mut uuids = Vec::new();
    let local = local_fallback(state);
    if local != state.pool_using_local {
        if local {
            let n = state.local_servers.len();
            logm!(
                state,
                L_INFO,
                "[POOL] No server pool from a hub yet: dialing the {} local server{} (s|) until one arrives\n",
                n,
                if n == 1 { "" } else { "s" }
            );
        } else if !state.hubs.is_empty() {
            logm!(
                state,
                L_INFO,
                "[POOL] Server pool received from the hub: dialing it, local s| now dormant\n"
            );
        }
        state.pool_using_local = local;
    }
    if !state.hubs.is_empty() && !local {
        for i in ranked(state) {
            if list.len() >= MAX_SERVERS {
                break;
            }
            let s = &state.pool[i].s;
            list.push(entry_dial(s));
            uuids.push(s.uuid.clone());
        }
    } else {
        for d in state.local_servers.iter().take(MAX_SERVERS) {
            list.push(d.clone());
            uuids.push(String::new());
        }
    }
    let n = list.len();
    state.server_list = list;
    state.dial_uuid = uuids;

    let mut live_new = None;
    let mut jump_new = None;
    state.server_blocks = vec![ServerBlock::default(); MAX_SERVERS];
    for i in 0..n {
        for (j, od) in old_dial.iter().enumerate() {
            if !slot_same(
                &state.dial_uuid[i],
                &state.server_list[i],
                &state.server_list,
                old_uuid.get(j).map_or("", |s| s.as_str()),
                od,
                &old_dial,
            ) {
                continue;
            }
            if let Some(b) = old_block.get(j) {
                state.server_blocks[i] = b.clone();
            }
            if Some(j) == live_old {
                live_new = Some(i);
            }
            if Some(j) == jump_old {
                jump_new = Some(i);
            }
            break;
        }
    }

    // A connected bot stays connected (plan D13); a link whose entry is gone
    // just has no slot for a refusal to land on.
    state.irc_server_idx = live_new;
    state.current_server_index = live_new.map_or(0, |i| i + 1);
    state.jump_slot1 = jump_new.map_or(0, |i| i + 1); // 0 when its server is gone
    // 2.5.5: why an up link is off the first server (CMD_BOT_IRC_LINK field
    // 5).  On it now: nothing.  A new first while up (an order recomputed
    // under a connected bot, which never moves on its own): "order".
    if state.irc_link == "up" && state.status & S_CONNECTED != 0 {
        let was = state.irc_link_why.clone();
        let old_first = old_uuid.first().map_or("", |s| s.as_str());
        let new_first = state.dial_uuid.first().map_or("", |s| s.as_str());
        if live_new == Some(0) {
            state.irc_link_why.clear();
        } else if old_first != new_first || (live_old == Some(0) && live_new != Some(0)) {
            state.irc_link_why = "order".to_string();
        }
        if was != state.irc_link_why {
            link_send(state);
        }
    }
    // A local slot matched to its pool entry: the hub learns which entry the
    // link is on (it was told "-" at the dial).
    if let Some(u) = live_new.map(|i| state.dial_uuid[i].clone())
        && !u.is_empty()
        && state.irc_link_entry != u
    {
        state.irc_link_entry = u;
        link_send(state);
        // 2.5.5 A2: the NETWORK= check ran against the local slot, which has
        // no entry to report on, so the hub never heard an `ok` and never
        // learned the name.  Decide again for the entry (a check still
        // running reports on it when it ends).
        if state.net_check == 2 && state.status & S_CONNECTED != 0 {
            netcheck_recheck(state);
        }
    }

    let connected = state.status & S_CONNECTED != 0;
    let idle = !state.hubs.is_empty() && n == 0;
    if idle && !state.pool_idle {
        state.pool_idle_warned = 0;
        if !connected {
            let t = rebuild_idle_text(state);
            logm!(state, L_INFO, "{}", t);
            state.pool_idle_warned = now();
        }
    } else if !idle && state.pool_idle {
        logm!(
            state,
            L_INFO,
            "[POOL] Network {}: {} usable server{} again\n",
            POOL_DEFAULT_NET,
            n,
            if n == 1 { "" } else { "s" }
        );
    }
    state.pool_idle = idle;
    if idle && !connected {
        link_note(state, "idle", Some(""));
    }
}

/// pool_entry_outside_order(): a pool entry at host:port that this bot's R|
/// order leaves out (2.5.5: the hubs keep the host under maxperhost there,
/// or the order is not out yet): `jump` refuses it.
pub fn entry_outside_order(state: &BotState, host: &str, port: i32) -> bool {
    // port 0: `jump <host>` with no port -- any entry on that host the order
    // leaves out refuses it, whatever the pool's entry order
    state.pool.iter().any(|e| {
        !e.s.deleted
            && (port == 0 || e.s.port == port)
            && eq_ic(&e.s.host, host)
            && entry_out_of_order(state, e)
    })
}

/// The hourly repeat of the idle line (irc_client::connect).
pub fn idle_warn(state: &mut BotState) {
    let t = idle_text(state);
    logm!(state, L_INFO, "{}", t);
}

/// The pool entry (index into state.pool) a dial slot came from.
pub fn entry_of_slot(state: &BotState, slot: Option<usize>) -> Option<usize> {
    let slot = slot?;
    if slot >= state.server_list.len() {
        return None;
    }
    let u = state.dial_uuid.get(slot)?;
    if u.is_empty() {
        return None;
    }
    find(state, u)
}

/// An entry this bot's R| order leaves out (2.5.5: maxperhost, or a
/// server added since the last order): never dialed, listed by `servers`.
fn entry_out_of_order(state: &BotState, e: &PoolEntry) -> bool {
    state.pool_order_known && !state.pool_order.ids.contains(&e.s.uuid)
}

pub fn entry_is_eligible(e: &PoolEntry) -> bool {
    entry_eligible(e)
}

/// Pool entries the dial list leaves out (deleted excluded), for `servers`:
/// ineligible ones, and eligible ones outside this bot's R| order.
pub fn unlisted(state: &BotState, max: usize) -> Vec<usize> {
    state
        .pool
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.s.deleted && (!entry_eligible(e) || entry_out_of_order(state, e)))
        .map(|(i, _)| i)
        .take(max)
        .collect()
}

// ---- migration and going hubless -----------------------------------------

/// 2.5.5 E1: a hub-managed bot whose offer went out (P|1) and that holds a
/// live S| dials the pool only, so its s| lines are dead weight: drop them.
/// Going hubless rebuilds s| from the pool (go_hubless).
fn purge_local(state: &mut BotState) {
    if state.hubs.is_empty() || !state.pool_migrated || state.local_servers.is_empty() {
        return;
    }
    if !state.pool.iter().any(|e| !e.s.deleted) {
        return;
    }
    let n = state.local_servers.len();
    state.local_servers.clear();
    logm!(
        state,
        L_INFO,
        "[POOL] Dialing the hub's pool: dropped {} local server{} (s|)\n",
        n,
        if n == 1 { "" } else { "s" }
    );
    config::write_local_with_state_pass(state);
}

/// The local s| offer of a bot that has just met a pool hub (pool_hub_seen:
/// an N| on this link): a standalone bot given +hub, or one back from being
/// hubless.  Once per P|1.  Under opt 'h' the hub logs the hosts and takes
/// none (2.5.5 A1, D6).
fn offer_local(state: &mut BotState) -> bool {
    state.pool_migrated = true;
    if state.local_servers.is_empty() {
        config::write_local_with_state_pass(state);
        return true;
    }
    // Every local s| as an S| add stamped 0: it loses to anything a hub holds,
    // a deleted server above all (plan D15); the hub stamps an unknown one.
    let cap = MAX_SERVERS * (POOL_S_LINE_MAX + pool_rec::POOL_J_LINE_MAX);
    let mut lines = String::new();
    let mut sent = 0;
    for ls in state.local_servers.clone() {
        let parsed = pool_rec::hostport_parse(&ls).and_then(|(host, port)| {
            pool_rec::srv_uuid(POOL_DEFAULT_NET, &host, port).map(|u| (host, port, u))
        });
        let Some((host, port, uuid)) = parsed else {
            logm!(
                state,
                L_INFO,
                "[POOL] Local server '{}' is not a valid host[:port]; not offered\n",
                ls
            );
            continue;
        };
        let s = PoolSrv {
            uuid,
            net_id: POOL_DEFAULT_NET.to_string(),
            host,
            port,
            weight: 1,
            max: 0,
            state: PoolState::Ok,
            seen: String::new(),
            deleted: false,
        };
        let Some(v) = pool_rec::srv_format(&s) else {
            continue;
        };
        let line = format!("S|{v}|0\n");
        if lines.len() + line.len() >= cap {
            break;
        }
        lines.push_str(&line);
        sent += 1;
        // its setting rides with it, stamped 0: the hub takes it only when it
        // holds no record for this server at all
        if let Some(lt) = tlsrec_find(&state.local_tls, &s.uuid)
            && let Some(jv) = pool_rec::tls_format(&lt.t)
        {
            let jl = format!("J|{jv}|0\n");
            if lines.len() + jl.len() >= cap {
                break;
            }
            lines.push_str(&jl);
        }
    }
    // In frames of at most POOL_PUSH_CHUNK, split at line boundaries: the hub
    // reads one push into a MAX_BUFFER work buffer, and nothing may be cut.
    let b = lines.as_bytes();
    let mut at = 0;
    while at < b.len() {
        let mut n = b.len() - at;
        if n > POOL_PUSH_CHUNK {
            n = POOL_PUSH_CHUNK;
            while n > 0 && b[at + n - 1] != b'\n' {
                n -= 1;
            }
        }
        // a cut after '\n' is on a char boundary (ASCII byte)
        if n == 0 || !hub_client::push_lines(state, &lines[at..at + n]) {
            state.pool_migrated = false; // the next config tries again
            return false;
        }
        at += n;
    }
    logm!(
        state,
        L_INFO,
        "[POOL] Offered {} local server{} to the hub's pool\n",
        sent,
        if sent == 1 { "" } else { "s" }
    );
    config::write_local_with_state_pass(state);
    true
}

/// After a hub config: the one-time offer of local s| to the pool, then the
/// purge of them once the hub's pool is live.
pub fn after_hub_config(state: &mut BotState) {
    // pool_hub_seen, not pool_known: the cached pool proves nothing about this
    // link.
    if !state.pool_hub_seen || !state.hub_authenticated {
        return;
    }
    if !state.pool_migrated && !offer_local(state) {
        return;
    }
    purge_local(state);
}

/// True when a server of the local list has this TLS-record uuid.
fn local_tls_listed(state: &BotState, uuid: &str) -> bool {
    state.local_servers.iter().any(|ls| {
        pool_rec::hostport_parse(ls)
            .and_then(|(h, p)| pool_rec::srv_uuid(POOL_DEFAULT_NET, &h, p))
            .is_some_and(|u| u == uuid)
    })
}

/// A full table: a dormant record (of a server no longer listed) makes room for
/// the record of `uuid`, so a `verify` of a kept server is never lost.
fn local_tls_room(state: &mut BotState, uuid: &str) {
    if state.local_tls.len() >= MAX_SERVERS
        && !state.local_tls.iter().any(|r| r.t.uuid == uuid)
        && let Some(k) = (0..state.local_tls.len())
            .find(|&k| !local_tls_listed(state, &state.local_tls[k].t.uuid))
    {
        state.local_tls.remove(k);
    }
}

/// The last hub was removed: the usable pool becomes the local s| list.
pub fn go_hubless(state: &mut BotState) {
    if state.pool.is_empty() {
        // Never got a pool (an emptied one keeps its tombstones): the local
        // list is all it has.
        state.pool_migrated = false;
        servers_rebuild(state);
        return;
    }
    // PL-1: hubless, the hubs' R| order is void (an unplaced bot's is empty, a
    // placed one's leaves out servers it may use): drop it, so every eligible
    // entry is ranked by HRW, and none is persisted to the .cnf.
    state.pool_order_known = false;
    state.pool_order = Default::default();
    let r = ranked(state);
    state.local_servers.clear();
    // The server it is on first, then this bot's HRW order.
    let live = match state.irc_server_idx {
        Some(i) if state.status & S_CONNECTED != 0 && i < state.server_list.len() => {
            state.dial_uuid.get(i).cloned().unwrap_or_default()
        }
        _ => String::new(),
    };
    for pass in 0..2 {
        for &i in &r {
            if state.local_servers.len() >= MAX_SERVERS {
                break;
            }
            let is_live = !live.is_empty() && state.pool[i].s.uuid == live;
            if (pass == 0) != is_live {
                continue;
            }
            let d = entry_dial(&state.pool[i].s);
            state.local_servers.push(d);
        }
    }
    // The pool is the hub's; without one it has nothing to keep it current.
    // N| stays: it is the network check standalone too.
    // the hub's settings stay with the servers (an unset one keeps its
    // "checking" default on 6697 and its warning)
    for i in 0..state.pool_tls.len() {
        if state.pool_tls[i].t.deleted {
            continue;
        }
        let uuid = state.pool_tls[i].t.uuid.clone();
        if !local_tls_listed(state, &uuid) {
            continue;
        }
        local_tls_room(state, &uuid);
        let t = state.pool_tls[i].t.clone();
        tlsrec_put(&mut state.local_tls, MAX_SERVERS, &t, lww_next_ts(0), false);
    }
    state.pool_tls.clear();
    state.pool.clear();
    state.pool_migrated = false;
    let n = state.local_servers.len();
    logm!(
        state,
        L_INFO,
        "[POOL] Hubless: pool -> {} local server{}\n",
        n,
        if n == 1 { "" } else { "s" }
    );
    servers_rebuild(state);
}

// ---- the TLS setting of a dial slot (2.5.7) --------------------------------

/// The record for slot `idx` (None = a `jump` outside the list): a pool
/// entry's by its uuid, a local server's by the uuid derived from host:port;
/// the hub's record wins over a local one.  C `pool_slot_tls`.
pub fn slot_tls(state: &BotState, idx: Option<usize>, host: &str, port: i32) -> SlotTls {
    let mut out = SlotTls::default();
    let listed = idx.filter(|&i| i < state.server_list.len());
    let from_slot = listed
        .and_then(|i| state.dial_uuid.get(i))
        .filter(|u| !u.is_empty())
        .cloned();
    let uuid = if let Some(u) = from_slot {
        u
    } else if let Some(u) = pool_rec::srv_uuid(POOL_DEFAULT_NET, host, port) {
        // a host name or a bracketed literal, as passed
        u
    } else if let Some(i) = listed {
        // a local slot dialed or shown with its brackets taken off
        // ("2001:db8::1"): the setting is stored under the uuid of the listed
        // text "[v6]:port" (2026-12-23 #3)
        match pool_rec::hostport_parse(&state.server_list[i])
            .and_then(|(h, p)| pool_rec::srv_uuid(POOL_DEFAULT_NET, &h, p))
        {
            Some(u) => u,
            None => {
                // a setting that cannot be looked up is never "off" or "checking"
                out.have = true;
                out.mode = PoolTlsMode::Verify;
                return out;
            }
        }
    } else if !host.starts_with('[') && host.contains(':') {
        // a one-off IPv6 literal, brackets stripped
        pool_rec::srv_uuid(POOL_DEFAULT_NET, &format!("[{host}]"), port).unwrap_or_default()
    } else {
        String::new()
    };
    let mut r = None;
    if !uuid.is_empty() {
        r = tlsrec_find(&state.pool_tls, &uuid).filter(|r| !r.t.deleted);
        if r.is_none() {
            r = tlsrec_find(&state.local_tls, &uuid).filter(|r| !r.t.deleted);
        }
    }
    if let Some(r) = r {
        out.have = true;
        out.mode = r.t.mode;
        out.by_auto = r.t.by_auto;
        return out;
    }
    // no record: a server older than 2.5.7.  On the TLS default port it is
    // "checking" (TLS, any certificate, the result reported); elsewhere off
    if port == POOL_TLS_DEFAULT_PORT {
        out.checking = true;
        out.mode = PoolTlsMode::Noverify;
    } else {
        out.mode = PoolTlsMode::Off;
    }
    out
}

/// A small number that changes with the setting a dial slot has (never 0).
pub fn tls_sig(t: &SlotTls) -> u8 {
    1 + t.mode as u8 + 4 * u8::from(t.checking) + 8 * u8::from(t.have) + 16 * u8::from(t.by_auto)
}

/// `tls_sig` of the setting now in force for listed slot `idx`; None when the
/// listed text cannot be parsed (the hold then stays).
pub fn slot_tls_sig(state: &BotState, idx: usize) -> Option<u8> {
    let (h, p) = pool_rec::hostport_parse(state.server_list.get(idx)?)?;
    Some(tls_sig(&slot_tls(state, Some(idx), &h, p)))
}

/// The log / `servers` word of a slot's setting.
pub fn slot_tls_word(t: &SlotTls) -> &'static str {
    if t.checking {
        "checking"
    } else {
        pool_rec::tls_mode_name(t.mode)
    }
}

/// A certificate-check result to the hub (CMD_SERVER_REPORT, kinds tlsok /
/// tlsbad / tlsnoca / tlserr / tlsneeds), for the pool entry the bot dialed.
/// Network empty; the detail is clean printable text.  C `tls_report`.
pub fn tls_report(state: &mut BotState, entry: &str, kind: &str, reason: &str, names: &str) {
    if entry.is_empty() || state.hubs.is_empty() || !pool_rec::tls_kind_ok(kind) {
        return;
    }
    let detail = pool_rec::tls_detail_format(reason, names, pool_rec::POOL_TLS_DETAIL_MAX + 1)
        .unwrap_or_default();
    let payload = format!("{entry}|{kind}||{detail}");
    let sent = report_out(state, &payload);
    if kind != "tlsneeds" {
        state.tls_last.entry = trunc(entry, POOL_UUID_LEN + 1).to_string();
        state.tls_last.payload = payload;
        state.tls_last.sent = sent;
    }
}

/// The payload to the hub; unit tests collect it instead (no hub link here).
fn report_out(state: &mut BotState, payload: &str) -> bool {
    #[cfg(test)]
    if let Some(r) = tests::take_report_hook(payload) {
        return r;
    }
    hub_client::send_server_report(state, payload)
}

/// A new hub link: the hub (restarted, or another one) keeps check results in
/// memory only, and the bot may have dialed while no hub was up.
pub fn tls_report_hub_down(state: &mut BotState) {
    state.tls_last.sent = false;
}

#[cfg(test)]
fn tls_test_link() -> bool {
    tests::test_tls_link()
}
#[cfg(not(test))]
fn tls_test_link() -> bool {
    false
}

/// Say it again while the bot is still on that server.
fn tls_report_resend(state: &mut BotState) {
    let tls = state.irc.as_ref().is_some_and(|c| c.is_tls()) || tls_test_link();
    if state.tls_last.sent
        || state.tls_last.entry.is_empty()
        || !tls
        || state.irc_link != "up"
        || state.irc_link_entry != state.tls_last.entry
    {
        return;
    }
    let p = state.tls_last.payload.clone();
    state.tls_last.sent = report_out(state, &p);
}

// ---- +server / -server ---------------------------------------------------

/// Two typed servers are one when host (case, one trailing dot) and port
/// agree: `host`, `host:6667` and `HOST.:6667` are the same entry (review
/// PL-3).  Anything that does not parse falls back to a plain case-insensitive
/// compare.  C `pool_local_same`.
pub fn local_same(a: &str, b: &str) -> bool {
    let (Some((mut ha, pa)), Some((mut hb, pb))) =
        (pool_rec::hostport_parse(a), pool_rec::hostport_parse(b))
    else {
        return eq_ic(a, b);
    };
    if ha.len() > 1 && ha.ends_with('.') {
        ha.pop();
    }
    if hb.len() > 1 && hb.ends_with('.') {
        hb.pop();
    }
    pa == pb && eq_ic(&ha, &hb)
}

fn local_find(state: &BotState, hostport: &str) -> bool {
    state.local_servers.iter().any(|s| local_same(s, hostport))
}

/// A pool push from this bot: refused under opt h (the hub refuses it too).
fn push_ok(state: &BotState) -> Result<(), String> {
    if state.is_opt_set(OPT_HUB_ONLY_MUTATIONS) {
        return Err(
            "the server pool is managed on the hub (opt h); use the hub console 'server add/del'"
                .into(),
        );
    }
    if !state.pool_hub_seen || !state.hub_authenticated {
        return Err("no hub link with a server pool yet".into());
    }
    Ok(())
}

fn push_entry(state: &mut BotState, e: &PoolEntry) -> bool {
    let Some(v) = pool_rec::srv_format(&e.s) else {
        return false;
    };
    let line = format!("S|{}|{}\n", v, e.ts);
    hub_client::push_lines(state, &line)
}

/// +server: the local list (standalone) or an S| add pushed to the hub's
/// pool (hub-managed).  Err holds the reason for the admin.
pub fn servers_add(state: &mut BotState, hostport: &str) -> Result<(), String> {
    servers_add_tls(state, hostport, None)
}

/// False when the setting could not be stored (a bad name, or no room).
fn local_tls_set(state: &mut BotState, host: &str, port: i32, mode: PoolTlsMode) -> bool {
    let Some(uuid) = pool_rec::srv_uuid(POOL_DEFAULT_NET, host, port) else {
        return false;
    };
    local_tls_room(state, &uuid);
    let prev = tlsrec_find(&state.local_tls, &uuid).map_or(0, |r| r.ts);
    let t = PoolTls {
        uuid,
        mode,
        by_auto: false,
        deleted: false,
    };
    tlsrec_put(
        &mut state.local_tls,
        MAX_SERVERS,
        &t,
        lww_next_ts(prev),
        false,
    )
}

fn local_tls_drop(state: &mut BotState, host: &str, port: i32) {
    let Some(uuid) = pool_rec::srv_uuid(POOL_DEFAULT_NET, host, port) else {
        return;
    };
    if let Some(i) = state.local_tls.iter().position(|r| r.t.uuid == uuid) {
        state.local_tls.swap_remove(i);
    }
}

/// The wizard's / hubless local server: its setting as typed (None = off),
/// always recorded.
pub fn local_tls_set_word(state: &mut BotState, hostport: &str, word: Option<&str>) -> bool {
    let Some((host, port)) = pool_rec::hostport_parse(hostport) else {
        return false;
    };
    let mut mode = PoolTlsMode::Off;
    if let Some(w) = word.filter(|w| !w.is_empty()) {
        match pool_rec::tls_mode_parse(w) {
            Some(m) => mode = m,
            None => return false,
        }
    }
    local_tls_set(state, &host, port, mode)
}

fn push_tls(state: &mut BotState, t: &PoolTls, ts: i64) -> bool {
    let Some(v) = pool_rec::tls_format(t) else {
        return false;
    };
    let line = format!("J|{v}|{ts}\n");
    hub_client::push_lines(state, &line)
}

/// +server <host[:port]> [verify|noverify|off]: the setting typed with it
/// (None = none: plain).
pub fn servers_add_tls(
    state: &mut BotState,
    hostport: &str,
    tls: Option<&str>,
) -> Result<(), String> {
    let mut mode = PoolTlsMode::Off;
    if let Some(w) = tls {
        match pool_rec::tls_mode_parse(w) {
            Some(m) => mode = m,
            None => return Err(format!("'{w}' is not verify, noverify or off")),
        }
    }
    let Some((host, port)) = pool_rec::hostport_parse(hostport) else {
        return Err(format!("'{hostport}' is not host[:port]"));
    };
    if state.hubs.is_empty() {
        if local_find(state, hostport) {
            if tls.is_none() {
                return Err(format!("'{hostport}' is already listed"));
            }
            // a TLS word on a listed server sets its setting (the TLS alert's hint)
            if !local_tls_set(state, &host, port, mode) {
                return Err("the TLS settings table is full".into());
            }
            changed(state); // also releases a hold set under the old setting (BB-6)
            config::write_with_state_pass(state);
            return Ok(());
        }
        if state.local_servers.len() >= MAX_SERVERS {
            return Err(format!("the server list is full ({MAX_SERVERS})"));
        }
        // always written: no setting typed = plain text, 6697 included
        if !local_tls_set(state, &host, port, mode) {
            return Err("the TLS settings table is full".into());
        }
        state.local_servers.push(hostport.to_string());
        servers_rebuild(state);
        config::write_with_state_pass(state);
        return Ok(());
    }
    push_ok(state)?;
    let Some(uuid) = pool_rec::srv_uuid(POOL_DEFAULT_NET, &host, port) else {
        return Err(format!("'{hostport}' is not host[:port]"));
    };
    let ei = find(state, &uuid);
    if let Some(i) = ei
        && !state.pool[i].s.deleted
    {
        return Err(format!("'{hostport}' is already in the pool"));
    }
    if ei.is_none() && state.pool.len() >= MAX_POOL_SERVERS + MAX_POOL_TOMBS {
        return Err("the pool is full".into());
    }
    let old = ei.map(|i| state.pool[i].clone());
    let next = PoolEntry {
        s: PoolSrv {
            uuid,
            net_id: POOL_DEFAULT_NET.to_string(),
            host,
            port,
            weight: old.as_ref().map_or(1, |e| e.s.weight),
            max: old.as_ref().map_or(0, |e| e.s.max),
            state: PoolState::Ok,
            seen: String::new(),
            deleted: false,
        },
        ts: lww_next_ts(old.as_ref().map_or(0, |e| e.ts)),
    };
    if !push_entry(state, &next) {
        return Err("could not send it to the hub".into());
    }
    {
        // the setting follows the entry (S| then J|); the hub keeps it only when
        // it holds no live record, and says so by its next config
        let t = PoolTls {
            uuid: next.s.uuid.clone(),
            mode,
            by_auto: false,
            deleted: false,
        };
        let jts = lww_next_ts(tlsrec_find(&state.pool_tls, &next.s.uuid).map_or(0, |r| r.ts));
        if !push_tls(state, &t, jts) {
            return Err("could not send it to the hub".into());
        }
        tlsrec_put(
            &mut state.pool_tls,
            MAX_POOL_SERVERS + MAX_POOL_TOMBS,
            &t,
            jts,
            false,
        );
    }
    match ei {
        Some(i) => state.pool[i] = next,
        None => state.pool.push(next),
    }
    servers_rebuild(state);
    config::write_local_with_state_pass(state);
    Ok(())
}

/// -server: off the local list (standalone) or an S| delete pushed to the
/// hub's pool (hub-managed).
pub fn servers_del(state: &mut BotState, what: &str) -> Result<(), String> {
    if state.hubs.is_empty() {
        let Some(i) = state.local_servers.iter().position(|s| local_same(s, what)) else {
            return Err(format!("server '{what}' not found"));
        };
        state.local_servers.remove(i);
        if let Some((h, p)) = pool_rec::hostport_parse(what) {
            local_tls_drop(state, &h, p);
        }
        servers_rebuild(state);
        config::write_with_state_pass(state);
        return Ok(());
    }
    push_ok(state)?;
    let mut ei = None;
    if what.len() == POOL_UUID_LEN {
        ei = find(state, what);
    }
    if ei.is_none()
        && let Some((host, port)) = pool_rec::hostport_parse(what)
        && let Some(u) = pool_rec::srv_uuid(POOL_DEFAULT_NET, &host, port)
    {
        ei = find(state, &u);
    }
    let Some(i) = ei.filter(|&i| !state.pool[i].s.deleted) else {
        return Err(format!("server '{what}' is not in the pool"));
    };
    if entry_eligible(&state.pool[i]) && eligible_count(state) <= 1 {
        let h = &state.pool[i].s.host;
        return Err(format!(
            "{h} is the last usable server of network {POOL_DEFAULT_NET} -- removing it could take all \
bots off IRC; add another first, or use the hub console 'server del {h} force'"
        ));
    }
    let mut next = state.pool[i].clone();
    next.s.deleted = true;
    next.ts = lww_next_ts(state.pool[i].ts);
    if !push_entry(state, &next) {
        return Err("could not send it to the hub".into());
    }
    state.pool[i] = next;
    servers_rebuild(state);
    config::write_local_with_state_pass(state);
    Ok(())
}

/// The pool changed (hub config): wrong-network holds go, list rebuilt.
pub fn changed(state: &mut BotState) {
    // A new N| or a cleared entry may make a wrong-network server right: the
    // next connect checks it again.
    let n = state.server_list.len().min(state.server_blocks.len());
    for b in &mut state.server_blocks[..n] {
        if b.kind == ServerBlockKind::WrongNet {
            *b = ServerBlock::default();
        }
    }
    servers_rebuild(state);
    // 2026-12-23 #8: a TLS hold belongs to the setting it was set under.  A
    // slot whose setting changed (the admin corrected tls=) is released; every
    // other hold, and the other fields of this one, stay.
    for i in 0..state.server_list.len().min(state.server_blocks.len()) {
        let k = state.server_blocks[i].kind;
        if k != ServerBlockKind::Tls && k != ServerBlockKind::NeedsTls {
            continue;
        }
        // a text that cannot be parsed keeps its hold, as in C
        if slot_tls_sig(state, i).is_none_or(|sig| sig == state.server_blocks[i].tls_sig) {
            continue;
        }
        let b = &mut state.server_blocks[i];
        b.kind = ServerBlockKind::None;
        b.until = 0;
        b.strikes = 0;
        b.reason.clear();
        b.tls_sig = 0;
    }
}

// ---- the NETWORK= check (plan §5.4) --------------------------------------

/// Armed at 001, decided at 376/422 or after NETCHECK_WAIT; channel joins
/// wait for it to pass.
pub fn netcheck_arm(state: &mut BotState) {
    state.net_check = 1;
    state.net_check_deadline = now() + NETCHECK_WAIT;
}

pub fn netcheck_passed(state: &BotState) -> bool {
    state.net_check == 2
}

fn netcheck_report(state: &mut BotState, kind: &str) {
    // a local server or a jump: no pool entry to report on
    let Some(i) = entry_of_slot(state, state.irc_server_idx) else {
        return;
    };
    let mut srv = state.actual_server_name.clone();
    if !server_name_ok(&srv) {
        logm!(
            state,
            L_INFO,
            "[POOL] Server name '{}' is not a host name: reported without it\n",
            trunc(&srv, 64)
        );
        srv.clear();
    }
    let payload = format!(
        "{}|{}|{}|{}",
        state.pool[i].s.uuid, kind, state.isup.network, srv
    );
    hub_client::send_server_report(state, &payload);
}

/// The server's own 004 name as a report field: a hostname's bytes only
/// ([A-Za-z0-9.-_]), never a '|' or ',' that would shift the hub's fields
/// (2.5.5 A3).  Anything else is sent empty (the hub shows the entry's host).
pub(crate) fn server_name_ok(s: &str) -> bool {
    s.len() <= 255
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

// ---- the link proof --------------------------------------------------------
// The server says another NETWORK=, but it may be ours misconfigured.  Ask
// the server which trusted bots it can see (ISON); up to NETPROOF_PEERS of
// them get a sealed ~B2 NETPROBE <nonce> <our nick> (over the hub relay, else
// IRC; 2.5.6 peers take it over IRC only).  A peer on a verified
// server WHOISes us and answers NETPROBE-OK <nonce> <server it sees us on>:
// our own server name there proves the two servers are one network (a relay
// bridge can forward messages, but our client is in no WHOIS on a network it
// is not on).  Proven: used for this connection, reported "linked"; never
// persisted.  Not within NETPROOF_WAIT: the hold, as before.

fn netproof_start(state: &mut BotState) -> bool {
    if state.hubs.is_empty() || state.trusted_bots.is_empty() {
        return false;
    }
    let mut rnd = [0u8; NETPROOF_NONCE_HEX / 2];
    if !crate::crypto::random_bytes(&mut rnd) {
        return false;
    }
    let mut line = String::from("ISON");
    for t in &state.trusted_bots {
        let nick = crate::cstr::mask_nick(&t.mask, MAX_NICK);
        if nick.is_empty() || line.len() + 1 + nick.len() >= 400 {
            continue;
        }
        line.push(' ');
        line.push_str(nick);
    }
    if line.len() == 4 {
        return false;
    }
    state.netproof_nonce = rnd.iter().map(|b| format!("{b:02x}")).collect();
    state.netproof_ison_done = false;
    state.net_check = 3;
    state.netproof_deadline = now() + NETPROOF_WAIT;
    let srv = if state.actual_server_name.is_empty() {
        "server".to_string()
    } else {
        state.actual_server_name.clone()
    };
    let (net, expected) = (state.isup.network.clone(), state.pool_net.name.clone());
    logm!(
        state,
        L_INFO,
        "[POOL] {} says NETWORK={}, expected {}: proving the link through other bots\n",
        srv,
        net,
        expected
    );
    ircf!(state, "{}\r\n", line);
    true
}

/// 303 RPL_ISON while proving: the trusted bots this server sees.
pub fn netproof_ison(state: &mut BotState, nicks: &str) {
    // first 303 of this proof only: a server repeating 303 cannot make our
    // peers flood WHOIS and NETPROBE-OK (review 2026-12-17 RPL-1)
    if state.net_check != 3 || std::mem::replace(&mut state.netproof_ison_done, true) {
        return;
    }
    let nonce = state.netproof_nonce.clone();
    let mut sent = 0;
    for n in nicks.split([' ', ':']).filter(|n| !n.is_empty()) {
        if sent >= NETPROOF_PEERS {
            break;
        }
        if crate::cstr::irc_eq(n, &state.current_nick) {
            continue;
        }
        // only a bot with a key is sent to (the send drops the rest silently):
        // count a probe only when one goes out (PL-4)
        let keyed = crate::auth::trusted_bot_by_nick(state, n)
            .map(|i| &state.trusted_bots[i])
            .is_some_and(|tb| tb.has_pub && !tb.uuid.is_empty());
        if !keyed {
            continue;
        }
        // 2.5.7: over the hub relay when the peer is on a hub (else
        // PRIVMSG).  Our mask here is not on the mesh yet -- held until this
        // server passes (2.5.5 F1) -- so a PRIVMSG from it is dropped as from
        // a stranger after any mask change.  The relay names us by uuid; our
        // nick goes along for the WHOIS, which is the proof (its server and,
        // PL-2, the host the hub knows for us).
        let me = state.current_nick.clone();
        crate::bot_comms::send_command(state, n, &format!("NETPROBE {nonce} {me}"));
        sent += 1;
    }
    if sent == 0 {
        let srv = state.actual_server_name.clone();
        logm!(
            state,
            L_INFO,
            "[POOL] No trusted bot is visible from {} to prove it\n",
            srv
        );
    }
}

/// Our own server's NETWORK= is the pool's (not merely proven linked: a
/// proof never vouches for another).
fn netcheck_ok_here(state: &BotState) -> bool {
    !state.isup.network.is_empty()
        && state.pool_known
        && pool_rec::net_matches(&state.pool_net, &state.isup.network)
}

fn nonce_ok(s: &str) -> bool {
    s.len() == NETPROOF_NONCE_HEX
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A peer asks (over IRC, sealed): WHOIS it, if our own server is verified.
pub fn netproof_probe(state: &mut BotState, from_nick: &str, nonce: &str) {
    if !nonce_ok(nonce) || state.net_check != 2 || !netcheck_ok_here(state) {
        return;
    }
    // an overlong nick is refused, not cut: the WHOIS goes to the full nick
    // and a cut one would never match its 311/312 (RPL-8)
    if from_nick.len() >= MAX_NICK {
        return;
    }
    let t = now();
    state.netprobe_pend.retain(|(_, _, until, _)| t <= *until);
    // one pending probe per prober and per nonce: a repeat is not answered
    // again (RPL-1)
    if state
        .netprobe_pend
        .iter()
        .any(|(n, p, _, _)| crate::cstr::irc_eq(p, from_nick) || n == nonce)
    {
        return;
    }
    if state.netprobe_pend.len() >= NETPROOF_PEND {
        return; // busy: the prober asks others too
    }
    state.netprobe_pend.push((
        nonce.to_string(),
        from_nick.to_string(),
        t + NETPROOF_WAIT,
        String::new(),
    ));
    ircf!(state, "WHOIS {}\r\n", from_nick);
}

/// 311 RPL_WHOISUSER while answering a link probe: the prober's ident@host.
pub fn netproof_whois_user(state: &mut BotState, nick: &str, user: &str, host: &str) {
    for p in state.netprobe_pend.iter_mut() {
        if p.2 == 0 || !crate::cstr::irc_eq(&p.1, nick) {
            continue;
        }
        let seen = format!("{user}@{host}");
        if seen.len() >= MAX_MASK_LEN {
            continue;
        }
        // one token, no control bytes: it goes into a ~B2 line
        if seen.bytes().all(|c| c > 0x20 && c != 0x7f) {
            p.3 = seen;
        }
    }
}

/// 312 RPL_WHOISSERVER: answer a pending probe with the server we see.
pub fn netproof_whois_server(state: &mut BotState, nick: &str, server: &str) {
    let mine: Vec<(String, String)> = state
        .netprobe_pend
        .iter()
        .filter(|(_, p, until, _)| *until != 0 && crate::cstr::irc_eq(p, nick))
        .map(|(n, _, _, seen)| (n.clone(), seen.clone()))
        .collect();
    state
        .netprobe_pend
        .retain(|(_, p, _, _)| !crate::cstr::irc_eq(p, nick));
    // 2.5.5 F1: our own server and the ident@host we see it on, so the prober
    // (and its hub's log) can tell a relayed probe from a real one.
    let own = if server_name_ok(&state.actual_server_name) {
        state.actual_server_name.clone()
    } else {
        "?".to_string()
    };
    for (nonce, seen) in mine {
        let seen = if seen.is_empty() { "?" } else { seen.as_str() };
        crate::bot_comms::send_command_irc(
            state,
            nick,
            &format!("NETPROBE-OK {nonce} {server} {own} {seen}"),
        );
    }
}

/// The host part of a NETPROBE-OK "seen" (after its last '@'), or None.
fn seen_host_part(seen: Option<&str>) -> Option<&str> {
    seen.and_then(|s| s.rfind('@').map(|at| &s[at + 1..]))
}

/// That host, bounded: None when there is none, it is too long, or it is '?'
/// (the peer saw no 311).  Its shape is addr_host_matches' to judge (an IP
/// literal or a DNS name, anything else never matches).
fn seen_host(seen: Option<&str>) -> Option<&str> {
    let h = seen_host_part(seen)?;
    (!h.is_empty() && h.len() <= pool_rec::POOL_DNS_NAME_MAX && h != "?").then_some(h)
}

/// An IRC-supplied text for the log: printable ASCII only, cut to 63 bytes
/// (the C 64-byte buffer).
fn log_safe(input: Option<&str>) -> String {
    let out: String = input
        .unwrap_or("?")
        .bytes()
        .take(63)
        .map(|c| if c > 0x20 && c < 0x7f { c as char } else { '?' })
        .collect();
    if out.is_empty() { "?".to_string() } else { out }
}

/// The vhost when it is an IP literal ("" otherwise).
fn vhost_ip(state: &BotState) -> &str {
    if pool_rec::ip_ok(&state.vhost) {
        &state.vhost
    } else {
        ""
    }
}

/// A peer's answer: our own server, seen from a verified one, is the proof.
pub fn netproof_ok(
    state: &mut BotState,
    nonce: &str,
    server: Option<&str>,
    by: &str,
    by_server: Option<&str>,
    seen: Option<&str>,
) {
    // the nonce is our unanswered challenge: compared in constant time
    if state.net_check != 3
        || !nonce_ok(nonce)
        || state.netproof_nonce.len() != NETPROOF_NONCE_HEX
        || !crate::crypto::ct_eq(nonce.as_bytes(), state.netproof_nonce.as_bytes())
    {
        return;
    }
    let mine = state.actual_server_name.clone();
    match server {
        Some(s) if eq_ic(s, &mine) => {}
        other => {
            logm!(
                state,
                L_INFO,
                "[POOL] {} sees me on {}, not {}: no proof\n",
                by,
                other.unwrap_or("?"),
                mine
            );
            return;
        }
    }
    // 2.5.7 PL-2: a rogue server can take our server's name (004), so the
    // peer must also see us at an address our hub learned outside IRC.  A
    // mismatch, a '?' or a cloak is no proof: the deadline holds us off.
    if state.hub_addr_known {
        let ok = seen_host(seen)
            .is_some_and(|h| pool_rec::addr_host_matches(&state.hub_addr, vhost_ip(state), h));
        if !ok {
            let shown = log_safe(seen_host_part(seen));
            let txt = addr_text(&state.hub_addr);
            let vh = vhost_ip(state).to_string();
            logm!(
                state,
                L_INFO,
                "[POOL] WARNING: {} sees me as host {}, which matches none of the addresses my \
                 hub knows for me ({}{}{}): no proof\n",
                by,
                shown,
                txt,
                if vh.is_empty() { "" } else { ", vhost " },
                vh
            );
            return;
        }
    } else if !state.hub_addr_legacy_noted {
        state.hub_addr_legacy_noted = true;
        logm!(
            state,
            L_INFO,
            "[POOL] No hub address yet: network proof uses the server name only\n"
        );
    }
    state.net_check = 2;
    state.netproof_nonce.clear();
    let (net, expected) = (state.isup.network.clone(), state.pool_net.name.clone());
    logm!(
        state,
        L_INFO,
        "[POOL] {} says NETWORK={}; linked to {} (proven by {} on {}, who sees me as {}): using it\n",
        mine,
        net,
        expected,
        by,
        by_server.filter(|s| !s.is_empty()).unwrap_or("?"),
        seen.filter(|s| !s.is_empty()).unwrap_or("?")
    );
    netcheck_report(state, "linked");
    if state.own_mask_held {
        hub_client::sync_hostmask(state);
    }
}

fn netcheck_decide(state: &mut BotState) {
    let net = state.isup.network.clone();
    let learned = state.pool_known && !state.pool_net.name.is_empty();
    if !learned || (!net.is_empty() && pool_rec::net_matches(&state.pool_net, &net)) {
        state.net_check = 2;
        if !learned && !net.is_empty() && state.hubs.is_empty() {
            // Standalone: learn the network locally, then lock it (plan D6).
            state.pool_net = PoolNet {
                net_id: POOL_DEFAULT_NET.to_string(),
                label: POOL_DEFAULT_NET.to_string(),
                name: net.clone(),
                pace_gap: pool_rec::POOL_PACE_GAP_DEFAULT,
                ..PoolNet::default()
            };
            state.pool_net_ts = now();
            state.pool_known = true;
            logm!(state, L_INFO, "[POOL] Network learned: {}\n", net);
            config::write_local_with_state_pass(state);
        }
        // ok, with the name the hub learns it from; no token while nothing is
        // learned is fine and says nothing (the hub would count "unverified"
        // as a strike against the entry).
        if !net.is_empty() {
            netcheck_report(state, "ok");
        }
        if state.own_mask_held {
            hub_client::sync_hostmask(state);
        }
        return;
    }
    // The wrong network, or none named once one is known: prove the link
    // first when trusted bots can vouch for it, else off at once.
    if !net.is_empty() && netproof_start(state) {
        return;
    }
    netcheck_hold(state);
}

/// Decide the NETWORK= check again (the live link just mapped to a pool entry).
pub fn netcheck_recheck(state: &mut BotState) {
    netcheck_decide(state);
}

/// Off this server for WRONGNET_HOLD: its NETWORK= is not ours, unproven.
fn netcheck_hold(state: &mut BotState) {
    let net = state.isup.network.clone();
    let idx = state.irc_server_idx;
    let srv = if state.actual_server_name.is_empty() {
        "server".to_string()
    } else {
        state.actual_server_name.clone()
    };
    let expected = state.pool_net.name.clone();
    logm!(
        state,
        L_INFO,
        "[POOL] {} says NETWORK={}, expected {}: wrong network, disconnecting\n",
        srv,
        if net.is_empty() {
            "(none)"
        } else {
            net.as_str()
        },
        expected
    );
    netcheck_report(
        state,
        if net.is_empty() {
            "unverified"
        } else {
            "wrongnet"
        },
    );
    if let Some(i) = idx
        && i < state.server_list.len()
        && i < state.server_blocks.len()
    {
        let b = &mut state.server_blocks[i];
        b.kind = ServerBlockKind::WrongNet;
        b.until = now() + WRONGNET_HOLD;
        b.reason = if net.is_empty() {
            "(no NETWORK=)".to_string()
        } else {
            net
        };
    }
    ircf!(state, "QUIT :wrong network\r\n");
    irc_client::disconnect(state);
}

pub fn netcheck_end_of_motd(state: &mut BotState) {
    if state.net_check == 1 {
        netcheck_decide(state);
    }
}

pub fn netcheck_tick(state: &mut BotState) {
    if state.net_check == 1 && now() >= state.net_check_deadline {
        netcheck_decide(state);
    }
    if state.net_check == 3 && now() >= state.netproof_deadline {
        let srv = state.actual_server_name.clone();
        logm!(
            state,
            L_INFO,
            "[POOL] No trusted bot proved {} linked within {} s\n",
            srv,
            NETPROOF_WAIT
        );
        state.netproof_nonce.clear();
        netcheck_hold(state);
    }
}

// ---- the IRC link state to the hub (CMD_BOT_IRC_LINK) --------------------

fn link_send(state: &mut BotState) {
    if state.irc_link.is_empty() {
        return;
    }
    // 4th field: the server's 005 NETWORK= (bot show), "-" until it is in;
    // a hub reading three fields stops before it.  5th field (2.5.5): why an
    // up link is off the order's first, "-" for none.
    let why = if state.irc_link == "up" && !state.irc_link_why.is_empty() {
        state.irc_link_why.as_str()
    } else {
        "-"
    };
    let payload = format!(
        "{}|{}|{}|{}|{why}",
        POOL_DEFAULT_NET,
        if state.irc_link_entry.is_empty() {
            "-"
        } else {
            state.irc_link_entry.as_str()
        },
        state.irc_link,
        if state.isup.network.is_empty() {
            "-"
        } else {
            state.isup.network.as_str()
        }
    );
    if payload == state.irc_link_sent {
        return;
    }
    if hub_client::send_irc_link(state, &payload) {
        state.irc_link_sent = payload;
    }
}

/// The IRC link changed (connecting with the entry, up, down, idle); sent to
/// the hub when it takes it.  `entry` None keeps the last one.
pub fn link_note(state: &mut BotState, link: &str, entry: Option<&str>) {
    state.irc_link = trunc(link, 12).to_string();
    if link == "up" {
        state.irc_link_why = state.dial_why.clone();
    } else {
        state.irc_link_why.clear();
    }
    if let Some(e) = entry {
        state.irc_link_entry = trunc(e, POOL_UUID_LEN + 1).to_string();
    }
    link_send(state);
}

/// After a fresh hub link (its config): the link state again.
pub fn link_resend(state: &mut BotState) {
    link_send(state);
    tls_report_resend(state);
}

// ---- the pick: the order, held slots out, the pace gap --------------------

/// The first slot to dial: slots are in dial order (servers_rebuild).  A
/// slot held by a ban or throttle is out; one dialed less than the R| pace
/// gap ago is out too (the second value says when the first one is back);
/// one whose last attempt failed lately goes after every other one.  None =
/// nothing to dial now.
/// The next free slot of the bot's own order after the one it is on, skipping
/// held servers and wrapping back to the first at the end (BB-7).
pub fn next_slot(state: &BotState, now: i64) -> Option<usize> {
    let n = state.server_list.len().min(state.server_blocks.len());
    let cur = state.irc_server_idx.filter(|&c| c < n)?;
    if n < 2 {
        return None;
    }
    (1..n).map(|k| (cur + k) % n).find(|&i| {
        let b = &state.server_blocks[i];
        b.kind != ServerBlockKind::BannedPerm && !(b.kind != ServerBlockKind::None && b.until > now)
    })
}

pub fn pick_slot(state: &BotState, now: i64) -> (Option<usize>, i64) {
    let gap = if state.pool_order_known {
        i64::from(state.pool_order.gap)
    } else {
        0
    };
    let mut lagging: Option<usize> = None;
    let mut soonest = 0i64;
    let n = state.server_list.len().min(state.server_blocks.len());
    for (i, b) in state.server_blocks.iter().enumerate().take(n) {
        if b.kind == ServerBlockKind::BannedPerm {
            continue;
        }
        let mut back = 0i64;
        if b.kind != ServerBlockKind::None && b.until > now {
            back = b.until;
        }
        if gap > 0 && b.last_dial != 0 && now - b.last_dial < gap && b.last_dial + gap > back {
            back = b.last_dial + gap;
        }
        if back != 0 {
            if soonest == 0 || back < soonest {
                soonest = back;
            }
            continue;
        }
        if b.last_fail != 0 && now - b.last_fail < POOL_FAIL_AVOID {
            if lagging.is_none() {
                lagging = Some(i);
            }
            continue;
        }
        return (Some(i), soonest);
    }
    (lagging, soonest)
}

/// pool_dial_why(): why this dial is not slot 0, the first server of the
/// order (2.5.5, CMD_BOT_IRC_LINK field 5): an operator's jump or a bot
/// move, else what held slot 0 at the pick.  "" = slot 0, or no order to be
/// off.
pub fn dial_why(
    state: &mut BotState,
    pick: Option<usize>,
    once: bool,
    jumped: Option<usize>,
    now: i64,
) {
    let mut w = "";
    if once || jumped.is_some() {
        w = if once || state.jump_why.is_empty() {
            "jump"
        } else {
            state.jump_why
        };
        if !once && jumped == Some(0) {
            w = ""; // moved or jumped onto the first
        }
    } else if pick.is_some_and(|p| p > 0)
        && !state.hubs.is_empty()
        && state.pool_order_known
        && let Some(b) = state.server_blocks.first()
    {
        let gap = i64::from(state.pool_order.gap);
        let banned = matches!(
            b.kind,
            ServerBlockKind::Banned | ServerBlockKind::BannedTemp
        );
        w = if b.kind == ServerBlockKind::BannedPerm || (banned && b.until > now) {
            "banned"
        } else if b.kind == ServerBlockKind::Throttled && b.until > now {
            "throttled"
        } else if b.kind == ServerBlockKind::WrongNet && b.until > now {
            "wrongnet"
        } else if gap > 0 && b.last_dial != 0 && now - b.last_dial < gap {
            "paced"
        } else if b.last_fail != 0 && now - b.last_fail < POOL_FAIL_AVOID {
            "failed"
        } else {
            ""
        };
    }
    state.jump_why = "";
    state.dial_why = w.to_string();
}

/// The hub's new R| order, logged (hub_client.c's 'R' line).
pub fn log_order(state: &mut BotState) {
    let o = &state.pool_order;
    if o.ids.is_empty() {
        let generation = o.generation;
        let why = order_empty_why(state);
        logm!(
            state,
            L_INFO,
            "[POOL] Server order from the hub: {} (gen {:08x})\n",
            why,
            generation
        );
        return;
    }
    let (n, first, slot, slots, generation) = (
        o.ids.len(),
        o.ids[0].clone(),
        o.slot + 1,
        o.slots,
        o.generation,
    );
    logm!(
        state,
        L_INFO,
        "[POOL] Server order from the hub: {} server{}, first {}, slot {} of {} (gen {:08x})\n",
        n,
        if n == 1 { "" } else { "s" },
        first,
        slot,
        slots,
        generation
    );
}

/// bot move <bot> server <s>: go to that pool entry now (one bot, so no
/// burst); the R| order may move it back at its next rebalance.  C
/// `pool_move_to_entry`.
pub fn move_to_entry(state: &mut BotState, entry: &str) -> bool {
    if state.hubs.is_empty() || entry.is_empty() {
        return false;
    }
    let to = (0..state.server_list.len()).find(|&i| {
        state.dial_uuid.get(i).is_some_and(|d| d == entry)
            && state
                .server_blocks
                .get(i)
                .is_none_or(|b| b.kind != ServerBlockKind::BannedPerm)
    });
    let Some(to) = to else {
        return false;
    };
    let connected = state.status & S_CONNECTED != 0;
    if connected && state.irc_server_idx == Some(to) {
        return false;
    }
    let dial = state.server_list[to].clone();
    logm!(
        state,
        L_INFO,
        "[POOL] Moving to {} (bot move from the hub console)\n",
        dial
    );
    state.current_server_index = to;
    state.jump_slot1 = to + 1;
    state.jump_why = "move";
    if connected {
        ircf!(state, "QUIT :Moving servers\r\n");
        irc_client::disconnect(state);
    }
    true
}

/// CMD_BOT_MOVE (`server rebalance force`): onto the order's first server
/// (QUIT + redial); false when already there or there is no order.
pub fn move_to_first(state: &mut BotState) -> bool {
    if state.hubs.is_empty() || !state.pool_order_known || (state.status & S_CONNECTED) == 0 {
        return false;
    }
    // unplaced (2.5.5, an empty order): no server has room for this host
    // under maxperhost; a forced rebalance takes the bot off IRC until a new
    // order
    if state.pool_order.ids.is_empty() {
        let why = order_empty_why(state);
        logm!(
            state,
            L_INFO,
            "[POOL] Rebalance: {}, leaving IRC until a server has room\n",
            why
        );
        ircf!(state, "QUIT :Leaving: server cap for this host\r\n");
        irc_client::disconnect(state);
        return true;
    }
    let on = state
        .irc_server_idx
        .and_then(|c| state.dial_uuid.get(c))
        .cloned()
        .unwrap_or_default();
    // the first entry of the order this bot can dial
    let to = state.pool_order.ids.iter().find_map(|id| {
        (0..state.server_list.len()).find(|&i| state.dial_uuid.get(i).is_some_and(|d| d == id))
    });
    let Some(to) = to else {
        return false;
    };
    if on == state.dial_uuid[to] {
        return false;
    }
    let dial = state.server_list[to].clone();
    logm!(
        state,
        L_INFO,
        "[POOL] Rebalance: moving to {}, the first server of my order\n",
        dial
    );
    state.current_server_index = to;
    state.jump_slot1 = to + 1;
    state.jump_why = "move";
    ircf!(state, "QUIT :Rebalancing servers\r\n");
    irc_client::disconnect(state);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    thread_local! {
        /// payloads "sent to the hub" by tls_report, and whether the hub link takes them
        static OUT: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
        static LINK_OK: Cell<bool> = const { Cell::new(true) };
        static TLS_LINK: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn take_report_hook(payload: &str) -> Option<bool> {
        OUT.with(|o| {
            o.borrow_mut().as_mut().map(|v| {
                let ok = LINK_OK.with(Cell::get);
                if ok {
                    v.push(payload.to_string());
                }
                ok
            })
        })
    }
    pub(super) fn test_tls_link() -> bool {
        TLS_LINK.with(Cell::get)
    }

    fn mkstate() -> BotState {
        let mut s = BotState::for_test();
        s.retired = true; // no config file is written from a unit test
        s
    }

    fn uuid_of(host: &str, port: i32) -> String {
        pool_rec::srv_uuid(POOL_DEFAULT_NET, host, port).unwrap()
    }

    fn jline(uuid: &str, mode: &str, by: &str, op: &str, ts: i64) -> String {
        format!("{uuid}|{mode}|{by}|{op}|{ts}")
    }

    fn one_slot(s: &mut BotState, hostport: &str, uuid: &str) {
        s.server_list = vec![hostport.to_string()];
        s.dial_uuid = vec![uuid.to_string()];
    }

    fn slot(s: &BotState, host: &str, port: i32) -> SlotTls {
        slot_tls(s, Some(0), host, port)
    }

    /// tls1222_bot_probe records()
    #[test]
    fn tls_records_ingest_and_bounds() {
        let mut s = mkstate();
        let u = uuid_of("irc.example.net", 6697);
        // newer or equal replaces, older is kept
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "verify", "admin", "add", 100)
        ));
        assert_eq!(s.pool_tls.len(), 1);
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "off", "admin", "add", 50)
        ));
        assert_eq!(s.pool_tls[0].t.mode, PoolTlsMode::Verify);
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "noverify", "auto", "add", 100)
        ));
        assert!(s.pool_tls[0].t.mode == PoolTlsMode::Noverify && s.pool_tls[0].t.by_auto);
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "off", "admin", "add", 200)
        ));
        assert!(s.pool_tls[0].t.mode == PoolTlsMode::Off && s.pool_tls.len() == 1);
        // malformed: refused, nothing stored
        for bad in ["", "x|1", "nope|verify|admin|add|5", "||||", "x"] {
            assert!(!ingest_line(&mut s, b'J', bad), "{bad:?}");
        }
        assert!(!ingest_line(
            &mut s,
            b'J',
            &jline(&u, "verify", "admin", "add", -3)
        ));
        assert!(!ingest_line(
            &mut s,
            b'J',
            &format!("{u}|verify|admin|add|99999999999999999999999")
        ));
        assert!(!ingest_line(
            &mut s,
            b'J',
            &format!("{u}|verify|admin|add|12x")
        ));
        assert_eq!(s.pool_tls.len(), 1);
        // the table is bounded
        let mut took = 0;
        for i in 0..MAX_POOL_SERVERS + MAX_POOL_TOMBS + 10 {
            let nu = format!("{:08x}-2222-4333-8444-555555555555", i + 1);
            took += usize::from(ingest_line(
                &mut s,
                b'J',
                &jline(&nu, "off", "admin", "add", 10),
            ));
        }
        assert_eq!(s.pool_tls.len(), MAX_POOL_SERVERS + MAX_POOL_TOMBS);
        assert_eq!(took, MAX_POOL_SERVERS + MAX_POOL_TOMBS - 1);
        // clear drops the hub's records, keeps the local ones
        assert!(local_tls_ingest(
            &mut s,
            "11111111-2222-4333-8444-555555555555|verify|admin|add|7"
        ));
        clear(&mut s);
        assert!(s.pool_tls.is_empty() && s.local_tls.len() == 1);
        assert!(!local_tls_ingest(&mut s, "garbage|1"));
    }

    /// tls1222_bot_probe cnf_roundtrip()
    #[test]
    fn tls_cnf_roundtrip() {
        let mut s = mkstate();
        let u = uuid_of("irc.example.net", 6697);
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "noverify", "auto", "add", 1)
        ));
        let u2 = uuid_of("irc2.example.net", 9999);
        assert!(local_tls_ingest(
            &mut s,
            &jline(&u2, "verify", "admin", "add", 55)
        ));
        let buf = format_lines(&s).unwrap();
        assert!(buf.starts_with("J|") && !buf.contains("\nJ|"));
        assert!(buf.contains("|noverify|auto|add|1\n"));
        assert!(buf.contains("\nj|") && buf.contains("|verify|admin|add|55\n"));
        let mut t = mkstate();
        for line in buf.lines() {
            assert_eq!(line.as_bytes()[1], b'|');
            match line.as_bytes()[0] {
                b'J' => assert!(ingest_line(&mut t, b'J', &line[2..])),
                b'j' => assert!(local_tls_ingest(&mut t, &line[2..])),
                _ => {}
            }
        }
        assert!(t.pool_tls.len() == 1 && t.local_tls.len() == 1);
        assert!(t.pool_tls[0].t.mode == PoolTlsMode::Noverify && t.pool_tls[0].t.by_auto);
        assert_eq!(t.pool_tls[0].ts, 1);
        assert!(t.local_tls[0].t.mode == PoolTlsMode::Verify && t.local_tls[0].ts == 55);
    }

    /// tls1222_bot_probe slot_modes()
    #[test]
    fn tls_slot_modes() {
        let mut s = mkstate();
        let t = slot(&s, "irc.example.net", 6697);
        assert!(t.checking && !t.have && t.mode == PoolTlsMode::Noverify);
        assert_eq!(slot_tls_word(&t), "checking");
        let t = slot(&s, "irc.example.net", 6667);
        assert!(!t.checking && !t.have && t.mode == PoolTlsMode::Off);
        assert_eq!(slot_tls_word(&t), "off");
        assert_eq!(slot(&s, "irc.example.net", 9999).mode, PoolTlsMode::Off);
        // a hub's record, by the slot's pool uuid, on any port
        let u = uuid_of("irc.example.net", 9999);
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "verify", "admin", "add", 10)
        ));
        one_slot(&mut s, "irc.example.net:9999", &u);
        let t = slot(&s, "irc.example.net", 9999);
        assert!(t.have && t.mode == PoolTlsMode::Verify && !t.checking);
        assert_eq!(slot_tls_word(&t), "verify");
        // off on 6697 is off: the setting, not the port, decides
        let u = uuid_of("irc.example.net", 6697);
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "off", "admin", "add", 10)
        ));
        s.dial_uuid[0] = u.clone();
        let t = slot(&s, "irc.example.net", 6697);
        assert!(t.have && t.mode == PoolTlsMode::Off && !t.checking);
        // an automatic noverify keeps its mark
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "noverify", "auto", "add", 11)
        ));
        let t = slot(&s, "irc.example.net", 6697);
        assert!(t.mode == PoolTlsMode::Noverify && t.by_auto && !t.checking);
        // a tombstone is no setting: back to the default
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "noverify", "auto", "del", 12)
        ));
        let t = slot(&s, "irc.example.net", 6697);
        assert!(!t.have && t.checking);
        // a local slot (no pool uuid): its j| record by host:port
        s.dial_uuid[0].clear();
        let u = uuid_of("other.example.net", 6667);
        assert!(local_tls_ingest(
            &mut s,
            &jline(&u, "noverify", "admin", "add", 3)
        ));
        let t = slot(&s, "other.example.net", 6667);
        assert!(t.have && t.mode == PoolTlsMode::Noverify);
        let t = slot(&s, "other.example.net", 6668);
        assert!(!t.have && t.mode == PoolTlsMode::Off);
        // a jump outside the list (no slot) still gets the default for its port
        assert!(slot_tls(&s, None, "elsewhere.example.net", 6697).checking);
        assert_eq!(
            slot_tls(&s, None, "elsewhere.example.net", 6667).mode,
            PoolTlsMode::Off
        );
        // a hub's record wins over a local one for the same server
        let u = uuid_of("both.example.net", 6697);
        assert!(local_tls_ingest(
            &mut s,
            &jline(&u, "off", "admin", "add", 1)
        ));
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&u, "verify", "admin", "add", 1)
        ));
        let t = slot_tls(&s, None, "both.example.net", 6697);
        assert!(t.have && t.mode == PoolTlsMode::Verify);
    }

    /// fix1223_bot_pool_probe ipv6(): a listed IPv6 literal dialed or shown with its
    /// brackets taken off finds its record; one-off literals too; a listed text that
    /// cannot be parsed is "verify", never off / checking
    #[test]
    fn tls_listed_ipv6_literal_finds_its_record() {
        let mut s = mkstate();
        let local = "[2001:db8::1]:6697";
        s.local_servers = vec![local.into()];
        assert!(local_tls_set_word(&mut s, local, Some("verify")));
        servers_rebuild(&mut s);
        assert_eq!(s.server_list, vec![local.to_string()]);
        // as passed (brackets kept) and with the brackets stripped
        for h in ["[2001:db8::1]", "2001:db8::1"] {
            let t = slot_tls(&s, Some(0), h, 6697);
            assert!(
                t.have && t.mode == PoolTlsMode::Verify && !t.checking,
                "{h}"
            );
        }
        // a one-off literal (no slot), brackets stripped
        assert!(local_tls_set_word(
            &mut s,
            "[2001:db8::2]:6667",
            Some("noverify")
        ));
        let t = slot_tls(&s, None, "2001:db8::2", 6667);
        assert!(t.have && t.mode == PoolTlsMode::Noverify);
        // not listed, no record: the default for its port
        assert!(slot_tls(&s, None, "2001:db8::3", 6697).checking);
        assert_eq!(
            slot_tls(&s, None, "2001:db8::3", 6667).mode,
            PoolTlsMode::Off
        );
        // a listed text that cannot be parsed: verify
        s.server_list = vec!["bad host:6697".into()];
        s.dial_uuid = vec![String::new()];
        let t = slot_tls(&s, Some(0), "bad host", 6697);
        assert!(t.have && t.mode == PoolTlsMode::Verify && !t.checking);
    }

    /// fix1223_bot_pool_probe hold(): a TLS hold goes when that slot's setting changes
    #[test]
    fn tls_hold_released_when_the_setting_changed() {
        let mut s = mkstate();
        let sv = "irc.x.example:6697";
        s.local_servers = vec![sv.into(), "irc.y.example:6667".into()];
        assert!(local_tls_set_word(&mut s, sv, Some("off")));
        servers_rebuild(&mut s);
        let sig = slot_tls_sig(&s, 0).unwrap();
        let t = now() + 3000;
        s.server_blocks[0] = ServerBlock {
            kind: ServerBlockKind::NeedsTls,
            until: t,
            strikes: 1,
            reason: "expects TLS".into(),
            last_fail: 77,
            tls_sig: sig,
            ..Default::default()
        };
        s.server_blocks[1] = ServerBlock {
            kind: ServerBlockKind::BannedTemp,
            until: t,
            tls_sig: 99,
            ..Default::default()
        };
        changed(&mut s); // the setting is the one the hold was set under
        assert_eq!(s.server_blocks[0].kind, ServerBlockKind::NeedsTls);
        assert_eq!(s.server_blocks[0].until, t);
        // the admin corrects tls= on the hub
        assert!(local_tls_set_word(&mut s, sv, Some("verify")));
        changed(&mut s);
        let b = &s.server_blocks[0];
        assert!(b.kind == ServerBlockKind::None && b.until == 0 && b.strikes == 0);
        assert!(b.reason.is_empty() && b.last_fail == 77);
        assert_eq!(s.server_blocks[1].kind, ServerBlockKind::BannedTemp);
        // a Tls hold goes the same way
        let sig = slot_tls_sig(&s, 0).unwrap();
        s.server_blocks[0].kind = ServerBlockKind::Tls;
        s.server_blocks[0].tls_sig = sig;
        s.server_blocks[0].until = t;
        changed(&mut s);
        assert_eq!(s.server_blocks[0].kind, ServerBlockKind::Tls);
        assert!(local_tls_set_word(&mut s, sv, Some("noverify")));
        changed(&mut s);
        assert_eq!(s.server_blocks[0].kind, ServerBlockKind::None);
    }

    /// tls1222_bot_probe plus_server()
    #[test]
    fn tls_plus_server() {
        let mut s = mkstate();
        assert!(servers_add_tls(&mut s, "plain.example.net:6697", None).is_ok());
        let p = slot(&s, "plain.example.net", 6697);
        assert!(!p.checking && p.have && p.mode == PoolTlsMode::Off);
        assert!(servers_add_tls(&mut s, "tls.example.net:6697", Some("verify")).is_ok());
        let p = slot(&s, "tls.example.net", 6697);
        assert!(p.have && p.mode == PoolTlsMode::Verify);
        assert!(servers_add_tls(&mut s, "odd.example.net:9999", Some("noverify")).is_ok());
        let p = slot(&s, "odd.example.net", 9999);
        assert!(p.have && p.mode == PoolTlsMode::Noverify);
        assert!(servers_add(&mut s, "bare.example.net").is_ok());
        let p = slot(&s, "bare.example.net", 6667);
        assert!(p.have && p.mode == PoolTlsMode::Off);
        assert!(s.local_servers.len() == 4 && s.local_tls.len() == 4);
        // a word that is not a setting is refused and nothing is added
        assert!(servers_add_tls(&mut s, "x.example.net", Some("maybe")).is_err());
        assert_eq!(s.local_servers.len(), 4);
        // a second add of the same server with no word is refused, its setting is
        // not touched (with a word it sets the setting: plus_server_word)
        assert!(servers_add_tls(&mut s, "tls.example.net:6697", None).is_err());
        assert_eq!(slot(&s, "tls.example.net", 6697).mode, PoolTlsMode::Verify);
        // -server removes the record with the entry
        assert!(servers_del(&mut s, "tls.example.net:6697").is_ok());
        let p = slot(&s, "tls.example.net", 6697);
        assert!(!p.have && p.checking && s.local_tls.len() == 3);
        // a 2.5.6 config: s| lines and no j| records; an old 6697 entry is "checking"
        let mut o = mkstate();
        o.local_servers = vec![
            "old.example.net:6697".into(),
            "old2.example.net:6667".into(),
        ];
        let t = slot(&o, "old.example.net", 6697);
        assert!(t.checking && t.mode == PoolTlsMode::Noverify && !t.have);
        let t = slot(&o, "old2.example.net", 6667);
        assert!(!t.checking && t.mode == PoolTlsMode::Off);
    }

    /// tls1222_bot_probe hubless_keeps()
    #[test]
    fn tls_hubless_keeps_settings() {
        let mut s = mkstate();
        let mk = |host: &str, port: i32| {
            let u = uuid_of(host, port);
            PoolSrv {
                uuid: u,
                net_id: POOL_DEFAULT_NET.into(),
                host: host.into(),
                port,
                weight: 1,
                ..Default::default()
            }
        };
        let (a, b) = (mk("irc.a.example", 6697), mk("irc.b.example", 9999));
        for x in [&a, &b] {
            let line = format!("{}|10", pool_rec::srv_format(x).unwrap());
            assert!(ingest_line(&mut s, b'S', &line));
        }
        s.pool_known = true;
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&a.uuid, "noverify", "auto", "add", 1)
        ));
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&b.uuid, "verify", "admin", "add", 20)
        ));
        go_hubless(&mut s);
        assert!(s.local_servers.len() == 2 && s.pool.is_empty() && s.pool_tls.is_empty());
        assert_eq!(s.local_tls.len(), 2);
        let t = slot_tls(&s, None, &a.host, 6697);
        assert!(t.have && t.mode == PoolTlsMode::Noverify && t.by_auto);
        let t = slot_tls(&s, None, &b.host, 9999);
        assert!(t.have && t.mode == PoolTlsMode::Verify && !t.by_auto);
    }

    /// fix1224_bot_pool_probe full_table_keeps_verify() (DL-13): the last hub
    /// removed keeps the `verify` of a kept server when the local table is full
    /// of dormant records
    #[test]
    fn hubless_keeps_verify_in_a_full_table() {
        let mut s = mkstate();
        let b = PoolSrv {
            uuid: uuid_of("irc.b.example", 9999),
            net_id: POOL_DEFAULT_NET.into(),
            host: "irc.b.example".into(),
            port: 9999,
            weight: 1,
            ..Default::default()
        };
        let line = format!("{}|10", pool_rec::srv_format(&b).unwrap());
        assert!(ingest_line(&mut s, b'S', &line));
        s.pool_known = true;
        assert!(ingest_line(
            &mut s,
            b'J',
            &jline(&b.uuid, "verify", "admin", "add", 20)
        ));
        for i in 0..MAX_SERVERS {
            let t = PoolTls {
                uuid: uuid_of(&format!("gone{i}.example"), 6697),
                mode: PoolTlsMode::Noverify,
                ..Default::default()
            };
            assert!(tlsrec_put(&mut s.local_tls, MAX_SERVERS, &t, 5, false));
        }
        assert_eq!(s.local_tls.len(), MAX_SERVERS);
        go_hubless(&mut s);
        assert_eq!(s.local_servers.len(), 1);
        let t = slot_tls(&s, None, &b.host, 9999);
        assert!(t.have && t.mode == PoolTlsMode::Verify && !t.by_auto);
        assert_eq!(s.local_tls.len(), MAX_SERVERS);
    }

    /// fix1224_bot_pool_probe plus_server_word() (DL-09): hubless, +server with a
    /// TLS word on a listed server sets its setting; with no word it is "already listed"
    #[test]
    fn plus_server_word_sets_a_listed_server() {
        let mut s = mkstate();
        assert!(servers_add_tls(&mut s, "irc.example.net:6697", None).is_ok());
        assert_eq!(slot(&s, "irc.example.net", 6697).mode, PoolTlsMode::Off);
        assert!(servers_add_tls(&mut s, "irc.example.net:6697", Some("verify")).is_ok());
        let p = slot(&s, "irc.example.net", 6697);
        assert!(p.have && p.mode == PoolTlsMode::Verify && !p.by_auto);
        assert!(s.local_servers.len() == 1 && s.local_tls.len() == 1);
        assert!(servers_add_tls(&mut s, "irc.example.net:6697", Some("maybe")).is_err());
        let e = servers_add_tls(&mut s, "irc.example.net:6697", None).unwrap_err();
        assert!(e.contains("already listed"));
        assert_eq!(slot(&s, "irc.example.net", 6697).mode, PoolTlsMode::Verify);
    }

    /// DL-09 (fix1224b_bot_hub_probe tls_table_full): the local TLS table full of
    /// dormant records: a TLS word on a listed / a new server is stored, never
    /// reported and lost
    #[test]
    fn plus_server_word_with_a_full_tls_table_is_stored() {
        for fresh in [false, true] {
            let mut s = mkstate();
            if !fresh {
                assert!(servers_add_tls(&mut s, "irc.listed.example:6697", None).is_ok());
            }
            s.local_tls.clear();
            for i in 0..MAX_SERVERS {
                let t = PoolTls {
                    uuid: uuid_of(&format!("gone{i}.example"), 6697),
                    mode: PoolTlsMode::Noverify,
                    ..Default::default()
                };
                assert!(tlsrec_put(&mut s.local_tls, MAX_SERVERS, &t, 5, false));
            }
            assert!(servers_add_tls(&mut s, "irc.listed.example:6697", Some("verify")).is_ok());
            let p = slot(&s, "irc.listed.example", 6697);
            assert!(p.have && p.mode == PoolTlsMode::Verify, "fresh={fresh}");
        }
    }

    /// BB-6 (fix1224b_bot_irc_probe): `+server NAME verify` on a standalone bot
    /// releases the hold set under the old setting
    #[test]
    fn plus_server_word_releases_the_old_hold() {
        let mut s = mkstate();
        s.local_servers = vec!["tls.example.net:7000".into(), "irc.example.net:6667".into()];
        servers_rebuild(&mut s);
        let sig = slot_tls_sig(&s, 0).unwrap();
        s.server_blocks[0] = ServerBlock {
            kind: ServerBlockKind::NeedsTls,
            until: now() + 3000,
            strikes: 1,
            tls_sig: sig,
            ..Default::default()
        };
        assert!(servers_add_tls(&mut s, "tls.example.net:7000", Some("verify")).is_ok());
        assert_eq!(s.server_blocks[0].kind, ServerBlockKind::None);
    }

    /// BB-7 (fix1224b_bot_irc_probe): the next free slot after the live one, wrapping
    #[test]
    fn next_slot_follows_the_order_and_wraps() {
        let mut s = mkstate();
        s.server_list = vec!["a:6667".into(), "b:6667".into(), "c:6667".into()];
        s.server_blocks = vec![ServerBlock::default(); 3];
        s.irc_server_idx = Some(0);
        assert_eq!(next_slot(&s, 1000), Some(1));
        s.irc_server_idx = Some(2);
        assert_eq!(next_slot(&s, 1000), Some(0));
        s.server_blocks[0] = ServerBlock {
            kind: ServerBlockKind::BannedTemp,
            until: 2000,
            ..Default::default()
        };
        assert_eq!(next_slot(&s, 1000), Some(1)); // a held one is skipped
        s.server_blocks[1].kind = ServerBlockKind::BannedPerm;
        assert_eq!(next_slot(&s, 1000), None); // nothing free: the old pick
        s.server_list.truncate(1);
        s.server_blocks.truncate(1);
        s.irc_server_idx = Some(0);
        assert_eq!(next_slot(&s, 1000), None);
    }

    /// tls1222_bot_probe reports(): no hub, nothing sent, nothing breaks
    #[test]
    fn tls_reports_without_hub_and_hostile_text() {
        let mut s = mkstate();
        let u = uuid_of("irc.example.net", 6697);
        tls_report(
            &mut s,
            &u,
            "tlsbad",
            "self-signed certificate",
            "irc.example.net",
        );
        tls_report(&mut s, "", "tlsbad", "x", "");
        tls_report(&mut s, &u, "nonsense", "x", "");
        let hostile = "x".repeat(599);
        tls_report(&mut s, &u, "tlsbad", &hostile, &hostile);
        assert!(s.tls_last.entry.is_empty()); // no hub: nothing kept
        let det = pool_rec::tls_detail_format(
            "a|b\x01\x1b[31mc",
            "n1.example.net\r\n|n2",
            pool_rec::POOL_TLS_DETAIL_MAX + 8,
        )
        .unwrap();
        assert!(!det.contains(['|', '\r', '\n', '\x1b']));
        let det =
            pool_rec::tls_detail_format(&hostile, &hostile, pool_rec::POOL_TLS_DETAIL_MAX + 8)
                .unwrap();
        assert!(det.len() <= pool_rec::POOL_TLS_DETAIL_MAX);
        let (r, n) = pool_rec::tls_detail_parse(
            "self-signed certificate; names: a.example.net b.example.net",
        );
        assert_eq!(
            (r.as_str(), n.as_str()),
            ("self-signed certificate", "a.example.net b.example.net")
        );
    }

    /// tls1222_bot_probe report_resend(): once per hub link, only on that server
    #[test]
    fn tls_report_resend_once_per_link() {
        let mut s = mkstate();
        s.hubs.push(crate::state::HubEntry::default());
        let u = uuid_of("irc.example.net", 6697);
        s.irc_link = "up".into();
        s.irc_link_entry = u.clone();
        OUT.with(|o| *o.borrow_mut() = Some(Vec::new()));
        TLS_LINK.with(|t| t.set(true));
        LINK_OK.with(|l| l.set(false)); // no hub link: kept
        tls_report(&mut s, &u, "tlsok", "ok", "");
        assert!(!s.tls_last.sent && s.tls_last.entry == u);
        LINK_OK.with(|l| l.set(true));
        tls_report_resend(&mut s);
        let got = OUT
            .with(|o| o.borrow_mut().as_mut().map(std::mem::take))
            .unwrap();
        assert_eq!(got, vec![format!("{u}|tlsok||ok")]);
        tls_report_resend(&mut s);
        assert!(OUT.with(|o| o.borrow().as_ref().unwrap().is_empty())); // this link has it
        tls_report_hub_down(&mut s); // the hub restarted
        tls_report_resend(&mut s);
        assert_eq!(OUT.with(|o| o.borrow().as_ref().unwrap().len()), 1);
        OUT.with(|o| o.borrow_mut().as_mut().unwrap().clear());
        tls_report_hub_down(&mut s);
        s.irc_link_entry = "x".repeat(36); // on another server now
        tls_report_resend(&mut s);
        assert!(OUT.with(|o| o.borrow().as_ref().unwrap().is_empty())); // no old check
        // a tlsneeds report is not kept for a resend
        let mut s2 = mkstate();
        s2.hubs.push(crate::state::HubEntry::default());
        tls_report(
            &mut s2,
            &u,
            "tlsneeds",
            "plain connect answered with a TLS alert",
            "",
        );
        assert!(s2.tls_last.entry.is_empty());
        OUT.with(|o| *o.borrow_mut() = None);
    }

    #[test]
    fn cfg_line_caps_match_pool_rec() {
        assert_eq!(
            crate::consts::POOL_N_LINE_MAX_CFG,
            crate::pool_rec::POOL_N_LINE_MAX
        );
        assert_eq!(
            crate::consts::POOL_S_LINE_MAX_CFG,
            crate::pool_rec::POOL_S_LINE_MAX
        );
        assert_eq!(
            crate::consts::POOL_R_LINE_MAX_CFG,
            crate::pool_rec::POOL_R_LINE_MAX
        );
        assert_eq!(
            crate::consts::POOL_IU_LINES_MAX_CFG,
            crate::pool_rec::POOL_IU_LINES_MAX
        );
    }

    #[test]
    fn seen_host_matching() {
        let a = pool_rec::addr_parse("203.0.113.7|bot.example.net|2001:db8::7|-|-|-").unwrap();
        let m = |seen: Option<&str>, vhost: &str| {
            seen_host(seen).is_some_and(|h| pool_rec::addr_host_matches(&a, vhost, h))
        };
        assert!(m(Some("~bot@203.0.113.7"), ""));
        assert!(m(Some("bot@::ffff:203.0.113.7"), "")); // IPv4-mapped
        assert!(m(Some("bot@2001:DB8::7"), ""));
        assert!(m(Some("bot@BOT.Example.Net"), "")); // case-insensitive name
        assert!(m(Some("odd@ident@bot.example.net"), "")); // the last '@'
        assert!(m(Some("bot@198.51.100.4"), "198.51.100.4")); // own vhost ip
        assert!(!m(Some("bot@198.51.100.4"), ""));
        assert!(!m(Some("?"), "")); // the peer saw no 311
        assert!(!m(Some("bot@?"), ""));
        assert!(!m(Some("bot@"), ""));
        assert!(!m(Some("-"), ""));
        assert!(!m(Some("bot@-"), ""));
        assert!(!m(None, ""));
        assert!(!m(Some("bot@user/robert"), "")); // a cloak
        assert!(!m(Some("bot@rogue.example.org"), ""));
        let long = format!("bot@{}.net", "a".repeat(250));
        assert!(seen_host(Some(&long)).is_none());
        assert_eq!(seen_host_part(Some("x@y")), Some("y"));
        assert_eq!(log_safe(None), "?");
        assert_eq!(log_safe(Some("")), "?");
        assert_eq!(log_safe(Some("a b\x01c\u{e9}")), "a?b?c??");
        assert_eq!(log_safe(Some(&"x".repeat(100))).len(), 63);
        assert_eq!(
            addr_text(&a),
            "203.0.113.7 (bot.example.net), IRC source 2001:db8::7"
        );
        let b = pool_rec::addr_parse("203.0.113.7|-|-|-|-|-").unwrap();
        assert_eq!(addr_text(&b), "203.0.113.7, IRC source none");
        let p = pool_rec::addr_parse("192.168.1.5|-|-|-|198.51.100.3|nat.example.net").unwrap();
        assert_eq!(
            addr_text(&p),
            "192.168.1.5, IRC source none, hub public ip 198.51.100.3 (nat.example.net)"
        );
        // a bot on the hub's LAN behind its NAT: IRC shows the public ip/name
        let pm = |seen: &str| {
            seen_host(Some(seen)).is_some_and(|h| pool_rec::addr_host_matches(&p, "", h))
        };
        assert!(pm("bot@198.51.100.3") && pm("bot@nat.example.net") && pm("bot@192.168.1.5"));
        assert!(!pm("bot@198.51.100.4"));
    }

    fn srv(host: &str) -> String {
        let u = pool_rec::srv_uuid("main", host, 6667).unwrap();
        format!("{u}|main|{host}|6667|1|0|ok||add")
    }

    #[test]
    fn order_ingest_rank_and_cache() {
        let mut s = BotState::for_test();
        for h in ["a.x.net", "b.x.net", "c.x.net"] {
            assert!(ingest_line(&mut s, b'S', &format!("{}|100", srv(h))));
        }
        let ids: Vec<String> = ["c.x.net", "a.x.net"]
            .iter()
            .map(|h| pool_rec::srv_uuid("main", h, 6667).unwrap())
            .collect();
        let mut o = pool_rec::PoolOrder {
            slot: 0,
            slots: 1,
            gap: 15,
            ids: ids.clone(),
            ..Default::default()
        };
        let v = pool_rec::order_format(&mut o).unwrap();
        assert!(!ingest_line(&mut s, b'R', "00000000|0|1|15|x|0"));
        assert!(ingest_line(&mut s, b'R', &format!("{v}|0")));
        assert!(s.pool_order_known);
        // only what the order names, in its order (2.5.5: b.x.net is left
        // out, as the hubs' maxperhost would leave it)
        let r: Vec<String> = ranked(&s)
            .iter()
            .map(|&i| s.pool[i].s.host.clone())
            .collect();
        assert_eq!(r, ["c.x.net", "a.x.net"]);
        assert!(entry_outside_order(&s, "b.x.net", 6667));
        assert!(!entry_outside_order(&s, "a.x.net", 6667));
        assert!(entry_outside_order(&s, "b.x.net", 0));
        // an empty order (unplaced): nothing to dial
        let mut e = pool_rec::PoolOrder {
            slot: 0,
            slots: 1,
            gap: 15,
            ..Default::default()
        };
        let ev = pool_rec::order_format(&mut e).unwrap();
        let mut u = BotState::for_test();
        for h in ["a.x.net", "b.x.net"] {
            assert!(ingest_line(&mut u, b'S', &format!("{}|100", srv(h))));
        }
        assert!(ingest_line(&mut u, b'R', &format!("{ev}|0")));
        assert!(ranked(&u).is_empty());
        // cached in the .cnf lines, and read back
        let lines = format_lines(&s).unwrap();
        assert!(lines.contains(&format!("R|{v}|0\n")));
        // a pool refresh keeps the order
        clear(&mut s);
        assert!(s.pool_order_known);
    }

    #[test]
    fn pick_follows_order_and_pace() {
        let mut s = BotState::for_test();
        s.pool_order_known = true;
        s.pool_order = pool_rec::PoolOrder {
            slots: 1,
            gap: 15,
            ..Default::default()
        };
        s.server_list = vec!["a:6667".into(), "b:6667".into(), "c:6667".into()];
        s.server_blocks = vec![ServerBlock::default(); 3];
        assert_eq!(pick_slot(&s, 1000), (Some(0), 0));
        // dialed 5 s ago: out for the pace gap, the next slot instead
        s.server_blocks[0].last_dial = 995;
        assert_eq!(pick_slot(&s, 1000), (Some(1), 1010));
        // a recent failure goes behind every other slot
        s.server_blocks[1].last_fail = 990;
        assert_eq!(pick_slot(&s, 1000), (Some(2), 1010));
        s.server_blocks[2].kind = ServerBlockKind::BannedPerm;
        assert_eq!(pick_slot(&s, 1000), (Some(1), 1010));
        // pace 0: no pacing
        s.pool_order.gap = 0;
        assert_eq!(pick_slot(&s, 1000).0, Some(0));
    }

    #[test]
    fn stamps() {
        assert_eq!(split_ts("a|b|12", 100), Some(("a|b", 12)));
        assert!(split_ts("a|b|", 100).is_none());
        assert!(split_ts("a|b|-1", 100).is_none());
        assert!(split_ts("a|b|1x", 100).is_none());
        assert!(split_ts("ab", 100).is_none());
        assert!(split_ts("a|+5", 100).is_none());
        assert!(split_ts("a| 5", 100).is_none());
        assert!(split_ts("a|99999999999999999999", 100).is_none());
        assert_eq!(split_ts("a|5", 100), Some(("a", 5)));
    }
}
