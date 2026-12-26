//! Bot-to-bot commands sealed with the peers' public keys (~B2,
//! irchub/docs/passwordless.md 5):
//!
//!   ~B2 <b64( eph_pub(32) || iv(12) || ct || tag(16) )>
//!   pt  = "<ts>:<nonce16hex>:<OPME|SETNICK|INVITE|UNBAN|KEY|KEYIS ...>"
//!   ikm = X25519(eph, R_x) || X25519(S_x, R_x)
//!   AAD = B2_LABEL "\0" sender_uuid "\0" recipient_uuid
//!
//! Carried by the hub relay (opaque to the hub) when connected, else by
//! direct PRIVMSG.  Only the holder of the sender's private key can produce a
//! frame that opens, so the b| pubkey is the whole trust anchor.

use crate::consts::*;
use crate::cstr::{Tok, eq_ic, irc_eq, now};
use crate::state::{BotState, ChanReq, ChanStatus, has_control_bytes, is_rfc_nick};
use crate::{auth, channel, config, crypto, hub_client, ircf, logm};

/// Strict "<ts>:<nonce>:<command>" parser shared by ~A2 and ~B2: ts 1..19
/// digits, nonce exactly 16 lower-case hex, a non-empty command.
pub fn envelope_parse(pt: &str) -> Option<(i64, u64, &str)> {
    let b = pt.as_bytes();
    let nd = b.iter().take_while(|c| c.is_ascii_digit()).count();
    if nd == 0 || nd > 19 || b.get(nd) != Some(&b':') {
        return None;
    }
    let q = &b[nd + 1..];
    if q.len() < 18
        || !q[..16]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
        || q[16] != b':'
    {
        return None;
    }
    let ts: i64 = pt[..nd].parse().ok()?;
    let nonce = u64::from_str_radix(&pt[nd + 1..nd + 17], 16).ok()?;
    Some((ts, nonce, &pt[nd + 18..]))
}

/// Longest ~B2 line sent as a PRIVMSG: 512 minus ":nick!user@host PRIVMSG nick :"
const B2_PRIVMSG_MAX: usize = 400;

fn b2_aad(sender_uuid: &str, recipient_uuid: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(B2_LABEL.len() + sender_uuid.len() + recipient_uuid.len() + 2);
    aad.extend_from_slice(B2_LABEL.as_bytes());
    aad.push(0);
    aad.extend_from_slice(sender_uuid.as_bytes());
    aad.push(0);
    aad.extend_from_slice(recipient_uuid.as_bytes());
    aad
}

/// Open a ~B2 frame from trusted bot `ti` and run it.  `sender_nick` /
/// `sender_mask` are the PRIVMSG source and its nick!user@host (None on the
/// relay path): OPME ops that nick, so it only works over PRIVMSG.
fn open_and_dispatch(
    state: &mut BotState,
    ti: usize,
    b64: &str,
    sender_nick: Option<&str>,
    sender_mask: Option<&str>,
) {
    let sender = state.trusted_bots[ti].clone();
    if !sender.has_pub || sender.uuid.is_empty() {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] ~B2 from {} dropped: no public key on file yet\n",
            sender.mask
        );
        return;
    }
    if !state.self_pub_set || state.bot_uuid.is_empty() {
        logm!(state, L_CMD, "[BOT-COMM] ~B2 dropped: no identity key\n");
        return;
    }
    if b64.len() > A2_B64_MAX {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] ~B2 from {} oversized; dropped\n",
            sender.mask
        );
        return;
    }
    let frame = match crypto::b64_decode(b64) {
        Some(f) if f.len() >= SEAL_OVERHEAD => f,
        _ => {
            logm!(
                state,
                L_CMD,
                "[BOT-COMM] ~B2 from {} malformed; dropped\n",
                sender.mask
            );
            return;
        }
    };
    let aad = b2_aad(&sender.uuid, &state.bot_uuid);
    let (_, self_x) = crypto::pub_halves(&state.self_pub);
    let (_, sender_x) = crypto::pub_halves(&sender.pub_key);
    let pt = hub_client::bot_key_decode(state)
        .and_then(|(_ed, x)| crypto::open(&x, &self_x, Some(&sender_x), B2_LABEL, &aad, &frame));
    let Some(pt) = pt else {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] ~B2 from {} did not open; dropped\n",
            sender.mask
        );
        return;
    };
    if has_control_bytes(&pt) {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] Control character in command from {}; dropped\n",
            sender.mask
        );
        return;
    }
    let pt = zeroize::Zeroizing::new(String::from_utf8_lossy(&pt).into_owned());
    let Some((ts, nonce, cmd)) = envelope_parse(&pt) else {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] ~B2 from {}: bad envelope\n",
            sender.mask
        );
        return;
    };
    let now = now();
    if (now - ts).abs() > B2_TS_SKEW {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] ~B2 from {}: stale timestamp\n",
            sender.mask
        );
        return;
    }
    if state.recent_nonces.seen(nonce, now) {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] ~B2 replay from {}; dropped\n",
            sender.mask
        );
        return;
    }
    state.recent_nonces.record(nonce, now);
    logm!(
        state,
        L_DEBUG,
        "[BOT-COMM] ~B2 verified from {} ({})\n",
        auth::who(state, 'b', &sender.uuid),
        if sender_nick.is_some() {
            "privmsg"
        } else {
            "hub relay"
        }
    );

    let mut t = Tok::new(cmd);
    let (Some(verb), Some(arg1)) = (t.next(" "), t.next(" ")) else {
        return;
    };
    if eq_ic(verb, "NETPROBE") {
        // the link proof: the WHOIS of the prober's nick is the proof, so a
        // hub relay may carry the ask (2.5.7: the nick rides along; over IRC
        // the sender's own nick is used)
        let pnick = t.next(" ");
        let who = sender_nick.or(pnick.filter(|p| crate::state::is_rfc_nick(p)));
        if let Some(n) = who {
            crate::pool::netproof_probe(state, n, arg1);
        }
    } else if eq_ic(verb, "NETPROBE-OK") {
        let srv = t.next(" ");
        let by_srv = t.next(" ");
        let seen = t.next(" ");
        if let Some(n) = sender_nick {
            crate::pool::netproof_ok(state, arg1, srv, n, by_srv, seen);
        }
    } else if eq_ic(verb, "OPME") {
        // Only where we can: in the channel and opped (as OPUSER).  The sender
        // is a trusted bot, so +bitch does not apply to it.
        if let Some(n) = sender_nick
            && let Some(ci) = channel::find(state, arg1)
            && state.chans[ci].status == ChanStatus::In
            && state.chans[ci].i_am_opped
        {
            let name = state.chans[ci].name.clone();
            ircf!(state, "MODE {} +o {}\r\n", name, n);
        }
    } else if eq_ic(verb, "SETNICK") {
        if is_rfc_nick(arg1) {
            state.target_nick = arg1.to_string();
            state.current_nick_ts = crate::cstr::now();
            let ts = state.current_nick_ts;
            hub_client::push_delta(state, "n", arg1, ts);
            config::write_with_state_pass(state);
        } else {
            logm!(
                state,
                L_INFO,
                "[BOT-COMM] SETNICK from {} refused: '{}' is not a valid IRC nick\n",
                auth::who(state, 'b', &sender.uuid),
                arg1
            );
        }
    } else if eq_ic(verb, "INVITE") {
        let arg2 = t.next(" ");
        let (imask, iuser) = (t.next(" "), t.next(" "));
        if let Some(arg2) = arg2
            && let Some(ci) = channel::find(state, arg1)
            && state.chans[ci].status == ChanStatus::In
            && state.chans[ci].i_am_opped
        {
            if let (Some(m), Some(u)) = (imask, iuser) {
                // a person the sender validated: its mask, checked live
                channel::invite_check_start(state, "", arg1, arg2, m, u);
            } else if irc_eq(arg2, sender.nick()) {
                // the sender itself: its published mask, checked live
                channel::invite_check_start(state, "", arg1, arg2, &sender.mask, "");
            } else if let (Some(sn), Some(sm)) = (sender_nick, sender_mask)
                && irc_eq(arg2, sn)
            {
                // the sender itself on a nick its stored mask does not name
                // (a standalone pattern, an alt nick): the mask it messaged
                // us from, checked live (2.5.5 D4)
                channel::invite_check_start(state, "", arg1, arg2, sm, "");
            } else {
                // a third nick with no mask to check: never (2.5.5 D4)
                let who = auth::who(state, 'b', &sender.uuid);
                logm!(
                    state,
                    L_INFO,
                    "[BOT-COMMS] Not inviting {} to {} for {}: not the sender, and no mask to check\n",
                    arg2,
                    arg1,
                    who
                );
            }
        }
    } else if eq_ic(verb, "OPUSER") {
        // OPUSER #chan nick: a person the sender vouched for (an admin or an
        // oper bound to the channel, user_flags plan section 5).  +bitch
        // still holds here: only an authorised member is opped.
        let arg2 = t.next(" ");
        let (omask, ouser) = (t.next(" "), t.next(" "));
        if let Some(arg2) = arg2
            && let Some(ci) = channel::find(state, arg1)
            && state.chans[ci].status == ChanStatus::In
            && state.chans[ci].i_am_opped
            && let (Some(m), Some(u)) = (omask, ouser)
        {
            // the nick's mask here must be the one the sender validated, and
            // still that user's (2026-11-23)
            let hm = state.chans[ci]
                .roster
                .iter()
                .find(|e| irc_eq(&e.nick, arg2))
                .map(|e| e.hostmask.clone());
            match hm {
                Some(h)
                    if crate::auth::mask_equal(&h, m)
                        && crate::auth::user_live_ok(state, u, &h, arg1) =>
                {
                    logm!(
                        state,
                        L_INFO,
                        "[BOT-COMMS] Opping {} in {} (bot req, {} checked)\n",
                        arg2,
                        arg1,
                        h
                    );
                    ircf!(state, "MODE {} +o {}\r\n", arg1, arg2);
                }
                _ => {
                    logm!(
                        state,
                        L_INFO,
                        "[BOT-COMMS] Not opping {} in {}: not the requester here\n",
                        arg2,
                        arg1
                    );
                }
            }
        } else if let Some(arg2) = arg2
            && let Some(ci) = channel::find(state, arg1)
            && state.chans[ci].status == ChanStatus::In
            && state.chans[ci].i_am_opped
        {
            // no mask to check (the 2.5.3 form): never (2.5.5 D4)
            let who = auth::who(state, 'b', &sender.uuid);
            logm!(
                state,
                L_INFO,
                "[BOT-COMMS] Not opping {} in {} for {}: no mask to check\n",
                arg2,
                arg1,
                who
            );
        }
    } else if eq_ic(verb, "UNBANUSER") {
        // UNBANUSER #chan nick!user@host: lift the bans that match a person
        // the sender vouched for (its hostmask as the IRC server showed it)
        if let Some(arg2) = t.next(" ")
            && arg2.contains('!')
            && arg2.contains('@')
        {
            channel::access_service(state, "", ChanReq::Unban, arg1, None, Some(arg2), None);
        }
    } else if eq_ic(verb, "UNBAN") {
        // The mask matched against the ban list is the sender's own b|
        // record, never anything in the message.
        channel::access_service(
            state,
            "",
            ChanReq::Unban,
            arg1,
            None,
            Some(&sender.mask),
            None,
        );
    } else if eq_ic(verb, "KEY") {
        match sender_nick {
            Some(n) => channel::access_service(state, "", ChanReq::Key, arg1, None, None, Some(n)),
            None => logm!(
                state,
                L_DEBUG,
                "[DEBUG] [BOT-COMM] KEY over hub relay has no reply nick; the hub path answers these\n"
            ),
        }
    } else if eq_ic(verb, "KEYIS")
        && let Some(arg2) = t.next(" ")
    {
        channel::access_accept_key(state, arg1, arg2);
    }
}

/// Hub-relayed CMD_BOT_MSG: "<sender_uuid>|~B2 <b64>".  The UUID is the one
/// the hub authenticated; it only selects which b| key must open the frame.
pub fn process_payload(state: &mut BotState, payload: &str) {
    let Some(bar) = payload.find('|') else { return };
    let uuid = &payload[..bar];
    if uuid.is_empty() || uuid.len() >= UUID_BUF {
        return;
    }
    let Some(b64) = payload[bar + 1..].strip_prefix("~B2 ") else {
        logm!(
            state,
            L_CMD,
            "[BOT-COMM] Relayed frame from {} is not ~B2; dropped\n",
            auth::who(state, 'b', uuid)
        );
        return;
    };
    match auth::trusted_bot_by_uuid(state, uuid) {
        Some(ti) => open_and_dispatch(state, ti, b64, None, None),
        None => logm!(
            state,
            L_CMD,
            "[BOT-COMM] Relayed ~B2 from unknown {}\n",
            auth::who(state, 'b', uuid)
        ),
    }
}

/// Direct PRIVMSG: true if it was a ~B2 frame (handled or dropped), so the
/// caller stops processing it.
pub fn handle_privmsg(state: &mut BotState, nick: &str, user_host: &str, message: &str) -> bool {
    let Some(b64) = message.strip_prefix("~B2 ") else {
        return false;
    };
    match auth::trusted_bot_by_host(state, user_host) {
        Some(ti) => open_and_dispatch(state, ti, b64, Some(nick), Some(user_host)),
        None => logm!(
            state,
            L_CMD,
            "[BOT-COMM] ~B2 from untrusted {} dropped\n",
            user_host
        ),
    }
    true
}

/// Seal `command` to trusted bot `ti` and deliver it to IRC nick
/// `target_nick` (hub relay when connected and the target is on a hub, else
/// PRIVMSG).  irc_only: PRIVMSG whatever the hub link -- a failback because
/// the hub did not get the job done (bot chan request plan 2026-11-23).
fn b2_send(
    state: &mut BotState,
    ti: Option<usize>,
    target_nick: &str,
    irc_only: bool,
    command: &str,
) {
    let tb = match ti.map(|i| state.trusted_bots[i].clone()) {
        Some(tb) if tb.has_pub && !tb.uuid.is_empty() => tb,
        _ => {
            logm!(
                state,
                L_DEBUG,
                "[BOT-COMM] Cannot send to {}: no public key on file\n",
                target_nick
            );
            return;
        }
    };
    if !state.self_pub_set || state.bot_uuid.is_empty() {
        logm!(state, L_DEBUG, "[BOT-COMM] Cannot send: no identity key\n");
        return;
    }
    if command.len() >= 256 {
        logm!(
            state,
            L_INFO,
            "[BOT-COMM] Command to {} too long (over {} bytes); not sent\n",
            target_nick,
            255
        );
        return;
    }
    let mut rnd = [0u8; 8];
    if !crypto::random_bytes(&mut rnd) {
        return;
    }
    let nonce: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let pt = zeroize::Zeroizing::new(format!("{}:{}:{}", now(), nonce, command));
    if pt.len() >= 512 {
        return;
    }
    let aad = b2_aad(&state.bot_uuid, &tb.uuid);
    let (_, self_x) = crypto::pub_halves(&state.self_pub);
    let (_, peer_x) = crypto::pub_halves(&tb.pub_key);
    let frame = hub_client::bot_key_decode(state).and_then(|(_ed, x)| {
        crypto::seal(Some((&x, &self_x)), &peer_x, B2_LABEL, &aad, pt.as_bytes())
    });
    drop(pt);
    let Some(frame) = frame else {
        logm!(
            state,
            L_INFO,
            "[BOT-COMM] Sealing to {} failed\n",
            target_nick
        );
        return;
    };
    let line = format!("~B2 {}", crypto::b64_encode(&frame));
    if line.len() >= 1024 {
        return;
    }
    // Route through hub if connected and the target is on a hub (the bot
    // tree); PRIVMSG for hub-less bots and for a target no hub holds.
    let mut sent_via_hub = false;
    if !irc_only
        && state.hub_connected
        && state.hub_authenticated
        && state.hub.is_some()
        && hub_client::bot_on_hub(state, &tb.uuid)
    {
        logm!(
            state,
            L_DEBUG,
            "[BOT-COMM] Relaying {} to {} via hub\n",
            command_word(command),
            target_nick
        );
        sent_via_hub = hub_client::relay_bot_command(state, &tb.uuid, &line);
    }
    if !sent_via_hub {
        // An ircd cuts the delivered line at 512 bytes, prefix included: a
        // longer frame would arrive truncated and never open (review BC-1).
        // Same ceiling as the sealed replies (~400 characters).
        if line.len() > B2_PRIVMSG_MAX {
            logm!(
                state,
                L_INFO,
                "[BOT-COMM] Command to {} is too long for a PRIVMSG ({} > {}): not sent\n",
                target_nick,
                line.len(),
                B2_PRIVMSG_MAX
            );
            return;
        }
        logm!(
            state,
            L_DEBUG,
            "[BOT-COMM] Sending ~B2 PRIVMSG to {}: {}\n",
            target_nick,
            command_word(command)
        );
        ircf!(state, "PRIVMSG {} :{}\r\n", target_nick, line);
    }
}

/// The command word: all that is logged of a command, whose arguments can hold
/// a channel key (KEYIS, BA-5).
fn command_word(command: &str) -> &str {
    command.split(' ').next().unwrap_or("")
}

/// To a trusted bot addressed by nick (its mask's nick part).
pub fn send_command(state: &mut BotState, target_nick: &str, command: &str) {
    let ti = auth::trusted_bot_by_nick(state, target_nick);
    b2_send(state, ti, target_nick, false, command);
}

/// The same, always over IRC (PRIVMSG), never relayed by the hub.
pub fn send_command_irc(state: &mut BotState, target_nick: &str, command: &str) {
    let ti = auth::trusted_bot_by_nick(state, target_nick);
    b2_send(state, ti, target_nick, true, command);
}

/// To the trusted bot whose mask matches `hostmask`, at IRC nick
/// `target_nick` (a roster nick may carry a collision suffix).
pub fn send_to_host(state: &mut BotState, hostmask: &str, target_nick: &str, command: &str) {
    let ti = auth::trusted_bot_by_host(state, hostmask);
    b2_send(state, ti, target_nick, false, command);
}

/// The same, always over IRC (PRIVMSG), never relayed by the hub.
pub fn send_to_host_irc(state: &mut BotState, hostmask: &str, target_nick: &str, command: &str) {
    let ti = auth::trusted_bot_by_host(state, hostmask);
    b2_send(state, ti, target_nick, true, command);
}

/// A person's op / invite / unban with no hub to ask (or a hub that never
/// answered): every trusted bot gets it over ~B2; one that is in the channel
/// and opped does it (user_flags plan section 5).  C
/// `bot_comms_user_chan_fallback`.
pub fn user_chan_fallback(
    state: &mut BotState,
    kind: &str,
    chan: &str,
    nick: &str,
    mask: &str,
    uuid: &str,
) {
    // op / invite carry the person's validated mask and uuid: the bot that
    // acts checks the nick's live mask against them first (2026-11-23)
    let nicks: Vec<String> = state
        .trusted_bots
        .iter()
        .map(|t| t.nick().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    for tb in nicks {
        let cmd = match kind {
            "invite" => format!("INVITE {chan} {nick} {mask} {uuid}"),
            "op" => format!("OPUSER {chan} {nick} {mask} {uuid}"),
            "unban" => format!("UNBANUSER {chan} {mask}"),
            _ => continue,
        };
        send_command(state, &tb, &cmd);
    }
}

#[cfg(test)]
mod tests {
    use super::{command_word, envelope_parse};

    /// BA-5: only the command word is logged, never a key after it
    #[test]
    fn only_the_command_word_is_logged() {
        assert_eq!(command_word("KEYIS #chan s3cretKEY"), "KEYIS");
        assert_eq!(command_word("OPME"), "OPME");
        assert_eq!(command_word(""), "");
    }

    #[test]
    fn envelope_shapes() {
        assert_eq!(
            envelope_parse("123:0123456789abcdef:OPME #x"),
            Some((123, 0x0123456789abcdef, "OPME #x"))
        );
        assert!(envelope_parse("123:0123456789ABCDEF:x").is_none());
        assert!(envelope_parse("123:0123456789abcdef:").is_none());
        assert!(envelope_parse(":0123456789abcdef:x").is_none());
        assert!(envelope_parse("12345678901234567890:0123456789abcdef:x").is_none());
    }
}
