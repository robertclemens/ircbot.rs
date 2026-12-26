//! The hub link (hub_client.c).
//!
//! Handshake (v2): the bot sends its UUID and, 2.5.7 (HC-1), a fresh 32-byte
//! nonce (uuid(36) || nonce(32)); the hub answers challenge(32) ||
//! hub_eph_pub(32) || Ed25519 signature over "irchub-hub-auth-v3|" uuid "|"
//! challenge eph_pub nonce, verified against the hub's pinned key.  Session
//! key = HKDF-SHA256(X25519(bot_x, hub_eph), salt = challenge || nonce,
//! info = "irchub-bot-session-v2|" uuid); the bot proves itself with an
//! Ed25519 signature over "irchub-bot-challenge-v2|" uuid "|" eph_pub
//! challenge nonce, and the hub ACKs with an encrypted 0x01.  The legacy
//! frame (the bare uuid, for an unpinned 2.5.6 hub that dropped the v2 one)
//! drops the nonce: "irchub-hub-auth-v2|", salt = challenge,
//! "irchub-bot-session-v1|", "irchub-bot-challenge-v1|".
//!
//! Every frame after that: len(4, BE) || iv(12) || AES-GCM(cmd(1) ||
//! payload_len(4, BE) || payload) || tag(16).

use zeroize::{Zeroize, Zeroizing};

use crate::bot_resolve;
use crate::consts::*;
use crate::crypto::{self, Key32};
use crate::cstr::{
    Fmt, atoi, atoll, has_uuid_dashes, irc_eq, now, sscanf, trunc_string, until_nul,
};
use crate::net::{self, ReadOutcome};
use crate::state::{
    BotState, BotTreeRow, ChanReq, ChanStatus, HubAuthMode, HubAuthState, MaskRecord, S_AUTHED,
    S_CONNECTED, UchanRecord, UflagRecord, UserRecord, lww_accepts, lww_accepts_ckey, opt_accepts,
};
use crate::{
    access, bot_comms, chancfg, chanenf, chanlive, channel, config, field_codec, ircf, logm, pool,
    updater,
};

/// Unsent bytes past which a hub that stopped reading is dropped.
const HUB_WBUF_MAX: usize = 4 * 1024 * 1024;
const P: &[u8] = b"|";

pub struct HubConn {
    pub sock: mio::net::TcpStream,
    pub token: mio::Token,
    rbuf: Vec<u8>,
    /// Frames already handled from `rbuf`: drained once per read, not once
    /// per frame (that made a burst of frames quadratic).
    roff: usize,
    wbuf: Vec<u8>,
    /// test-hooks only: keep what is queued instead of writing it, so a fuzz
    /// replay takes it all, in order (HubConn::test_new sets it).
    #[cfg(feature = "test-hooks")]
    capture: bool,
}

/// The testnet's fuzz replays only (feature `test-hooks`, never a release):
/// a hub link over a socket the harness made that keeps what the bot sends
/// (nothing is written to the socket: a loopback read would race), and that
/// output, taken -- so the C and the Rust bot's hub traffic can be compared
/// byte for byte (fuzz plan D5).
#[cfg(feature = "test-hooks")]
impl HubConn {
    pub fn test_new(sock: mio::net::TcpStream, token: mio::Token) -> HubConn {
        HubConn {
            sock,
            token,
            rbuf: Vec::new(),
            roff: 0,
            wbuf: Vec::new(),
            capture: true,
        }
    }

    /// Everything a capture link sent so far, in order.  Kept outside the
    /// link, so what was sent just before a disconnect (a retire ack) is
    /// not lost with it.
    pub fn test_take_written() -> Vec<u8> {
        std::mem::take(&mut *HUB_CAPTURED.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

#[cfg(feature = "test-hooks")]
static HUB_CAPTURED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

/// A hub link over a socket the test made (unit tests of the commands).
#[cfg(test)]
impl HubConn {
    pub(crate) fn test_link(sock: mio::net::TcpStream, token: mio::Token) -> HubConn {
        HubConn {
            sock,
            token,
            rbuf: Vec::new(),
            roff: 0,
            wbuf: Vec::new(),
            #[cfg(feature = "test-hooks")]
            capture: false,
        }
    }
}

impl HubConn {
    /// Write out what is queued (a test-hooks capture link hands it to the
    /// harness instead: a socket that takes everything at once).
    fn flush(&mut self) -> std::io::Result<()> {
        #[cfg(feature = "test-hooks")]
        if self.capture {
            HUB_CAPTURED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .append(&mut self.wbuf);
            return Ok(());
        }
        net::flush(&mut self.sock, &mut self.wbuf)
    }
}

/// The identity key's halves (ed_seed, x_priv).  Falls back to decoding the
/// base64 form (and caches it) when the raw copy was never filled.
pub fn bot_key_decode(state: &mut BotState) -> Option<(Key32, Key32)> {
    if !state.hub_key_raw.is_zero() {
        return Some(crypto::split_priv(state.hub_key_raw.get()));
    }
    match crypto::b64_decode(state.hub_key.as_str()) {
        Some(dec) if dec.len() == HUB_KEY_RAW_LEN => {
            let mut raw = Zeroizing::new([0u8; HUB_KEY_RAW_LEN]);
            raw.copy_from_slice(&dec);
            state.hub_key_raw.set(&raw);
            Some(crypto::split_priv(&raw))
        }
        _ => {
            logm!(
                state,
                L_INFO,
                "[HUB] hub_key is not a valid 64-byte Curve25519 key\n"
            );
            None
        }
    }
}

/// Recompute self_pub from the identity key; false if there is none.
pub fn self_pub_refresh(state: &mut BotState) -> bool {
    state.self_pub_set = false;
    state.self_pub = [0; HUB_KEY_RAW_LEN];
    if state.hub_key.as_str().is_empty() && state.hub_key_raw.is_zero() {
        return false;
    }
    let Some((ed, x)) = bot_key_decode(state) else {
        return false;
    };
    let mut priv_key = Zeroizing::new([0u8; HUB_KEY_RAW_LEN]);
    priv_key[..32].copy_from_slice(ed.as_ref());
    priv_key[32..].copy_from_slice(x.as_ref());
    state.self_pub = crypto::combined_pub_from_priv(&priv_key);
    state.self_pub_set = true;
    true
}

// ---- 2.5.7 rekey confirmation (review 2026-12-13 CM-4) --------------------
// C hub_client.c rekey_*: a rekey on a 2.5.7 hub link keeps the new key
// pending (kn|) until the hub's CMD_REKEY_ACK says it stores its public half;
// only then does the bot sign with it.  A link lost before the answer is
// settled at the next login: the current key first; if a hub refuses it, the
// pending key once; if a hub takes the current key, the pending one is pushed
// again (REKEY_PUSH_MAX in all), then withdrawn by pushing the current key
// back.  Both keys are this bot's own; a hub accepts only the one it stores.

/// The outcome of [`rekey_start`] (C REKEY_*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyStart {
    Sent,
    Busy,
    NoSave,
    NoPush,
}

/// rekey_pub = base64 of the pending key's public half.
pub fn rekey_pub_set(state: &mut BotState) -> bool {
    let pub_key = crypto::combined_pub_from_priv(state.hub_key_pending_raw.get());
    state.rekey_pub = crypto::b64_encode(&pub_key);
    true
}

pub fn rekey_clear(state: &mut BotState) {
    state.hub_key_pending.wipe();
    state.hub_key_pending_raw.wipe();
    state.rekey_pub.clear();
    state.rekey_sent_at = 0;
    state.rekey_pushes = 0;
    state.rekey_use_pending = false;
    state.rekey_pending_tried = false;
}

/// The admin who asked hears the outcome (nothing when IRC is down).
fn rekey_tell(state: &mut BotState, msg: &str) {
    if !state.rekey_nick.is_empty() && state.irc.is_some() {
        let nick = state.rekey_nick.clone();
        ircf!(state, "PRIVMSG {} :{}\r\n", nick, msg);
    }
}

/// The hub stores the pending key: it becomes the bot's key.
fn rekey_promote(state: &mut BotState, how: &str) {
    state.hub_key_raw.set(state.hub_key_pending_raw.get());
    state.hub_key.set_str(state.hub_key_pending.as_str()); // old text wiped first
    rekey_clear(state);
    self_pub_refresh(state);
    let saved = config::write_with_state_pass(state);
    logm!(
        state,
        L_INFO,
        "[HUB] Rekey confirmed ({}): the new key is in use{}\n",
        how,
        if saved {
            ""
        } else {
            "; WARNING: it could not be saved to the config file"
        }
    );
    rekey_tell(
        state,
        if saved {
            "Rekey confirmed by the hub: the new key is in use."
        } else {
            "Rekey confirmed by the hub, but the new key could NOT be saved to the config file; fix the disk problem."
        },
    );
    state.rekey_nick.clear();
}

/// Push the pending key's public half under the current session.
fn rekey_push(state: &mut BotState) -> bool {
    let p = state.rekey_pub.clone();
    if !push_delta(state, "pub", &p, now()) {
        return false;
    }
    state.rekey_sent_at = now();
    state.rekey_pushes += 1;
    true
}

/// Give the pending key up: the current key goes back to the hub, then the
/// pending key is wiped.
fn rekey_withdraw(state: &mut BotState, why: &str) {
    if state.self_pub_set && state.hub_authenticated {
        let b64 = crypto::b64_encode(&state.self_pub);
        push_delta(state, "pub", &b64, now());
    }
    rekey_clear(state);
    config::write_with_state_pass(state);
    logm!(
        state,
        L_INFO,
        "[HUB] Rekey withdrawn ({}): the current key stays\n",
        why
    );
    let msg = format!("Rekey NOT done ({why}); the current key stays. Run rekey again.");
    rekey_tell(state, &msg);
    state.rekey_nick.clear();
}

/// C hub_client_link_takes_rekey_ack: authenticated with the v2 hello.
pub fn link_takes_rekey_ack(state: &BotState) -> bool {
    state.hub_authenticated
        && state
            .hub_dial_idx
            .filter(|&i| i < state.hubs.len() && i < MAX_HUBS)
            .is_some_and(|i| state.hubs[i].auth_mode == HubAuthMode::V2)
}

/// C hub_client_rekey_start.
pub fn rekey_start(state: &mut BotState, nick: &str) -> Option<RekeyStart> {
    if !state.hub_key_pending.as_str().is_empty() {
        return Some(RekeyStart::Busy);
    }
    let (priv_key, _pub) = crypto::generate_combined_keypair()?;
    crate::state::key_b64_set(&mut state.hub_key_pending, &priv_key);
    state.hub_key_pending_raw.set(&priv_key);
    drop(priv_key);
    // on disk before the hub can store it: a crash after the push still has
    // the key the hub may hold
    if !rekey_pub_set(state) || !config::write_with_state_pass(state) {
        rekey_clear(state);
        config::write_with_state_pass(state);
        return Some(RekeyStart::NoSave);
    }
    state.rekey_nick = nick.to_string();
    if !rekey_push(state) {
        rekey_clear(state);
        config::write_with_state_pass(state);
        state.rekey_nick.clear();
        return Some(RekeyStart::NoPush);
    }
    let hub = state.current_hub.clone();
    logm!(
        state,
        L_INFO,
        "[HUB] Rekey: new public key sent to hub {}; waiting for its confirmation\n",
        hub
    );
    Some(RekeyStart::Sent)
}

/// CMD_REKEY_ACK "ok|<pub>" / "no|<pub>".
fn rekey_ack(state: &mut BotState, payload: &str) {
    let (ok, rest) = match payload.split_at_checked(3) {
        Some(("ok|", r)) => (true, r),
        Some(("no|", r)) => (false, r),
        _ => (false, ""),
    };
    if rest.is_empty() || state.hub_key_pending.as_str().is_empty() || rest != state.rekey_pub {
        logm!(
            state,
            L_DEBUG,
            "[DEBUG] [HUB] Rekey answer for no pending key: ignored\n"
        );
        return;
    }
    if ok {
        rekey_promote(state, "the hub stores it");
    } else {
        rekey_withdraw(
            state,
            "the hub refused the new key; config frozen by an upgrade run?",
        );
    }
}

/// The hub closed the link after our signature, before its ACK: it refused
/// the key we signed with.
fn rekey_login_refused(state: &mut BotState) {
    if state.hub_key_pending.as_str().is_empty() {
        return;
    }
    let ix = state
        .hub_dial_idx
        .filter(|&i| i < state.hubs.len() && i < MAX_HUBS);
    let addr = ix.map_or_else(|| "?".to_string(), |i| state.hubs[i].addr.clone());
    if state.rekey_use_pending {
        state.rekey_use_pending = false;
        state.rekey_pending_tried = true;
        logm!(
            state,
            L_INFO,
            "[HUB] Warning: hub {} refused the unconfirmed new key as well: back to the current key\n",
            addr
        );
    } else if !state.rekey_pending_tried {
        state.rekey_use_pending = true;
        if let Some(i) = ix {
            state.hub_tried &= !(1u32 << i);
            state.hub_move_to = Some(i); // the same hub, next
        }
        logm!(
            state,
            L_INFO,
            "[HUB] Hub {} refused our key while a rekey is unconfirmed: the next login to it tries the new key\n",
            addr
        );
    }
}

/// Authenticated: settle a pending rekey.
fn rekey_login_ok(state: &mut BotState) {
    if state.hub_key_pending.as_str().is_empty() {
        return;
    }
    if state.rekey_use_pending {
        rekey_promote(state, "the hub took it at login");
        return;
    }
    state.rekey_pending_tried = false;
    if !link_takes_rekey_ack(state) {
        return; // a 2.5.6 hub: wait for a 2.5.7 one
    }
    if state.rekey_pushes < REKEY_PUSH_MAX && rekey_push(state) {
        let hub = state.current_hub.clone();
        logm!(
            state,
            L_INFO,
            "[HUB] Hub {} holds our current key: the unconfirmed new key is sent again\n",
            hub
        );
        return;
    }
    rekey_withdraw(state, "no confirmation from the hub");
}

/// No answer within REKEY_ACK_WAIT: the link is dropped and the next login
/// settles it.  True = dropped.
fn rekey_ack_overdue(state: &mut BotState, now: i64) -> bool {
    if state.rekey_sent_at == 0 || now - state.rekey_sent_at < REKEY_ACK_WAIT {
        return false;
    }
    state.rekey_sent_at = 0;
    let hub = state.current_hub.clone();
    logm!(
        state,
        L_INFO,
        "[HUB] Warning: hub {} did not answer the rekey in {} s: dropping the link to settle it at the next login\n",
        hub,
        REKEY_ACK_WAIT
    );
    disconnect(state);
    true
}

/// The key the handshake signs and derives with: the pending one for the one
/// login try after a refusal, else the bot's key.
fn hub_auth_key_decode(state: &mut BotState) -> Option<(Key32, Key32)> {
    if state.rekey_use_pending && !state.hub_key_pending.as_str().is_empty() {
        return Some(crypto::split_priv(state.hub_key_pending_raw.get()));
    }
    bot_key_decode(state)
}

/// Queue raw bytes to the hub; false (after disconnecting) on a hard error.
fn send_raw(state: &mut BotState, data: &[u8]) -> bool {
    let res = match state.hub.as_mut() {
        None => return false,
        Some(h) => {
            if h.wbuf.len() + data.len() > HUB_WBUF_MAX {
                Err(std::io::Error::other("send queue overflow"))
            } else {
                h.wbuf.extend_from_slice(data);
                h.flush()
            }
        }
    };
    if res.is_err() {
        disconnect(state);
        return false;
    }
    true
}

/// Encrypt one [cmd][len][payload] frame under the session key and send it.
fn send_frame(state: &mut BotState, cmd: u8, payload: &[u8]) -> bool {
    if !state.hub_authenticated {
        return false;
    }
    seal_frame(state, cmd, payload)
}

/// Review 6: the AAD of frame number `ctr` sent with direction byte `dir`
/// ("LNK1" || dir || counter, big endian; irchub's queue::link_aad).
fn link_aad(dir: u8, ctr: u64) -> [u8; HUB_LINK_AAD_LEN] {
    let mut out = [0u8; HUB_LINK_AAD_LEN];
    out[..4].copy_from_slice(b"LNK1");
    out[4] = dir;
    out[5..].copy_from_slice(&ctr.to_be_bytes());
    out
}

/// send_frame() authenticated or not (CMD_BOT_RETIRE_ACK answers
/// mid-handshake).  Every frame to the hub is sealed here, in the order it
/// goes out: a sequenced link counts them (review 6).
fn seal_frame(state: &mut BotState, cmd: u8, payload: &[u8]) -> bool {
    if state.hub.is_none() {
        return false;
    }
    if payload.len() > MAX_BUFFER - 64 {
        return false;
    }
    let mut plain = Zeroizing::new(Vec::with_capacity(5 + payload.len()));
    plain.push(cmd);
    plain.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    plain.extend_from_slice(payload);
    let seq = state.hub_link_tx_seq;
    let aad = if seq {
        link_aad(b'B', state.hub_link_tx_ctr).to_vec()
    } else {
        Vec::new()
    };
    let Some(body) = crypto::gcm_seal(state.hub_session_key.get(), &aad, &plain) else {
        return false;
    };
    drop(plain);
    if seq {
        state.hub_link_tx_ctr += 1;
    } else if cmd == CMD_LINK_SEQ && payload == b"go" {
        state.hub_link_tx_seq = true; // every frame after our go
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    send_raw(state, &frame)
}

/// Send every pending activity report (auth::mark_used,
/// chancfg::ban_mark_used) to the hub, chunked
/// under MAX_BUFFER.  A record is cleared only once its frame went out; with
/// no hub link they wait for the next authentication.
pub fn send_activity(state: &mut BotState) {
    if !state.hub_authenticated || state.hub.is_none() {
        return;
    }
    let cap = MAX_BUFFER - 64;
    let nu = state.user_records.len();
    let nm = state.mask_records.len();
    let total = nu + nm + state.cfg_bans.len();
    let mut buf = String::new();
    let mut first = 0; // first record index in the current chunk
    for i in 0..=total {
        let line = if i < nu {
            let u = &state.user_records[i];
            (u.act_pending > 0).then(|| format!("a|{}|{}\n", u.uuid, u.act_pending))
        } else if i < nu + nm {
            let m = &state.mask_records[i - nu];
            (m.act_pending > 0).then(|| {
                format!(
                    "m|{}|{}|{}\n",
                    m.uuid,
                    field_codec::escape(&m.mask),
                    m.act_pending
                )
            })
        } else if i < total {
            let b = &state.cfg_bans[i - nu - nm];
            (b.act_pending > 0).then(|| {
                format!(
                    "B|{}|{}|{}\n",
                    field_codec::escape(&b.chan),
                    field_codec::escape(&b.mask),
                    b.act_pending
                )
            })
        } else {
            None
        };
        let w = line.as_ref().map_or(0, String::len);
        // Flush when the chunk is full or at the end.
        if !buf.is_empty() && (i == total || buf.len() + w > cap) {
            if !send_frame(state, CMD_ACTIVITY, buf.as_bytes()) {
                break;
            }
            for j in first..i {
                if j < nu {
                    state.user_records[j].act_pending = 0;
                } else if j < nu + nm {
                    state.mask_records[j - nu].act_pending = 0;
                } else {
                    state.cfg_bans[j - nu - nm].act_pending = 0;
                }
            }
            buf.clear();
        }
        if buf.is_empty() {
            first = i;
        }
        if let Some(l) = line {
            buf.push_str(&l);
        }
    }
}

pub fn send_activity_query(state: &mut BotState, payload: &str) -> bool {
    send_frame(state, CMD_ACTIVITY_QUERY, payload.as_bytes())
}

/// The transcript the bot signs (C ed25519_sign_challenge):
/// v1 (legacy, nonce None): "irchub-bot-challenge-v1|" uuid "|" eph(32)
/// challenge(32); v2 (2.5.7, HC-1): "irchub-bot-challenge-v2|" uuid "|"
/// eph(32) challenge(32) nonce(32).
pub fn bot_challenge_transcript(
    uuid: &str,
    hub_eph_pub: &[u8],
    challenge: &[u8],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
) -> Zeroizing<Vec<u8>> {
    let mut msg = Zeroizing::new(Vec::with_capacity(24 + uuid.len() + 1 + 96));
    msg.extend_from_slice(if nonce.is_some() {
        b"irchub-bot-challenge-v2|"
    } else {
        b"irchub-bot-challenge-v1|"
    });
    msg.extend_from_slice(uuid.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(hub_eph_pub);
    msg.extend_from_slice(challenge);
    if let Some(n) = nonce {
        msg.extend_from_slice(n);
    }
    msg
}

/// The transcript the hub signs (C hub_handle_frame phase 1): legacy (nonce
/// None) "irchub-hub-auth-v2|" uuid "|" challenge(32) eph(32); 2.5.7 (HC-1,
/// our v2 frame) "irchub-hub-auth-v3|" uuid "|" challenge eph nonce(32).
pub fn hub_auth_transcript(
    uuid: &str,
    challenge: &[u8],
    hub_eph_pub: &[u8],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
) -> Vec<u8> {
    let mut t = Vec::with_capacity(19 + uuid.len() + 1 + 96);
    t.extend_from_slice(if nonce.is_some() {
        b"irchub-hub-auth-v3|"
    } else {
        b"irchub-hub-auth-v2|"
    });
    t.extend_from_slice(uuid.as_bytes());
    t.push(b'|');
    t.extend_from_slice(challenge);
    t.extend_from_slice(hub_eph_pub);
    if let Some(n) = nonce {
        t.extend_from_slice(n);
    }
    t
}

/// The bot's signature over [`bot_challenge_transcript`].
fn sign_challenge(
    state: &mut BotState,
    challenge: &[u8],
    hub_eph_pub: &[u8],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
) -> Option<[u8; 64]> {
    let (ed, _x) = hub_auth_key_decode(state)?;
    let msg = bot_challenge_transcript(&state.bot_uuid, hub_eph_pub, challenge, nonce);
    Some(crypto::ed25519_sign(&ed, &msg))
}

/// HKDF-SHA256 of the X25519 secret (C x25519_derive_session_key):
/// v1 (legacy, nonce None): salt = challenge, info "irchub-bot-session-v1|"
/// uuid; v2 (2.5.7, HC-1): salt = challenge || nonce, info
/// "irchub-bot-session-v2|" uuid.  The salt copy is wiped.
pub fn session_kdf(
    shared: &[u8],
    challenge: &[u8],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
    uuid: &str,
) -> Option<Key32> {
    let info = format!(
        "irchub-bot-session-v{}|{}",
        if nonce.is_some() { 2 } else { 1 },
        uuid
    );
    // C bounds the info in a 96-byte buffer
    if info.len() >= 96 {
        return None;
    }
    let mut salt = Zeroizing::new(Vec::with_capacity(32 + BOT_AUTH_NONCE_LEN));
    salt.extend_from_slice(challenge);
    if let Some(n) = nonce {
        salt.extend_from_slice(n);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    crypto::hkdf_sha256(shared, &salt, info.as_bytes(), key.as_mut()).then_some(key)
}

/// Session key: [`session_kdf`] over X25519(bot_x, hub_eph).
fn derive_session_key(
    state: &mut BotState,
    hub_eph_pub: &[u8; 32],
    challenge: &[u8],
    nonce: Option<&[u8; BOT_AUTH_NONCE_LEN]>,
) -> Option<Key32> {
    let (_ed, x) = hub_auth_key_decode(state)?;
    let Some(shared) = crypto::x25519_derive(&x, hub_eph_pub) else {
        logm!(state, L_INFO, "[HUB] X25519 derive failed\n");
        return None;
    };
    let Some(key) = session_kdf(shared.as_ref(), challenge, nonce, &state.bot_uuid) else {
        logm!(state, L_INFO, "[HUB] HKDF failed\n");
        return None;
    };
    Some(key)
}

/// 2.5.7 (HC-1): the hub closed the link after our first frame and before
/// any answer.  For the v2 frame that is what a 2.5.6 hub does: it is dialed
/// with the legacy frame next (once, this round).
fn hub_auth_dropped(state: &mut BotState, idx: Option<usize>) {
    let Some(idx) = idx.filter(|&i| i < state.hubs.len() && i < MAX_HUBS) else {
        return;
    };
    if !state.hub_auth_v2 {
        return;
    }
    let he = &mut state.hubs[idx];
    he.auth_mode = HubAuthMode::LegacyTry;
    let log_it = !he.fallback_logged;
    he.fallback_logged = true;
    let addr = he.addr.clone();
    state.hub_tried &= !(1u32 << idx); // the legacy try belongs to this round
    if log_it {
        logm!(
            state,
            L_INFO,
            "[HUB] Hub {} dropped the v2 handshake frame (a 2.5.6 hub?): the next dial to it uses the legacy frame\n",
            addr
        );
    }
}

/// Wipe this dial's handshake nonce (C hub_auth_nonce_wipe).
fn hub_auth_nonce_wipe(state: &mut BotState) {
    state.hub_auth_nonce.wipe();
}

fn close_socket(state: &mut BotState) {
    hub_dial_drop(state);
    if let Some(d) = state.hub_dial.as_ref() {
        bot_resolve::cancel(d.rid); // a late answer is dropped by its thread
    }
    state.hub_dial = None;
    if let Some(mut h) = state.hub.take() {
        let _ = state.registry.deregister(&mut h.sock);
        let _ = h.sock.shutdown(std::net::Shutdown::Both);
    }
}

pub fn disconnect(state: &mut BotState) {
    let was_up = state.hub_authenticated;
    let was_dialing = state.hub.is_some() || state.hub_dial.is_some() || state.hub_connecting;
    let was_stable =
        was_up && state.hub_connect_time > 0 && now() - state.hub_connect_time >= LINK_STABLE_SECS;
    if state.hub_auth_state == HubAuthState::SentUuid
        && state.hub_auth_closed
        && !state.hub_auth_answered
    {
        hub_auth_dropped(state, state.hub_dial_idx);
    }
    if was_up
        && !state.hub_auth_v2
        && let Some(h) = state.hub_dial_idx.and_then(|i| state.hubs.get_mut(i))
        && h.auth_mode == HubAuthMode::Legacy
    {
        // 2026-12-23 #2: a legacy link ended; the hub may be 2.5.7 by now.  The
        // next dial uses v2 again: a real 2.5.6 hub drops that frame once
        // (hub_auth_dropped -> one legacy try), so it costs one extra attempt
        // per link and never loops.
        h.auth_mode = HubAuthMode::V2;
    }
    if state.hub_auth_state == HubAuthState::SentSignature
        && state.hub_auth_closed
        && !state.hub_authenticated
    {
        rekey_login_refused(state);
    }
    state.rekey_sent_at = 0; // an answer on this link is no longer coming
    hub_auth_nonce_wipe(state);
    state.hub_auth_v2 = false;
    state.hub_auth_answered = false;
    state.hub_auth_closed = false;
    close_socket(state);
    state.hub_connected = false;
    state.hub_authenticated = false;
    state.hub_connecting = false;
    state.net_held = false; // CMD_NET_HELD is this link's word only
    state.pool_hub_seen = false; // the next hub proves it keeps a pool afresh
    channel::join_gate_hub_down(state); // hm| is this link's word only
    channel::chan_state_hub_down(state); // the next hub link gets the list afresh
    state.irc_link_sent.clear(); // ...and gets the IRC link state again
    pool::tls_report_hub_down(state); // ...and the certificate check of that link
    state.hub_connect_time = 0;
    state.hub_auth_state = HubAuthState::None;
    state.hub_session_key.wipe();
    state.cfg_text = None; // the next hub sends a full config first
    state.cfg_pull_at = 0;
    state.hub_link_offered = false;
    state.hub_link_tx_seq = false;
    state.hub_link_rx_seq = false;
    state.hub_link_tx_ctr = 0;
    state.hub_link_rx_ctr = 0;
    state.current_hub.clear();
    state.last_hub_connect_attempt = now();
    state.hub_cfg_synced = false;
    if was_stable {
        // A link that worked and dropped (the hub restarting, most often): a
        // different hub next, after a short spread so bots do not all redial
        // in the same second; a lone hub is tried again.
        state.hub_tried = state.hub_dial_idx.filter(|&i| i < 32).map_or(0, |i| 1 << i);
        state.hub_rounds_failed = 0;
        state.hub_retry_delay = crypto::random_index(HUB_DROP_JITTER) as i64;
    } else if was_up {
        // Up for less than LINK_STABLE_SECS: no forgiveness, a failed attempt.
        state.hub_tried |= state.hub_dial_idx.filter(|&i| i < 32).map_or(0, |i| 1 << i);
        attempt_failed(state);
    } else if was_dialing {
        attempt_failed(state); // refused, timed out or dropped in the handshake
    }
    state.hub_dial_idx = None;
    state.last_hub_pong_sent = 0;
    // Keep the tree for 'bots', but re-report presence on the next auth.
    state.presence_server.clear();
    state.last_presence_sent = 0;
}

/// The watchdog's drop (irc_check_status): the full [`disconnect`] teardown,
/// keeping the retry timing the watchdog always had; the next tick
/// reconnects.
pub fn drop_link(state: &mut BotState) {
    let last_attempt = state.last_hub_connect_attempt;
    disconnect(state);
    state.last_hub_connect_attempt = last_attempt;
}

/// hub_client_data_waiting(): bytes from the hub not handled yet (buffered
/// here or still in the socket).  The handshake timeout leaves such a link
/// alone: the loop can be held past HUB_AUTH_TIMEOUT while the hub's
/// challenge sits unread.
pub fn data_waiting(state: &BotState) -> bool {
    let Some(h) = &state.hub else { return false };
    // A whole frame read but not handled yet; part of one only waits for the
    // rest, and a hub that never sends it is what the timeout is for.
    let unread = h.rbuf.get(h.roff..).unwrap_or(&[]);
    let whole = unread.len() >= 4 && {
        let n = u32::from_be_bytes([unread[0], unread[1], unread[2], unread[3]]) as usize;
        unread.len() - 4 >= n
    };
    whole || h.sock.peek(&mut [0u8; 1]).is_ok_and(|n| n > 0)
}

fn link_ready(state: &BotState) -> bool {
    !state.hubs.is_empty() && state.hub.is_some() && state.hub_authenticated
}

/// 2.5.7 (HC-5): the C hub_link_seq_overdue test, pure:
/// LINK_SEQ_DEADLINE after authentication (`connect_time`) the link must
/// have seen the hub's "offer" and the hub's "go" for ours.
pub fn link_seq_late(
    authenticated: bool,
    connect_time: i64,
    offered: bool,
    rx_seq: bool,
    now: i64,
) -> bool {
    authenticated
        && connect_time > 0
        && !(offered && rx_seq)
        && now - connect_time >= LINK_SEQ_DEADLINE
}

/// 2.5.7 (HC-5): a link past [`link_seq_late`] is dropped (a stripped offer
/// or go would leave it unsequenced).  True = it was dropped.
fn link_seq_overdue(state: &mut BotState, now: i64) -> bool {
    if !link_seq_late(
        state.hub_authenticated,
        state.hub_connect_time,
        state.hub_link_offered,
        state.hub_link_rx_seq,
        now,
    ) {
        return false;
    }
    logm!(
        state,
        L_INFO,
        "[HUB] Warning: hub {} did not finish the sequenced link framing in {} s (its offer {}, its go {}): dropping the link\n",
        state.current_hub,
        LINK_SEQ_DEADLINE,
        if state.hub_link_offered {
            "seen"
        } else {
            "missing"
        },
        if state.hub_link_rx_seq {
            "seen"
        } else {
            "missing"
        }
    );
    disconnect(state);
    true
}

/// Keepalive every 30 s, plus the self-throttling presence report.
pub fn heartbeat(state: &mut BotState) {
    if state.hubs.is_empty()
        || !state.hub_connected
        || !state.hub_authenticated
        || state.hub.is_none()
    {
        return;
    }
    let now = now();
    if link_seq_overdue(state, now) {
        return;
    }
    if rekey_ack_overdue(state, now) {
        return;
    }
    send_presence(state, false);
    chan_event_flush_summary(state, now); // D42 summary of a quiet bot (O1)
    if now - state.last_hub_ping_time < 30 {
        return;
    }
    state.last_hub_ping_time = now;
    send_frame(state, CMD_PING, &[]);
}

pub fn sync_hostmask(state: &mut BotState) {
    if state.actual_hostname.is_empty() || !link_ready(state) {
        return;
    }
    // 2.5.5 F1: a server that has not passed the NETWORK= check could hand us
    // any mask (a relay's), and the mesh would trust it for us.
    if !pool::netcheck_passed(state) {
        state.own_mask_held = true;
        logm!(
            state,
            L_DEBUG,
            "[DEBUG] Hostmask {} held until the network check passes\n",
            state.actual_hostname
        );
        return;
    }
    state.own_mask_held = false;
    logm!(
        state,
        L_DEBUG,
        "[DEBUG] Syncing hostmask via delta: {}\n",
        state.actual_hostname
    );
    let (h, ts) = (state.actual_hostname.clone(), state.actual_hostname_ts);
    push_delta(state, "h", &h, ts);
}

/// Phase 4 (presence v2 J): read the persisted link-order counter (C
/// `hub_client_link_ord_read`): its first line, 0 when absent or unreadable.
fn link_ord_read(state: &mut BotState) -> u64 {
    let (path, read) = match std::fs::read_to_string(LINK_ORD_FILE) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (
                LINK_ORD_FILE_OLD,
                std::fs::read_to_string(LINK_ORD_FILE_OLD),
            ) // pre-2.5.6 name
        }
        r => (LINK_ORD_FILE, r),
    };
    let Ok(s) = read else {
        return 0;
    };
    match s.lines().next().unwrap_or("").parse::<u64>() {
        Ok(v) => v,
        Err(_) => {
            // Restarting from 1 loses moved-bot ordering until it climbs past
            // the old value; the hubs' clocks decide meanwhile.
            logm!(
                state,
                L_INFO,
                "[HUB] {} unreadable: link-order counter restarts\n",
                path
            );
            0
        }
    }
}

/// Bump and persist the counter on a new hub link, then hold it in state.  A
/// persisted counter keeps climbing across restarts, so a restart never loses
/// to a sighting that predates it.  Above both the file and this process's own
/// value, so a counter that could not be saved still rises for this process;
/// a write failure only risks reusing a value on a restart, which the clock
/// fallback then settles.
fn link_ord_bump(state: &mut BotState) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let v = link_ord_read(state).max(state.link_ord) + 1;
    let tmp = format!("{LINK_ORD_FILE}.tmp");
    // A stale or planted tmp is dropped (unlink never follows) and the file is
    // created fresh, never through a symlink (review HC-9).
    let open_tmp = || {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .mode(0o600)
            .open(&tmp)
    };
    let res = match open_tmp() {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            open_tmp()
        }
        r => r,
    }
    .and_then(|mut f| {
        f.write_all(format!("{v}\n").as_bytes())?;
        f.sync_all()
    })
    .and_then(|()| std::fs::rename(&tmp, LINK_ORD_FILE))
    .map(|()| {
        crate::crypto::fsync_parent(LINK_ORD_FILE);
        let _ = std::fs::remove_file(LINK_ORD_FILE_OLD); // carried over: the old name goes
    });
    if let Err(e) = res {
        logm!(
            state,
            L_INFO,
            "[HUB] cannot write {}: {}\n",
            LINK_ORD_FILE,
            e
        );
        let _ = std::fs::remove_file(&tmp);
    }
    state.link_ord = v;
}

/// The server name for the presence frame: the one the link reported beats the
/// configured entry, but only a host name goes into the '|' frame (BA-4).
fn presence_server(state: &BotState) -> String {
    let mut server = String::new();
    if state.status & S_CONNECTED != 0 {
        if !state.actual_server_name.is_empty()
            && crate::pool::server_name_ok(&state.actual_server_name)
        {
            server = trunc_string(&state.actual_server_name, TREE_SERVER_MAX + 1);
        } else if let Some(cfg) = state.irc_server_idx.and_then(|i| state.server_list.get(i)) {
            server = trunc_string(cfg, TREE_SERVER_MAX + 1);
        }
    }
    server
}

/// Report version / IRC server / start time for the 'bots' tree: when it
/// changes, on a slow refresh timer, or when forced.
pub fn send_presence(state: &mut BotState, force: bool) {
    if !link_ready(state) {
        return;
    }
    let server = presence_server(state);
    let now = now();
    let changed = server != state.presence_server;
    if !force
        && !changed
        && state.last_presence_sent != 0
        && now - state.last_presence_sent < BOT_PRESENCE_REPORT_INTERVAL
    {
        return;
    }
    // The variant rides last: a hub that predates it reads the start time
    // with atoll(), which stops at the '|', so older hubs are unaffected.
    let payload = format!(
        "{}|{}|{}|{}|{}|{}",
        BOT_VERSION,
        server,
        state.bot_start_time,
        BOT_UPDATE_VARIANT,
        updater::cron_status(),
        state.link_ord
    );
    if send_frame(state, CMD_BOT_PRESENCE, payload.as_bytes()) {
        state.presence_server = server.clone();
        state.last_presence_sent = now;
        if changed {
            logm!(
                state,
                L_DEBUG,
                "[HUB] Presence: {} on {}\n",
                BOT_VERSION,
                if server.is_empty() {
                    "(no server)"
                } else {
                    server.as_str()
                }
            );
        }
    }
}

// ---- Network upgrade (hub-orchestrated rolling upgrade) ------------------
// The bot is a follower here.  It answers CMD_UPGRADE_PREPARE with what it is
// and whether it could take the target build, touches nothing until
// CMD_UPGRADE_COMMIT names the same upgrade, and restores the retained build
// on CMD_UPGRADE_ABORT.  None of this is reachable from IRC or DCC: the
// frames only arrive on the authenticated hub link, which is the whole point
// of the standalone-only gate on the 'update' command.

/// Copy `src` into a '|'-free, control-byte-free field.  Reasons carry text
/// that originated in a manifest, and the wire format splits on '|'.
fn upgrade_field(src: &str) -> String {
    src.chars()
        .map(|c| match c {
            '|' => '/',
            c if (c as u32) < 0x20 || c == '\u{7f}' => ' ',
            c => c,
        })
        .take(191)
        .collect()
}

/// id|uuid|cur_ver|variant|arch|libc|ready|reason
/// id|uuid|phase|code|note
fn send_upgrade_progress(state: &mut BotState, id: &str, status: &str) -> bool {
    let payload = format!("{id}|{}|{status}", state.bot_uuid);
    send_frame(state, CMD_UPGRADE_PROGRESS, payload.as_bytes())
}

pub fn stage_tick(state: &mut BotState) {
    // the stage's own report first: the hub hears "staged" or "failed" before
    // the commit's outcome
    stage_report(state);
    if state.upgrade_commit_wait.is_empty() {
        return;
    }
    if state.upgrade_id != state.upgrade_commit_wait {
        state.upgrade_commit_wait.clear(); // aborted or replaced meanwhile
        return;
    }
    let id = state.upgrade_commit_wait.clone();
    let ver = state.upgrade_target.clone();
    let st = updater::stage_state(&id, &ver);
    if st == Ok(false) {
        return;
    }
    state.upgrade_commit_wait.clear();
    match st {
        Ok(_) => {
            let variant = state.upgrade_variant.clone();
            commit_now(state, &id, &ver, &variant);
        }
        Err((code, note)) => {
            let why = format!("stage {code}: {note}");
            logm!(state, L_INFO, "[UPGRADE] Commit {} refused: {}\n", id, why);
            // a signature or hash that does not hold is the release's fault:
            // the run must stop, as at COMMIT
            let integrity = code == "sig" || code == "hash";
            send_upgrade_result(state, &id, if integrity { "fail" } else { "skip" }, &why);
            state.upgrade_id.clear();
        }
    }
}

fn stage_report(state: &mut BotState) {
    let Some((id, status)) = updater::stage_tick() else {
        return;
    };
    // No link: keep it owed, so the hub hears it once the link is back.
    if !state.hub_authenticated {
        updater::stage_unsaid();
        return;
    }
    // A build staged after another failed says so at INFO: the operator should
    // know this host could not take its first choice.  As C.
    let fell_back = status.starts_with("staged|") && status.contains("; the ");
    let level = if fell_back { L_INFO } else { L_DEBUG };
    logm!(state, level, "[UPGRADE] Stage of {}: {}\n", id, status);
    if !send_upgrade_progress(state, &id, &status) {
        updater::stage_unsaid();
    }
}

/// id: get the build ready.  Only a run we said ready to.
/// Stale: the PREPARE is past its absolute bound, or the link it was heard on
/// is gone and nothing of the run has been heard for the TTL since (2026-12-23).
fn prepare_stale(state: &BotState, t: i64) -> bool {
    t - state.upgrade_prepared > UPGRADE_PREPARE_MAX
        || (state.upgrade_link != state.link_ord && t - state.upgrade_alive > UPGRADE_PREPARE_TTL)
}

fn upgrade_alive_note(state: &mut BotState) {
    state.upgrade_alive = now();
    state.upgrade_link = state.link_ord;
}

fn handle_upgrade_stage(state: &mut BotState, payload: &str) {
    let id = payload.split('|').next().unwrap_or("");
    if id.is_empty() || state.upgrade_id != id {
        return;
    }
    // A STAGE of the run this bot acknowledged is a sign of life of that run.
    upgrade_alive_note(state);
    updater::stage_start(id, &state.upgrade_target, &state.upgrade_variant);
}

fn send_upgrade_ready(state: &mut BotState, id: &str, ready: bool, reason: &str) {
    let clean = upgrade_field(reason);
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        id,
        state.bot_uuid,
        BOT_VERSION,
        updater::host_variant(),
        updater::host_arch(),
        updater::host_libc(),
        if ready { 1 } else { 0 },
        clean
    );
    send_frame(state, CMD_UPGRADE_READY, payload.as_bytes());
    logm!(
        state,
        L_INFO,
        "[UPGRADE] {} upgrade {}{}{}\n",
        if ready { "Ready for" } else { "Cannot take" },
        id,
        if clean.is_empty() { "" } else { ": " },
        clean
    );
}

/// id|uuid|status|new_ver|detail
pub fn send_upgrade_result(state: &mut BotState, id: &str, status: &str, detail: &str) {
    let payload = format!(
        "{}|{}|{}|{}|{}",
        id,
        state.bot_uuid,
        status,
        BOT_VERSION,
        upgrade_field(detail)
    );
    send_frame(state, CMD_UPGRADE_RESULT, payload.as_bytes());
}

/// Called once per authenticated link.  If this process is the product of a
/// hub-driven upgrade, the marker left behind by updater::hub_commit() says
/// which run it belongs to; report whether we came up on the version that run
/// was aiming at.  The hub also infers success from the presence frame, so a
/// lost RESULT costs nothing.
pub fn report_upgrade_result(state: &mut BotState) {
    // A report already held (the hub link dropped and came back) keeps its
    // clock; the tick sends it.
    if state.upgrade_report.is_some() {
        upgrade_ready_tick(state);
        return;
    }
    let Some(p) = updater::take_pending_upgrade() else {
        return;
    };
    let ok = updater::version_cmp(BOT_VERSION, &p.version) == std::cmp::Ordering::Equal
        && (p.variant.is_empty() || p.variant == updater::host_variant());
    state.upgrade_installed_id = p.id.clone();
    let wanted = if p.variant.is_empty() {
        p.version.clone()
    } else {
        format!("{}/{}", p.version, p.variant)
    };
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Restarted after {}: running {}/{} (wanted {})\n",
        p.id,
        BOT_VERSION,
        updater::host_variant(),
        wanted
    );
    if !ok {
        let detail = updater::failback_note().unwrap_or_else(|| format!("wanted {wanted}"));
        send_upgrade_result(state, &p.id, "version-mismatch", &detail);
        return;
    }
    // The build is right; "done" waits until this bot is back where it was —
    // in every channel it held ops in, opped — so the hub's next wave never
    // takes a channel's last ops away (Addendum A1).
    // Same log lines as the C twin (the testnet reads them).
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Reporting done once back{}{}\n",
        if p.ops.is_empty() {
            " on IRC"
        } else {
            " and re-opped in "
        },
        p.ops.join(" ")
    );
    state.upgrade_report = Some(crate::state::UpgradeReport {
        id: p.id,
        ops: p.ops,
        since: now(),
    });
    upgrade_ready_tick(state);
}

/// Is this bot back where it was before an upgrade restart?  `Ok` when IRC
/// is registered and every channel in `want_ops` that is still configured
/// is joined and opped; else the detail an "ok" sent at the cap carries.
/// `chans` is (name, joined, opped) for every channel the bot knows.
pub fn ops_ready(
    irc_registered: bool,
    want_ops: &[String],
    chans: &[(&str, bool, bool)],
) -> Result<(), String> {
    if !irc_registered {
        return Err("back; IRC not reconnected".to_string());
    }
    let missing: Vec<&str> = want_ops
        .iter()
        .filter(|w| {
            // a channel no longer configured can never be joined: not waited for
            chans
                .iter()
                .find(|(n, _, _)| irc_eq(n, w))
                .is_some_and(|(_, joined, opped)| !(*joined && *opped))
        })
        .map(String::as_str)
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("back; not re-opped in {}", missing.join(" ")))
    }
}

/// Main-loop step: send a held upgrade "ok" once the bot is back in its
/// channels with ops, or at UPGRADE_OPS_WAIT with what is still missing.
pub fn upgrade_ready_tick(state: &mut BotState) {
    let Some(rep) = state.upgrade_report.as_ref() else {
        return;
    };
    if !state.hub_authenticated {
        return;
    }
    if state.status & S_AUTHED != 0 {
        updater::failback_confirm();
    }
    let chans: Vec<(&str, bool, bool)> = state
        .chans
        .iter()
        .map(|c| (c.name.as_str(), c.status == ChanStatus::In, c.i_am_opped))
        .collect();
    let ready = ops_ready(state.status & S_AUTHED != 0, &rep.ops, &chans);
    let detail = match ready {
        Ok(()) => String::new(),
        Err(d) if now() - rep.since >= UPGRADE_OPS_WAIT => d,
        Err(_) => return,
    };
    let id = rep.id.clone();
    state.upgrade_report = None;
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Reporting {} done{}{}\n",
        id,
        if detail.is_empty() { "" } else { ": " },
        detail
    );
    send_upgrade_result(state, &id, "ok", &detail);
}

/// id|target_ver|variant|kind|min_from|manifest_base — the hub is asking
/// whether we could move to target_ver.  Answer only; nothing is downloaded
/// and nothing on disk is touched until COMMIT.
fn handle_upgrade_prepare(state: &mut BotState, payload: &str) {
    // id|ver|variant|kind|min_from|base — base is a bounded field, not the
    // tail: a hub's peer-facing PREPARE appends the hubs' own target and base
    // after it, and anything past the sixth field is not the bot's.
    let f: Vec<&str> = payload.split('|').collect();
    if f.len() < 2 || f[0].is_empty() || f[1].is_empty() || f[0].len() > 63 || f[1].len() > 63 {
        logm!(state, L_INFO, "[UPGRADE] Malformed UPGRADE_PREPARE\n");
        return;
    }
    let (id, ver) = (f[0], f[1]);
    let variant = f.get(2).copied().unwrap_or("");
    let min_from = f.get(4).copied().unwrap_or("");
    // f[5] once carried a release base and is ignored: this bot reads only
    // its own root, the one its pinned key verifies.

    // Everything COMMIT will need is checked now — including the signed
    // manifest for the wanted build and whether this CPU can fetch it — so a
    // "ready" answer is one COMMIT can keep.
    let check = updater::hub_prepare_check(state, ver, variant, min_from);
    let ready = check.is_ok();
    let reason = check.err().unwrap_or_default();
    if ready {
        // Remember the plan: COMMIT repeats only the id and the version.
        state.upgrade_id = id.to_string();
        state.upgrade_target = ver.to_string();
        state.upgrade_variant = if variant.is_empty() {
            updater::host_variant().to_string()
        } else {
            variant.to_string()
        };
        state.upgrade_prepared = now();
        state.upgrade_alive = state.upgrade_prepared;
        state.upgrade_link = state.link_ord;
    }
    // The artifact kind is chosen from the manifest at COMMIT, so f[3] is
    // read for the wire format's sake and not used here.
    let id = id.to_string();
    send_upgrade_ready(state, &id, ready, &reason);
    // A frame an older hub drops: this bot can get a build ready before COMMIT.
    if ready {
        send_upgrade_progress(state, &id, "ready|");
    }
}

/// A COMMIT refused because the RELEASE is bad — tampered, corrupt, the
/// wrong product — is still answered "fail" although nothing here changed:
/// every node would hit the same artifact, and the run must stop rather than
/// retry it across the mesh.  Any other refusal is this bot's own: "skip".
fn commit_err_is_integrity(err: &str) -> bool {
    [UPD_MARK_SHA, UPD_MARK_SIG, UPD_MARK_PRODUCT, UPD_MARK_URL]
        .iter()
        .any(|m| err.contains(m))
}

/// id|target_ver|variant — go.  Only an id we acknowledged at PREPARE, and
/// only while that acknowledgement is still fresh, may commit.
fn handle_upgrade_commit(state: &mut BotState, payload: &str) {
    let f: Vec<&str> = payload.splitn(3, '|').collect();
    if f.len() < 2 || f[0].is_empty() || f[1].is_empty() || f[0].len() > 63 || f[1].len() > 63 {
        logm!(state, L_INFO, "[UPGRADE] Malformed UPGRADE_COMMIT\n");
        return;
    }
    let (id, ver) = (f[0].to_string(), f[1].to_string());
    let variant = f.get(2).copied().unwrap_or("").to_string();

    // Every refusal here touched nothing, so it is answered "skip": this bot
    // stays healthy on its build and the driver takes it out of the run
    // instead of aborting everyone else's upgrade.
    if state.upgrade_id.is_empty() || state.upgrade_id != id {
        // No run state (restarted since PREPARE?).  Already on that build
        // means the COMMIT's work is done.
        let there = updater::version_cmp(BOT_VERSION, &ver) == std::cmp::Ordering::Equal
            && (variant.is_empty() || variant == updater::host_variant());
        if there {
            send_upgrade_result(state, &id, "ok", "");
        } else {
            send_upgrade_result(state, &id, "skip", "no matching UPGRADE_PREPARE");
        }
        return;
    }
    if state.upgrade_target != ver {
        send_upgrade_result(state, &id, "skip", "commit version differs from prepare");
        return;
    }
    if prepare_stale(state, now()) {
        state.upgrade_id.clear();
        send_upgrade_result(state, &id, "skip", "prepare expired");
        return;
    }

    if !variant.is_empty() {
        state.upgrade_variant = variant;
    }
    if state.upgrade_commit_wait == id {
        return; // a repeat: the stage is already on it
    }
    if updater::stage_state(&id, &ver) != Ok(true) {
        // Nothing staged (it expired, failed, or the run never sent STAGE):
        // the stage thread gets the build ready, with its beats telling the
        // hub it is alive, and stage_tick commits when it is (review UT-4).
        let variant = state.upgrade_variant.clone();
        updater::stage_start(&id, &ver, &variant);
        state.upgrade_commit_wait = id.clone();
        logm!(
            state,
            L_INFO,
            "[UPGRADE] Commit {}: no build staged yet; staging {} first\n",
            id,
            ver
        );
        return;
    }
    let variant = state.upgrade_variant.clone();
    commit_now(state, &id, &ver, &variant);
}

/// The staged build for this run goes in.  Returns only when it could not.
fn commit_now(state: &mut BotState, id: &str, ver: &str, variant: &str) {
    // On success hub_commit() does not return: the process is replaced and
    // report_upgrade_result() reports in after the restart.
    if let Err(e) = updater::hub_commit(state, id, ver, variant, true) {
        // Nothing was changed on disk; stay on this build and say why.
        logm!(state, L_INFO, "[UPGRADE] Commit {} refused: {}\n", id, e);
        let status = if commit_err_is_integrity(&e) {
            "fail"
        } else {
            "skip"
        };
        send_upgrade_result(state, id, status, &e);
        state.upgrade_id.clear();
    }
}

/// id|reason — put the retained build back.  By the time this arrives the new
/// binary is usually already the running process, so undoing it is another
/// exec; a bot that has nothing retained just says so.
fn handle_upgrade_abort(state: &mut BotState, payload: &str) {
    let (id, reason) = payload.split_once('|').unwrap_or((payload, ""));
    let id = if id.is_empty() { "-" } else { id }.to_string();
    let reason = if reason.is_empty() {
        "hub aborted the upgrade".to_string()
    } else {
        upgrade_field(reason)
    };
    logm!(state, L_INFO, "[UPGRADE] Abort {}: {}\n", id, reason);
    updater::stage_clear();
    state.upgrade_id.clear();
    state.upgrade_commit_wait.clear();
    state.upgrade_prepared = 0;
    state.upgrade_alive = 0;
    // Only the run that installed the build we are running may take it back.
    // A bot that refused the COMMIT (a bad hash, no .ircbot.pass) never moved,
    // and its <exe>.prev is the build from before an earlier, completed run:
    // rolling back to it would walk a healthy node off the mesh's version.
    if id == "-" || id != state.upgrade_installed_id {
        logm!(
            state,
            L_INFO,
            "[UPGRADE] Abort {}: this bot is not running that run's build; nothing to roll back\n",
            id
        );
        send_upgrade_result(state, &id, "aborted", "not moved by this run");
        return;
    }
    // A successful rollback execs; the hub sees the old version reappear.
    if !updater::hub_rollback(state, &reason) {
        send_upgrade_result(state, &id, "aborted", "nothing retained to roll back to");
    }
}

/// Control bytes and DEL in a hub-relayed display field become a space, so a
/// relayed name cannot carry IRC colour/CTCP bytes or a stray CR into an
/// admin's output (review 2026-12-13 HC-7; C tree_field_clean).  Each such
/// byte is one ASCII char, so the char-wise map is byte-for-byte C's.
fn tree_field_clean(s: &mut String) {
    let bad = |c: char| c < '\x20' || c == '\x7f';
    if s.contains(bad) {
        *s = s.chars().map(|c| if bad(c) { ' ' } else { c }).collect();
    }
}

/// Ingest a CMD_BOT_TREE push.  Every field is hub-supplied text that ends
/// up in an admin's IRC client, so each one is length-capped and stripped of
/// control bytes here rather than at render time.  A malformed row is
/// skipped, never partially applied.
fn process_tree(state: &mut BotState, payload: &str) {
    // Phase 5: keep the raw bytes so a later CMD_BOT_TREE_DELTA edits and
    // re-hashes exactly what the hub hashed.  Too large to hold means the delta
    // fast-path is off: a delta pulls the whole tree, and the keepalive hash is
    // not checked (it could only pull the same tree again every PING).
    state.bot_tree_raw_big = payload.len() > TREE_RAW_MAX;
    state.bot_tree_raw = if state.bot_tree_raw_big {
        String::new()
    } else {
        payload.to_string()
    };
    let mut rows = Vec::new();
    for line in payload.split('\n').filter(|l| !l.is_empty()) {
        if rows.len() >= MAX_BOT_TREE_ROWS {
            break;
        }
        let b = line.as_bytes();
        if b.len() < 2 || b[1] != b'|' {
            continue;
        }
        let f: Vec<&str> = line[2..].splitn(9, '|').take(8).collect();
        let n = f.len();
        let mut row = BotTreeRow {
            kind: (b[0] as char).to_ascii_lowercase(),
            ..BotTreeRow::default()
        };
        match row.kind {
            'h' if n >= 5 => {
                row.depth = atoi(f[0]);
                row.name = trunc_string(f[1], TREE_NAME_MAX);
                row.uuid = trunc_string(f[2], 64);
                row.online = atoi(f[3]) != 0;
                row.uptime = atoll(f[4]);
                if n >= 6 && f[5] != "-" {
                    row.version = trunc_string(f[5], TREE_VERSION_MAX + 1);
                }
                // The code base (c / rs) came after it; blank if absent.
                if n >= 7 && f[6] != "-" {
                    row.variant = trunc_string(f[6], TREE_VARIANT_MAX + 1);
                }
                // Then the absolute start time, which replaces the uptime.
                if n >= 8 {
                    row.started = atoll(f[7]);
                    row.has_started = true;
                }
            }
            'b' if n >= 6 => {
                row.depth = atoi(f[0]);
                row.name = trunc_string(f[1], TREE_NAME_MAX);
                row.uuid = trunc_string(f[2], 64);
                if f[3] != "-" {
                    row.version = trunc_string(f[3], TREE_VERSION_MAX + 1);
                }
                if f[4] != "-" {
                    row.server = trunc_string(f[4], TREE_SERVER_MAX + 1);
                }
                row.uptime = atoll(f[5]);
                if n >= 7 && f[6] != "-" {
                    row.variant = trunc_string(f[6], TREE_VARIANT_MAX + 1);
                }
                if n >= 8 {
                    row.started = atoll(f[7]);
                    row.has_started = true;
                }
                row.online = true;
            }
            'd' if n >= 3 => {
                row.name = trunc_string(f[0], TREE_NAME_MAX);
                row.uuid = trunc_string(f[1], 64);
                row.uptime = atoll(f[2]); // last seen, not a duration
                row.online = false;
            }
            _ => continue,
        }
        if row.name == "-" {
            row.name.clear();
        }
        tree_field_clean(&mut row.name);
        tree_field_clean(&mut row.uuid);
        tree_field_clean(&mut row.version);
        tree_field_clean(&mut row.variant);
        tree_field_clean(&mut row.server);
        row.depth = row.depth.clamp(0, MAX_TREE_DEPTH);
        rows.push(row);
    }
    state.bot_tree = rows;
    state.bot_tree_ts = now();
}

/// Phase 5: FNV-1a 64 over the raw tree, matching the hub's tree_fnv64.
fn tree_fnv64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// uuid of a tree row, "" if malformed: field 3 of "KIND|depth|name|uuid|...",
/// field 2 of an offline row "D|nick|uuid|last_seen".  Must match the hubs'
/// tree_row_uuid, which keys the delta ops.
fn tree_row_uuid(line: &str) -> &str {
    let idx = if line.starts_with('D') { 2 } else { 3 };
    line.split('|').nth(idx).unwrap_or("")
}

// ---- Config deltas (CMD_CONFIG_DELTA 0x91, 2.5.4) ---------------------------
// `cfg_text` is the exact byte text the hub's last full config (or the last
// delta we rebuilt) left us holding.  Plan: irchub/docs/plans/
// 2026-11-20_config_delta_plan.md §4.3a — a delta is applied only when our
// text hashes to its base and the rebuilt one to its result, all in scratch,
// then through the unchanged full-config apply; anything else is one
// CMD_CONFIG_PULL.  As the C bot's hub_client.c block of the same name.

fn cfg_sha_hex(t: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(t)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One pull per CFG_PULL_MIN_GAP: a burst of bad frames is one full push.
fn request_config_pull(state: &mut BotState, why: &str) {
    let t = now();
    if state.cfg_pull_at != 0 && t - state.cfg_pull_at < CFG_PULL_MIN_GAP {
        return;
    }
    state.cfg_pull_at = t;
    logm!(
        state,
        L_DEBUG,
        "[HUB] Config delta not applied ({}); pulling the whole config\n",
        why
    );
    send_frame(state, CMD_CONFIG_PULL, b"");
}

/// A keepalive's "c|<sha256hex>": the text we should hold.  Ours hashing to
/// anything else (or holding none) pulls a full config.
fn check_config_hash(state: &mut BotState, hex: &str) {
    if hex.len() != crate::cfg_delta::CFGD_HASH_HEX {
        return;
    }
    let Some(held) = state.cfg_text.as_ref() else {
        request_config_pull(state, "keepalive: no config yet");
        return;
    };
    if cfg_sha_hex(held) != hex {
        request_config_pull(state, "keepalive hash mismatch");
    }
}

/// A CMD_CONFIG_DATA or CMD_CONFIG_DELTA frame, as the raw bytes the hub
/// sent (the hash must be over its bytes, not a lossy decode of them).
fn config_frame(state: &mut BotState, cmd: u8, raw: &[u8]) {
    if cmd == CMD_CONFIG_DATA {
        logm!(
            state,
            L_INFO,
            "[HUB] Received config from hub ({} bytes)\n",
            raw.len()
        );
        // The text a later CMD_CONFIG_DELTA edits: every full config, never
        // a PURGE line (its own frame, after the purged config).
        if !raw.starts_with(b"PURGE|") {
            state.cfg_text = Some(Zeroizing::new(raw.to_vec()));
        }
        let text = Zeroizing::new(String::from_utf8_lossy(raw).into_owned());
        process_config_data(state, until_nul(&text));
        if !state.hub_cfg_synced {
            state.hub_cfg_synced = true; // the startup gate (HUB_SYNC_WAIT) opens
            if state.status & S_CONNECTED == 0 {
                let hub = state.current_hub.clone();
                logm!(state, L_INFO, "[HUB] Config synced from {}\n", hub);
            }
        }
        return;
    }
    // CMD_CONFIG_DELTA: rebuild the full text, check it, apply it.
    let Some((base_hex, new_hex)) = crate::cfg_delta::header(raw) else {
        request_config_pull(state, "bad header");
        return;
    };
    let Some(held) = state.cfg_text.as_ref() else {
        request_config_pull(state, "no base config");
        return;
    };
    if cfg_sha_hex(held) != base_hex {
        request_config_pull(state, "base mismatch");
        return;
    }
    let rebuilt = match crate::cfg_delta::patch(held, raw, MAX_CONFIG_PAYLOAD) {
        Ok(t) => t,
        Err(why) => {
            request_config_pull(state, why);
            return;
        }
    };
    if cfg_sha_hex(&rebuilt) != new_hex {
        request_config_pull(state, "result mismatch");
        return;
    }
    logm!(
        state,
        L_INFO,
        "[HUB] Received config delta from hub ({} bytes -> {})\n",
        raw.len(),
        rebuilt.len()
    );
    let text = Zeroizing::new(String::from_utf8_lossy(&rebuilt).into_owned());
    state.cfg_text = Some(rebuilt);
    process_config_data(state, until_nul(&text));
}

/// A pull should be rare (a delta always hashes right in order); log why at
/// debug so a pull rate in the hub stats can be traced to its cause.
fn request_tree_pull(state: &mut BotState, why: &str) {
    logm!(
        state,
        L_DEBUG,
        "[HUB] Tree delta not applied ({}); pulling the whole tree\n",
        why
    );
    send_frame(state, CMD_BOT_TREE_PULL, b"");
}

/// A hub keepalive's "t|<fnv64hex>": our tree hashing to it is a refresh (the
/// stale clock restarts, nothing is sent); anything else pulls the whole tree.
/// A payload without t| (the hub has a tree frame for us still queued, or no
/// tree yet) is ignored.  As C `hub_client_check_tree_hash`.
fn check_tree_hash(state: &mut BotState, p: &str) {
    let Some(hex) = p.strip_prefix("t|") else {
        return;
    };
    let Ok(want) = u64::from_str_radix(hex, 16) else {
        return;
    };
    if state.bot_tree_raw_big {
        return; // too large to hold: nothing to compare
    }
    if state.bot_tree_raw.is_empty() {
        request_tree_pull(state, "keepalive: no tree yet");
        return;
    }
    if tree_fnv64(&state.bot_tree_raw) != want {
        request_tree_pull(state, "keepalive hash mismatch");
        return;
    }
    state.bot_tree_ts = now();
}

/// Ingest a CMD_BOT_TREE_DELTA: `<fnvhex>\n` then `-|uuid` / `+|anchor|row` ops.
/// Apply them to our raw tree and accept only if the result hashes to <fnvhex>;
/// any divergence (missed/mis-ordered row, no base tree, overflow) pulls the
/// whole tree.  Correctness is the hash's job, the pull the fallback.
fn process_tree_delta(state: &mut BotState, payload: &str) {
    if state.bot_tree_raw.is_empty() {
        let why = if state.bot_tree_raw_big {
            "tree too large to hold"
        } else {
            "no base tree"
        };
        request_tree_pull(state, why);
        return;
    }
    let mut lines = payload.split('\n');
    let want = lines
        .next()
        .and_then(|h| u64::from_str_radix(h.trim(), 16).ok());
    let Some(want) = want else {
        request_tree_pull(state, "bad header");
        return;
    };
    // The rows as the hub keys them, each with its key worked out once; every
    // key is unique and non-empty, or the hub sends the whole tree instead of
    // a delta.  `base` is our own copy so a pull can borrow the state.
    let base = state.bot_tree_raw.clone();
    let mut rows: Vec<(&str, &str)> = base
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| (l, tree_row_uuid(l)))
        .collect();
    if rows.len() > TREE_DELTA_ROWS_MAX {
        // more rows than we track: pull rather than drop some
        request_tree_pull(state, "hash mismatch");
        return;
    }
    // An applicable delta deletes at most every old row and adds at most every
    // new one, so more ops than twice the rows we track cannot be one: refuse
    // a huge frame before it costs a rescan per op (as C).
    let mut nops = 0usize;
    for op in lines.filter(|l| !l.is_empty()) {
        nops += 1;
        if nops > 2 * TREE_DELTA_ROWS_MAX {
            request_tree_pull(state, "hash mismatch");
            return;
        }
        if let Some(u) = op.strip_prefix("-|") {
            if let Some(i) = rows.iter().position(|r| r.1 == u) {
                rows.remove(i);
            }
        } else if let Some(rest) = op.strip_prefix("+|") {
            let Some((anchor, row)) = rest.split_once('|') else {
                continue;
            };
            let u = tree_row_uuid(row);
            if u.is_empty() {
                // a row with no key cannot be one the hub sent
                request_tree_pull(state, "hash mismatch");
                return;
            }
            if let Some(i) = rows.iter().position(|r| r.1 == u) {
                rows.remove(i);
            }
            if rows.len() >= TREE_DELTA_ROWS_MAX {
                request_tree_pull(state, "hash mismatch");
                return;
            }
            // `+` replaces the row after its anchor (`^` = head).
            let pos = if anchor == "^" {
                0
            } else {
                rows.iter()
                    .position(|r| r.1 == anchor)
                    .map_or(rows.len(), |i| i + 1)
            };
            rows.insert(pos, (row, u));
        }
    }
    let mut nraw = String::new();
    for (r, _) in &rows {
        nraw.push_str(r);
        nraw.push('\n');
    }
    // C rebuilds into bot_tree_raw[TREE_RAW_MAX]: a larger tree is a pull.
    if nraw.len() > TREE_RAW_MAX {
        request_tree_pull(state, "hash mismatch");
        return;
    }
    if tree_fnv64(&nraw) != want {
        request_tree_pull(state, "hash mismatch");
        return;
    }
    process_tree(state, &nraw);
}

/// One key=value change as CMD_BOT_DELTA (the hub fans it out as one delta
/// per peer instead of a full config push).
pub fn push_delta(state: &mut BotState, key: &str, value: &str, ts: i64) -> bool {
    if key.is_empty() || !link_ready(state) {
        return false;
    }
    // h/n carry a name the full push escapes ('|' -> %7C); the hub stores the
    // value as sent and splits the delta on '|'.
    let wire = if key == "h" || key == "n" {
        field_codec::escape(value)
    } else {
        std::borrow::Cow::Borrowed(value)
    };
    let payload = format!("{}|{}|{}", key, wire, if ts != 0 { ts } else { now() });
    // The whole frame (length, IV, [cmd][len:4], payload, tag) must fit the
    // hub's MAX_BUFFER receive cap, as in C.
    if payload.len() > MAX_BUFFER - (4 + GCM_IV_LEN + 5 + GCM_TAG_LEN) {
        return false;
    }
    if send_frame(state, CMD_BOT_DELTA, payload.as_bytes()) {
        logm!(
            state,
            L_DEBUG,
            "[HUB] Delta pushed: {}={} ts={}\n",
            key,
            value,
            ts
        );
        true
    } else {
        logm!(state, L_INFO, "[HUB] Delta push failed, falling back\n");
        false
    }
}

/// One c| line; it carries the channel key, so it is built in place in a
/// pre-sized buffer (modes i32 + op + i64 stamp fit in the 64 spare bytes)
/// that is wiped on drop.
fn chan_line(c: &crate::state::Chan) -> Zeroizing<String> {
    use std::fmt::Write as _;
    let name = field_codec::escape(&c.name);
    let mut l = Zeroizing::new(String::with_capacity(name.len() + c.ckey.len() + 64));
    let _ = writeln!(
        l,
        "c|{}|{}|{}|{}|{}",
        name,
        c.ckey.as_str(),
        c.modes as i32,
        if c.is_managed { "add" } else { "del" },
        c.timestamp
    );
    l
}

/// hub_client_hublist_line(): hl|<addr>/<fp>,..., the hubs this bot dials,
/// so the hub console's hub del can say which bots still list a hub.  <fp> is
/// the first 8 bytes of SHA-256 over the hub's pinned Ed25519 key, in hex:
/// never the key.  An address the hub would refuse (over HL_ADDR_MAX, or a
/// byte outside a host:port) goes out empty.  The hub stamps the record
/// itself.
fn hublist_line(state: &BotState) -> String {
    use sha2::{Digest, Sha256};
    let mut out = String::from("hl|");
    let mut n = 0;
    for he in state.hubs.iter().take(MAX_HUBS) {
        if !he.ed_pub_set {
            continue;
        }
        let md = Sha256::digest(he.ed_pub);
        let addr_ok = !he.addr.is_empty()
            && he.addr.len() <= HL_ADDR_MAX
            && he
                .addr
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".:-_[]".contains(&c));
        if n > 0 {
            out.push(',');
        }
        out.push_str(if addr_ok { &he.addr } else { "" });
        out.push('/');
        for b in &md[..HL_FP_LEN / 2] {
            out.push_str(&format!("{b:02x}"));
        }
        n += 1;
    }
    out.push('\n');
    out
}

/// The bot's own config for the hub: c| (unless opt 'h'), K| (what this bot
/// saw on IRC, every opt: enforcement is never gated, D43), pending
/// bot-written B|, v|, h|, n|, hl| (the hubs this bot dials).  a|/o|/m| are
/// hub-authoritative and go via push_admin_delta; s|, u|, g|, l|, i|, k| are
/// local-only.  Under opt 'h' c| is omitted: the bot refuses join/part
/// locally, so its c| records can only be the hub's own copy.
///
/// HC-2: the payload is built whole (up to CFG_PUSH_BUF) and push_config cuts
/// it into frames; `ban_end[i]` is the offset just past cfg_bans[i]'s B| line
/// (0 when none was written).
fn generate_config_payload(state: &BotState, ban_end: &mut [usize]) -> Zeroizing<String> {
    let max = CFG_PUSH_BUF;
    // Channel keys ride the c|/K| lines: one buffer sized to the cap up front
    // (every append below stays under it), wiped on drop, as C wipes its own.
    let mut out = Zeroizing::new(String::with_capacity(max));
    let hub_only = state.is_opt_set(OPT_HUB_ONLY_MUTATIONS);
    // 2.5.5: the network id this bot holds and the hubs it dials lead the
    // push, so a push the hub splits carries them in its first frame (the
    // hub checks both before it takes anything in).
    if !state.net_id.is_empty() {
        out.push_str(&format!(
            "ni|{}|{}\n",
            state.net_id,
            if state.net_sealed { 'S' } else { 'P' }
        ));
    }
    out.push_str(&hublist_line(state));
    for c in state.chans.iter().filter(|_| !hub_only) {
        if c.timestamp == 0 && !c.is_managed {
            continue; // known only from its C| line: no c| of its own yet
        }
        logm!(
            state,
            L_DEBUG,
            "[HUB-PUSH] Channel {}: is_managed={} op={} ts={}\n",
            c.name,
            c.is_managed as i32,
            if c.is_managed { "add" } else { "del" },
            c.timestamp
        );
        let l = chan_line(c);
        if out.len() + l.len() >= max {
            break;
        }
        out.push_str(&l);
    }
    for c in state.chans.iter().filter(|c| c.is_managed && c.l_ts > 0) {
        let l = channel::format_k(c);
        if out.len() + l.len() >= max {
            break;
        }
        out.push_str(&l);
    }
    // Bot-written bans (automatic bans) the hub has not got yet -- written
    // while the link was down.  Always pushed, whatever opt 'h' says (D43).
    for (i, b) in state.cfg_bans.iter().enumerate() {
        if !b.push_pending || state.bot_uuid.is_empty() || b.setter != state.bot_uuid {
            continue;
        }
        let Some(l) = chancfg::format_b_line(b) else {
            break;
        };
        if out.len() + l.len() >= max {
            break;
        }
        out.push_str(&l);
        if let Some(e) = ban_end.get_mut(i) {
            *e = out.len(); // HC-2: written, ends here
        }
    }
    let mut add = |s: String| {
        if out.len() + s.len() < max {
            out.push_str(&s);
        }
    };
    // Protocol capability (passwordless.md 3.4): the hub refuses a bot below
    // BOT_PROTO_USER_FLAGS.  The ts field is unused.
    add(format!("v|{}|{}\n", BOT_PROTO_VERSION, 1));
    // Stable timestamps: now() here would make every push look new.
    // (2.5.5 F1: never before the NETWORK= check passed)
    if !state.actual_hostname.is_empty()
        && state.actual_hostname_ts > 0
        && pool::netcheck_passed(state)
    {
        add(format!(
            "h|{}|{}\n",
            field_codec::escape(&state.actual_hostname),
            state.actual_hostname_ts
        ));
    }
    if !state.current_nick.is_empty() && state.current_nick_ts > 0 {
        add(format!(
            "n|{}|{}\n",
            field_codec::escape(&state.current_nick),
            state.current_nick_ts
        ));
    }
    out
}

/// Whether a frame for bot `uuid` can travel through the hub mesh: the bot
/// tree the hubs sent us shows that bot linked under a hub.  A bot shown
/// disconnected, or missing, cannot be reached that way (every hub drops a
/// relayed ~B2 for it as "not found locally"), so the caller goes over IRC
/// instead.  No tree yet: assume the hub can.
pub fn bot_on_hub(state: &BotState, uuid: &str) -> bool {
    if uuid.is_empty() {
        return false;
    }
    if state.bot_tree.is_empty() {
        return true;
    }
    state
        .bot_tree
        .iter()
        .find(|r| r.uuid == uuid)
        .is_some_and(|r| r.kind == 'b')
}

/// Route a sealed "~B2 <b64>" to a bot by UUID; the hub forwards it
/// opaquely as "<sender_uuid>|~B2 <b64>".
pub fn relay_bot_command(state: &mut BotState, target_uuid: &str, frame_line: &str) -> bool {
    if !state.hub_connected || !state.hub_authenticated || state.hub.is_none() {
        return false;
    }
    let payload = format!("{target_uuid}|{frame_line}");
    if payload.len() >= MAX_BUFFER || !send_frame(state, CMD_BOT_RELAY, payload.as_bytes()) {
        return false;
    }
    logm!(
        state,
        L_DEBUG,
        "[BOT-COMM] CMD_BOT_RELAY sent to hub for {}\n",
        crate::auth::who(state, 'b', target_uuid)
    );
    true
}

/// A request id the hub hands back in CMD_USER_CHAN_RESULT: 8 random bytes
/// as 16 hex ([A-Za-z0-9-], USER_CHAN_RID_MAX).  Not a secret: the hub
/// answers only on the link the request came in on.
pub fn new_rid() -> Option<String> {
    let mut rnd = [0u8; 8];
    crate::crypto::random_bytes(&mut rnd).then(|| rnd.iter().map(|b| format!("{b:02x}")).collect())
}

/// kind|channel|rid: every hub the mesh admits answers the rid (2.5.5: the
/// 2-field form is gone).  No rid: nothing is sent.  The hub resolves our
/// nick and mask itself.
pub fn send_chan_request(state: &mut BotState, kind: &str, channel: &str, rid: &str) -> bool {
    if !state.hub_connected || !state.hub_authenticated || state.hub.is_none() || rid.is_empty() {
        return false;
    }
    let payload = format!("{kind}|{}|{rid}", field_codec::escape(channel));
    if payload.len() >= MAX_CHAN + 16 + USER_CHAN_RID_MAX + 2
        || !send_frame(state, CMD_CHAN_REQUEST, payload.as_bytes())
    {
        return false;
    }
    logm!(
        state,
        L_INFO,
        "[CHANREQ] Sent {} request for {} to hub\n",
        kind,
        channel
    );
    true
}

/// Answer a channel-access request (today only `key`); the payload carries
/// the key and is wiped.
pub fn send_chan_reply(
    state: &mut BotState,
    request_id: &str,
    kind: &str,
    channel: &str,
    status: &str,
    data: &str,
) -> bool {
    if !state.hub_connected || !state.hub_authenticated || state.hub.is_none() {
        return false;
    }
    use std::fmt::Write as _;
    // `data` may be a channel key: built in place in a buffer that never
    // regrows, wiped on drop.
    let chan = field_codec::escape(channel);
    let need = request_id.len() + kind.len() + chan.len() + status.len() + data.len() + 4;
    let mut payload = Zeroizing::new(String::with_capacity(need));
    let _ = write!(payload, "{request_id}|{kind}|{chan}|{status}|{data}");
    if payload.len() >= MAX_CHAN + MAX_KEY + 96 {
        return false;
    }
    send_frame(state, CMD_CHAN_REPLY, payload.as_bytes())
}

/// Push every user/mask record (CMD_CONFIG_PUSH, split at line boundaries);
/// the hub keeps only newer stamps.  With no link the push is remembered in
/// admin_delta_pending and made after the next authentication.
pub fn push_admin_delta(state: &mut BotState) {
    if !state.hub_authenticated || state.hub.is_none() {
        if !state.hubs.is_empty() && !state.admin_delta_pending {
            state.admin_delta_pending = true;
            config::write_local_with_state_pass(state);
        }
        return;
    }
    state.admin_delta_pending = true;
    state.config_dirty = true;

    let chunk_cap = MAX_BUFFER - 64;
    let line_cap = CFG_MASK_LINE_MAX.max(CFG_USER_LINE_MAX);
    let mut lines: Vec<String> = state
        .user_records
        .iter()
        .map(config::format_user_line)
        .collect();
    lines.extend(state.mask_records.iter().map(config::format_mask_line));
    // then the admin flags and oper channel bindings, after the users they
    // name
    lines.extend(state.uflag_records.iter().map(access::format_uflag));
    lines.extend(state.uchan_records.iter().map(access::format_uchan));
    let mut payload = String::new();
    let mut frames = 0;
    for (i, line) in lines.iter().enumerate() {
        if line.len() >= line_cap {
            logm!(
                state,
                L_INFO,
                "[HUB] Admin delta: record {} too long; skipped\n",
                i
            );
            continue;
        }
        if payload.len() + line.len() > chunk_cap {
            if !send_frame(state, CMD_CONFIG_PUSH, payload.as_bytes()) {
                return;
            }
            frames += 1;
            payload.clear();
        }
        payload.push_str(line);
    }
    if !payload.is_empty() {
        if !send_frame(state, CMD_CONFIG_PUSH, payload.as_bytes()) {
            return;
        }
        frames += 1;
    }
    state.admin_delta_pending = false;
    if frames > 0 {
        logm!(
            state,
            L_INFO,
            "[HUB] Admin delta pushed ({} user, {} mask records, {} frame{})\n",
            state.user_records.len(),
            state.mask_records.len(),
            frames,
            if frames == 1 { "" } else { "s" }
        );
    }
}

/// HC-2: the full push is built whole, then split into frames of at most this.
const CFG_PUSH_BUF: usize = 8 * MAX_BUFFER;

/// Push this bot's own config (after authentication, after changes).
pub fn push_config(state: &mut BotState) {
    if !link_ready(state) {
        logm!(
            state,
            L_DEBUG,
            "[HUB-PUSH] Skipped push: hub_count={} hub_fd={} auth={}\n",
            state.hubs.len(),
            if state.hub.is_some() { 1 } else { -1 },
            state.hub_authenticated as i32
        );
        return;
    }
    let mut ban_end = vec![0usize; state.cfg_bans.len()];
    let payload = generate_config_payload(state, &mut ban_end);
    // 2.5.5 F1: a mask the payload left out (check not passed) is held, so it
    // goes out as a delta once the check passes (review I2).
    if !state.actual_hostname.is_empty()
        && state.actual_hostname_ts > 0
        && !pool::netcheck_passed(state)
    {
        state.own_mask_held = true;
    }
    if payload.is_empty() {
        logm!(state, L_DEBUG, "[HUB] No config to push\n");
        return;
    }
    logm!(
        state,
        L_DEBUG,
        "[HUB-SYNC] Pushing config to hub ({} bytes)\n",
        payload.len()
    );
    // HC-2: several CMD_CONFIG_PUSH frames cut at line boundaries (the hub
    // applies each line on its own; ni|/hl| lead, so they ride the first
    // frame).  push_pending is cleared only for B| lines of a frame that
    // went out.
    let chunk_cap = MAX_BUFFER - 64;
    let total = payload.len();
    let pb = payload.as_bytes();
    let (mut start, mut frames, mut ok) = (0usize, 0usize, true);
    while start < total {
        let mut end = total;
        if total - start > chunk_cap {
            end = start + chunk_cap;
            while end > start && pb[end - 1] != b'\n' {
                end -= 1;
            }
            if end == start {
                ok = false; // one line over a frame
                break;
            }
        }
        if !send_frame(state, CMD_CONFIG_PUSH, &pb[start..end]) {
            ok = false;
            break;
        }
        frames += 1;
        for (i, b) in state.cfg_bans.iter_mut().enumerate() {
            if ban_end[i] > start && ban_end[i] <= end {
                b.push_pending = false;
            }
        }
        start = end;
    }
    if ok {
        logm!(
            state,
            L_INFO,
            "[HUB] Config pushed to hub ({} frame{})\n",
            frames,
            if frames == 1 { "" } else { "s" }
        );
    } else {
        logm!(
            state,
            L_INFO,
            "[HUB] Failed to push config ({} of {} bytes sent)\n",
            start,
            total
        );
    }
}

/// Push one channel after a live MODE change.
/// Push what this bot saw on a channel (K|) after a live MODE change or a
/// key another bot handed over.  Never c|: that would move the channel's
/// existence stamp, and a delete it races would be undone.
pub fn push_channel(state: &mut BotState, ci: usize) {
    if !link_ready(state) {
        return;
    }
    let Some(c) = state.chans.get(ci).filter(|c| c.is_managed && c.l_ts > 0) else {
        return;
    };
    let (payload, name, modes) = (channel::format_k(c), c.name.clone(), c.modes as i32);
    if !payload.is_empty() && send_frame(state, CMD_CONFIG_PUSH, payload.as_bytes()) {
        state.chans[ci].enf_pending = false;
        logm!(
            state,
            L_INFO,
            "[HUB] Pushed channel {} modes={} to hub\n",
            name,
            modes
        );
    } else {
        logm!(state, L_INFO, "[HUB] Failed to push channel {}\n", name);
    }
}

/// One CMD_BOT_IRC_LINK, if this hub link takes them (it sent an N|).
/// CMD_BOT_IRC_SRC (2.5.5): the address this bot dials IRC from -- its vhost
/// when it is a literal irc_connect binds (an invalid one is ignored there),
/// else "-": the hub groups bots by it for maxperhost.  Sent when the hub's
/// CMD_NET_ID arrives.
fn send_irc_src(state: &mut BotState) {
    let v = state.vhost.as_str();
    let src = if !v.is_empty()
        && !v.eq_ignore_ascii_case("NULL")
        && v.parse::<std::net::IpAddr>().is_ok()
    {
        v.to_string()
    } else {
        "-".to_string()
    };
    if state.hub_authenticated {
        send_frame(state, CMD_BOT_IRC_SRC, src.as_bytes());
    }
}

pub fn send_irc_link(state: &mut BotState, payload: &str) -> bool {
    if !state.hub_authenticated || !state.pool_hub_seen {
        return false;
    }
    send_frame(state, CMD_BOT_IRC_LINK, payload.as_bytes())
}

/// One CMD_BOT_CHAN_STATE, if this hub link takes them (it sent an N|).
pub fn send_chan_state(state: &mut BotState, payload: &str) -> bool {
    if !state.hub_authenticated || !state.pool_hub_seen {
        return false;
    }
    send_frame(state, CMD_BOT_CHAN_STATE, payload.as_bytes())
}

/// One CMD_SERVER_REPORT, if this hub link takes them.
pub fn send_server_report(state: &mut BotState, payload: &str) -> bool {
    if !state.hub_authenticated || !state.pool_hub_seen {
        return false;
    }
    send_frame(state, CMD_SERVER_REPORT, payload.as_bytes())
}

/// Send complete record lines ("B|...\n", "c|...\n") to the hub as one
/// CMD_CONFIG_PUSH, whatever opt 'h' says (D43).  False when no hub link.
pub fn push_lines(state: &mut BotState, lines: &str) -> bool {
    if !link_ready(state) || lines.is_empty() {
        return false;
    }
    send_frame(state, CMD_CONFIG_PUSH, lines.as_bytes())
}

// ---- CMD_CHAN_EVENT emitter (D42) -------------------------------------------------
// One frame per enforcement action: "#chan|action|target|detail".  Limits,
// all bot-side so a flood of events cannot become a flood to the hub:
//   - the same (chan, action, target) at most once per CHAN_EVENT_DEDUPE_SECS;
//   - at most CHAN_EVENT_WINDOW_MAX events per CHAN_EVENT_WINDOW_SECS;
// excess is counted, and the count goes out once as "N events suppressed"
// (target "*") as soon as an event is allowed again.
const CHAN_EVENT_ACTIONS: [&str; 9] = [
    "deop",
    "reop",
    "kick",
    "ban",
    "unban",
    "moderevert",
    "limit",
    "floodtrip",
    "ignore",
];

/// Copy of `src` cut at `cap` - 1 bytes (on a character boundary) with
/// control bytes and the record delimiter flattened to spaces.
fn event_clean(cap: usize, src: &str) -> String {
    let mut out = String::new();
    for ch in src.chars() {
        if out.len() + ch.len_utf8() + 1 > cap {
            break;
        }
        out.push(if (ch as u32) < 0x20 || ch == '\x7f' || ch == '|' {
            ' '
        } else {
            ch
        });
    }
    out
}

/// A CMD_BOT_FLOOD source: printable, no '|', no space, 1..FLOOD_SRC_MAX.
pub fn flood_src_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= FLOOD_SRC_MAX
        && s.bytes().all(|c| c > 0x20 && c < 0x7f && c != b'|')
}

/// hub_client_flood_report(): one CMD_BOT_FLOOD line (monotonic ms times;
/// until 0 = lifted).  False when not sent: no 2.5.7 hub link, a bad source,
/// or over FLOOD_REPORT_MAX in the window (the next link-up replays).
pub fn flood_report(
    state: &mut BotState,
    kind: &str,
    source: &str,
    n: i32,
    s: i32,
    since_ms: i64,
    until_ms: i64,
) -> bool {
    if !flood_src_ok(source)
        || !state.flood.hub_link_v2
        || state.hub.is_none()
        || !state.hub_authenticated
    {
        return false;
    }
    let t = now();
    if t - state.flood.rep_window >= FLOOD_REPORT_WINDOW_SECS {
        state.flood.rep_window = t;
        state.flood.rep_count = 0;
    }
    if state.flood.rep_count >= FLOOD_REPORT_MAX {
        return false;
    }
    // monotonic ms -> unix seconds (C's truncating division)
    let mono = crate::chanflood::now_ms();
    let since = if since_ms > 0 {
        (t - (mono - since_ms) / 1000).max(0)
    } else {
        0
    };
    let until = if until_ms > 0 {
        t + (until_ms - mono + 999) / 1000
    } else {
        0
    };
    let out = format!("{kind}|{source}|{}:{}|{since}|{until}", n.max(0), s.max(0));
    state.flood.rep_count += 1;
    send_frame(state, CMD_BOT_FLOOD, out.as_bytes())
}

/// CMD_CHAN_EVENT (D42): one enforcement action, bot-side rate limited
/// (CHAN_EVENT_*).  action: deop reop kick ban unban moderevert limit
/// floodtrip ignore.  True when a frame was sent.
pub fn chan_event(
    state: &mut BotState,
    chan: &str,
    action: &str,
    target: &str,
    detail: &str,
) -> bool {
    if !chan.starts_with(['#', '&']) {
        return false;
    }
    if !CHAN_EVENT_ACTIONS.contains(&action) || chan.len() >= MAX_CHAN {
        return false;
    }
    if state.hubs.is_empty() || state.hub.is_none() || !state.hub_authenticated {
        return false;
    }

    let t = now();
    let tgt = event_clean(CHAN_EVENT_TARGET_MAX + 1, target);
    let det = event_clean(CHAN_EVENT_DETAIL_MAX + 1, detail);
    if tgt.is_empty() {
        return false;
    }

    // Dedupe key: lower-cased "chan|action|target" (buffer MAX_CHAN + 16 +
    // CHAN_EVENT_TARGET_MAX + 4).
    let key = format!("{chan}|{action}|{tgt}").to_ascii_lowercase();
    if key.len() >= MAX_CHAN + 16 + CHAN_EVENT_TARGET_MAX + 4 {
        return false;
    }
    let lim = &mut state.chan_event;
    let mut slot: Option<usize> = None;
    let mut oldest = 0usize;
    for (i, e) in lim.seen.iter().enumerate() {
        if e.when != 0 && e.key == key {
            slot = Some(i);
            break;
        }
        if e.when < lim.seen[oldest].when {
            oldest = i;
        }
    }
    let mut limited = slot.is_some_and(|i| t - lim.seen[i].when < CHAN_EVENT_DEDUPE_SECS);
    if !limited {
        let first = lim.window[lim.widx]; // the oldest of the last N sends
        limited = first != 0 && t - first < CHAN_EVENT_WINDOW_SECS;
    }
    if limited {
        lim.suppressed += 1;
        lim.sup_chan = trunc_string(chan, MAX_CHAN);
        lim.sup_action = trunc_string(action, 16);
        return false;
    }
    let slot = slot.unwrap_or(oldest);
    lim.seen[slot].key = key;
    lim.seen[slot].when = t;

    let out = format!("{}|{action}|{tgt}|{det}", field_codec::escape(chan));
    if out.len() >= MAX_CHAN + 16 + CHAN_EVENT_TARGET_MAX + CHAN_EVENT_DETAIL_MAX + 8 {
        return false;
    }
    lim.window[lim.widx] = t;
    lim.widx = (lim.widx + 1) % CHAN_EVENT_WINDOW_MAX;
    let sent = send_frame(state, CMD_CHAN_EVENT, out.as_bytes());
    if sent {
        chan_event_flush_summary(state, t);
    }
    sent
}

/// chan_event_flush_summary(): the summary of what the limiter held back,
/// once, in its own slot of the window (so a summary can never itself start
/// a flood).  Tried after every sent event and on the heartbeat tick: a bot
/// that goes quiet still reports what it held back once the window frees
/// (hardening O1, 2.5.6; it used to wait for the next allowed event).
fn chan_event_flush_summary(state: &mut BotState, t: i64) {
    let lim = &mut state.chan_event;
    if lim.suppressed == 0 {
        return;
    }
    let first = lim.window[lim.widx];
    if first != 0 && t - first < CHAN_EVENT_WINDOW_SECS {
        return;
    }
    let sd = format!("{} events suppressed", lim.suppressed);
    let out = format!(
        "{}|{}|*|{}",
        field_codec::escape(&lim.sup_chan),
        lim.sup_action,
        sd
    );
    if out.len() >= MAX_CHAN + 16 + CHAN_EVENT_TARGET_MAX + CHAN_EVENT_DETAIL_MAX + 8 {
        return;
    }
    lim.window[lim.widx] = t;
    lim.widx = (lim.widx + 1) % CHAN_EVENT_WINDOW_MAX;
    if send_frame(state, CMD_CHAN_EVENT, out.as_bytes()) {
        state.chan_event.suppressed = 0;
    }
}

/// PURGE|<cutoff>: drop tombstones stamped before cutoff (0: all).  Orphans
/// go at every purge, as on the hubs: live bans and oper bindings of a
/// channel no one manages, masks whose user is gone (a channel's K| and C|
/// live in its Chan and go with it).
fn apply_purge(state: &mut BotState, arg: &str) -> usize {
    let cutoff = match arg
        .trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r'])
        .parse::<i64>()
    {
        Ok(v) if v >= 0 => v,
        _ => {
            logm!(state, L_INFO, "[HUB] Rejected malformed PURGE line\n");
            return 0;
        }
    };
    let old = |ts: i64| cutoff == 0 || ts < cutoff;
    let before = state.chans.len() + state.user_records.len() + state.mask_records.len();
    state.chans.retain(|c| c.is_managed || !old(c.timestamp));
    state
        .user_records
        .retain(|u| u.is_active || !old(u.timestamp));
    // a mask whose user is gone is an orphan (irchub purge)
    let users: Vec<String> = state.user_records.iter().map(|u| u.uuid.clone()).collect();
    state
        .mask_records
        .retain(|m| users.contains(&m.uuid) && (m.is_active || !old(m.timestamp)));
    let mut purged =
        before - (state.chans.len() + state.user_records.len() + state.mask_records.len());
    purged += chancfg::purge_bans(state, cutoff);
    // binding tombstones, and flags / bindings whose user went above (a live
    // user's "*" del stays)
    purged += access::purge(state, cutoff);
    if purged > 0 {
        logm!(
            state,
            L_INFO,
            "[HUB] Purged {} tombstoned entries\n",
            purged
        );
        config::write_with_state_pass(state);
    }
    purged
}

/// c| from the hub, held to HC-14's strictness (review 2026-12-17 RHC-C1):
/// chan|key|modes|op|ts, or chan|key|op|ts (modes 0).  The key may be empty:
/// the hubs write chan|key|modes|op, chan||modes|op and, for a deleted
/// channel, chan||del (hub_storage_update_global_entry), each with |ts.  The
/// op is exactly add or del and every number a strict stamp; anything else
/// (a 3-field line without its stamp, an unknown op) is skipped.  C
/// hub_chan_rec_parse.
fn parse_hub_chan(data: &str) -> Option<(String, Zeroizing<String>, u32, &str, i64)> {
    let f: Vec<&str> = data.splitn(6, '|').collect();
    let n = f.len();
    if n != 4 && n != 5 {
        return None;
    }
    let op = f[n - 2];
    if f[0].is_empty() || f[0].len() >= MAX_CHAN || f[1].len() >= MAX_KEY {
        return None;
    }
    if op != "add" && op != "del" {
        return None;
    }
    let modes = if n == 5 {
        config::stamp_parse(f[2])?
    } else {
        0
    };
    let ts = config::stamp_parse(f[n - 1])?;
    Some((
        f[0].to_string(),
        Zeroizing::new(f[1].to_string()),
        modes as i32 as u32,
        op,
        ts,
    ))
}

fn sync_channel_line(state: &mut BotState, data: &str) -> bool {
    let Some((mut chan, key, modes, op, ts)) = parse_hub_chan(data) else {
        return false;
    };
    field_codec::unescape_inplace(&mut chan);
    if !crate::chancmd::key_valid(&key) {
        // the one key check (review 2026-12-13 CG-2)
        logm!(
            state,
            L_INFO,
            "[HUB] Ignoring a c| line with an invalid key for {}\n",
            chan
        );
        return false;
    }
    let is_add = op == "add";
    let ci = channel::find(state, &chan);
    logm!(
        state,
        L_DEBUG,
        "[HUB-SYNC] Channel {}: hub_ts={} local_ts={} op={}\n",
        chan,
        ts,
        ci.map_or(0, |i| state.chans[i].timestamp),
        op
    );
    match ci {
        None if is_add => {
            let Some(ci) = channel::add(state, &chan) else {
                return false;
            };
            // c| is existence and the admin's key; its modes field is the
            // hub's copy of K| (the authority, applied when it arrives).
            let c = &mut state.chans[ci];
            c.ckey.zeroize();
            c.ckey = trunc_string(&key, MAX_KEY);
            c.modes = modes & (crate::state::M_K | crate::state::M_I);
            c.is_managed = true;
            c.timestamp = ts;
            channel::key_refresh(c);
            logm!(state, L_INFO, "[HUB] Added channel: {}\n", chan);
            true
        }
        None => {
            logm!(
                state,
                L_DEBUG,
                "[HUB-SYNC] Skipped del for non-existent channel: {}\n",
                chan
            );
            false
        }
        Some(ci) => {
            let c = &state.chans[ci];
            if !lww_accepts_ckey(ts, is_add, &key, c.timestamp, c.is_managed, &c.ckey) {
                logm!(
                    state,
                    L_DEBUG,
                    "[HUB-SYNC] Rejected channel {}: hub_ts={} local_ts={} (not newer)\n",
                    chan,
                    ts,
                    c.timestamp
                );
                return false;
            }
            let c = &mut state.chans[ci];
            c.ckey.zeroize(); // the old key, before it is replaced
            c.ckey = trunc_string(&key, MAX_KEY);
            if c.l_ts == 0 {
                c.modes = modes & (crate::state::M_K | crate::state::M_I);
            }
            let was_managed = c.is_managed;
            c.is_managed = is_add;
            c.timestamp = ts;
            // what the bots saw goes with a deleted channel (no tombstone)
            if !is_add {
                channel::learned_forget(c);
            }
            channel::key_refresh(c);
            let (status, ckey) = (c.status, Zeroizing::new(c.key.clone()));
            logm!(state, L_INFO, "[HUB] Updated channel: {} ({})\n", chan, op);
            // a channel removed takes its oper bindings with it, at the same
            // stamp, as on every hub (user_flags plan U6)
            if !is_add {
                access::chan_cascade(state, &chan, ts);
            }
            if was_managed && !is_add && status == ChanStatus::In {
                logm!(
                    state,
                    L_INFO,
                    "[HUB] Parting channel {} (synced del)\n",
                    chan
                );
                ircf!(state, "PART {} :Hub sync\r\n", chan);
                if let Some(c) = state.chans.get_mut(ci) {
                    c.status = ChanStatus::Out;
                }
            }
            if !was_managed && is_add && status != ChanStatus::In && channel::join_gate_ready(state)
            {
                logm!(
                    state,
                    L_INFO,
                    "[HUB] Joining channel {} (synced add)\n",
                    chan
                );
                if ckey.is_empty() {
                    ircf!(state, "JOIN {}\r\n", chan);
                } else {
                    ircf!(state, "JOIN {} {}\r\n", chan, ckey.as_str());
                }
            }
            true
        }
    }
}

/// A hub config replaces the user / mask / flag / binding tables wholesale;
/// these find a rebuilt record's twin in the copy taken before, so only a
/// real difference counts as an update (and costs a config write).  Every
/// full config re-sends every record: counting them all rewrote the .cnf (a
/// 600k-round KDF) on each push.
fn saved_user_find<'a>(saved: &'a [UserRecord], uuid: &str) -> Option<&'a UserRecord> {
    saved.iter().find(|s| s.uuid == uuid)
}

/// Persisted fields only; last_seen is compared by the caller.
fn user_rec_same(a: &UserRecord, b: &UserRecord) -> bool {
    a.name == b.name
        && a.pubkey_b64 == b.pubkey_b64
        && a.has_pubkey == b.has_pubkey
        && a.typ == b.typ
        && a.is_active == b.is_active
        && a.timestamp == b.timestamp
}

fn saved_mask_find<'a>(saved: &'a [MaskRecord], uuid: &str, mask: &str) -> Option<&'a MaskRecord> {
    saved
        .iter()
        .find(|s| s.uuid == uuid && irc_eq(&s.mask, mask))
}

/// Records that differ from (or are missing in) the saved table, plus saved
/// ones the rebuild dropped.
fn user_table_changes(state: &BotState, saved: &[UserRecord]) -> usize {
    let mut matched = 0;
    let mut changes = 0;
    for u in &state.user_records {
        let w = saved_user_find(saved, &u.uuid);
        if w.is_some() {
            matched += 1;
        }
        if !w.is_some_and(|w| user_rec_same(w, u) && w.last_seen == u.last_seen) {
            changes += 1;
        }
    }
    changes + (saved.len() - matched)
}

fn mask_table_changes(state: &BotState, saved: &[MaskRecord]) -> usize {
    let mut matched = 0;
    let mut changes = 0;
    for m in &state.mask_records {
        let w = saved_mask_find(saved, &m.uuid, &m.mask);
        if w.is_some() {
            matched += 1;
        }
        if !w.is_some_and(|w| {
            w.is_active == m.is_active && w.timestamp == m.timestamp && w.last_used == m.last_used
        }) {
            changes += 1;
        }
    }
    changes + (saved.len() - matched)
}

fn access_table_changes(state: &BotState, sf: &[UflagRecord], sc: &[UchanRecord]) -> usize {
    let mut matched = 0;
    let mut changes = 0;
    for f in &state.uflag_records {
        let w = sf.iter().find(|s| s.uuid == f.uuid);
        if w.is_some() {
            matched += 1;
        }
        if !w.is_some_and(|w| w.flags == f.flags && w.timestamp == f.timestamp) {
            changes += 1;
        }
    }
    changes += sf.len() - matched;
    matched = 0;
    for c in &state.uchan_records {
        let w = sc
            .iter()
            .find(|s| s.uuid == c.uuid && irc_eq(&s.chan, &c.chan));
        if w.is_some() {
            matched += 1;
        }
        if !w.is_some_and(|w| w.is_active == c.is_active && w.timestamp == c.timestamp) {
            changes += 1;
        }
    }
    changes + (sc.len() - matched)
}

/// Counted after the parse (mask_table_changes); logged only when it changed.
fn sync_mask_line(state: &mut BotState, data: &str, saved: &[MaskRecord]) {
    let first = data
        .find('|')
        .map(|p| &data[..p])
        .filter(|f| f.len() < 40)
        .unwrap_or("");
    if !has_uuid_dashes(first) {
        return;
    }
    let f: Vec<&str> = data.splitn(5, '|').collect();
    if f.len() < 5 {
        return;
    }
    let uuid = trunc_string(f[0], UUID_BUF);
    let mask = field_codec::unescape(f[1]).into_owned();
    if f[1].len() >= MAX_MASK_LEN || field_codec::escape(&mask).len() >= MAX_MASK_LEN {
        logm!(
            state,
            L_INFO,
            "[HUB-SYNC] Ignoring an m| line with an over-long mask\n"
        );
        return;
    }
    let act = trunc_string(f[2], 8);
    // Strict stamps and an exact action word (HC-14); a malformed record is
    // skipped, never taken at 0.
    let (Some(last_used), Some(ts)) = (
        config::stamp_parse(f[3]),
        config::stamp_parse(f[4].split('|').next().unwrap_or("")),
    ) else {
        return;
    };
    if act != "add" && act != "del" {
        return;
    }
    let is_active = act == "add";
    let mut mi = state
        .mask_records
        .iter()
        .position(|m| m.uuid == uuid && irc_eq(&m.mask, &mask));
    if mi.is_none() && state.mask_records.len() < MAX_USER_MASKS {
        state.mask_records.push(MaskRecord {
            uuid: uuid.clone(),
            mask: mask.clone(),
            ..MaskRecord::default()
        });
        mi = Some(state.mask_records.len() - 1);
    }
    let Some(mi) = mi else { return };
    let m = &mut state.mask_records[mi];
    if !lww_accepts(ts, is_active, m.timestamp, m.is_active) {
        return;
    }
    m.is_active = is_active;
    if last_used > m.last_used {
        m.last_used = last_used;
    }
    m.timestamp = ts;
    if !saved_mask_find(saved, &uuid, &mask)
        .is_some_and(|w| w.is_active == is_active && w.timestamp == ts)
    {
        logm!(state, L_INFO, "[HUB] Synced mask {} ({})\n", mask, act);
    }
}

/// Counted after the parse (user_table_changes); logged only when it changed.
fn sync_user_line(state: &mut BotState, typ: char, data: &str, saved: &[UserRecord]) {
    let Some(ul) = config::parse_user_line(data) else {
        logm!(
            state,
            L_DEBUG,
            "[HUB-SYNC] Malformed {}| record ignored\n",
            typ
        );
        return;
    };
    let mut ui = state.user_records.iter().position(|u| u.uuid == ul.uuid);
    if ui.is_none() && state.user_records.len() < MAX_USER_RECORDS {
        state.user_records.push(UserRecord {
            uuid: ul.uuid.clone(),
            typ: '\0',
            ..UserRecord::default()
        });
        ui = Some(state.user_records.len() - 1);
    }
    let Some(ui) = ui else { return };
    let u = &mut state.user_records[ui];
    if !lww_accepts(ul.timestamp, ul.is_active, u.timestamp, u.is_active) {
        return;
    }
    u.name = ul.name.clone();
    // The hub is authoritative for the key too: keyless stays keyless.
    u.pubkey_b64 = ul.pubkey_b64.clone();
    u.has_pubkey = ul.has_pubkey;
    u.typ = typ;
    u.is_active = ul.is_active;
    if ul.last_seen > u.last_seen {
        u.last_seen = ul.last_seen;
    }
    u.timestamp = ul.timestamp;
    if saved_user_find(saved, &ul.uuid).is_some_and(|w| user_rec_same(w, &state.user_records[ui])) {
        return;
    }
    logm!(
        state,
        L_INFO,
        "[HUB] Synced user {} ({}/{}{})\n",
        ul.name,
        typ,
        if ul.is_active { "add" } else { "del" },
        if ul.has_pubkey { "" } else { ", no key" }
    );
}

fn sync_bot_line(state: &mut BotState, data: &str, listed: &mut Vec<String>) -> bool {
    let Some(mut inb) = config::parse_bot_line(data) else {
        // Never stored truncated: a clipped mask or uuid mis-keys matches.
        logm!(
            state,
            L_INFO,
            "[HUB] Rejected malformed/oversized trusted-bot line\n"
        );
        return false;
    };
    if !inb.uuid.is_empty() && listed.len() < MAX_TRUSTED_BOTS {
        listed.push(inb.uuid.clone());
    }
    // Prefer the UUID (survives nick/host changes) and sweep duplicates of
    // it; fall back to the exact mask.
    let mut existing: Option<usize> = None;
    if !inb.uuid.is_empty() {
        let mut i = 0;
        while i < state.trusted_bots.len() {
            if state.trusted_bots[i].uuid != inb.uuid {
                i += 1;
                continue;
            }
            if existing.is_none() {
                existing = Some(i);
                i += 1;
            } else {
                state.trusted_bots.remove(i);
            }
        }
    }
    if existing.is_none() {
        existing = state.trusted_bots.iter().position(|t| t.mask == inb.mask);
    }
    match existing {
        Some(ei) => {
            let ex = &state.trusted_bots[ei];
            let key_is_new = inb.has_pub && (!ex.has_pub || ex.pub_key != inb.pub_key);
            // ts = max(hostmask ts, key ts) on the hub, so a rekey alone
            // bumps it; the tie case takes a key that arrived after a keyless
            // line under the same hostmask ts.
            if inb.ts > ex.ts || (inb.ts == ex.ts && key_is_new) {
                if !inb.has_pub && ex.has_pub && ex.uuid == inb.uuid {
                    // A keyless line for a bot whose key we hold: keep the key.
                    inb.has_pub = true;
                    inb.pub_key = ex.pub_key;
                }
                let mask = inb.mask.clone();
                state.trusted_bots[ei] = inb;
                logm!(
                    state,
                    L_INFO,
                    "[HUB] Updated trusted bot: {}{}\n",
                    mask,
                    if key_is_new { " (new key)" } else { "" }
                );
                crate::chanflood::trusted(state, &mask);
                return true;
            }
            false
        }
        None if state.trusted_bots.len() < MAX_TRUSTED_BOTS => {
            logm!(
                state,
                L_INFO,
                "[HUB] Added trusted bot: {}{}\n",
                inb.mask,
                if inb.has_pub { "" } else { " (no key yet)" }
            );
            let mask = inb.mask.clone();
            state.trusted_bots.push(inb);
            crate::chanflood::trusted(state, &mask);
            true
        }
        None => false,
    }
}

/// CMD_CONFIG_DATA from the hub.  The hub is authoritative for user and
/// mask records: a payload carrying a|/o| (or m|) lines replaces that table
/// (keeping newer local last_seen / last_used); a T| marker makes the b|
/// lines the whole trusted set.  Saved locally, never echoed back.
pub fn process_config_data(state: &mut BotState, payload: &str) {
    logm!(
        state,
        L_DEBUG,
        "[HUB-SYNC] Processing config data from hub\n"
    );
    let mut has_user_lines = false;
    let mut has_mask_lines = false;
    let mut has_trust_set = false;
    let mut has_access_lines = false;
    let mut has_pool_lines = false;
    let mut has_tls_lines = false;
    for l in payload.split('\n') {
        let b = l.as_bytes();
        if l.starts_with("uf|") || l.starts_with("uc|") {
            has_access_lines = true;
        } else if b.len() >= 2 && b[1] == b'|' {
            match b[0] {
                b'a' | b'o' => has_user_lines = true,
                b'm' => has_mask_lines = true,
                b'T' => has_trust_set = true,
                b'N' | b'S' | b'R' => has_pool_lines = true,
                b'J' => has_tls_lines = true,
                _ => {}
            }
        }
    }
    // What was there before, for the merge and the change count below.  A
    // table this payload replaces is moved out (it was cloned and then
    // cleared: four table copies per config frame); one it leaves alone is
    // copied, since pruning can still touch it.
    // uf| / uc| (user_flags plan): the hub's set replaces ours like a|/o|/m|.
    fn saved<T: Clone>(table: &mut Vec<T>, replaced: bool) -> Vec<T> {
        if replaced {
            std::mem::take(table)
        } else {
            table.clone()
        }
    }
    let saved_users = saved(&mut state.user_records, has_user_lines);
    let saved_masks = saved(&mut state.mask_records, has_mask_lines);
    let saved_uflags = saved(&mut state.uflag_records, has_access_lines);
    let saved_uchans = saved(&mut state.uchan_records, has_access_lines);
    // N|/S|: the hub sends its whole pool (always with an N|), so it
    // replaces ours; the old text tells whether anything changed.
    // 2026-12-23: a 2.5.6 hub never sends J|: the cached TLS records of servers
    // still in the new pool are kept
    let mut tls_keep = None;
    let pool_before = if has_pool_lines {
        let b = pool::format_lines(state);
        if !has_tls_lines && !state.hub_auth_v2 {
            tls_keep = Some(pool::tls_keep_begin(state));
        }
        pool::clear(state);
        b
    } else {
        None
    };

    // Cut at the largest frame, never MAX_CONFIG_PAYLOAD: a payload can be up to
    // MAX_HUB_FRAME-33 and must not lose its tail (review HC-10).
    let work = crate::cstr::trunc(payload, MAX_HUB_FRAME);
    let mut listed: Vec<String> = Vec::new();
    let mut updates = 0;
    // R| / U|: the order's log line waits for the U| after it (2.5.7 HP-1)
    let (mut saw_order, mut order_new, mut saw_unplaced, mut unplaced_new) =
        (false, false, false, false);
    for line in work.split('\n').filter(|l| !l.is_empty()) {
        if line.len() < 2 || line.starts_with('#') {
            continue;
        }
        // PURGE is the one line whose type is a word, not a letter.
        if let Some(arg) = line.strip_prefix("PURGE|") {
            apply_purge(state, arg);
            continue;
        }
        // hm|<ts>|<mask>: our own mask as the hub holds it (the join gate)
        if let Some(body) = line.strip_prefix("hm|") {
            if !channel::join_gate_hub_mask(state, body) {
                logm!(state, L_DEBUG, "[HUB-SYNC] Malformed hm| record ignored\n");
            }
            continue;
        }
        // uf| / uc|: admin flags and oper channel bindings (access.rs)
        if let Some(body) = line
            .strip_prefix("uf|")
            .or_else(|| line.strip_prefix("uc|"))
        {
            // counted against the saved tables after the parse
            if access::ingest(state, line.as_bytes()[1] as char, body).is_none() {
                logm!(
                    state,
                    L_DEBUG,
                    "[HUB-SYNC] Malformed {}| record ignored\n",
                    &line[..2]
                );
            }
            continue;
        }
        let b = line.as_bytes();
        if b[1] != b'|' {
            continue;
        }
        let data = &line[2..];
        let applied = match b[0] {
            b'c' => sync_channel_line(state, data),
            b'm' => {
                sync_mask_line(state, data, &saved_masks);
                false
            }
            // K|: what the bots saw on IRC.  Never existence:
            // channel::learned_ingest takes it only for a channel managed
            // here.
            b'K' => {
                let ok = channel::learned_ingest(state, data);
                if ok {
                    logm!(state, L_DEBUG, "[HUB-SYNC] Learned channel state updated\n");
                }
                ok
            }
            // modes.md records.  Each is bounded and validated in chancfg.rs;
            // a line that does not parse is dropped, one this build cannot
            // use is kept.
            b'C' => {
                let ok = chancfg::apply_c_line(state, data);
                if ok {
                    logm!(state, L_DEBUG, "[HUB-SYNC] Channel settings updated\n");
                }
                ok
            }
            b'D' => {
                let ok = chancfg::apply_d_line(state, data);
                if ok {
                    logm!(state, L_DEBUG, "[HUB-SYNC] Network defaults updated\n");
                }
                ok
            }
            b'B' => {
                let ok = chancfg::apply_b_line(state, data);
                if ok {
                    logm!(state, L_DEBUG, "[HUB-SYNC] Ban record updated\n");
                }
                ok
            }
            b'a' | b'o' => {
                sync_user_line(state, b[0] as char, data, &saved_users);
                false
            }
            b'O' => match config::parse_opt_line_strict(data) {
                Some((flags, ts))
                    if opt_accepts(ts, &flags, state.opt_flags_ts, &state.opt_flags) =>
                {
                    state.opt_flags = flags;
                    state.opt_flags_ts = if ts > 0 { ts } else { now() };
                    logm!(
                        state,
                        L_INFO,
                        "[HUB-SYNC] opt flags updated -> '{}'\n",
                        state.opt_flags
                    );
                    true
                }
                _ => false,
            },
            b'b' => sync_bot_line(state, data, &mut listed),
            b'T' => false, // end of the complete trusted-bot list: swept below
            // N|/S|/R|: the server pool and this bot's order (pool.rs); J|: a
            // pool server's TLS setting (2.5.7; a 2.5.6 bot logs and skips it)
            b'N' | b'S' | b'J' | b'R' => {
                if b[0] == b'N' {
                    state.pool_hub_seen = true;
                }
                let had = state
                    .pool_order_known
                    .then_some(state.pool_order.generation);
                if !pool::ingest_line(state, b[0], data) {
                    logm!(
                        state,
                        L_DEBUG,
                        "[HUB-SYNC] Malformed {}| record ignored\n",
                        b[0] as char
                    );
                } else if b[0] == b'R' {
                    saw_order = true;
                    if had != Some(state.pool_order.generation) {
                        state.pool_dial_at = 0; // its turn, not a wait drawn before it
                        order_new = true; // logged after the parse, with its U|
                    }
                }
                false
            }
            // I|/U| (2.5.7 PL-2, HP-1): volatile, never saved (pool.rs)
            b'I' | b'U' => {
                let (was_unplaced, was_known) = (state.pool_unplaced, state.pool_unplaced_known);
                if !pool::ingest_volatile(state, b[0], data) {
                    logm!(
                        state,
                        L_DEBUG,
                        "[HUB-SYNC] Malformed {}| record ignored\n",
                        b[0] as char
                    );
                } else if b[0] == b'U' {
                    saw_unplaced = true;
                    unplaced_new = !was_known || was_unplaced != state.pool_unplaced;
                }
                false
            }
            other => {
                logm!(
                    state,
                    L_DEBUG,
                    "[HUB-SYNC] Unrecognized line type '{}': {}\n",
                    other as char,
                    line
                );
                false
            }
        };
        if applied {
            updates += 1;
        }
    }

    // An R| with no U| beside it: a 2.5.6 hub, which never says why.
    if saw_order && !saw_unplaced {
        state.pool_unplaced_known = false;
    }
    if order_new || (saw_order && unplaced_new && state.pool_order.ids.is_empty()) {
        pool::log_order(state);
    }

    if has_trust_set {
        let mut i = 0;
        while i < state.trusted_bots.len() {
            let tb = &state.trusted_bots[i];
            if !tb.uuid.is_empty() && listed.contains(&tb.uuid) {
                i += 1;
                continue;
            }
            logm!(
                state,
                L_INFO,
                "[HUB] Revoked trusted bot: {} ({}) - no longer registered on the hub\n",
                tb.mask,
                if tb.uuid.is_empty() {
                    "no uuid"
                } else {
                    tb.uuid.as_str()
                }
            );
            state.trusted_bots.remove(i);
            updates += 1;
        }
    }

    // Flags / bindings of users this payload dropped go; a user it brought
    // without any gets its default (access::migrate).
    access::prune(state);
    access::migrate(state);

    // Keep locally newer last_seen / last_used (auths not yet pushed), and
    // the runtime-only fields the rebuild zeroed: an unsent CMD_ACTIVITY
    // time and the ~A2K rate limit.
    for u in &mut state.user_records {
        if let Some(s) = saved_user_find(&saved_users, &u.uuid) {
            u.last_seen = u.last_seen.max(s.last_seen);
            u.act_pending = s.act_pending;
            u.last_auth_reply = s.last_auth_reply;
        }
    }
    for m in &mut state.mask_records {
        if let Some(s) = saved_mask_find(&saved_masks, &m.uuid, &m.mask) {
            m.last_used = m.last_used.max(s.last_used);
            m.act_pending = s.act_pending;
        }
    }

    // Only what differs from before the replace is an update.
    updates += user_table_changes(state, &saved_users);
    updates += mask_table_changes(state, &saved_masks);
    updates += access_table_changes(state, &saved_uflags, &saved_uchans);
    if let Some(kept) = tls_keep {
        pool::tls_keep_end(state, kept);
    }
    if has_pool_lines && pool::format_lines(state) != pool_before {
        updates += 1;
        pool::changed(state);
    }

    if updates > 0 {
        logm!(
            state,
            L_INFO,
            "[HUB] Applied {} config updates from hub\n",
            updates
        );
        // Local only: echoing hub records back would loop forever.
        config::write_local_with_state_pass(state);
    } else {
        logm!(
            state,
            L_DEBUG,
            "[HUB-SYNC] No updates applied (all timestamps older or equal)\n"
        );
    }
    // The hub keeps a pool now: offer the local s| lines once (P|1), and tell
    // it where the IRC link stands.
    pool::after_hub_config(state);
    pool::link_resend(state);
}

// ---- Channel-request election (CMD_CHAN_PROBE / CMD_CHAN_DO) -----------

/// None when we could do `kind` in `channel` right now, else why not.  Only
/// our own state: in the channel and opped (op/invite/unban/mode/kick/ban), or
/// in it and holding its key (key).
fn chan_elect_cannot(state: &BotState, kind: &str, channel: &str) -> Option<&'static str> {
    let ci = match channel::find(state, channel) {
        Some(ci) if state.chans[ci].status == ChanStatus::In => ci,
        _ => return Some("not in channel"),
    };
    let c = &state.chans[ci];
    match kind {
        "key" => (c.key.is_empty()).then_some("no key"),
        "who" => (!c.who_done).then_some("names not synced"),
        "op" | "invite" | "unban" | "mode" | "kick" | "ban" => {
            (!c.i_am_opped).then_some("not opped")
        }
        _ => Some("unknown request"),
    }
}

/// RFC 2812 nick characters, any length a network allows up to
/// CHAN_DO_NICK_MAX: the nick goes straight into a MODE / INVITE line.
fn chan_do_nick_ok(n: &str) -> bool {
    let b = n.as_bytes();
    if b.is_empty() || b.len() > CHAN_DO_NICK_MAX || b[0].is_ascii_digit() || b[0] == b'-' {
        return false;
    }
    b.iter()
        .all(|&ch| ch.is_ascii_alphanumeric() || b"[]\\`_^{}|-".contains(&ch))
}

pub(crate) fn chan_done_send(state: &mut BotState, id: &str, ok: bool, detail: &str) {
    let out = format!("{id}|{}|{detail}", if ok { "ok" } else { "fail" });
    if out.len() < 192 {
        send_frame(state, CMD_CHAN_DONE, out.as_bytes());
    }
}

/// `channel who`: our view of the channel as CMD_CHAN_WHO chunks (the body
/// split anywhere, CHAN_WHO_CHUNK bytes each), then DONE.  consts.rs has the
/// body format.
fn chan_who_send(state: &mut BotState, id: &str, chan: &str) {
    let Some(ci) = channel::find(state, chan) else {
        chan_done_send(state, id, false, "not in channel");
        return;
    };
    let body = chanlive::who_body(&state.chans[ci]);
    let members = state.chans[ci].roster.len();
    let b = body.as_bytes();
    let (mut off, mut seq) = (0usize, 0u32);
    while off < b.len() || seq == 0 {
        let part = (b.len() - off).min(CHAN_WHO_CHUNK);
        let more = off + part < b.len();
        let mut frame = format!("{id}|{seq}|{}|", u8::from(more)).into_bytes();
        frame.extend_from_slice(&b[off..off + part]);
        if !send_frame(state, CMD_CHAN_WHO, &frame) {
            return; // the link is gone: the hub's timeout answers
        }
        off += part;
        seq += 1;
    }
    chan_done_send(state, id, true, &format!("{members} nicks"));
}

/// We were picked: eid|kind|channel|requester|nick|hostmask.  Re-check (the
/// channel may have changed since the probe), act once, report.
fn chan_elect_do(state: &mut BotState, payload: &str) {
    let r = sscanf(
        payload,
        &[
            Fmt::Set(63, P),
            Fmt::Lit("|"),
            Fmt::Set(15, P),
            Fmt::Lit("|"),
            Fmt::Set(64, P),
            Fmt::Lit("|"),
            Fmt::Set(63, P),
            Fmt::Lit("|"),
            Fmt::Set(118, P),
            Fmt::Lit("|"),
            Fmt::Set(255, b"|\r\n"),
        ],
    );
    // A `mode` job carries no requester / nick: eid|mode|channel is enough.
    // Any other job names who asked (ADMIN, a bot's or a user's uuid); an
    // empty requester is refused by name, never run (2.5.5 D5).
    if r.len() == 3
        && r[1].s() != "mode"
        && payload
            .split('|')
            .nth(3)
            .is_some_and(|f| f.split(['\r', '\n']).next().unwrap_or("").is_empty())
    {
        logm!(
            state,
            L_INFO,
            "[CHANREQ] CHAN_DO {} for {} with no requester: refused\n",
            r[1].s(),
            field_codec::unescape(r[2].s())
        );
        let id = r[0].s().to_string();
        chan_done_send(state, &id, false, "refused");
        return;
    }
    if r.len() < 3 || (r.len() < 4 && r.get(1).map(|k| k.s()) != Some("mode")) {
        logm!(state, L_INFO, "[CHANREQ] Malformed CHAN_DO\n");
        return;
    }
    // names travel escaped (plan H3)
    let (id, kind) = (r[0].s(), r[1].s());
    let chan = field_codec::unescape(r[2].s());
    let nick = field_codec::unescape(r.get(4).map_or("", |c| c.s()));
    let mask = field_codec::unescape(r.get(5).map_or("", |c| c.s()));
    let (chan, nick, mask) = (&*chan, &*nick, &*mask);
    if let Some(why) = chan_elect_cannot(state, kind, chan) {
        chan_done_send(state, id, false, why);
        return;
    }
    if kind == "who" {
        let (id, chan) = (id.to_string(), chan.to_string());
        chan_who_send(state, &id, &chan);
        return;
    }
    if (kind == "op" || kind == "invite") && !chan_do_nick_ok(nick) {
        chan_done_send(state, id, false, "not a valid nick");
        return;
    }
    if kind == "mode" {
        // `channel mode`: move the live modes to the stored C| modes + c|
        // key, once.  The MODE lines go through the send queue (packed,
        // paced).
        let mc = channel::find(state, chan);
        let (n, note) = match mc {
            Some(mc) => chanlive::apply_stored(state, mc),
            None => (-1, "not in channel".to_string()),
        };
        if n < 0 {
            chan_done_send(state, id, false, &note);
            return;
        }
        logm!(
            state,
            L_INFO,
            "[CHANREQ] Applied stored modes in {}: {}\n",
            chan,
            note
        );
        let me = state.current_nick.clone();
        chan_done_send(state, id, true, &me);
        return;
    }
    if kind == "kick" || kind == "ban" {
        // an admin's channel kick (nick, the reason in the hostmask slot) or
        // ban (the mask in the hostmask slot): sent now, not dealt
        let (ok, detail) = if kind == "kick" {
            chanenf::admin_kick(state, chan, nick, mask)
        } else if mask.is_empty() {
            (false, "no mask".to_string())
        } else {
            chanenf::admin_ban(state, chan, mask)
        };
        chan_done_send(state, id, ok, &detail);
        return;
    }
    if kind == "op" {
        // A bot's own op (the requester is a trusted bot): op the nick only
        // when its hostmask here is that same bot -- never a nick someone
        // else holds.
        let req = r.get(3).map_or("", |c| c.s());
        if crate::auth::trusted_bot_by_uuid(state, req).is_some() {
            let hm = channel::find(state, chan).and_then(|ci| {
                state.chans[ci]
                    .roster
                    .iter()
                    .find(|e| irc_eq(&e.nick, nick))
                    .map(|e| e.hostmask.clone())
            });
            let who = hm
                .as_deref()
                .and_then(|h| crate::auth::trusted_bot_by_host(state, h))
                .map(|i| state.trusted_bots[i].uuid.clone());
            if who.as_deref() != Some(req) {
                logm!(
                    state,
                    L_INFO,
                    "[CHANREQ] Not opping {} in {}: not the requesting bot here\n",
                    nick,
                    chan
                );
                chan_done_send(state, id, false, "not the requesting bot");
                return;
            }
        }
        // A person's op (the requester is a user): the nick's mask here must
        // be the one the requesting bot validated, and still one of that
        // user's patterns with rights in the channel.  An admin's console op
        // is the admin's own word ("ADMIN").
        if crate::auth::trusted_bot_by_uuid(state, req).is_none() && req != "ADMIN" {
            let hm = channel::find(state, chan).and_then(|ci| {
                state.chans[ci]
                    .roster
                    .iter()
                    .find(|e| irc_eq(&e.nick, nick))
                    .map(|e| e.hostmask.clone())
            });
            let ok = !mask.is_empty()
                && hm.as_deref().is_some_and(|h| {
                    crate::auth::mask_equal(h, mask)
                        && crate::auth::user_live_ok(state, req, h, chan)
                });
            if !ok {
                logm!(
                    state,
                    L_INFO,
                    "[CHANREQ] Not opping {} in {}: not the requester here\n",
                    nick,
                    chan
                );
                chan_done_send(state, id, false, "not the requester");
                return;
            }
        }
        // +bitch (D12): only an authorised member may hold ops.  The hub
        // knows the users but not the nick's hostmask -- this bot does.  A
        // nick we cannot find is not vouched for either (fail closed).
        if let Some(bc) = channel::find(state, chan)
            && chanlive::bitch(state, bc)
        {
            let (found, authorised) = chanlive::member_authorised(state, bc, nick);
            if !found || !authorised {
                logm!(
                    state,
                    L_INFO,
                    "[CHANREQ] Not opping {} in {}: +bitch and {}\n",
                    nick,
                    chan,
                    if found {
                        "not authorised"
                    } else {
                        "not in my roster"
                    }
                );
                chan_done_send(state, id, false, "bitch");
                return;
            }
        }
        logm!(
            state,
            L_INFO,
            "[CHANREQ] Opping {} in {} (picked by the hub)\n",
            nick,
            chan
        );
        ircf!(state, "MODE {} +o {}\r\n", chan, nick);
        chan_done_send(state, id, true, "MODE +o sent");
        return;
    }
    let Some(k) = ChanReq::from_token(kind) else {
        chan_done_send(state, id, false, "unknown request");
        return;
    };
    if k == ChanReq::Unban && mask.is_empty() {
        chan_done_send(state, id, false, "no hostmask to match");
        return;
    }
    // An invite goes to the nick only once `WHO <nick>` shows the requester's
    // mask on it: a bot's published mask, or the person's validated one (and
    // still that user's).  DONE follows the check (channel::invite_check_*).
    // An admin's console invite is the admin's own word.
    let req = r.get(3).map_or("", |c| c.s());
    if k == ChanReq::Invite && req != "ADMIN" {
        let tb = crate::auth::trusted_bot_by_uuid(state, req)
            .map(|i| state.trusted_bots[i].mask.clone());
        let want = tb.clone().unwrap_or_else(|| mask.to_string());
        if want.is_empty() {
            chan_done_send(state, id, false, "no hostmask to check");
            return;
        }
        let (id, chan, nick, user) = (
            id.to_string(),
            chan.to_string(),
            nick.to_string(),
            if tb.is_some() {
                String::new()
            } else {
                req.to_string()
            },
        );
        channel::invite_check_start(state, &id, &chan, &nick, &want, &user);
        return;
    }
    channel::access_service(state, id, k, chan, Some(nick), Some(mask), None);
    chan_done_send(
        state,
        id,
        true,
        match k {
            ChanReq::Invite => "INVITE sent",
            ChanReq::Unban => "ban list check started",
            ChanReq::Key => "key sent",
        },
    );
}

// ---- A person's channel request (irchub user_flags plan section 5) --------

/// Ask the hub to op / invite / unban a person this bot could not serve
/// itself.  false = no hub link (the caller asks its trusted bots
/// directly).  C `hub_client_send_user_chan_request`.
pub fn send_user_chan_request(
    state: &mut BotState,
    kind: &str,
    chan: &str,
    user_uuid: &str,
    nick: &str,
    mask: &str,
) -> bool {
    if !state.hub_connected || !state.hub_authenticated || state.hub.is_none() {
        return false;
    }
    let Some(rid) = new_rid() else {
        return false;
    };
    let payload = format!(
        "{rid}|{kind}|{}|{user_uuid}|{}|{}",
        field_codec::escape(chan),
        field_codec::escape(nick),
        field_codec::escape(mask)
    );
    if payload.len() >= MAX_BUFFER {
        return false;
    }
    if !send_frame(state, CMD_USER_CHAN_REQUEST, payload.as_bytes()) {
        return false;
    }
    // the oldest slot goes if all are taken
    let p = crate::state::UserChanPending {
        rid: rid.clone(),
        kind: trunc_string(kind, 8),
        chan: trunc_string(chan, MAX_CHAN),
        nick: trunc_string(nick, MAX_MEMBER_NICK),
        mask: trunc_string(mask, MAX_MASK_LEN),
        uuid: trunc_string(user_uuid, 37),
        sent: crate::cstr::now(),
    };
    if state.user_chan_pending.len() < USER_CHAN_PENDING {
        state.user_chan_pending.push(p);
    } else if let Some(oldest) = state.user_chan_pending.iter_mut().min_by_key(|q| q.sent) {
        *oldest = p;
    }
    logm!(
        state,
        L_INFO,
        "[CHANREQ] Asked the hub to {} {} on {} (rid {})\n",
        kind,
        nick,
        chan,
        rid
    );
    true
}

/// CMD_USER_CHAN_RESULT: rid|ok|detail or rid|fail|detail -> tell the
/// person.  C `user_chan_result`.
fn user_chan_result(state: &mut BotState, payload: &str) {
    let mut t = payload.splitn(3, '|');
    let (Some(rid), Some(status)) = (t.next(), t.next()) else {
        return;
    };
    // As C's "%32[^|]|%7[^|]|...": an empty rid or status, or a rid over its
    // field, is refused; a status over its field is cut and its detail lost.
    if rid.is_empty() || rid.len() > USER_CHAN_RID_MAX || status.is_empty() {
        return;
    }
    let detail: String = t
        .next()
        .filter(|_| status.len() < 8)
        .unwrap_or("")
        .split(['\r', '\n'])
        .next()
        .unwrap_or("")
        .chars()
        .map(|c| {
            if (c as u32) < 0x20 || c == '\x7f' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let detail = trunc_string(&detail, 200);
    let rid = trunc_string(rid, USER_CHAN_RID_MAX + 1);
    let status = trunc_string(status, 8);
    let Some(i) = state.user_chan_pending.iter().position(|p| p.rid == rid) else {
        // not a person's: maybe one of our own (op / invite / key / unban)
        channel::own_result(state, &rid, &status, &detail);
        return;
    };
    let p = state.user_chan_pending.remove(i);
    let ok = status == "ok";
    ircf!(
        state,
        "PRIVMSG {} :{} {}: {}{}{}{}\r\n",
        p.nick,
        p.kind,
        p.chan,
        if ok { "done" } else { "not done" },
        if detail.is_empty() {
            ""
        } else if ok {
            " ("
        } else {
            " - "
        },
        detail,
        if !detail.is_empty() && ok { ")" } else { "" }
    );
    logm!(
        state,
        L_INFO,
        "[CHANREQ] {} {} on {}: {} {}\n",
        p.kind,
        p.nick,
        p.chan,
        status,
        detail
    );
}

/// Requests the hub never answered (the link dropped, or the elected bot
/// never reported): ask the trusted bots directly instead, once.  C `hub_client_user_chan_tick`.
pub fn user_chan_tick(state: &mut BotState) {
    let now = crate::cstr::now();
    let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut state.user_chan_pending)
        .into_iter()
        .partition(|p| now - p.sent >= USER_CHAN_REPLY_WAIT);
    state.user_chan_pending = keep;
    for p in due {
        logm!(
            state,
            L_INFO,
            "[CHANREQ] No answer from the hub for {} {} on {}; asking the bots directly\n",
            p.kind,
            p.nick,
            p.chan
        );
        bot_comms::user_chan_fallback(state, &p.kind, &p.chan, &p.nick, &p.mask, &p.uuid);
    }
}

/// CMD_NET_ID "<hex>|<P|S>" from the hub just authenticated (2.5.5).  A
/// provisional id follows the hub; a sealed one never changes, and a hub
/// naming another id is dropped and skipped for NETID_BOT_RETRY s.  It is the
/// hub's first frame, so nothing of its config has been taken yet.
fn net_id(state: &mut BotState, payload: &str) {
    let b = payload.as_bytes();
    if b.len() != NETID_HEX_LEN + 2
        || b[NETID_HEX_LEN] != b'|'
        || (b[NETID_HEX_LEN + 1] != b'P' && b[NETID_HEX_LEN + 1] != b'S')
    {
        return;
    }
    let hex = &payload[..NETID_HEX_LEN];
    if !crate::state::netid_valid(hex) {
        return;
    }
    let sealed = b[NETID_HEX_LEN + 1] == b'S';
    if state.net_sealed && hex != state.net_id {
        let hub = if state.current_hub.is_empty() {
            "?".to_string()
        } else {
            state.current_hub.clone()
        };
        logm!(
            state,
            L_INFO,
            "[HUB] Hub {} is in network {}, this bot in {}: link dropped, trying my other hubs\n",
            hub,
            &hex[..8],
            &state.net_id[..8]
        );
        if let Some(i) = state.hub_dial_idx.filter(|&i| i < MAX_HUBS) {
            state.hub_net_refused[i] = now() + NETID_BOT_RETRY;
        }
        state.net_refused_id = hex.to_string();
        disconnect(state);
        return;
    }
    state.net_refused_logged = 0; // a hub took us: the next all-refused round logs
    send_irc_src(state);
    if hex == state.net_id && state.net_sealed == sealed {
        return;
    }
    if hex != state.net_id || sealed {
        logm!(
            state,
            L_INFO,
            "[HUB] Network id {} ({})\n",
            &hex[..8],
            if sealed { "sealed" } else { "provisional" }
        );
    }
    state.net_id = hex.to_string();
    state.net_sealed = sealed;
    state.net_id_ts = now();
    crate::config::write_local_with_state_pass(state);
}

/// CMD_NET_HELD from the linked hub (2.5.5): "<addr>/<fp>,..." = the hubs in
/// our list the network does not know, so it holds our config; "" = lifted.
/// Logged once per change.  C `hub_client_net_held`.
fn net_held(state: &mut BotState, payload: &str) {
    if payload.len() > MAX_HUBS * (HL_ADDR_MAX + 1 + HL_FP_LEN + 1)
        || payload.bytes().any(|c| !(0x20..=0x7e).contains(&c))
    {
        return;
    }
    let hub = if state.current_hub.is_empty() {
        "?".to_string()
    } else {
        state.current_hub.clone()
    };
    if payload.is_empty() {
        if state.net_held {
            logm!(
                state,
                L_INFO,
                "[HUB] Hub {} lifted its hold on this bot's config\n",
                hub
            );
        }
        state.net_held = false;
        return;
    }
    if state.net_held {
        return;
    }
    state.net_held = true;
    logm!(
        state,
        L_INFO,
        "[HUB] Hub {} holds this bot's config: its hub list names {}, which that network \
         does not know -- remove it (-hub) or have an admin hub add it\n",
        hub,
        payload
    );
}

fn handle_response(state: &mut BotState, cmd: u8, payload: &str) {
    match cmd {
        CMD_BOT_TREE => process_tree(state, payload),
        CMD_BOT_TREE_DELTA => process_tree_delta(state, payload),
        CMD_CRON_SET => updater::cron_set(payload == "on"),
        CMD_UPGRADE_STAGE => handle_upgrade_stage(state, payload),
        CMD_ACTIVITY_REPLY => crate::commands::activity_reply(state, payload),
        CMD_USER_CHAN_RESULT => user_chan_result(state, payload),
        CMD_CONFIG_PULL => logm!(state, L_INFO, "[HUB] Hub requested config sync\n"),
        // payload: our own uuid
        // our own uuid: the first server of our order; uuid|entry: that one
        CMD_BOT_MOVE => {
            if payload == state.bot_uuid {
                pool::move_to_first(state);
            } else if let Some(entry) = payload
                .strip_prefix(state.bot_uuid.as_str())
                .and_then(|r| r.strip_prefix('|'))
                .filter(|e| e.len() == crate::pool_rec::POOL_UUID_LEN && !state.bot_uuid.is_empty())
            {
                let entry = entry.to_string();
                if !pool::move_to_entry(state, &entry) {
                    logm!(
                        state,
                        L_INFO,
                        "[POOL] Asked to move to server {}: not one I can dial now\n",
                        entry
                    );
                }
            }
        }
        // payload: the target hub's Ed25519 key, base64
        CMD_NET_ID => net_id(state, payload),
        CMD_NET_HELD => net_held(state, payload),
        CMD_BOT_HUB_MOVE => {
            let raw = (payload.len() < 64)
                .then(|| crypto::b64_decode(payload))
                .flatten()
                .filter(|d| d.len() == 32);
            // Two entries can pin one key (the same hub as v4 and [v6]): any
            // of them being the one we are on is "already there", else the
            // first one.
            let (mut to, mut here) = (None, false);
            if let Some(raw) = raw {
                for (i, h) in state.hubs.iter().enumerate() {
                    if h.ed_pub_set && crate::crypto::ct_eq(&h.ed_pub[..], &raw[..]) {
                        to.get_or_insert(i);
                        here |= Some(i) == state.hub_dial_idx;
                    }
                }
            }
            match to {
                // never a hub this bot did not pin itself
                None => logm!(
                    state,
                    L_INFO,
                    "[HUB] Asked to move to a hub not in my list; staying\n"
                ),
                Some(_) if here => {} // already there
                Some(to) => {
                    let addr = state.hubs[to].addr.clone();
                    logm!(
                        state,
                        L_INFO,
                        "[HUB] Moving to hub {} (bot move from the hub console)\n",
                        addr
                    );
                    state.hub_move_to = Some(to);
                    disconnect(state);
                    state.last_hub_connect_attempt = 0;
                    state.hub_retry_delay = 0;
                }
            }
        }
        // CMD_CONFIG_DATA / CMD_CONFIG_DELTA arrive as raw bytes: config_frame.
        CMD_BOT_KEY_UPDATE => {
            // Private keys never cross the wire; rekey is bot-local.
            logm!(
                state,
                L_INFO,
                "[HUB] Rejected CMD_BOT_KEY_UPDATE: per-bot independent keys; private keys do not cross the wire.\n"
            );
        }
        CMD_CHAN_PROBE => {
            // eid|kind|channel -- could we do this right now?  Answered at
            // once from our own channel state; the hub hands the action to
            // one bot that said yes, so a bot that cannot must say no rather
            // than stay quiet.
            let r = sscanf(
                payload,
                &[
                    Fmt::Set(63, P),
                    Fmt::Lit("|"),
                    Fmt::Set(15, P),
                    Fmt::Lit("|"),
                    Fmt::Set(65, b"|\r\n"),
                ],
            );
            if r.len() == 3 {
                let (id, kind) = (r[0].s(), r[1].s());
                let chan = field_codec::unescape(r[2].s());
                let why = chan_elect_cannot(state, kind, &chan);
                let ack = format!("{id}|{}|{}", u8::from(why.is_none()), why.unwrap_or(""));
                if ack.len() < 160 {
                    send_frame(state, CMD_CHAN_PROBE_ACK, ack.as_bytes());
                }
            }
        }
        CMD_CHAN_DO => {
            // eid|kind|channel|requester|nick|hostmask -- we were picked.
            if !payload.is_empty() {
                chan_elect_do(state, payload);
            }
        }
        CMD_CHAN_REPLY => {
            // id|kind|channel|status|data; data is everything after the
            // 4th '|', never re-split (a key may contain one).
            let r = sscanf(
                payload,
                &[
                    Fmt::Set(63, P),
                    Fmt::Lit("|"),
                    Fmt::Set(15, P),
                    Fmt::Lit("|"),
                    Fmt::Set(64, P),
                    Fmt::Lit("|"),
                    Fmt::Set(15, P),
                ],
            );
            if r.len() == 4 {
                let (kind, status) = (r[1].s(), r[3].s());
                let chan = field_codec::unescape(r[2].s());
                let chan = &*chan;
                let data = payload.splitn(5, '|').nth(4).unwrap_or("");
                if ChanReq::from_token(kind) == Some(ChanReq::Key) && status == "ok" {
                    channel::access_accept_key(state, chan, data);
                } else {
                    logm!(
                        state,
                        L_DEBUG,
                        "[DEBUG] [CHANREQ] Reply {} for {}: {}\n",
                        kind,
                        chan,
                        status
                    );
                }
            }
        }
        CMD_UPGRADE_PREPARE if !payload.is_empty() => handle_upgrade_prepare(state, payload),
        CMD_UPGRADE_COMMIT if !payload.is_empty() => handle_upgrade_commit(state, payload),
        CMD_UPGRADE_ABORT if !payload.is_empty() => handle_upgrade_abort(state, payload),
        CMD_REKEY_ACK if !payload.is_empty() => rekey_ack(state, payload), // 2.5.7 (CM-4)
        // 2.5.7 (BF-3): "<host|user name>" or "*"
        CMD_FLOOD_CLEAR if !payload.is_empty() && payload.len() <= FLOOD_SRC_MAX => {
            crate::botflood::clear(state, payload)
        }
        CMD_BOT_MSG if !payload.is_empty() => {
            logm!(
                state,
                L_DEBUG,
                "[BOT-COMM] Received relayed bot command via hub ({} bytes)\n",
                payload.len()
            );
            bot_comms::process_payload(state, payload);
        }
        _ => {}
    }
}

/// Start or advance a non-blocking hub dial. Each address has a five-second
/// timeout. The UUID is sent by `hub_dial_up` once connected.
pub fn connect(state: &mut BotState) {
    if state.hub_dial.is_some() {
        hub_dial_tick(state);
        return;
    }
    if state.hubs.is_empty() || state.hub.is_some() || state.hub_connecting {
        return;
    }
    let hold = |state: &mut BotState| state.last_hub_connect_attempt = now() + 3600;
    if state.bot_uuid.is_empty() {
        logm!(
            state,
            L_INFO,
            "[HUB] Cannot connect: UUID not set (it is generated at bot creation — re-run 'ircbot -setup').\n"
        );
        hold(state);
        return;
    }
    if !has_uuid_dashes(&state.bot_uuid) {
        logm!(
            state,
            L_INFO,
            "[HUB] Cannot connect: Invalid UUID format ({}). Re-run 'ircbot -setup' to regenerate identity.\n",
            state.bot_uuid
        );
        hold(state);
        return;
    }
    if state.hub_key.as_str().is_empty() {
        logm!(
            state,
            L_INFO,
            "[HUB] Cannot connect: bot keypair not set (generated at creation — re-run 'ircbot -setup').\n"
        );
        hold(state);
        return;
    }
    if state.hub_key.as_str().len() != COMBINED_KEY_B64 {
        logm!(
            state,
            L_INFO,
            "[HUB] Cannot connect: bot key length wrong ({} chars, need {}). Re-run 'ircbot -setup' to regenerate identity.\n",
            state.hub_key.as_str().len(),
            COMBINED_KEY_B64
        );
        hold(state);
        return;
    }
    if state.hubs[0].addr.is_empty() {
        logm!(
            state,
            L_INFO,
            "[HUB] Cannot connect: No hubs configured. Use '+hub <host:port> <pubkey>'.\n"
        );
        hold(state);
        return;
    }
    let now = now();
    if now - state.last_hub_connect_attempt < state.hub_retry_delay {
        return;
    }
    state.last_hub_connect_attempt = now;
    state.hub_connecting = true;
    // none keyed: says so below
    let idx = match pick(state) {
        Some(i) => i,
        None => {
            // 2.5.5: every keyed hub is in another network -- wait for the
            // first skip to end instead of dialing one that refused us
            let soonest = (0..state.hubs.len().min(MAX_HUBS))
                .filter(|&i| state.hubs[i].ed_pub_set && state.hub_net_refused[i] > now)
                .map(|i| state.hub_net_refused[i])
                .min();
            match soonest {
                // none keyed: says so below
                None => crypto::random_index(state.hubs.len()),
                Some(soonest) => {
                    if state.net_refused_logged == 0
                        || now - state.net_refused_logged >= NETID_REFUSED_LOG
                    {
                        state.net_refused_logged = now;
                        let theirs = if state.net_refused_id.len() >= 8 {
                            state.net_refused_id[..8].to_string()
                        } else {
                            "?".to_string()
                        };
                        let ours = state.net_id[..state.net_id.len().min(8)].to_string();
                        logm!(
                            state,
                            L_INFO,
                            "[HUB] Every hub refuses this bot: they are in network {}, this bot in {}; \
                     fix its hub list (-hub) or re-create the bot on the right network\n",
                            theirs,
                            ours
                        );
                    }
                    state.hub_connecting = false;
                    state.hub_retry_delay = soonest - now;
                    return;
                }
            }
        }
    };
    if idx < 32 {
        state.hub_tried |= 1 << idx;
    }
    state.hub_dial_idx = Some(idx);
    state.hub_retry_delay = HUB_RECONNECT_DELAY; // until the outcome says otherwise
    let hub_original = state.hubs[idx].addr.clone();

    // Authenticate against this hub's own pinned key, or not at all.
    if state.hubs[idx].ed_pub_set {
        state.hub_remote_ed_pub = state.hubs[idx].ed_pub;
        state.hub_remote_ed_pub_set = true;
    } else {
        state.hub_remote_ed_pub_set = false;
        logm!(
            state,
            L_INFO,
            "[HUB] Cannot connect to {}: no pinned pubkey. Re-add with '+hub {} <pubkey>'.\n",
            hub_original,
            hub_original
        );
        state.hub_connecting = false;
        state.last_hub_connect_attempt = crate::cstr::now() + 60;
        return;
    }
    let Some(colon) = hub_original.rfind(':') else {
        logm!(
            state,
            L_INFO,
            "[HUB] Invalid hub address (missing port): {}\n",
            hub_original
        );
        state.hub_connecting = false;
        attempt_failed(state);
        return;
    };
    let (host, port) = (&hub_original[..colon], &hub_original[colon + 1..]);
    // 2.5.5 H4: "[v6]:port" -- the resolver takes the address without brackets.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    // An address literal is answered at once; a name goes to a resolver thread
    // (bot_resolve.rs) and the dial goes on when hub_dial_tick has its answer.
    let (host, port) = (host.to_string(), port.to_string());
    state.hub_dial = Some(HubDial {
        original: hub_original,
        addrs: Vec::new(),
        next: 0,
        conn: None,
        started: 0,
        rid: 0,
        host: host.clone(),
    });
    if bot_resolve::literal(&host) {
        let ans = bot_resolve::numeric(&host, &port);
        hub_resolved(state, &host, ans);
        return;
    }
    let rid = bot_resolve::start(bot_resolve::Class::Hub, &host, &port);
    if rid == 0 {
        hub_resolved(
            state,
            &host,
            Err("Temporary failure in name resolution".into()),
        );
        return;
    }
    if let Some(d) = state.hub_dial.as_mut() {
        d.rid = rid;
        d.started = crate::cstr::now();
    }
}

/// The hub's address is resolved: dial it, or the attempt failed.
fn hub_resolved(state: &mut BotState, host: &str, ans: bot_resolve::Answer) {
    match ans {
        Err(e) => {
            logm!(
                state,
                L_INFO,
                "[HUB] Cannot resolve hub address '{}': {}\n",
                host,
                e
            );
            state.hub_dial = None;
            state.hub_connecting = false;
            attempt_failed(state);
        }
        Ok(addrs) => {
            if let Some(d) = state.hub_dial.as_mut() {
                d.addrs = addrs;
                d.next = 0;
            }
            hub_dial_next(state);
        }
    }
}

/// The lookup of a hub name in flight: its answer, or its bound.
fn hub_resolve_poll(state: &mut BotState) {
    let Some(d) = state.hub_dial.as_mut() else {
        return;
    };
    let ans = match bot_resolve::take(d.rid) {
        bot_resolve::Take::Running => {
            if now() - d.started <= bot_resolve::WAIT_SECS {
                return;
            }
            bot_resolve::cancel(d.rid);
            Err("the lookup timed out".to_string())
        }
        bot_resolve::Take::Done(a) => a,
        bot_resolve::Take::Unknown => Err("Temporary failure in name resolution".to_string()),
    };
    d.rid = 0;
    let host = d.host.clone();
    hub_resolved(state, &host, ans);
}

/// Review 16: the hub dial in flight (C hub_client.c g_dial_*).  connect()
/// resolves the hub and starts a non-blocking connect to each address in
/// turn; the main loop's poll event on its token finishes it.  An address
/// that does not answer in HUB_DIAL_TIMEOUT is given up for the next, as the
/// blocking dial did.  state.hub stays None until the link is up.
pub struct HubDial {
    /// the hub name's lookup on a resolver thread (bot_resolve), 0 = none
    rid: u64,
    /// the name looked up (the log line)
    host: String,
    original: String,
    addrs: Vec<std::net::SocketAddr>,
    next: usize,
    conn: Option<(mio::net::TcpStream, mio::Token)>,
    pub(crate) started: i64,
}

/// Hubs that can be dialed (a pinned key): bit i = hubs[i].
fn dialable(state: &BotState) -> u32 {
    let mut m = 0u32;
    let t = now();
    for (i, h) in state.hubs.iter().enumerate().take(MAX_HUBS) {
        // 2.5.5: not one in another network
        if !h.addr.is_empty() && h.ed_pub_set && state.hub_net_refused[i] <= t {
            m |= 1 << i;
        }
    }
    m
}

/// A dial or handshake that never became a link: the next untried hub of
/// the round at once; a round with none left waits (doubling) and restarts.
fn attempt_failed(state: &mut BotState) {
    if dialable(state) & !state.hub_tried != 0 {
        state.hub_retry_delay = 0;
        return;
    }
    state.hub_tried = 0;
    if state.hub_rounds_failed < 8 {
        state.hub_rounds_failed += 1;
    }
    let mut d = HUB_RECONNECT_DELAY;
    for _ in 1..state.hub_rounds_failed {
        if d >= HUB_ROUND_BACKOFF_MAX {
            break;
        }
        d *= 2;
    }
    d = d.min(HUB_ROUND_BACKOFF_MAX);
    state.hub_retry_delay = d + crypto::random_index(HUB_ROUND_JITTER) as i64;
    logm!(
        state,
        L_INFO,
        "[HUB] No hub answered ({} known); next round in {} s\n",
        state.hubs.len(),
        state.hub_retry_delay
    );
}

/// A random untried dialable hub; a finished round starts a new one.
fn pick(state: &mut BotState) -> Option<usize> {
    let ok = dialable(state);
    if ok == 0 {
        return None;
    }
    // bot move: the hub an admin named goes first, once
    if let Some(want) = state.hub_move_to.take()
        && want < MAX_HUBS
        && ok & (1 << want) != 0
    {
        return Some(want);
    }
    let mut left = ok & !state.hub_tried;
    if left == 0 {
        state.hub_tried = 0;
        left = ok;
    }
    let idx: Vec<usize> = (0..MAX_HUBS).filter(|i| left & (1 << i) != 0).collect();
    Some(idx[crypto::random_index(idx.len())])
}

/// The link is up but the hub's challenge has not come yet.
pub fn awaiting_challenge(state: &BotState) -> bool {
    state.hub_auth_state == HubAuthState::SentUuid
}

/// Close the address in flight.
fn hub_dial_drop(state: &mut BotState) {
    if let Some((mut sock, _)) = state.hub_dial.as_mut().and_then(|d| d.conn.take()) {
        let _ = state.registry.deregister(&mut sock);
    }
}

/// Start a connect to the next address that takes one; none left: the
/// attempt failed.
fn hub_dial_next(state: &mut BotState) {
    loop {
        let Some(d) = state.hub_dial.as_mut() else {
            return;
        };
        let Some(&addr) = d.addrs.get(d.next) else {
            // the address as configured ("[v6]:port" keeps its brackets), as C
            let original = std::mem::take(&mut d.original);
            state.hub_dial = None;
            logm!(state, L_INFO, "[HUB] Failed to connect to {}\n", original);
            state.hub_connecting = false;
            attempt_failed(state);
            return;
        };
        d.next += 1;
        let Ok(sock) = net::new_socket(&addr, None) else {
            continue;
        };
        let Ok(mut sock) = net::start_connect(sock, &addr) else {
            continue;
        };
        let token = state.new_token(net::SLOT_HUB);
        if state
            .registry
            .register(&mut sock, token, net::INTEREST)
            .is_err()
        {
            continue;
        }
        if let Some(d) = state.hub_dial.as_mut() {
            d.conn = Some((sock, token));
            d.started = now();
        }
        return;
    }
}

/// A poll event on the dial's token: done once the socket has a peer.
fn hub_dial_event(state: &mut BotState) {
    let Some((sock, _)) = state.hub_dial.as_ref().and_then(|d| d.conn.as_ref()) else {
        return;
    };
    if !matches!(sock.take_error(), Ok(None)) {
        hub_dial_drop(state);
        hub_dial_next(state);
        return;
    }
    if sock.peer_addr().is_err() {
        return; // still in flight
    }
    hub_dial_up(state);
}

/// The address in flight past HUB_DIAL_TIMEOUT: on to the next.
fn hub_dial_tick(state: &mut BotState) {
    if state.hub_dial.as_ref().is_some_and(|d| d.rid != 0) {
        hub_resolve_poll(state);
        return;
    }
    let Some(d) = state.hub_dial.as_ref() else {
        return;
    };
    if d.conn.is_some() && now() - d.started > HUB_DIAL_TIMEOUT {
        hub_dial_drop(state);
        hub_dial_next(state);
    }
}

/// Up: the dial's socket becomes the hub link and the handshake begins.
fn hub_dial_up(state: &mut BotState) {
    let Some(mut d) = state.hub_dial.take() else {
        return;
    };
    let Some((sock, token)) = d.conn.take() else {
        return;
    };
    state.hub = Some(HubConn {
        sock,
        token,
        rbuf: Vec::new(),
        roff: 0,
        wbuf: Vec::new(),
        #[cfg(feature = "test-hooks")]
        capture: false,
    });
    state.hub_connected = true;
    // 2026-12-23 #7: the handshake limits start here, not at the lookup
    state.hub_link_up_at = now();
    state.hub_authenticated = false;
    state.hub_auth_state = HubAuthState::None;
    state.current_hub = d.original;

    // 2.5.7 (HC-1): uuid(36) || nonce(32), unless this unpinned hub dropped
    // that frame (a 2.5.6 hub): then the bare uuid, the legacy frame.  The
    // legacy try is spent here; a legacy link that works keeps the hub on it.
    hub_auth_nonce_wipe(state);
    state.hub_auth_answered = false;
    state.hub_auth_closed = false;
    let idx = state
        .hub_dial_idx
        .filter(|&i| i < state.hubs.len() && i < MAX_HUBS);
    state.hub_auth_v2 = match idx {
        None => true,
        Some(i) => state.hubs[i].auth_mode == HubAuthMode::V2,
    };
    if let Some(i) = idx {
        let he = &mut state.hubs[i];
        if he.auth_mode == HubAuthMode::LegacyTry {
            he.auth_mode = HubAuthMode::V2;
        }
    }
    let bad_uuid = state.bot_uuid.len() != BOT_UUID_TEXT_LEN;
    let mut no_nonce = false;
    if !bad_uuid && state.hub_auth_v2 {
        let mut n = Zeroizing::new([0u8; BOT_AUTH_NONCE_LEN]);
        no_nonce = !crypto::random_bytes(n.as_mut());
        state.hub_auth_nonce.set(&n);
    }
    if bad_uuid || no_nonce {
        logm!(
            state,
            L_INFO,
            "[HUB] Cannot start the handshake with {} ({})\n",
            state.current_hub,
            if bad_uuid {
                "bad bot uuid"
            } else {
                "no random nonce"
            }
        );
        state.hub_connecting = false;
        disconnect(state);
        return;
    }
    let body_len = BOT_UUID_TEXT_LEN
        + if state.hub_auth_v2 {
            BOT_AUTH_NONCE_LEN
        } else {
            0
        };
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + BOT_AUTH_V2_FRAME_LEN));
    frame.extend_from_slice(&(body_len as u32).to_be_bytes());
    frame.extend_from_slice(state.bot_uuid.as_bytes());
    if state.hub_auth_v2 {
        frame.extend_from_slice(state.hub_auth_nonce.get());
    }
    if send_raw(state, &frame) {
        state.hub_auth_state = HubAuthState::SentUuid;
        logm!(
            state,
            L_INFO,
            "[HUB] Connected to {}{}.\n",
            state.current_hub,
            if state.hub_auth_v2 {
                ""
            } else {
                " (legacy handshake)"
            }
        );
    }
    state.hub_connecting = false;
}

/// A dial in flight (the handshake watchdog counts it as the link).
pub fn dialing(state: &BotState) -> bool {
    state.hub_dial.is_some()
}

/// A poll event for the hub socket.
pub fn handle_event(state: &mut BotState, token: mio::Token, readable: bool, writable: bool) {
    if state
        .hub_dial
        .as_ref()
        .and_then(|d| d.conn.as_ref())
        .is_some_and(|c| c.1 == token)
    {
        hub_dial_event(state);
        return;
    }
    if state.hub.as_ref().map(|h| h.token) != Some(token) {
        return;
    }
    if writable {
        let res = state.hub.as_mut().map(|h| h.flush());
        if let Some(Err(_)) = res {
            disconnect(state);
            return;
        }
    }
    if !readable {
        return;
    }
    loop {
        let outcome = {
            let Some(h) = state.hub.as_mut().filter(|h| h.token == token) else {
                return;
            };
            net::read_available(&mut h.sock, &mut h.rbuf, MAX_HUB_FRAME + 4)
        };
        // Everything one read brings is handled under one send-queue hold,
        // so the MODE lines it causes (a batched election's CMD_CHAN_DOs)
        // leave packed, several changes per line, instead of one each
        // through the burst.
        let signed_before = state.hub_auth_state == HubAuthState::SentSignature;
        crate::sendq::hold(state);
        let go = rx_frames(state, token);
        crate::sendq::release(state);
        if !go {
            return;
        }
        match outcome {
            Ok(ReadOutcome::Full) => continue,
            Ok(ReadOutcome::Drained) => return,
            Ok(ReadOutcome::Eof) | Err(_) => {
                if let Some(h) = state.hub.as_ref().filter(|h| h.token == token) {
                    // the hub closed (or reset) the link (2.5.7, HC-1)
                    if eof_is_refusal(
                        h.rbuf.len() <= h.roff,
                        signed_before,
                        state.hub_auth_state == HubAuthState::SentSignature,
                    ) {
                        state.hub_auth_closed = true;
                    }
                    disconnect(state);
                }
                return;
            }
        }
    }
}

/// RHC-D3: a close with no partial frame left is "the hub closed it first".
/// It counts as a refusal only if the hub could have seen our answer: one
/// signed while draining the very read that brought the close was never
/// delivered, so that close is a plain disconnect.
fn eof_is_refusal(no_partial: bool, signed_before: bool, signed_now: bool) -> bool {
    no_partial && (signed_before || !signed_now)
}

/// Every complete frame in the read buffer, one at a time (a handler may drop
/// the link).  false = the link is gone.
fn rx_frames(state: &mut BotState, token: mio::Token) -> bool {
    loop {
        let packet = {
            let Some(h) = state.hub.as_mut().filter(|h| h.token == token) else {
                return false;
            };
            let unread = &h.rbuf[h.roff..];
            if unread.len() < 4 {
                None
            } else {
                let len = u32::from_be_bytes([unread[0], unread[1], unread[2], unread[3]]) as usize;
                if len == 0 || len > MAX_HUB_FRAME {
                    Some(Err(()))
                } else if unread.len() < 4 + len {
                    None
                } else {
                    let body: Vec<u8> = unread[4..4 + len].to_vec();
                    h.roff += 4 + len;
                    Some(Ok(body))
                }
            }
        };
        match packet {
            None => {
                if let Some(h) = state.hub.as_mut().filter(|h| h.token == token) {
                    h.rbuf.drain(..h.roff);
                    h.roff = 0;
                }
                return true;
            }
            Some(Err(())) => {
                disconnect(state);
                return false;
            }
            Some(Ok(body)) => process_packet(state, &body),
        }
    }
}

fn process_packet(state: &mut BotState, body: &[u8]) {
    if !state.hub_authenticated {
        state.hub_auth_answered = true;
        match state.hub_auth_state {
            HubAuthState::SentUuid => handle_challenge(state, body),
            HubAuthState::SentSignature => handle_ack(state, body),
            _ => {}
        }
        return;
    }
    state.last_hub_activity = now();
    if body.len() <= GCM_IV_LEN + GCM_TAG_LEN {
        // a post-auth frame too short to hold IV + tag + a command byte is a
        // protocol violation: fail secure (HC-11)
        logm!(
            state,
            L_INFO,
            "[HUB] Short frame from hub (len={}): disconnecting\n",
            body.len()
        );
        disconnect(state);
        return;
    }
    // Review 6: on a sequenced link the frame must be the next one.
    let seq = state.hub_link_rx_seq;
    let aad = if seq {
        link_aad(b'H', state.hub_link_rx_ctr).to_vec()
    } else {
        Vec::new()
    };
    let plain = match crypto::gcm_open(state.hub_session_key.get(), &aad, body) {
        Some(p) if !p.is_empty() => p,
        _ => {
            // Not a frame of this session in this place: fail secure.
            logm!(
                state,
                L_INFO,
                "[HUB] Frame from hub failed its tag{}: disconnecting\n",
                if seq {
                    " (replayed, reordered or forged)"
                } else {
                    ""
                }
            );
            disconnect(state);
            return;
        }
    };
    if seq {
        state.hub_link_rx_ctr += 1;
    }
    let cmd = plain[0];
    if cmd == CMD_LINK_SEQ {
        // The hub's "offer" is answered with our "go" (our frames after it
        // are sequenced); its "go" sequences every frame it sends after.
        let what = plain.get(5..).unwrap_or(&[]);
        if what.starts_with(b"offer") && !state.hub_link_offered {
            state.hub_link_offered = true;
            seal_frame(state, CMD_LINK_SEQ, b"go");
        } else if what.starts_with(b"go") && state.hub_link_offered && !state.hub_link_rx_seq {
            state.hub_link_rx_seq = true;
            state.hub_link_rx_ctr = 0;
            logm!(state, L_DEBUG, "[HUB] Sequenced link framing on\n");
        }
        return;
    }
    if link_seq_overdue(state, now()) {
        // 2.5.7 (HC-5): any other frame past the deadline on an unsequenced
        // link is not handled
        return;
    }
    if cmd == CMD_BOT_RETIRE {
        // Empty payload: handled before the payload dispatch below.
        retire(state);
        return;
    }
    if cmd == CMD_PING {
        // A hub keepalive may carry "t|<fnv64hex>", the tree we should hold
        // (the check that replaced the periodic whole-tree push), and a
        // "c|<sha256hex>" line, the config text we should hold.
        // Either may be absent; each is its own line.
        if plain.len() > 5 {
            let pl = u32::from_be_bytes([plain[1], plain[2], plain[3], plain[4]]) as usize;
            if pl > 0 && pl < 160 && pl <= plain.len() - 5 {
                let tp = String::from_utf8_lossy(&plain[5..5 + pl]).into_owned();
                for ln in until_nul(&tp).split('\n').filter(|l| !l.is_empty()) {
                    if ln.starts_with("t|") {
                        check_tree_hash(state, ln);
                    } else if let Some(h) = ln.strip_prefix("c|") {
                        check_config_hash(state, h);
                    }
                }
            }
        }
        // Answer at most once per 5 s.
        let now = now();
        if now - state.last_hub_pong_sent >= 5 {
            if !send_frame(state, CMD_PING, &[]) {
                return;
            }
            state.last_hub_pong_sent = now;
        }
        return;
    }
    if plain.len() == 5 && cmd == CMD_NET_HELD {
        // Empty payload is the hold-lifted word; the generic path skips empty
        // frames (review HC-4).
        if u32::from_be_bytes([plain[1], plain[2], plain[3], plain[4]]) == 0 {
            drop(plain);
            handle_response(state, cmd, "");
        }
        return;
    }
    if plain.len() <= 5 {
        return;
    }
    let payload_len = u32::from_be_bytes([plain[1], plain[2], plain[3], plain[4]]) as usize;
    if payload_len == 0 || payload_len > plain.len() - 5 {
        return;
    }
    if cmd == CMD_CONFIG_DATA || cmd == CMD_CONFIG_DELTA {
        let raw = Zeroizing::new(plain[5..5 + payload_len].to_vec());
        drop(plain);
        config_frame(state, cmd, &raw);
        return;
    }
    let payload = Zeroizing::new(String::from_utf8_lossy(&plain[5..5 + payload_len]).into_owned());
    drop(plain);
    handle_response(state, cmd, until_nul(&payload));
}

/// v2 challenge: challenge(32) || hub_eph_pub(32) || hub_sig(64).
fn handle_challenge(state: &mut BotState, body: &[u8]) {
    if body.len() != 128 {
        logm!(
            state,
            L_INFO,
            "[HUB] Expected 128-byte v2 challenge, got {} bytes\n",
            body.len()
        );
        disconnect(state);
        return;
    }
    let challenge = &body[..32];
    let mut hub_eph_pub = [0u8; 32];
    hub_eph_pub.copy_from_slice(&body[32..64]);
    let hub_sig = &body[64..128];

    if !state.hub_remote_ed_pub_set {
        logm!(
            state,
            L_INFO,
            "[HUB] ERROR: hub pubkey not pinned. Re-add with '+hub <host:port> <pubkey>' before connecting.\n"
        );
        disconnect(state);
        return;
    }
    // 2.5.7 (HC-1): after our v2 frame the hub signs "irchub-hub-auth-v3|"
    // ending with our nonce; a pinned hub whose signature does not cover our
    // nonce fails: no downgrade.
    let mut nonce_copy = Zeroizing::new([0u8; BOT_AUTH_NONCE_LEN]);
    nonce_copy.copy_from_slice(state.hub_auth_nonce.get());
    let nonce = state.hub_auth_v2.then_some(&*nonce_copy);
    let transcript = hub_auth_transcript(&state.bot_uuid, challenge, &hub_eph_pub, nonce);
    if !crypto::ed25519_verify(&state.hub_remote_ed_pub, &transcript, hub_sig) {
        logm!(
            state,
            L_INFO,
            "[HUB] hub {} signature INVALID{} — possible MITM. Disconnecting.\n",
            state.current_hub,
            if state.hub_auth_v2 {
                " (it does not cover our nonce)"
            } else {
                ""
            }
        );
        disconnect(state);
        return;
    }
    logm!(state, L_INFO, "[HUB] v2 hub signature verified.\n");

    let Some(session_key) = derive_session_key(state, &hub_eph_pub, challenge, nonce) else {
        logm!(state, L_INFO, "[HUB] Failed to derive session key\n");
        disconnect(state);
        return;
    };
    state.hub_session_key.set(&session_key);
    drop(session_key);

    let sig = sign_challenge(state, challenge, &hub_eph_pub, nonce);
    hub_auth_nonce_wipe(state); // key derived and answer signed: done with it
    drop(nonce_copy);
    let Some(sig) = sig else {
        logm!(state, L_INFO, "[HUB] Failed to sign challenge\n");
        disconnect(state);
        return;
    };
    let mut frame = 64u32.to_be_bytes().to_vec();
    frame.extend_from_slice(&sig);
    if send_raw(state, &frame) {
        state.hub_auth_state = HubAuthState::SentSignature;
        logm!(state, L_INFO, "[HUB] Ed25519 signature sent.\n");
    } else {
        logm!(state, L_INFO, "[HUB] Failed to send signature\n");
    }
}

/// Overwrite a file with zeros, flush it and unlink it.  True when it is gone
/// (or never existed).  O_NOFOLLOW: a symlink planted in the bot's directory
/// never gets another file zeroed.
fn retire_wipe_file(path: &str) -> bool {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let gone = |r: std::io::Result<()>| match r {
        Ok(()) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    let f = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits() | nix::fcntl::OFlag::O_CLOEXEC.bits())
        .open(path);
    let mut f = match f {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return gone(std::fs::remove_file(path)),
    };
    let mut ok = match f.metadata() {
        Ok(m) if m.is_file() => {
            let zero = [0u8; 4096];
            let mut left = m.len();
            let mut ok = true;
            while ok && left > 0 {
                let n = left.min(zero.len() as u64) as usize;
                match f.write(&zero[..n]) {
                    Ok(w) if w > 0 => left -= w as u64,
                    _ => ok = false,
                }
            }
            ok && f.sync_all().is_ok()
        }
        _ => false,
    };
    drop(f);
    if !gone(std::fs::remove_file(path)) {
        ok = false;
    }
    ok
}

/// CMD_BOT_RETIRE: this bot was deleted on the hub (bot del).  Wipe every
/// config file (keys, hubs, channels), tell the hub, leave IRC and exit.  A
/// cron restart then finds no config and stops at once.
fn retire(state: &mut BotState) {
    logm!(
        state,
        L_INFO,
        "[HUB] This bot was deleted on the hub: wiping its config and exiting\n"
    );
    state.retired = true;
    state.cfg_text = None;
    let exe = state.executable_path.clone();
    match updater::cron_drop(&exe) {
        0 => {}
        10 => logm!(
            state,
            L_INFO,
            "[HUB] A hand-written crontab line still runs this binary\n"
        ),
        _ => logm!(
            state,
            L_INFO,
            "[HUB] Could not remove this bot's crontab lines\n"
        ),
    }
    let mut ok = retire_wipe_file(CONFIG_FILE);
    ok = retire_wipe_file(&format!("{CONFIG_FILE}.tmp")) && ok;
    ok = retire_wipe_file(&format!("{CONFIG_FILE}{UPGRADE_PREV_SUFFIX}")) && ok;
    ok = retire_wipe_file(PASS_FILE) && ok;
    if !ok {
        logm!(
            state,
            L_INFO,
            "[HUB] Could not wipe every config file; exiting anyway\n"
        );
    }
    seal_frame(state, CMD_BOT_RETIRE_ACK, if ok { b"1" } else { b"0" });
    if state.irc.is_some() {
        ircf!(state, "QUIT :Removed from the botnet\r\n");
    }
    state.status |= crate::state::S_DIE;
    disconnect(state);
}

/// The hub's ACK: an encrypted single byte 0x01.  Any other length is
/// refused before decryption (as C, which decrypts into an 8-byte buffer).
fn handle_ack(state: &mut BotState, body: &[u8]) {
    if body.len() != GCM_IV_LEN + 1 + GCM_TAG_LEN {
        logm!(
            state,
            L_INFO,
            "[HUB] Bad ACK from hub (len={})\n",
            body.len()
        );
        disconnect(state);
        return;
    }
    let ack = crypto::gcm_open(state.hub_session_key.get(), &[], body);
    if matches!(&ack, Some(p) if p.len() == 1 && p[0] == CMD_BOT_RETIRE) {
        // Revoked: the hub proved itself (signed challenge, sealed ACK).
        retire(state);
        return;
    }
    let ok = matches!(&ack, Some(p) if p.len() == 1 && p[0] == 0x01);
    if !ok {
        logm!(
            state,
            L_INFO,
            "[HUB] v2 ACK decrypt/parse failed (len={})\n",
            ack.map_or(-1, |p| p.len() as i64)
        );
        disconnect(state);
        return;
    }
    let t = now();
    state.hub_authenticated = true;
    state.hub_auth_state = HubAuthState::Complete;
    state.last_hub_activity = t;
    state.hub_connect_time = t;
    state.hub_tried = 0;
    // 2.5.7 (HC-1): a legacy link keeps the legacy frame for this hub until
    // a restart.
    if let Some(ix) = state
        .hub_dial_idx
        .filter(|&i| i < state.hubs.len() && i < MAX_HUBS)
    {
        state.hubs[ix].auth_mode = if state.hub_auth_v2 {
            HubAuthMode::V2
        } else {
            HubAuthMode::Legacy
        };
    }
    // a 2.5.7 hub reads CMD_BOT_FLOOD (BF-3)
    state.flood.hub_link_v2 = state.hub_auth_v2;
    // Phase 4: a new hub link — bump the persisted link-order counter before
    // the first presence carries it.
    link_ord_bump(state);
    logm!(
        state,
        L_INFO,
        "[HUB] Authenticated (Curve25519 v2{})!\n",
        if state.hub_auth_v2 {
            ", bot nonce"
        } else {
            ", legacy handshake"
        }
    );
    // Review 6: first frame on the link; a 2.5.1 hub ignores it.
    send_frame(state, CMD_LINK_SEQ, b"offer");
    push_config(state);
    // No presence for us on this hub yet: report unconditionally.
    send_presence(state, true);
    // If this process is the product of a hub-driven upgrade, close that run
    // out now that there is a hub to tell.
    report_upgrade_result(state);
    // Activity reports held while the hub was unreachable.
    send_activity(state);
    rekey_login_ok(state); // 2.5.7 (CM-4): a pending rekey settles here
    crate::botflood::report_all(state); // BF-3: the hub's copy of our ignores
    if state.admin_delta_pending {
        // After the config push, so the hub already knows our v|.
        logm!(
            state,
            L_INFO,
            "[HUB] Pushing user/mask changes made while the hub was unreachable\n"
        );
        push_admin_delta(state);
    }
}

#[cfg(test)]
mod tests {
    /// BA-4: a server name with a '|' never reaches the presence frame
    #[test]
    fn presence_server_is_a_host_name() {
        let mut s = crate::state::BotState::for_test();
        s.status |= crate::state::S_CONNECTED;
        s.actual_server_name = "x|1|c|on|18446744073709551614".into();
        assert_eq!(super::presence_server(&s), "");
        s.actual_server_name = "irc.example.net".into();
        assert_eq!(super::presence_server(&s), "irc.example.net");
    }

    use super::*;

    /// DL-12 (fix1224_bot_hub_probe): an election op for a nick of 31..39
    /// characters (what the roster holds) is carried out, 40 is refused
    #[test]
    fn chan_do_takes_a_roster_length_nick() {
        assert_eq!(CHAN_DO_NICK_MAX, MAX_MEMBER_NICK - 1);
        for (len, ok) in [
            (9, true),
            (30, true),
            (31, true),
            (35, true),
            (39, true),
            (40, false),
            (60, false),
        ] {
            let nick: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
            let mut st = BotState::for_test();
            let i = channel::add(&mut st, "#c").unwrap();
            st.chans[i].status = ChanStatus::In;
            st.chans[i].i_am_opped = true;
            chan_elect_do(&mut st, &format!("e1|op|#c|ADMIN|{nick}|"));
            let needle = format!("Opping {nick} in #c");
            let seen = (0..6).any(|l| st.log.ring_entries(l).iter().any(|x| x.contains(&needle)));
            assert_eq!(seen, ok, "nick of {len}");
            if !ok {
                // a cut nick must not be acted on instead
                let any =
                    (0..6).any(|l| st.log.ring_entries(l).iter().any(|x| x.contains("Opping ")));
                assert!(!any, "nick of {len}");
            }
            assert_eq!(chan_do_nick_ok(&nick), ok);
        }
    }

    /// a legal 39-character nick of "|" arrives escaped (117 bytes): acted on; 40 refused
    #[test]
    fn chan_do_takes_an_escaped_nick() {
        for (n, ok) in [(39usize, true), (40, false)] {
            let mut st = BotState::for_test();
            let i = channel::add(&mut st, "#c").unwrap();
            st.chans[i].status = ChanStatus::In;
            st.chans[i].i_am_opped = true;
            chan_elect_do(&mut st, &format!("e1|op|#c|ADMIN|{}|", "%7C".repeat(n)));
            let seen = (0..6).any(|l| st.log.ring_entries(l).iter().any(|x| x.contains("Opping ")));
            assert_eq!(seen, ok, "escaped nick of {n}");
        }
    }

    /// fix1223_upg_bot_probe ttl_rule (024): 6 h absolute; on the same hub link
    /// the age alone does not expire a PREPARE; after a link change 900 s without
    /// a sign of life does; a STAGE of the run renews it
    #[test]
    fn prepare_age_rule() {
        let t = now();
        let mut st = BotState::for_test();
        st.upgrade_id = "run1".into();
        st.link_ord = 5;
        st.upgrade_prepared = t - 2000;
        st.upgrade_alive = t - 2000;
        st.upgrade_link = 5;
        assert!(
            !prepare_stale(&st, t),
            "same link: a long run stays commitable"
        );
        st.upgrade_prepared = t - UPGRADE_PREPARE_MAX - 1;
        st.upgrade_alive = t;
        assert!(prepare_stale(&st, t), "6 h bound");
        st.upgrade_prepared = t - 2000;
        st.upgrade_alive = t - 2000;
        st.link_ord = 6; // reconnected
        assert!(prepare_stale(&st, t), "link changed, silent 2000 s");
        st.upgrade_alive = t - 100;
        assert!(!prepare_stale(&st, t), "link changed, young");
        // a STAGE of that run renews it (and takes the link)
        st.upgrade_alive = t - 2000;
        upgrade_alive_note(&mut st); // what handle_upgrade_stage does for this run
        assert!(!prepare_stale(&st, now()) && st.upgrade_link == 6);
        // a STAGE of another run does not
        st.upgrade_alive = t - 2000;
        st.upgrade_link = 5;
        handle_upgrade_stage(&mut st, "other|x");
        assert!(prepare_stale(&st, now()));
    }

    /// fix1223_bot_hub_probe legacy (#2): a legacy link that was up ends -> the next
    /// dial uses v2 again; a link that never came up, or a v2 link, changes nothing
    #[test]
    fn legacy_link_ending_goes_back_to_the_v2_handshake() {
        let mk = |mode: HubAuthMode, up: bool, v2: bool| {
            let mut st = BotState::for_test();
            st.retired = true;
            st.hubs.push(crate::state::HubEntry {
                addr: "hub.test:4000".into(),
                auth_mode: mode,
                ..Default::default()
            });
            st.hub_dial_idx = Some(0);
            st.hub_authenticated = up;
            st.hub_auth_v2 = v2;
            disconnect(&mut st);
            st.hubs[0].auth_mode
        };
        assert_eq!(mk(HubAuthMode::Legacy, true, false), HubAuthMode::V2);
        assert_eq!(mk(HubAuthMode::Legacy, false, false), HubAuthMode::Legacy);
        assert_eq!(mk(HubAuthMode::V2, true, true), HubAuthMode::V2);
    }

    /// fix1223_bot_hub_probe l1: a config from a 2.5.6 hub (N|/S| but no J|, legacy
    /// link) keeps the cached TLS records of servers still in the pool; a 2.5.7
    /// (v2) hub's config replaces them; a server no longer pooled loses its record
    #[test]
    fn config_without_j_lines_from_a_legacy_hub_keeps_tls_records() {
        let srv = |host: &str| crate::pool_rec::PoolSrv {
            uuid: crate::pool_rec::srv_uuid(crate::pool_rec::POOL_DEFAULT_NET, host, 6697).unwrap(),
            net_id: crate::pool_rec::POOL_DEFAULT_NET.into(),
            host: host.into(),
            port: 6697,
            weight: 1,
            ..Default::default()
        };
        let (a, b) = (srv("a.example.net"), srv("b.example.net"));
        let line = |s: &crate::pool_rec::PoolSrv| {
            format!("S|{}|10\n", crate::pool_rec::srv_format(s).unwrap())
        };
        let mk = |v2: bool| {
            let mut st = BotState::for_test();
            st.retired = true;
            st.hub_auth_v2 = v2;
            for s in [&a, &b] {
                assert!(pool::ingest_line(
                    &mut st,
                    b'S',
                    &format!("{}|10", crate::pool_rec::srv_format(s).unwrap())
                ));
                assert!(pool::ingest_line(
                    &mut st,
                    b'J',
                    &format!("{}|verify|admin|add|20", s.uuid)
                ));
            }
            assert_eq!(st.pool_tls.len(), 2);
            st
        };
        // legacy link: the new pool holds only a
        let mut st = mk(false);
        process_config_data(&mut st, &line(&a));
        assert_eq!(st.pool.len(), 1);
        assert_eq!(st.pool_tls.len(), 1, "a's record kept, b's dropped");
        assert_eq!(st.pool_tls[0].t.uuid, a.uuid);
        // a v2 hub's config without J| replaces them
        let mut st = mk(true);
        process_config_data(&mut st, &line(&a));
        assert!(st.pool_tls.is_empty());
    }

    /// A state holding a current key and a pending rekey; `retired` keeps
    /// config writes off the disk.
    fn rekey_state() -> BotState {
        let mut st = BotState::for_test();
        st.retired = true;
        let (cur, _) = crypto::generate_combined_keypair().unwrap();
        st.hub_key_raw.set(&cur);
        crate::state::key_b64_set(&mut st.hub_key, &cur);
        assert!(self_pub_refresh(&mut st));
        let (new, _) = crypto::generate_combined_keypair().unwrap();
        crate::state::key_b64_set(&mut st.hub_key_pending, &new);
        st.hub_key_pending_raw.set(&new);
        assert!(rekey_pub_set(&mut st));
        st
    }

    /// CM-4: only an answer naming the pending key's public half counts;
    /// "ok" makes it the key, "no" wipes it and keeps the current key.
    #[test]
    fn rekey_ack_promotes_or_withdraws() {
        let mut st = rekey_state();
        let pending = *st.hub_key_pending_raw.get();
        let cur = *st.hub_key_raw.get();
        rekey_ack(&mut st, "ok|AAAA");
        assert!(
            !st.hub_key_pending.as_str().is_empty(),
            "another key's answer is ignored"
        );
        let p = st.rekey_pub.clone();
        rekey_ack(&mut st, &format!("ok|{p}"));
        assert!(st.hub_key_pending.as_str().is_empty() && st.hub_key_pending_raw.is_zero());
        assert_eq!(st.hub_key_raw.get(), &pending);
        assert_eq!(
            st.self_pub,
            crypto::combined_pub_from_priv(&pending),
            "self_pub follows the new key"
        );

        let mut st = rekey_state();
        let cur2 = *st.hub_key_raw.get();
        let p = st.rekey_pub.clone();
        rekey_ack(&mut st, &format!("no|{p}"));
        assert!(st.hub_key_pending.as_str().is_empty());
        assert_eq!(st.hub_key_raw.get(), &cur2);
        assert_ne!(cur, pending);
    }

    /// CM-4: a refused login while a rekey is pending tries the pending key
    /// once (on the same hub), then goes back to the current key; the login
    /// key follows the flag.
    #[test]
    fn rekey_refused_login_tries_pending_once() {
        let mut st = rekey_state();
        let (cur_ed, _) = bot_key_decode(&mut st).unwrap();
        rekey_login_refused(&mut st);
        assert!(st.rekey_use_pending && !st.rekey_pending_tried);
        let (ed, _) = hub_auth_key_decode(&mut st).unwrap();
        assert_eq!(ed.as_ref(), &st.hub_key_pending_raw.get()[..32]);
        rekey_login_refused(&mut st);
        assert!(!st.rekey_use_pending && st.rekey_pending_tried);
        let (ed, _) = hub_auth_key_decode(&mut st).unwrap();
        assert_eq!(ed.as_ref(), cur_ed.as_ref());
        rekey_login_refused(&mut st); // no third try
        assert!(!st.rekey_use_pending);
        assert!(
            !st.hub_key_pending.as_str().is_empty(),
            "kept for the operator"
        );
    }

    /// RHC-D3: an answer signed in the read that brings the close was never
    /// seen by the hub, so that close is not a refusal; a close after an
    /// earlier-read answer, or before any answer, still is.
    #[test]
    fn eof_refusal_rule() {
        assert!(
            eof_is_refusal(true, false, false),
            "closed before any answer"
        );
        assert!(eof_is_refusal(true, true, true), "closed after our answer");
        assert!(
            !eof_is_refusal(true, false, true),
            "challenge and FIN in one read"
        );
        assert!(!eof_is_refusal(false, true, true), "partial frame left");
    }

    /// CM-4: no answer within REKEY_ACK_WAIT drops the link.
    #[test]
    fn rekey_ack_wait() {
        let mut st = rekey_state();
        st.rekey_sent_at = 1000;
        assert!(!rekey_ack_overdue(&mut st, 1000 + REKEY_ACK_WAIT - 1));
        assert!(rekey_ack_overdue(&mut st, 1000 + REKEY_ACK_WAIT));
        assert_eq!(st.rekey_sent_at, 0);
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn seq(start: u8) -> [u8; 32] {
        std::array::from_fn(|i| start + i as u8)
    }

    /// 2.5.7 (HC-1) vectors printed by the C trees' own crypto
    /// (review1213/proto-tests/vectors.c over irchub hub_crypto.c, the
    /// transcripts built as proto/ircbot hub_client.c builds them).
    #[test]
    fn handshake_v2_vectors_match_c() {
        const UUID: &str = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0";
        let mut bot_priv = [0u8; HUB_KEY_RAW_LEN];
        bot_priv[..32].copy_from_slice(&seq(0x01));
        bot_priv[32..].copy_from_slice(&seq(0x21));
        let bot_pub = crypto::combined_pub_from_priv(&bot_priv);
        assert_eq!(
            bot_pub.to_vec(),
            unhex(
                "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad0496645869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
            )
        );
        let mut hub_priv = [0u8; HUB_KEY_RAW_LEN];
        hub_priv[..32].copy_from_slice(&seq(0xa1));
        hub_priv[32..].copy_from_slice(&seq(0x41));
        let hub_pub = crypto::combined_pub_from_priv(&hub_priv);
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&hub_pub[32..]);
        assert_eq!(
            eph.to_vec(),
            unhex("64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466")
        );
        let (challenge, nonce) = (seq(0x61), seq(0x81));
        let x_priv: [u8; 32] = seq(0x21);
        let shared = crypto::x25519_derive(&x_priv, &eph).unwrap();
        assert_eq!(
            shared.to_vec(),
            unhex("b6ddcb217f2edb78fe01f0d967925f1e3fda132789e4566ddc2abcd3e2fd9526")
        );
        let mut hub_ed = [0u8; 32];
        hub_ed.copy_from_slice(&hub_pub[..32]);
        for (n, ht, hs, bt, bs, key) in [
            (
                None,
                "6972636875622d6875622d617574682d76327c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8064b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466",
                "c8d3fdabad8b136b8fef07ce2a305bc3cbf18ada63af19c2be32b176e9e3dc16d30a626ee7d6a61ca9ce5eff953a7dc817bb3d0fc61def9b0bd4130b30ed6403",
                "6972636875622d626f742d6368616c6c656e67652d76317c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484666162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
                "55a6a141be99146a28e55d19b9c208a563450ddde95a8d6a15186c59388ac7f2c09d0605f55cc59421beb1773db6b965bb8e83a5fc6322cb2f766224fd1d9c09",
                "941543afa706f80b99969551fe2b18e48c8d567e923a7f1fdd7677eaa6a35ae1",
            ),
            (
                Some(&nonce),
                "6972636875622d6875622d617574682d76337c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8064b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484668182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0",
                "a0840fe3cd7e9c9ea7c59e5b73c65be649ce1dfde752b26e0ba6f41d5480206288962165f05d727bda1b1b3848070f8b075d402e3534cb1d13d27765b7ad9708",
                "6972636875622d626f742d6368616c6c656e67652d76327c30663165326433632d346235612d343936382d383737362d6135623463336432653166307c64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484666162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0",
                "9af832970fab8dfc036354ef6250775a3c309970ef350ed789832a2bcf95a3784bad86c29ef5bb37344849bd255984fae48ec7f81e90bb5ad195dcfab7fb170f",
                "af5d16f52cb1242dac3c71aa853fcc771e7df5d74309e69b10a0664149dffcbd",
            ),
        ] {
            let t = hub_auth_transcript(UUID, &challenge, &eph, n);
            assert_eq!(t, unhex(ht));
            assert!(crypto::ed25519_verify(&hub_ed, &t, &unhex(hs)));
            let b = bot_challenge_transcript(UUID, &eph, &challenge, n);
            assert_eq!(*b, unhex(bt));
            assert_eq!(crypto::ed25519_sign(&seq(0x01), &b).to_vec(), unhex(bs));
            let k = session_kdf(shared.as_ref(), &challenge, n, UUID).unwrap();
            assert_eq!(k.to_vec(), unhex(key));
        }
        // the legacy signature never verifies as the v2 one (no downgrade)
        let t2 = hub_auth_transcript(UUID, &challenge, &eph, Some(&nonce));
        assert!(!crypto::ed25519_verify(
            &hub_ed,
            &t2,
            &unhex(
                "c8d3fdabad8b136b8fef07ce2a305bc3cbf18ada63af19c2be32b176e9e3dc16d30a626ee7d6a61ca9ce5eff953a7dc817bb3d0fc61def9b0bd4130b30ed6403"
            )
        ));
    }

    #[test]
    fn link_seq_deadline() {
        // not authenticated / no stamp: never
        assert!(!link_seq_late(false, 100, false, false, 1000));
        assert!(!link_seq_late(true, 0, false, false, 1000));
        // sequenced both ways: never
        assert!(!link_seq_late(true, 100, true, true, 1000));
        // before the deadline: legal
        assert!(!link_seq_late(
            true,
            100,
            false,
            false,
            100 + LINK_SEQ_DEADLINE - 1
        ));
        // at it, either half missing: late
        assert!(link_seq_late(
            true,
            100,
            false,
            false,
            100 + LINK_SEQ_DEADLINE
        ));
        assert!(link_seq_late(
            true,
            100,
            true,
            false,
            100 + LINK_SEQ_DEADLINE
        ));
        assert!(link_seq_late(true, 100, false, true, 200));
    }

    #[test]
    fn hub_chan_formats() {
        fn p(d: &str) -> Option<(String, String, u32, String, i64)> {
            parse_hub_chan(d).map(|(c, k, m, o, t)| (c, k.to_string(), m, o.to_string(), t))
        }
        let k = |s: &str| s.to_string();
        // the forms the hubs write
        assert_eq!(p("#a|k|64|add|5"), Some((k("#a"), k("k"), 64, k("add"), 5)));
        assert_eq!(p("#a||128|del|6"), Some((k("#a"), k(""), 128, k("del"), 6)));
        assert_eq!(p("#a||del|8"), Some((k("#a"), k(""), 0, k("del"), 8)));
        assert_eq!(p("#a|k|add|7"), Some((k("#a"), k("k"), 0, k("add"), 7)));
        assert_eq!(p("#a|k|0|add|9\r"), Some((k("#a"), k("k"), 0, k("add"), 9)));
        // RHC-C1: held to HC-14 (exact op, strict stamps), else skipped
        assert_eq!(p("#a"), None);
        assert_eq!(p("#a|k|add"), None); // no stamp
        assert_eq!(p("#a|k|0|bogus|5"), None);
        assert_eq!(p("#a|k|0|ADD|5"), None);
        assert_eq!(p("#a|k|x|add|5"), None);
        assert_eq!(p("#a|k|0|add|-5"), None);
        assert_eq!(p("#a|k|0|add|5x"), None);
        assert_eq!(p("#a|k|0|add|"), None);
        assert_eq!(p("#a|k|0|add|5|x"), None);
        assert_eq!(p("|k|0|add|5"), None);
        assert_eq!(p(&format!("#a|{}|0|add|5", "k".repeat(31))), None);
        assert_eq!(p(&format!("#{}|k|0|add|5", "a".repeat(64))), None);
    }

    /// The held upgrade "ok": ready only when IRC is back and every channel
    /// opped in before the restart is joined and opped again (names compare
    /// case-insensitively, as IRC does).
    #[test]
    fn upgrade_ops_ready() {
        let want = vec!["#a".to_string(), "#B".to_string()];
        assert_eq!(
            ops_ready(false, &want, &[]),
            Err("back; IRC not reconnected".into())
        );
        assert_eq!(ops_ready(true, &[], &[]), Ok(()));
        assert_eq!(
            ops_ready(true, &want, &[("#a", true, true), ("#b", true, false)]),
            Err("back; not re-opped in #B".into())
        );
        // #B is no longer configured: not waited for (C upgrade_ops_back)
        assert_eq!(ops_ready(true, &want, &[("#A", true, true)]), Ok(()));
        assert_eq!(
            ops_ready(
                true,
                &want,
                &[("#A", true, true), ("#b", true, true), ("#c", false, false)]
            ),
            Ok(())
        );
        // Opped but not joined (status reset on a part) is not back.
        assert_eq!(
            ops_ready(true, &want[..1], &[("#a", false, true)]),
            Err("back; not re-opped in #a".into())
        );
    }

    #[test]
    fn integrity_errors_stay_fail() {
        assert!(commit_err_is_integrity("artifact SHA-256 mismatch"));
        assert!(!commit_err_is_integrity(
            "new build failed its selftest: selftest: FAIL x"
        ));
        assert!(!commit_err_is_integrity("artifact download failed"));
    }
}
