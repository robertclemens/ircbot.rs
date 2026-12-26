//! The bot's state (bot_state_t and the records it holds) and the small
//! inline rules from bot.h (LWW acceptance, nick validation).

use std::cell::Cell;
use std::collections::VecDeque;

use mio::Registry;
use zeroize::Zeroizing;

use crate::consts::*;
use crate::cstr::now;
use crate::dcc::DccSession;
use crate::hub_client::HubConn;
use crate::irc_client::IrcConn;
use crate::logging::Logger;
use crate::logm;
use crate::secret::Locked;

pub const S_CONNECTED: u32 = 1 << 0;
pub const S_AUTHED: u32 = 1 << 1;
pub const S_DIE: u32 = 1 << 2;

pub const M_K: u32 = 64;
pub const M_I: u32 = 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ChanStatus {
    #[default]
    None,
    Out,
    In,
}

/// chan_req_kind_t: one in-flight request per kind per channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChanReq {
    Unban = 0,
    Invite = 1,
    Key = 2,
}

pub const CHAN_REQ_KIND_COUNT: usize = 3;
/// A request of our own the hub answers (CMD_USER_CHAN_RESULT ok / none /
/// denied, irchub docs/plans/2026-11-23_bot_chan_request_election_plan.md):
/// one slot per ChanReq plus op.  No answer in the wait (an older hub never
/// answers) -> the next ask goes over IRC (~B2); never after denied.
pub const OWN_REQ_OP: usize = CHAN_REQ_KIND_COUNT;
pub const OWN_REQ_SLOTS: usize = CHAN_REQ_KIND_COUNT + 1;
/// s: op
pub const OWN_REQ_WAIT_OP: i64 = 15;
/// s: invite / key / unban (CHAN_ELECT_TTL 40 + margin)
pub const OWN_REQ_WAIT_CHAN: i64 = 45;

impl ChanReq {
    pub fn token(self) -> &'static str {
        match self {
            ChanReq::Unban => "unban",
            ChanReq::Invite => "invite",
            ChanReq::Key => "key",
        }
    }

    pub fn from_token(tok: &str) -> Option<ChanReq> {
        [ChanReq::Unban, ChanReq::Invite, ChanReq::Key]
            .into_iter()
            .find(|k| tok.eq_ignore_ascii_case(k.token()))
    }
}

/// An admin ('a') or oper ('o') record.
#[derive(Clone, Debug, Default)]
pub struct UserRecord {
    pub uuid: String,
    pub name: String,
    /// Combined Curve25519 public key, base64 (88 chars); the user's only
    /// credential.  Empty when has_pubkey is false.
    pub pubkey_b64: String,
    pub has_pubkey: bool,
    pub typ: char,
    pub is_active: bool,
    pub last_seen: i64,
    pub timestamp: i64,
    /// Runtime only: ~A2K rate limit.
    pub last_auth_reply: i64,
    /// Runtime only: CMD_ACTIVITY time not yet sent.
    pub act_pending: i64,
}

/// A parsed a|/o| line body.
#[derive(Clone, Debug, Default)]
pub struct UserLine {
    pub uuid: String,
    pub name: String,
    pub pubkey_b64: String,
    pub has_pubkey: bool,
    pub is_active: bool,
    pub last_seen: i64,
    pub timestamp: i64,
}

/// One trusted peer bot (b| line).
#[derive(Clone, Debug)]
pub struct TrustedBot {
    pub mask: String,
    pub uuid: String,
    pub pub_key: [u8; HUB_KEY_RAW_LEN],
    pub has_pub: bool,
    pub ts: i64,
}

impl Default for TrustedBot {
    fn default() -> Self {
        TrustedBot {
            mask: String::new(),
            uuid: String::new(),
            pub_key: [0; HUB_KEY_RAW_LEN],
            has_pub: false,
            ts: 0,
        }
    }
}

impl TrustedBot {
    /// Nick part of the mask (auth_trusted_bot_nick), bounded to MAX_NICK.
    pub fn nick(&self) -> &str {
        crate::cstr::mask_nick(&self.mask, MAX_NICK)
    }
}

/// A person's channel request this bot sent the hub (CMD_USER_CHAN_REQUEST),
/// waiting for its CMD_USER_CHAN_RESULT (C `user_chan_pending_t`).
#[derive(Clone, Debug, Default)]
pub struct UserChanPending {
    pub rid: String,
    pub kind: String,
    pub chan: String,
    pub nick: String,
    pub mask: String,
    /// the user the request is for (~B2 failback)
    pub uuid: String,
    pub sent: i64,
}

/// An invite that waits for `WHO <nick>`: the nick is invited only when the
/// mask the server shows for it now is the one the request was for (a bot:
/// its published mask, equal; a person: the validated mask, equal, and still
/// one of that user's patterns).  id "" = a ~B2 invite (no DONE to send).
/// C `invite_check_t`.
#[derive(Clone, Debug, Default)]
pub struct InviteCheck {
    pub id: String,
    pub chan: String,
    pub nick: String,
    pub mask: String,
    /// person's uuid, "" for a bot
    pub user: String,
    pub sent: i64,
}
pub const INVITE_CHECKS: usize = 8;
/// s for the WHO answer
pub const INVITE_CHECK_WAIT: i64 = 10;

/// Admin flags, `uf|<user_uuid>|<flags>|<ts>` (C `uflag_record_t`).
#[derive(Clone, Debug, Default)]
pub struct UflagRecord {
    pub uuid: String,
    pub flags: String,
    pub timestamp: i64,
}

/// Oper channel binding, `uc|<user_uuid>|<#chan|*>|add/del|<ts>` (C
/// `uchan_record_t`).
#[derive(Clone, Debug, Default)]
pub struct UchanRecord {
    pub uuid: String,
    pub chan: String,
    pub is_active: bool,
    pub timestamp: i64,
}

#[derive(Clone, Debug, Default)]
pub struct MaskRecord {
    pub uuid: String,
    pub mask: String,
    pub is_active: bool,
    pub last_used: i64,
    pub timestamp: i64,
    /// Runtime only: CMD_ACTIVITY time not yet sent.
    pub act_pending: i64,
}

#[derive(Clone, Debug, Default)]
pub struct RosterEntry {
    pub nick: String,
    pub hostmask: String,
    pub is_op: bool,
    /// PREFIX 'h' (D41); false on a server without it.
    pub is_halfop: bool,
    pub is_voice: bool,
    /// chanenf.rs: cached "authorised" verdict for `hostmask`, valid while
    /// `auth_gen` equals the state's (0 = never computed).  Cells, as the
    /// cache is filled through a shared borrow (C casts the const away).
    pub authorised: Cell<bool>,
    pub auth_gen: Cell<u32>,
    /// CE-7: glob this member against the bans at the next ban sweep (joined,
    /// renamed, new hostmask); `enf_retry` = it matched and is still a kick
    /// candidate, so the mark is kept for the sweep after.
    pub enf_check: bool,
    pub enf_retry: bool,
}

/// Settings that live in a C| / D| `settings` field as name=value.  The
/// first ten are flags (0/1), the rest numbers with the ranges in chancfg.rs.
/// `Ignoretime` is network-only (D|).  Discriminants index `ChanSettings`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CsetId {
    EnforceModes = 0,
    Bitch,
    ProtectOps,
    Revenge,
    StopNetHack,
    EnforceBans,
    DynamicBans,
    DontKickOps,
    Cycle,
    DynamicLimit,
    BanTime,
    BanType,
    BanIdle,
    LimitGap,
    LimitDelay,
    IgnoreTime,
}

pub const CS_COUNT: usize = 16;

impl CsetId {
    /// Every setting, in discriminant order (the `chanset` listing walks it).
    pub const ALL: [CsetId; CS_COUNT] = [
        CsetId::EnforceModes,
        CsetId::Bitch,
        CsetId::ProtectOps,
        CsetId::Revenge,
        CsetId::StopNetHack,
        CsetId::EnforceBans,
        CsetId::DynamicBans,
        CsetId::DontKickOps,
        CsetId::Cycle,
        CsetId::DynamicLimit,
        CsetId::BanTime,
        CsetId::BanType,
        CsetId::BanIdle,
        CsetId::LimitGap,
        CsetId::LimitDelay,
        CsetId::IgnoreTime,
    ];
}

/// Flood settings: the seven channel types (`flood <type>`), then the three
/// bot floods (`bflood cmd|msg|ctcp`, D| only).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FloodKind {
    Chan = 0,
    Ctcp,
    Join,
    Nick,
    Deop,
    Kick,
    Ban,
    BotCmd,
    BotMsg,
    BotCtcp,
    /// `sendq` B:I (D| only; n = burst 1..100, s = interval ms 0..10000, never `off`).
    Sendq,
}

pub const FL_COUNT: usize = 11;

impl FloodKind {
    /// Every flood, in discriminant order.
    pub const ALL: [FloodKind; FL_COUNT] = [
        FloodKind::Chan,
        FloodKind::Ctcp,
        FloodKind::Join,
        FloodKind::Nick,
        FloodKind::Deop,
        FloodKind::Kick,
        FloodKind::Ban,
        FloodKind::BotCmd,
        FloodKind::BotMsg,
        FloodKind::BotCtcp,
        FloodKind::Sendq,
    ];
}
/// FL_CHAN..FL_BAN are per-channel.
pub const FL_CHAN_COUNT: usize = 7;

#[derive(Clone, Copy, Debug, Default)]
pub struct FloodSpec {
    /// An override is set.
    pub present: bool,
    /// `off`.
    pub off: bool,
    /// More than n events in s seconds trips it.
    pub n: i32,
    pub s: i32,
}

/// A parsed settings field: only the overrides it names.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChanSettings {
    /// Bit per `CsetId`.
    pub present: u32,
    pub val: [i64; CS_COUNT],
    pub fl: [FloodSpec; FL_COUNT],
    /// A sendq=... token was present but invalid.
    pub bad_sendq: bool,
}

/// One counting window: the first event opens it, more than n events before
/// s seconds have passed from its start trip it.  Checked on arrival only.
#[derive(Clone, Copy, Debug, Default)]
pub struct FloodWindow {
    /// Monotonic ms; only meaningful while `count` > 0.
    pub start_ms: i64,
    pub count: i32,
}

/// One source host in one channel: a window per channel flood type.  An
/// empty `host` is a free slot.
#[derive(Clone, Debug, Default)]
pub struct FloodSrc {
    /// Lower-cased, cut to FLOOD_HOST_MAX.
    pub host: String,
    /// Last counted event (the oldest is replaced when the tracker is full).
    pub last_ms: i64,
    pub w: [FloodWindow; FL_CHAN_COUNT],
    /// Bit per kind: a victim was authorised (+revenge).
    pub victim_auth: u8,
    /// Who added to the open join window: (nick!user, joins), at most
    /// FLOOD_JOIN_CONTRIB; cleared whenever that window restarts.
    pub jc: Vec<(String, i32)>,
}

/// One ignore-table entry (botflood.rs); an empty `key` is a free slot.  The
/// key is a lower-cased host, or "u:<uuid>" for a user over the cmd limit.
#[derive(Clone, Debug, Default)]
pub struct IgnoreEnt {
    pub key: String,
    pub since_ms: i64,
    pub until_ms: i64,
    /// b'c' cmd, b'm' msg, b't' ctcp (CMD_BOT_FLOOD, BF-3); 0 = unset.
    pub kind: u8,
    /// The limit it tripped.
    pub n: i32,
    pub s: i32,
}

/// One host tracked for the bot msg / ctcp floods; empty `host` = free slot.
#[derive(Clone, Debug, Default)]
pub struct HostFlood {
    pub host: String,
    pub last_ms: i64,
    pub msg: FloodWindow,
    pub ctcp: FloodWindow,
}

/// One user record tracked for the cmd flood; empty `uuid` = free slot.
#[derive(Clone, Debug, Default)]
pub struct CmdFlood {
    pub uuid: String,
    pub last_ms: i64,
    pub w: FloodWindow,
    /// The "slow down" notice went out in this window.
    pub notified: bool,
    /// Ignored here when the ignore table was full (review BF-1).
    pub blocked_until_ms: i64,
    /// BF-3: when that began, and the limit it tripped.
    pub blocked_since_ms: i64,
    pub limit_n: i32,
    pub limit_s: i32,
}

/// Runtime flood state of the bot itself (botflood.rs): never persisted or
/// shared.  Every table is a fixed number of slots, as in C.
#[derive(Clone, Debug)]
pub struct BotFlood {
    pub ignores: Vec<IgnoreEnt>,
    /// 0 / past = not quiet.
    pub quiet_until_ms: i64,
    /// The episode's one log line went out.
    pub quiet_logged: bool,
    /// When this quiet episode began (BF-3).
    pub quiet_since_ms: i64,
    pub host_flood: Vec<HostFlood>,
    pub cmd_flood: Vec<CmdFlood>,
    /// BF-3: the hub link came up with the v2 frame (a 2.5.7 hub: it reads
    /// CMD_BOT_FLOOD); CMD_BOT_FLOOD frames sent in the current window.
    pub hub_link_v2: bool,
    pub rep_window: i64,
    pub rep_count: i32,
    /// RBF-2: when a link-up replay last reset the report budget.
    pub replay_at: i64,
}

impl Default for BotFlood {
    fn default() -> Self {
        BotFlood {
            ignores: vec![IgnoreEnt::default(); MAX_IGNORES],
            quiet_until_ms: 0,
            quiet_logged: false,
            quiet_since_ms: 0,
            host_flood: vec![HostFlood::default(); MAX_HOST_TRACK],
            cmd_flood: vec![CmdFlood::default(); MAX_USER_RECORDS],
            hub_link_v2: false,
            rep_window: 0,
            rep_count: 0,
            replay_at: 0,
        }
    }
}

/// One server-side ban in a channel's ban list (367 + MODE +b/-b).
#[derive(Clone, Debug, Default)]
pub struct LiveBan {
    pub mask: String,
    /// Setter as the server printed it, cut.
    #[allow(dead_code)] // read by the enforcement code of a later phase
    pub setter: String,
    /// Server's ts, 0 if unknown.
    #[allow(dead_code)]
    pub when: i64,
    /// CE-7: glob this ban against the members at the next ban sweep (new);
    /// `enf_retry` = +protectops wants it off and it is still there.
    pub enf_check: bool,
    pub enf_retry: bool,
}

/// One B| record (a network ban).  chan "*" = every managed channel.
#[derive(Clone, Debug, Default)]
pub struct CfgBan {
    pub chan: String,
    pub mask: String,
    /// "s" sticky, "" none.
    pub flags: String,
    pub setter: String,
    pub reason: String,
    /// Absolute unix time, 0 = permanent.
    pub expires: i64,
    pub ts: i64,
    /// False = tombstone (op "del").
    pub active: bool,
    /// Bot-written, not yet pushed to a hub.
    pub push_pending: bool,
    /// Runtime only: last unauthorised match.
    pub last_used: i64,
    /// Runtime only: CMD_ACTIVITY time not yet sent.
    pub act_pending: i64,
}

/// 005 (RPL_ISUPPORT) values this bot uses; reset on every disconnect.
#[derive(Clone, Debug)]
pub struct Isupport {
    /// MODES=: changes per MODE line.
    pub modes: i32,
    /// MAXLIST for 'b' (or MAXBANS), 0 = unknown.
    pub maxlist_b: i32,
    /// CHANTYPES= may explicitly advertise no channel types.
    pub chantypes: String,
    /// PREFIX=(ohv)@%+ -> "ohv"
    pub prefix_modes: String,
    /// ... -> "@%+"
    pub prefix_syms: String,
    /// CHANMODES=A,B,C,D
    pub cm_a: String,
    pub cm_b: String,
    pub cm_c: String,
    pub cm_d: String,
    /// NICKLEN=, default 30.
    pub nicklen: i32,
    /// NETWORK=, "" = none sent
    pub network: String,
}

impl Default for Isupport {
    /// isupport_reset(): what a server that says nothing is assumed to have.
    fn default() -> Self {
        Isupport {
            modes: ISUPPORT_MODES_DEFAULT,
            maxlist_b: 0,
            chantypes: CHANTYPES_DEFAULT.into(),
            prefix_modes: "ov".into(),
            prefix_syms: "@+".into(),
            cm_a: "beI".into(),
            cm_b: "k".into(),
            cm_c: "l".into(),
            cm_d: "imnpst".into(),
            nicklen: NICKLEN_DEFAULT,
            network: String::new(),
        }
    }
}

/// Output send queue (sendq.rs): three lanes, drained by pacing.  Lines are
/// bytes, as in C: a line cut at SENDQ_LINE_MAX may end inside a character.
#[derive(Debug)]
pub struct SendQ {
    /// One ring per lane; each line holds its CRLF.
    pub q: [VecDeque<Vec<u8>>; SENDQ_LANES],
    pub total: usize,
    /// Live D| sendq burst (lines).
    pub burst: i64,
    /// Live D| sendq interval in ms; 0 = unpaced.
    pub interval_ms: i64,
    /// Send credit, capped at burst * interval.
    pub credit_ms: i64,
    /// Monotonic ms of the last refill.
    pub last_ms: i64,
    /// Lines dropped because the queue was full.
    #[allow(dead_code)] // counted like C's sendq_t.dropped, shown by a later phase
    pub dropped: u64,
    /// sendq::hold depth: >0 queues without draining.
    pub hold: u32,
}

impl Default for SendQ {
    /// sendq_clear(): empty, with a full burst of credit.
    fn default() -> Self {
        SendQ {
            q: Default::default(),
            total: 0,
            burst: SENDQ_DEF_BURST,
            interval_ms: SENDQ_DEF_INTERVAL_MS,
            credit_ms: SENDQ_DEF_BURST * SENDQ_DEF_INTERVAL_MS,
            last_ms: crate::sendq::mono_ms(),
            dropped: 0,
            hold: 0,
        }
    }
}

/// One dedupe slot of the CMD_CHAN_EVENT limiter.
#[derive(Clone, Debug, Default)]
pub struct ChanEventSeen {
    pub key: String,
    pub when: i64,
}

/// Rate-limit memory for CMD_CHAN_EVENT (hub_client::chan_event).
#[derive(Clone, Debug)]
pub struct ChanEventLim {
    pub seen: Vec<ChanEventSeen>,
    /// Send times, ring.
    pub window: [i64; CHAN_EVENT_WINDOW_MAX],
    pub widx: usize,
    /// Dropped since the last summary.
    pub suppressed: u32,
    /// Channel of the latest suppressed event.
    pub sup_chan: String,
    pub sup_action: String,
}

impl Default for ChanEventLim {
    fn default() -> Self {
        ChanEventLim {
            seen: vec![ChanEventSeen::default(); CHAN_EVENT_TRACK],
            window: [0; CHAN_EVENT_WINDOW_MAX],
            widx: 0,
            suppressed: 0,
            sup_chan: String::new(),
            sup_action: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Chan {
    pub name: String,
    /// The key the bot joins with: `ckey` (c|, the admin's) or `lkey` (K|,
    /// learned on IRC), whichever is newer -- `channel::key_refresh` keeps it
    /// so.
    pub key: String,
    pub status: ChanStatus,
    /// K|: the +k/+i the bots saw.
    pub modes: u32,
    pub is_managed: bool,
    /// c| stamp: existence + `ckey`.
    pub timestamp: i64,
    pub ckey: String,
    /// K| (irchub docs/plans/2026-10-20_learned_state_purge_plan.md): what
    /// the bots saw on IRC.  Never existence: a learned change never moves
    /// `timestamp`, so a delete it races is not undone.  `l_ts` 0 = none.
    pub lkey: String,
    pub l_ts: i64,
    pub last_who_request: i64,
    pub roster: Vec<RosterEntry>,
    pub last_join_attempt: i64,
    /// 405 received: stop retrying this channel this session.
    pub join_disabled: bool,
    /// why we are out: banned/key/invite/full/disabled/kicked ("" = none)
    pub out_why: String,
    pub i_am_opped: bool,
    pub op_request_pending: bool,
    pub last_op_request_time: i64,
    pub op_request_retry_count: i32,
    pub last_access_request: [i64; CHAN_REQ_KIND_COUNT],
    pub access_retry_count: [i32; CHAN_REQ_KIND_COUNT],
    /// Our own requests in flight (OWN_REQ_*): the rid the hub answers
    /// and when it went; 0 = none.
    pub own_rid: [String; OWN_REQ_SLOTS],
    pub own_sent: [i64; OWN_REQ_SLOTS],
    /// C| record (modes.md section 2): the stored modes string, the raw
    /// settings field (unknown names kept verbatim) and its parse.  Written
    /// only by the console; cfg_ts 0 = never seen.
    pub cfg_modes: String,
    pub cfg_settings: String,
    pub cfg_set: ChanSettings,
    pub cfg_ts: i64,
    pub cfg_active: bool,
    /// chanenf.rs runtime: sweep at the next tick.
    pub enf_dirty: bool,
    /// Gained ops / settings changed: +bitch sweep.
    pub enf_ops_check: bool,
    /// -dynamicbans overflow warning logged.
    pub ban_cap_warned: bool,
    /// Monotonic ms of the last sweep.
    pub enf_last_sweep_ms: i64,
    /// CE-7: the next ban sweep globs every ban x member (backstop, own +o,
    /// 315, 368, settings / auth change, an authorised member leaving).
    pub enf_all: bool,
    /// Last backstop, monotonic ms.
    pub enf_full_ms: i64,
    /// auth_gen the last ban sweep saw.
    pub enf_auth_gen: u32,
    pub enf_last_limit: i64,
    pub enf_last_cycle: i64,
    /// Live state (never persisted): modes from 324 + MODE, the ban list
    /// from 367 + MODE.  `live_flags` has a bit per mode letter
    /// (chanlive::live_bit).
    pub live_flags: u64,
    pub live_key: String,
    /// 0 = none.
    pub live_limit: i64,
    /// A 324 (or our own MODE echo) was seen.
    pub live_known: bool,
    /// 329.
    pub live_created: i64,
    pub bans: Vec<LiveBan>,
    /// Between the first 367 and the 368.
    pub ban_list_open: bool,
    /// A full list was received.
    pub ban_list_known: bool,
    pub ban_overflow_logged: bool,
    /// The channel WHO finished (315) this stay.
    pub who_done: bool,
    /// `channel who`: the topic as 332/333/331/TOPIC told us, this stay.
    pub topic: String,
    pub topic_by: String,
    pub topic_at: i64,
    /// A 332/331/TOPIC was seen.
    pub topic_known: bool,
    /// A key / mode this bot learned (K|) and has not yet got to a hub.
    pub enf_pending: bool,
    /// chanflood.rs: per-source flood windows, MAX_FLOOD_TRACK slots,
    /// allocated on the first counted event (empty until then) and freed by
    /// `chanlive::live_reset`.
    pub flood: Vec<FloodSrc>,
}

/// What a pending job does when it falls due (each is re-checked first).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum JobAct {
    #[default]
    Deop,
    Dehalf,
    Reop,
    Kick,
    BanNuh,
    BanMask,
    Unban,
    Mode,
    Limit,
}

/// A queued piece of in-channel work (chanenf.rs); `used` slots are scanned
/// in index order, as in C.
#[derive(Clone, Debug, Default)]
pub struct PendingJob {
    pub used: bool,
    pub act: JobAct,
    pub chan: String,
    /// Nick, nick!user@host or ban mask.
    pub target: String,
    pub reason: String,
    /// Monotonic.
    pub created_ms: i64,
    /// Extra wait before it falls due.
    pub hold_ms: i64,
}

/// An automatic ban this bot placed (chanenf.rs, AUTO_BAN_TRACK); an empty
/// `chan` is a free slot.
#[derive(Clone, Debug, Default)]
pub struct AutoBan {
    pub chan: String,
    /// Who it was placed for.
    pub nuh: String,
    /// The ban as set.
    pub mask: String,
    /// Monotonic.
    pub set_ms: i64,
    /// Its B| expiry (Unix seconds); 0 = none (untimed).
    pub expires: i64,
}

/// Idle clock of a listed ban on a channel (+dynamicbans / banidle); an
/// empty `chan` is a free slot.
#[derive(Clone, Debug, Default)]
pub struct BanTrack {
    pub chan: String,
    pub mask: String,
    /// Last time an unauthorised member matched.
    pub last_match: i64,
    /// When this bot last sent +b for it.
    pub set_at: i64,
    /// Last section 6.2 overlap check (cached 60 s).
    pub checked_at: i64,
    /// Its result.
    pub overlap_ok: bool,
}

/// Repeat-offence memory for +revenge and the flood ladder (runtime only);
/// an empty `key` is a free slot.
#[derive(Clone, Debug, Default)]
pub struct Offence {
    /// lower(chan) '|' lower(host)
    pub key: String,
    pub when: i64,
    pub count: u32,
}

/// One "same action again" memory slot (chanenf.rs recent_seen).
#[derive(Clone, Debug, Default)]
pub struct EnfRecent {
    pub key: String,
    pub when_ms: i64,
}

/// An unban being serviced for another bot (367 walk, closed by 368).
#[derive(Clone, Debug, Default)]
pub struct UnbanJob {
    pub channel: String,
    pub hostmask: String,
    pub started: i64,
    pub removed: i32,
    pub active: bool,
}

/// One row of the hub-pushed bot tree (display only).
#[derive(Clone, Debug, Default)]
pub struct BotTreeRow {
    pub kind: char,
    pub depth: i32,
    pub name: String,
    pub uuid: String,
    pub version: String,
    /// Code base ("c" / "rs"); empty when the hub did not say.
    pub variant: String,
    pub server: String,
    pub uptime: i64,
    /// Absolute start time, 0 = unknown.
    pub started: i64,
    /// The hub sent `started`: the uptime is ours to work out.
    pub has_started: bool,
    pub online: bool,
}

/// A configured hub and its pinned Ed25519 key.
#[derive(Clone, Debug, Default)]
pub struct HubEntry {
    pub addr: String,
    pub ed_pub: [u8; 32],
    pub ed_pub_set: bool,
    /// The whole 64-byte public key (ed_pub || x_pub) when the bot was given
    /// the 88-char form: kept only so h| is written back in the form every hub
    /// tool prints.  The handshake uses ed_pub alone.
    pub pub64: Option<[u8; HUB_KEY_RAW_LEN]>,
    /// Volatile, never written: the HubAuthMode of the next dial, and whether
    /// the fallback to the legacy frame was logged for this hub.
    pub auth_mode: HubAuthMode,
    pub fallback_logged: bool,
}

/// HubEntry::auth_mode (volatile, per hub; C HUB_AUTHMODE_*): the v2 frame;
/// the legacy frame for one attempt (the hub dropped the v2 frame); the
/// legacy frame until the process restarts (a legacy link worked) or the hub
/// is pinned.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum HubAuthMode {
    #[default]
    V2,
    LegacyTry,
    Legacy,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ServerBlockKind {
    #[default]
    None,
    Throttled,
    Banned,
    BannedTemp,
    BannedPerm,
    /// its NETWORK= is not this network's (pool.rs netcheck)
    WrongNet,
    /// every address failed TLS (certificate refused under verify, handshake)
    Tls,
    /// a plain connect got a TLS alert: the port expects TLS
    NeedsTls,
}

/// One S| record as held by the bot (pool.rs).
#[derive(Clone, Debug, Default)]
pub struct PoolEntry {
    pub s: crate::pool_rec::PoolSrv,
    pub ts: i64,
}

/// One J| record (a server's TLS setting, 2.5.7) with its stamp.
#[derive(Clone, Debug, Default)]
pub struct PoolTlsRec {
    pub t: crate::pool_rec::PoolTls,
    pub ts: i64,
}

/// The last handshake's certificate-check report (C `g_tls_last`).
#[derive(Clone, Debug, Default)]
pub struct TlsLast {
    /// "" = none
    pub entry: String,
    pub payload: String,
    /// this hub link has it
    pub sent: bool,
}

/// The TLS setting in force for a dial slot (pool.rs slot_tls).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotTls {
    /// what the dial does (checking = noverify + report)
    pub mode: crate::pool_rec::PoolTlsMode,
    /// no record, on the TLS default port: any certificate, result reported
    pub checking: bool,
    /// a record said so
    pub have: bool,
    pub by_auto: bool,
}

/// Per-server ban/throttle hold, parallel to server_list (runtime only).  A
/// rebuild of the dial list (pool::servers_rebuild) keeps each server's hold.
#[derive(Clone, Debug, Default)]
pub struct ServerBlock {
    pub kind: ServerBlockKind,
    pub until: i64,
    pub strikes: i32,
    pub reason: String,
    /// last attempt here that never reached 001
    pub last_fail: i64,
    /// last attempt here (the R| pace gap)
    pub last_dial: i64,
    /// Tls / NeedsTls: `pool::tls_sig` of the setting the hold was set under
    pub tls_sig: u8,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NonceEntry {
    pub nonce: u64,
    pub ts: i64,
}

/// Replay cache: a ring of (nonce, time) with a TTL.
pub struct NonceCache {
    entries: Vec<NonceEntry>,
    idx: usize,
}

impl NonceCache {
    pub fn new(size: usize) -> Self {
        NonceCache {
            entries: vec![NonceEntry::default(); size],
            idx: 0,
        }
    }

    pub fn seen(&self, nonce: u64, now: i64) -> bool {
        self.entries
            .iter()
            .any(|e| e.nonce == nonce && now - e.ts <= NONCE_TTL_SECONDS)
    }

    pub fn record(&mut self, nonce: u64, now: i64) {
        let n = self.entries.len();
        self.entries[self.idx] = NonceEntry { nonce, ts: now };
        self.idx = (self.idx + 1) % n;
    }
}

/// Reply sealing context while a ~A2S command runs (wiped right after).
/// The key buffer lives as long as the state and is set and wiped in place:
/// a short-lived `Locked` would munlock a page it may share with another
/// long-lived secret when it drops (RST-2).
#[derive(Default)]
pub struct A2rCtx {
    pub active: bool,
    pub key: A2rKey,
    pub aad: Vec<u8>,
    pub nick: String,
    pub seq: u64,
}

/// A ~A2S reply key in a locked buffer; reads as the plain key array.
#[derive(Default)]
pub struct A2rKey(Locked<32>);

impl A2rKey {
    pub fn set(&mut self, key: &[u8; 32]) {
        self.0.set(key);
    }

    pub fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl std::ops::Deref for A2rKey {
    type Target = [u8; 32];
    fn deref(&self) -> &[u8; 32] {
        self.0.get()
    }
}

impl A2rCtx {
    /// C `secure_wipe(&state->a2r, ...)`: inactive, key wiped in place.
    pub fn clear(&mut self) {
        self.active = false;
        self.key.wipe();
        self.aad.clear();
        self.nick.clear();
        self.seq = 0;
    }
}

/// A parked command's reply context: as [`A2rCtx`], its key held in
/// `BotState::a2r_park_keys[key_slot]`.
pub struct A2rPark {
    pub active: bool,
    pub key_slot: usize,
    pub aad: Vec<u8>,
    pub nick: String,
    pub seq: u64,
}

/// Which listing a parked activity query answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActqKind {
    Admins,
    Opers,
    Match,
}

/// One admins / opers / match command parked on CMD_ACTIVITY_QUERY, with
/// everything needed to answer it later: the asker, the DCC chat it came in
/// on (slot + dcc_token, so a reused slot is not mistaken for it) and a ~A2S
/// command's reply key (wiped as soon as the command is answered).
pub struct ActivityQuery {
    pub id: String,
    pub kind: ActqKind,
    /// match: the name, or "*".
    pub arg: String,
    pub nick: String,
    pub dcc: Option<(usize, u32)>,
    pub a2r: A2rPark,
    pub deadline: i64,
}

/// Hub handshake progress.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum HubAuthState {
    #[default]
    None,
    SentUuid,
    SentSignature,
    Complete,
}

pub struct BotState {
    pub registry: Registry,
    /// Bumped for every socket registered with the poller; tokens carry it so
    /// an event for a closed socket never reaches its replacement.
    pub next_gen: usize,

    /// The locked pid file; its flock marks this bot as running.
    pub pid_file: Option<std::fs::File>,
    pub executable_path: String,
    pub status: u32,
    pub current_nick: String,
    pub target_nick: String,
    pub user: String,
    pub gecos: String,
    pub vhost: String,
    /// The dial list connect picks from (runtime, pool::servers_rebuild): the
    /// pool's usable entries when hub-managed (hubs non-empty), else the local
    /// s| list.  dial_uuid[i] names the pool entry of slot i ("" = local).
    pub server_list: Vec<String>,
    pub dial_uuid: Vec<String>,
    /// The local s| lines (.cnf).  Dialed only while standalone; dormant
    /// while hub-managed (plan §5.1).
    pub local_servers: Vec<String>,
    /// The hub's server pool, cached in the .cnf (N|/S| lines).
    pub pool: Vec<PoolEntry>,
    /// 2.5.7: the hub's J| records (cached in the .cnf as J|), replaced with
    /// the pool; and the local servers' settings (j| in the .cnf, keyed by the
    /// derived uuid of host:port), which a hub's pool never touches.
    pub pool_tls: Vec<PoolTlsRec>,
    pub local_tls: Vec<PoolTlsRec>,
    /// the last certificate-check handshake's report, for the next hub link
    pub tls_last: TlsLast,
    /// POOL_DEFAULT_NET's N| record
    pub pool_net: crate::pool_rec::PoolNet,
    pub pool_net_ts: i64,
    /// an N| has arrived: the hub keeps a pool
    pub pool_known: bool,
    /// P|1: local s| sent to the pool once
    pub pool_migrated: bool,
    /// hub-managed with nothing to dial
    pub pool_idle: bool,
    /// dialing local s| until the first S| (pool::local_fallback)
    pub pool_using_local: bool,
    /// this hub link sent an N|: it is >= 2.5.4 and takes S| pushes and
    /// 0x86 / 0x96
    pub pool_hub_seen: bool,
    /// 0 none, 1 pending, 2 passed (this link)
    pub net_check: i32,
    /// connecting / up / down / idle
    pub irc_link: String,
    pub irc_link_entry: String,
    /// last CMD_BOT_IRC_LINK to this hub link
    pub irc_link_sent: String,
    /// why the up link is off the order's first ("" = on it), CMD_BOT_IRC_LINK field 5
    pub irc_link_why: String,
    /// why the current dial is not slot 0
    pub dial_why: String,
    /// "jump" / "move": who set jump_slot1
    pub jump_why: &'static str,
    /// last CMD_BOT_CHAN_STATE to this hub link ("" with _at 0 = none)
    pub chan_state_sent: String,
    pub chan_state_sent_at: i64,
    /// the hubs' R| server order, cached in .cnf
    pub pool_order: crate::pool_rec::PoolOrder,
    /// pool_order holds one
    pub pool_order_known: bool,
    /// 2.5.7 HP-1: the hub's U| (volatile, never in the .cnf): why an empty
    /// order is empty -- unplaced (no server under maxperhost) or placed and
    /// waiting for a seat.  Unknown from a 2.5.6 hub.
    pub pool_unplaced: bool,
    pub pool_unplaced_known: bool,
    /// 2.5.7 PL-2: the hub's I| (volatile, never in the .cnf): the addresses
    /// the hub knows for this bot outside IRC, which a link proof's "seen"
    /// host must be one of.  Kept from the last hub link that sent one.
    pub hub_addr: crate::pool_rec::PoolAddr,
    pub hub_addr_known: bool,
    /// "no hub address yet" logged once
    pub hub_addr_legacy_noted: bool,
    /// jittered dial time, 0 = not drawn yet
    pub pool_dial_at: i64,
    /// the current/last attempt reached 001
    pub irc_attempt_ok: bool,
    pub net_check_deadline: i64,
    pub pool_idle_warned: i64,
    /// 'jump <host>' to a host not listed
    pub jump_once: String,
    /// 'jump <server>' in the list: slot + 1, 0 = none
    pub jump_slot1: usize,
    pub actual_server_name: String,
    /// The link proof (net_check 3 = proving): our nonce and deadline.
    pub netproof_nonce: String,
    /// This proof's 303 has been acted on (RPL-1). C `netproof_ison_done`.
    pub netproof_ison_done: bool,
    pub netproof_deadline: i64,
    /// Probes this bot answers for others: (nonce, prober nick, until, seen =
    /// the prober's ident@host in our 311, told back; 2.5.5 F1).
    pub netprobe_pend: Vec<(String, String, i64, String)>,
    /// 2.5.5 F1: our own mask is published (h| / delta) only once this link's
    /// NETWORK= check passed; one held before that goes out when it does.
    pub own_mask_held: bool,
    pub actual_hostname: String,
    pub actual_hostname_ts: i64,
    /// The join gate (JOIN_GATE_*): this IRC session's state, and the hub's
    /// view of our mask from hm| (this hub link only).
    pub join_gate_since: i64, // 001 of this IRC session; 0 = not on IRC
    pub join_gate_mask_at: i64,    // our 352 this session; 0 = not yet
    pub join_gate_confirm_at: i64, // the hub's hm| matched it; 0 = not yet
    pub join_gate_open: bool,      // opened this session (logged once)
    pub hub_mask_known: bool,      // this hub link sent hm|
    pub hub_mask: String,          // hm| mask, "" = the hub holds none
    pub current_nick_ts: i64,
    pub current_server_index: usize,
    pub server_blocks: Vec<ServerBlock>,
    /// server_list slot of the current/last attempt (None: no slot).
    pub irc_server_idx: Option<usize>,
    pub last_irc_attempt: i64,
    pub irc_refusal_ban: bool,
    pub irc_refusal: String,
    pub irc_blocked_logged: bool,
    pub nick_generation_attempt: usize,
    pub bot_start_time: i64,
    pub connection_time: i64,
    pub last_pong_time: i64,
    pub nick_release_time: i64,
    pub last_nick_attempt: i64,
    pub nick_refused: String,
    /// Review 10b: a nick over 9 bytes the server put us under (a long 001,
    /// a services rename).  current_nick cannot hold it, so it is kept here
    /// only to recognise the NICK that renames us back; overlong_since says
    /// since when, and a bot still over 9 after NICK_OVERLONG_TIMEOUT
    /// reconnects.
    pub overlong_nick: String,
    pub overlong_since: i64,
    pub pong_pending: bool,
    pub irc: Option<IrcConn>,
    /// Review 9: the IRC server's certificate checked against the CA roots
    /// and its name (never enforced: an unverified server is still joined,
    /// with a warning); why it failed, for the log and `status`.
    pub irc_tls_verified: bool,
    pub irc_tls_why: String,
    /// Review 16: the IRC dial in flight (irc_client::IrcDial).
    pub irc_dial: Option<crate::irc_client::IrcDial>,
    /// Review 16: the hub dial in flight (hub_client::HubDial).
    pub hub_dial: Option<crate::hub_client::HubDial>,
    pub log: Logger,
    pub chans: Vec<Chan>,

    /// Plaintext config password for the life of the process (every config
    /// write needs it); mlock'd and wiped on drop.
    pub startup_password: Locked<MAX_PASS>,
    pub trusted_bots: Vec<TrustedBot>,
    pub last_auth_reply_any: i64,
    /// Local user/mask changes still to be pushed to the hub (config "D|1").
    pub admin_delta_pending: bool,
    pub dcc: Vec<DccSession>,
    /// Index of the DCC chat whose command is being dispatched: replies to
    /// its owner go down the chat instead of to IRC.
    pub dcc_reply: Option<usize>,
    pub a2r: A2rCtx,
    /// admins / opers / match waiting on a CMD_ACTIVITY_REPLY (commands).
    pub activity_queries: Vec<ActivityQuery>,
    /// Their reply keys, one fixed slot per parked query (C keeps them in
    /// the mlock'd `activity_queries[]`).
    pub a2r_park_keys: [A2rKey; MAX_ACTIVITY_QUERIES],
    pub recent_nonces: NonceCache,
    pub admin_nonces: NonceCache,

    pub user_records: Vec<UserRecord>,
    pub mask_records: Vec<MaskRecord>,
    /// Admin flags (uf|) and oper channel bindings (uc|), access.rs.
    pub uflag_records: Vec<UflagRecord>,
    pub uchan_records: Vec<UchanRecord>,
    /// Person requests waiting for the hub (at most USER_CHAN_PENDING).
    pub user_chan_pending: Vec<UserChanPending>,
    pub invite_checks: Vec<InviteCheck>,
    pub config_dirty: bool,
    pub last_config_write: i64,

    pub opt_flags: String,
    pub opt_flags_ts: i64,
    /// 2.5.5 network id (W| in the config): provisional ids follow the hub,
    /// a sealed one never changes.  `hub_net_refused[i]`: hubs[i] is in
    /// another network, not dialed before then (volatile).
    pub net_id: String,
    pub net_sealed: bool,
    pub net_id_ts: i64,
    pub hub_net_refused: [i64; MAX_HUBS],
    /// the id the last refusing hub named, and when "every hub refuses" was
    /// last logged (hourly, volatile)
    pub net_refused_id: String,
    pub net_refused_logged: i64,
    /// CMD_NET_HELD: this link's hub holds our config (volatile)
    pub net_held: bool,

    pub bot_uuid: String,
    /// Base64 of the identity private key: config serialization only.
    /// mlock'd text, as C's `char hub_key[MAX_HUB_KEY_SIZE]` (RST-2): the
    /// k| text is kept as read, so the rewrite is byte-identical.
    pub hub_key: Locked<MAX_HUB_KEY_SIZE>,
    /// The decoded identity key (ed_seed || x_priv), mlock'd.
    pub hub_key_raw: Locked<HUB_KEY_RAW_LEN>,
    /// 2.5.7 (review 2026-12-13 CM-4): a rekey on a 2.5.7 hub link is pending
    /// until the hub's CMD_REKEY_ACK names its public half: kn|<b64> in the
    /// config (encrypted like k|), used only for the one login try after a hub
    /// refused the current key (`rekey_use_pending`).
    pub hub_key_pending: Locked<MAX_HUB_KEY_SIZE>,
    pub hub_key_pending_raw: Locked<HUB_KEY_RAW_LEN>,
    /// Its public half, base64 (the ack names it).
    pub rekey_pub: String,
    /// Volatile: a push awaiting the ack (0 = none).
    pub rekey_sent_at: i64,
    /// Volatile: pushes of this pending key.
    pub rekey_pushes: i32,
    /// Volatile: the next login signs with the pending key.
    pub rekey_use_pending: bool,
    /// Volatile: a hub refused the pending key once already.
    pub rekey_pending_tried: bool,
    /// Volatile: the admin told the outcome.
    pub rekey_nick: String,
    pub self_pub: [u8; HUB_KEY_RAW_LEN],
    pub self_pub_set: bool,
    /// Pinned key of the hub being connected to (copied from hubs[] at
    /// connect time).
    pub hub_remote_ed_pub: [u8; 32],
    pub hub_remote_ed_pub_set: bool,
    pub hubs: Vec<HubEntry>,
    pub hub: Option<HubConn>,
    pub hub_auth_state: HubAuthState,
    pub current_hub: String,
    pub hub_connecting: bool,
    pub hub_connected: bool,
    pub hub_authenticated: bool,
    /// Deleted on the hub (CMD_BOT_RETIRE): the config files are wiped and
    /// config::write_file never writes them again before the bot exits.
    pub retired: bool,
    pub hub_session_key: Locked<32>,
    /// Review 6 (CMD_LINK_SEQ): the hub's offer seen, our go sent, its go
    /// seen; counters of the frames sealed / opened since.  Reset per link.
    pub hub_link_offered: bool,
    pub hub_link_tx_seq: bool,
    pub hub_link_rx_seq: bool,
    pub hub_link_tx_ctr: u64,
    pub hub_link_rx_ctr: u64,
    /// 2.5.7 (HC-1): this dial's handshake (C hub_client.c file statics).
    /// The bot's fresh nonce, sent after the uuid and covered by both
    /// signatures and the session KDF; wiped once the key is derived and the
    /// answer signed, and on every teardown.  hub_auth_v2: this dial sent the
    /// v2 (68-byte) frame.  hub_auth_answered: the hub sent a frame on it;
    /// hub_auth_closed: the hub closed it first (a 2.5.6 hub drops the v2
    /// frame that way, or a hub refused the answer we signed on an earlier
    /// read; an answer signed in the read that brought the close is a plain
    /// disconnect).
    pub hub_auth_nonce: Locked<BOT_AUTH_NONCE_LEN>,
    pub hub_auth_v2: bool,
    pub hub_auth_answered: bool,
    pub hub_auth_closed: bool,
    pub last_hub_connect_attempt: i64,
    /// when the TCP link of this hub dial came up (the handshake limits count
    /// from here, not from the lookup); 0 = none yet
    pub hub_link_up_at: i64,
    /// s after last_hub_connect_attempt before the next dial.
    pub hub_retry_delay: i64,
    /// Bit i: hubs[i] dialed this round.
    pub hub_tried: u32,
    /// hubs[] index of the dial / link.
    pub hub_dial_idx: Option<usize>,
    /// Whole rounds in a row with no link.
    pub hub_rounds_failed: u32,
    /// bot move: the hubs[] index to dial next, once.
    pub hub_move_to: Option<usize>,
    /// This link's first full config is applied (the startup gate opens).
    pub hub_cfg_synced: bool,
    pub last_hub_ping_time: i64,
    pub last_hub_activity: i64,
    pub last_hub_pong_sent: i64,
    pub last_op_request_sent: i64,
    /// Next free retry slot for a channel the rate limit held back.
    pub op_request_next_slot: i64,
    pub last_chan_request_sent: i64,
    pub chan_req_fallback_idx: usize,
    pub unban_jobs: Vec<UnbanJob>,
    pub hub_connect_time: i64,

    pub bot_tree: Vec<BotTreeRow>,
    pub bot_tree_ts: i64,
    /// Phase 5: the raw tree text exactly as the hub serialized it — what a
    /// CMD_BOT_TREE_DELTA edits (by row) and re-hashes; a mismatch pulls.
    pub bot_tree_raw: String,
    /// The last tree was larger than TREE_RAW_MAX (C bot_tree_raw_len -1): a
    /// delta pulls, and the keepalive hash is not checked.
    pub bot_tree_raw_big: bool,
    /// 2.5.4 config deltas: the exact bytes of the last full config the hub
    /// sent (or the last delta rebuilt), what CMD_CONFIG_DELTA edits and the
    /// keepalive's c| hashes; None none.  Raw bytes, never the lossy text the
    /// apply reads, so the hash is the hub's.  A PURGE line is not a config
    /// text and never replaces it.  Zeroized on replace, disconnect and
    /// retire.
    pub cfg_text: Option<Zeroizing<Vec<u8>>>,
    /// Last CMD_CONFIG_PULL sent (CFG_PULL_MIN_GAP).
    pub cfg_pull_at: i64,
    pub presence_server: String,
    pub last_presence_sent: i64,
    /// Phase 4: this bot's link-order counter (LINK_ORD_FILE), bumped once per
    /// hub link and sent in CMD_BOT_PRESENCE.  0 until the first link.
    pub link_ord: u64,
    /// The hub-driven upgrade this bot has acknowledged (CMD_UPGRADE_PREPARE).
    /// COMMIT carries only the id and the version, so the release base the hub
    /// named at PREPARE time is remembered here; an id that never went through
    /// PREPARE, or one older than UPGRADE_PREPARE_TTL, is refused.  Volatile:
    /// never written to the config, and the upgrade itself hands over through
    /// UPGRADE_MARKER_FILE because exec() takes all of this with it.
    pub upgrade_id: String,
    pub upgrade_target: String,
    pub upgrade_variant: String,
    pub upgrade_prepared: i64,
    /// The last sign of life of that run (PREPARE, or a STAGE of the run) and
    /// the hub link (`link_ord`) it came over.  COMMIT is stale when the
    /// PREPARE is older than UPGRADE_PREPARE_MAX, or when the link changed and
    /// nothing renewed it for UPGRADE_PREPARE_TTL.
    pub upgrade_alive: i64,
    pub upgrade_link: u64,
    /// 2.5.7 (review UT-4): the COMMIT of this id came with no staged build,
    /// so the stage thread is getting one ready; stage_tick commits once it
    /// is staged, or answers the hub when it fails.  The event loop never
    /// downloads or tests a build itself.
    pub upgrade_commit_wait: String,
    /// The run whose build this process IS, from UPGRADE_MARKER_FILE when the
    /// upgraded binary first reports in.  An ABORT rolls back to `<exe>.prev`
    /// only for this run — `.prev` otherwise holds the build from before some
    /// earlier, completed run, and a bot that refused a COMMIT never moved.
    pub upgrade_installed_id: String,
    /// An upgrade's "ok" not sent yet: held until this bot is back in every
    /// channel it held ops in before the restart, opped, or UPGRADE_OPS_WAIT
    /// has passed (hub_client::upgrade_ready_tick).  Volatile.
    pub upgrade_report: Option<UpgradeReport>,

    // ---- modes.md ----
    /// Output queue (sendq.rs).
    pub sendq: SendQ,
    /// This server's 005 (chanlive.rs).
    pub isup: Isupport,
    /// D| network defaults: stored modes, raw settings, parse.
    pub net_modes: String,
    pub net_settings: String,
    pub net_set: ChanSettings,
    pub net_ts: i64,
    /// B| records, grown on demand up to CFG_MAX_BANS.
    pub cfg_bans: Vec<CfgBan>,
    pub chan_event: ChanEventLim,
    /// chanenf.rs: bumped when a C| / D| / B| record changes.
    pub cfg_gen: u32,
    pub enf_seen_gen: u32,
    /// Pending in-channel jobs (MAX_PENDING_JOBS slots).
    pub jobs: Vec<PendingJob>,
    pub auto_bans: Vec<AutoBan>,
    /// Ban idle clocks, grown on demand up to MAX_BAN_TRACK (an emptied slot
    /// has an empty `chan`).
    pub ban_track: Vec<BanTrack>,
    /// chanenf.rs: bumped when the auth records change; retires
    /// every roster entry's cached verdict.  Cells like RosterEntry's cache.
    pub auth_gen: Cell<u32>,
    /// Fingerprint of trusted bots / users / masks, and when it was taken.
    pub auth_fp: Cell<u64>,
    pub auth_fp_ms: Cell<i64>,
    /// Offence memory (MAX_OFFENCES slots).
    pub offences: Vec<Offence>,
    /// Recent-action ring (ENF_RECENT slots) and its write index.
    pub enf_recent: Vec<EnfRecent>,
    pub enf_recent_idx: usize,
    pub enf_last_minute: i64,
    /// Minute sweeps run: the idle-clock clean-up is every 60th.
    pub enf_minutes: u32,
    /// botflood.rs: ignore table, quiet mode, host and per-user windows.
    pub flood: BotFlood,
}

/// A held upgrade "ok" (see BotState::upgrade_report).
#[derive(Clone, Debug, Default)]
pub struct UpgradeReport {
    pub id: String,
    /// Channels to be back in, opped, before reporting.
    pub ops: Vec<String>,
    /// When the restarted build first had a hub to report to.
    pub since: i64,
}

/// A stamp that moves with a stepped wall clock: 0 ("never") stays 0.
fn shift_future(t: &mut i64, d: i64) {
    if *t > 0 {
        *t = (*t + d).max(1);
    }
}

/// The same for something that happened: never later than `now`.
fn shift_past(t: &mut i64, d: i64, now: i64) {
    shift_future(t, d);
    if *t > now {
        *t = now;
    }
}

/// Steps under this many seconds are the clock's rounding, not a step.
const CLOCK_STEP_MIN_S: i64 = 3;

impl BotState {
    /// C bot_clock_rebase: once per loop turn, right after the poll.  Every wait
    /// and age is "now() - a stamp": after the wall clock is set back that stays
    /// negative until real time catches up (redial, ping / pong, IRC watchdog,
    /// save and holds all stall); set forward they all expire at once.  The wall
    /// clock is compared with the monotonic one and, on a step of
    /// CLOCK_STEP_MIN_S or more, every interval stamp is moved by it.  The base
    /// only moves on a step, so small steps add up until they count.
    pub fn clock_rebase(&mut self) {
        use std::sync::Mutex;
        static BASE: Mutex<Option<(i64, i64)>> = Mutex::new(None);
        let t = now();
        let m = crate::sendq::mono_ms();
        let mut b = BASE.lock().unwrap_or_else(|e| e.into_inner());
        let Some((bw, bm)) = *b else {
            *b = Some((t, m));
            return;
        };
        let d = (t - bw) - (m - bm) / 1000;
        if d > -CLOCK_STEP_MIN_S && d < CLOCK_STEP_MIN_S {
            return;
        }
        *b = Some((t, m));
        drop(b);
        self.shift_stamps(d, t);
        logm!(
            self,
            L_INFO,
            "[CLOCK] The system clock was set {} by {} s; timers and ages are kept\n",
            if d < 0 { "back" } else { "forward" },
            d.abs()
        );
    }

    /// The one list of stamps moved by a clock step (C bot.c bot_clock_rebase).
    /// Deliberately NOT moved: values that are wall-clock by meaning or go to
    /// other nodes or to disk -- every LWW / config stamp (timestamp, ts, l_ts,
    /// cfg_ts, *_ts, opt_flags_ts, net_id_ts, pool_net_ts, current_nick_ts,
    /// actual_hostname_ts), ban `expires`, last_seen / last_used / act_pending
    /// (activity reports), bot_start_time, the B2 replay cache (compared with
    /// the sender's wall clock), upgrade ids, and anything on the monotonic
    /// clock (floods, sendq, set_ms, the dial total).
    pub fn shift_stamps(&mut self, d: i64, now: i64) {
        // hub link and dial
        shift_past(&mut self.last_hub_activity, d, now);
        shift_past(&mut self.last_hub_ping_time, d, now);
        shift_past(&mut self.hub_connect_time, d, now);
        shift_past(&mut self.hub_link_up_at, d, now);
        shift_past(&mut self.rekey_sent_at, d, now);
        shift_past(&mut self.cfg_pull_at, d, now);
        shift_past(&mut self.last_presence_sent, d, now);
        shift_past(&mut self.bot_tree_ts, d, now);
        shift_past(&mut self.net_refused_logged, d, now);
        shift_future(&mut self.last_hub_connect_attempt, d); // also set ahead as a hold
        for t in self.hub_net_refused.iter_mut() {
            shift_future(t, d);
        }
        shift_past(&mut self.upgrade_prepared, d, now);
        shift_past(&mut self.upgrade_alive, d, now);
        if let Some(r) = self.upgrade_report.as_mut() {
            shift_past(&mut r.since, d, now);
        }
        shift_past(&mut self.last_hub_pong_sent, d, now);
        if let Some(h) = self.hub_dial.as_mut() {
            shift_past(&mut h.started, d, now);
        }
        // IRC link, nick, join gate, pool
        shift_past(&mut self.last_irc_attempt, d, now);
        shift_past(&mut self.connection_time, d, now);
        shift_past(&mut self.last_pong_time, d, now);
        shift_past(&mut self.nick_release_time, d, now);
        shift_past(&mut self.last_nick_attempt, d, now);
        shift_past(&mut self.overlong_since, d, now);
        shift_past(&mut self.join_gate_since, d, now);
        shift_past(&mut self.join_gate_mask_at, d, now);
        shift_past(&mut self.join_gate_confirm_at, d, now);
        shift_past(&mut self.chan_state_sent_at, d, now);
        shift_future(&mut self.pool_dial_at, d);
        shift_future(&mut self.net_check_deadline, d);
        shift_future(&mut self.netproof_deadline, d);
        shift_past(&mut self.pool_idle_warned, d, now);
        shift_past(&mut self.last_op_request_sent, d, now);
        shift_future(&mut self.op_request_next_slot, d);
        shift_past(&mut self.last_chan_request_sent, d, now);
        shift_past(&mut self.last_auth_reply_any, d, now);
        shift_past(&mut self.last_config_write, d, now);
        shift_past(&mut self.enf_last_minute, d, now);
        shift_past(&mut self.flood.rep_window, d, now);
        shift_past(&mut self.flood.replay_at, d, now);
        for b in self.server_blocks.iter_mut() {
            shift_future(&mut b.until, d);
            shift_past(&mut b.last_fail, d, now);
            shift_past(&mut b.last_dial, d, now);
        }
        for p in self.netprobe_pend.iter_mut() {
            shift_future(&mut p.2, d);
        }
        if let Some(i) = self.irc_dial.as_mut() {
            shift_past(&mut i.started, d, now);
        }
        // channels
        for c in self.chans.iter_mut() {
            shift_past(&mut c.last_who_request, d, now);
            shift_past(&mut c.last_join_attempt, d, now);
            shift_past(&mut c.last_op_request_time, d, now);
            for t in c.last_access_request.iter_mut() {
                shift_past(t, d, now);
            }
            for t in c.own_sent.iter_mut() {
                shift_past(t, d, now);
            }
            shift_past(&mut c.enf_last_limit, d, now);
            shift_past(&mut c.enf_last_cycle, d, now);
        }
        for t in self.ban_track.iter_mut() {
            shift_past(&mut t.last_match, d, now);
            shift_past(&mut t.set_at, d, now);
            shift_past(&mut t.checked_at, d, now);
        }
        for p in self.user_chan_pending.iter_mut() {
            shift_past(&mut p.sent, d, now);
        }
        for j in self.unban_jobs.iter_mut() {
            shift_past(&mut j.started, d, now);
        }
        for u in self.user_records.iter_mut() {
            shift_past(&mut u.last_auth_reply, d, now);
        }
        for o in self.offences.iter_mut() {
            shift_past(&mut o.when, d, now);
        }
        crate::updater::clock_shift(d, now); // cron, tidy and stage timers
        for k in self.invite_checks.iter_mut() {
            shift_past(&mut k.sent, d, now);
        }
        for e in self.chan_event.seen.iter_mut() {
            shift_past(&mut e.when, d, now);
        }
        for t in self.chan_event.window.iter_mut() {
            shift_past(t, d, now);
        }
        for s in self.dcc.iter_mut() {
            shift_past(&mut s.phase_since, d, now);
            shift_past(&mut s.last_active, d, now);
        }
        for q in self.activity_queries.iter_mut() {
            shift_future(&mut q.deadline, d);
        }
    }
}

impl BotState {
    /// state_init().
    pub fn new(registry: Registry) -> Self {
        let t = now();
        BotState {
            registry,
            next_gen: 1,
            pid_file: None,
            executable_path: String::new(),
            status: 0,
            current_nick: String::new(),
            target_nick: String::new(),
            user: String::new(),
            gecos: String::new(),
            vhost: String::new(),
            server_list: Vec::new(),
            dial_uuid: Vec::new(),
            local_servers: Vec::new(),
            pool: Vec::new(),
            pool_tls: Vec::new(),
            local_tls: Vec::new(),
            tls_last: TlsLast::default(),
            pool_net: Default::default(),
            pool_net_ts: 0,
            pool_known: false,
            pool_migrated: false,
            pool_idle: false,
            pool_using_local: false,
            pool_hub_seen: false,
            net_check: 0,
            irc_link: String::new(),
            irc_link_entry: String::new(),
            irc_link_sent: String::new(),
            irc_link_why: String::new(),
            dial_why: String::new(),
            jump_why: "",
            chan_state_sent: String::new(),
            chan_state_sent_at: 0,
            pool_order: Default::default(),
            pool_order_known: false,
            pool_unplaced: false,
            pool_unplaced_known: false,
            hub_addr: Default::default(),
            hub_addr_known: false,
            hub_addr_legacy_noted: false,
            pool_dial_at: 0,
            irc_attempt_ok: false,
            net_check_deadline: 0,
            pool_idle_warned: 0,
            jump_once: String::new(),
            jump_slot1: 0,
            netproof_nonce: String::new(),
            netproof_ison_done: false,
            netproof_deadline: 0,
            netprobe_pend: Vec::new(),
            own_mask_held: false,
            actual_server_name: String::new(),
            actual_hostname: String::new(),
            actual_hostname_ts: 0,
            join_gate_since: 0,
            join_gate_mask_at: 0,
            join_gate_confirm_at: 0,
            join_gate_open: false,
            hub_mask_known: false,
            hub_mask: String::new(),
            current_nick_ts: t,
            current_server_index: 0,
            server_blocks: vec![ServerBlock::default(); MAX_SERVERS],
            irc_server_idx: None,
            last_irc_attempt: 0,
            irc_refusal_ban: false,
            irc_refusal: String::new(),
            irc_blocked_logged: false,
            nick_generation_attempt: 0,
            bot_start_time: t,
            connection_time: 0,
            last_pong_time: t,
            nick_release_time: t - NICK_TAKE_TIME,
            last_nick_attempt: 0,
            nick_refused: String::new(),
            overlong_nick: String::new(),
            overlong_since: 0,
            pong_pending: false,
            irc: None,
            irc_dial: None,
            irc_tls_verified: false,
            irc_tls_why: String::new(),
            hub_dial: None,
            log: Logger::new(DEFAULT_LOG_LEVEL),
            chans: Vec::new(),
            startup_password: Locked::new_isolated(),
            trusted_bots: Vec::new(),
            last_auth_reply_any: 0,
            admin_delta_pending: false,
            dcc: (0..DCC_MAX_SESSIONS)
                .map(|_| DccSession::default())
                .collect(),
            dcc_reply: None,
            a2r: A2rCtx::default(),
            activity_queries: Vec::new(),
            a2r_park_keys: std::array::from_fn(|_| A2rKey::default()),
            recent_nonces: NonceCache::new(NONCE_CACHE_SIZE),
            admin_nonces: NonceCache::new(MAX_SEEN_HASHES),
            user_records: Vec::new(),
            mask_records: Vec::new(),
            uflag_records: Vec::new(),
            uchan_records: Vec::new(),
            user_chan_pending: Vec::new(),
            invite_checks: Vec::new(),
            config_dirty: false,
            last_config_write: 0,
            opt_flags: String::new(),
            opt_flags_ts: 0,
            net_id: String::new(),
            net_sealed: false,
            net_id_ts: 0,
            hub_net_refused: [0; MAX_HUBS],
            net_refused_id: String::new(),
            net_refused_logged: 0,
            net_held: false,
            bot_uuid: String::new(),
            hub_key: Locked::new(),
            hub_key_raw: Locked::new(),
            hub_key_pending: Locked::new(),
            hub_key_pending_raw: Locked::new(),
            rekey_pub: String::new(),
            rekey_sent_at: 0,
            rekey_pushes: 0,
            rekey_use_pending: false,
            rekey_pending_tried: false,
            rekey_nick: String::new(),
            self_pub: [0; HUB_KEY_RAW_LEN],
            self_pub_set: false,
            hub_remote_ed_pub: [0; 32],
            hub_remote_ed_pub_set: false,
            hubs: Vec::new(),
            hub: None,
            hub_auth_state: HubAuthState::None,
            current_hub: String::new(),
            hub_connecting: false,
            hub_connected: false,
            hub_authenticated: false,
            retired: false,
            hub_session_key: Locked::new(),
            hub_link_offered: false,
            hub_link_tx_seq: false,
            hub_link_rx_seq: false,
            hub_link_tx_ctr: 0,
            hub_auth_nonce: Locked::new(),
            hub_auth_v2: false,
            hub_auth_answered: false,
            hub_auth_closed: false,
            hub_link_rx_ctr: 0,
            last_hub_connect_attempt: 0,
            hub_link_up_at: 0,
            hub_retry_delay: 0,
            hub_tried: 0,
            hub_dial_idx: None,
            hub_rounds_failed: 0,
            hub_move_to: None,
            hub_cfg_synced: false,
            last_hub_ping_time: 0,
            last_hub_activity: 0,
            last_hub_pong_sent: 0,
            last_op_request_sent: 0,
            op_request_next_slot: 0,
            last_chan_request_sent: 0,
            chan_req_fallback_idx: 0,
            unban_jobs: vec![UnbanJob::default(); MAX_UNBAN_JOBS],
            hub_connect_time: 0,
            bot_tree: Vec::new(),
            bot_tree_ts: 0,
            bot_tree_raw: String::new(),
            bot_tree_raw_big: false,
            cfg_text: None,
            cfg_pull_at: 0,
            presence_server: String::new(),
            last_presence_sent: 0,
            link_ord: 0,
            upgrade_id: String::new(),
            upgrade_target: String::new(),
            upgrade_variant: String::new(),
            upgrade_prepared: 0,
            upgrade_alive: 0,
            upgrade_link: 0,
            upgrade_commit_wait: String::new(),
            upgrade_installed_id: String::new(),
            upgrade_report: None,
            sendq: SendQ::default(),
            isup: Isupport::default(),
            net_modes: String::new(),
            net_settings: String::new(),
            net_set: ChanSettings::default(),
            net_ts: 0,
            cfg_bans: Vec::new(),
            chan_event: ChanEventLim::default(),
            cfg_gen: 0,
            enf_seen_gen: 0,
            jobs: vec![PendingJob::default(); MAX_PENDING_JOBS],
            auto_bans: vec![AutoBan::default(); AUTO_BAN_TRACK],
            ban_track: Vec::new(),
            auth_gen: Cell::new(0),
            auth_fp: Cell::new(0),
            auth_fp_ms: Cell::new(0),
            offences: vec![Offence::default(); MAX_OFFENCES],
            enf_recent: vec![EnfRecent::default(); ENF_RECENT],
            enf_recent_idx: 0,
            enf_last_minute: 0,
            enf_minutes: 0,
            flood: BotFlood::default(),
        }
    }

    /// A connected-looking state for unit tests: no sockets, and the send
    /// queue holds its lines (no credit, so nothing is written).
    #[cfg(test)]
    pub fn for_test() -> Self {
        let poll = mio::Poll::new().expect("poll");
        let mut s = BotState::new(poll.registry().try_clone().expect("registry"));
        s.status |= S_CONNECTED;
        s.sendq.credit_ms = 0;
        s.sendq.last_ms = i64::MAX;
        s.bot_uuid = "11111111-1111-4111-8111-111111111111".into();
        s.current_nick = "me".into();
        s
    }

    /// A fresh poll token for `slot` (see net::Slot).
    pub fn new_token(&mut self, slot: usize) -> mio::Token {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        mio::Token((self.next_gen << 4) | slot)
    }

    /// is_opt_set(): network option letter present (case-sensitive).
    pub fn is_opt_set(&self, c: char) -> bool {
        self.opt_flags.contains(c)
    }

    /// bot_set_startup_pass().
    pub fn set_startup_pass(&mut self, pass: &[u8]) {
        self.startup_password.set_bytes(pass);
    }

    /// The kept password read in place: the only plaintext copy after
    /// startup (2.5.6, C passes `state->startup_password` directly).
    pub fn startup_pass(&self) -> &[u8] {
        self.startup_password.as_bytes()
    }
}

/// Store the base64 of a raw identity key in a key text buffer, encoded on
/// the stack into a wiped-on-drop array (no heap copy of the key, RST-2).
pub fn key_b64_set(dst: &mut Locked<MAX_HUB_KEY_SIZE>, raw: &[u8; HUB_KEY_RAW_LEN]) {
    use base64::Engine;
    let mut buf = Zeroizing::new([0u8; COMBINED_KEY_B64]);
    dst.wipe();
    if let Ok(n) = base64::engine::general_purpose::STANDARD.encode_slice(raw, &mut buf[..])
        && let Ok(text) = std::str::from_utf8(&buf[..n])
    {
        dst.set_str(text);
    }
}

/// Timestamp for changing an existing replicated record: now, but always
/// past its previous stamp (hubs and bots accept only a strictly newer one).
pub fn lww_next_ts(prev: i64) -> i64 {
    let t = now();
    if t > prev { t } else { prev.saturating_add(1) }
}

/// LWW acceptance for an add/del record: newer wins; on a tie a delete beats
/// an add.  Mirrors irchub hub_lww_accepts.
pub fn lww_accepts(in_ts: i64, in_active: bool, cur_ts: i64, cur_active: bool) -> bool {
    in_ts > cur_ts || (in_ts == cur_ts && cur_active && !in_active)
}

/// `lww_accepts` for a c| channel record, with the hub's tie rule: on an exact
/// tie with the same activity the byte-wise greater `<key>|<add|del>` wins, so
/// two hubs/admins that wrote different keys in the same second leave every
/// node on one.  C `lww_accepts_ckey` (bot.h).
pub fn lww_accepts_ckey(
    in_ts: i64,
    in_active: bool,
    in_key: &str,
    cur_ts: i64,
    cur_active: bool,
    cur_key: &str,
) -> bool {
    if lww_accepts(in_ts, in_active, cur_ts, cur_active) {
        return true;
    }
    if in_ts != cur_ts || in_active != cur_active {
        return false;
    }
    let tag = |k: &str, a: bool| format!("{k}|{}", if a { "add" } else { "del" });
    tag(in_key, in_active).as_bytes() > tag(cur_key, cur_active).as_bytes()
}

/// `lww_accepts` for a C| / B| record (TIE-CB), with the hub's tie rule
/// (irchub rec_accepts): on an exact tie with the same activity the byte-wise
/// greater value string wins.  The tails are what follows the identity part
/// (channel; for B channel and mask) of the stored value, in the wire's
/// escaped form.  C `lww_accepts_tail` (bot.h).
pub fn lww_accepts_tail(
    in_ts: i64,
    in_active: bool,
    in_tail: &str,
    cur_ts: i64,
    cur_active: bool,
    cur_tail: &str,
) -> bool {
    lww_accepts(in_ts, in_active, cur_ts, cur_active)
        || (in_ts == cur_ts && in_active == cur_active && in_tail.as_bytes() > cur_tail.as_bytes())
}

/// 32 lower-case hex: a network id (2.5.5).
pub fn netid_valid(hex: &str) -> bool {
    hex.len() == NETID_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// LWW acceptance for the hub-pushed opt flags: newer wins; on a tie the
/// byte-wise greater flag string wins.  Mirrors irchub hub_opt_accepts.
pub fn opt_accepts(in_ts: i64, in_flags: &str, cur_ts: i64, cur_flags: &str) -> bool {
    in_ts > cur_ts || (in_ts == cur_ts && in_flags.as_bytes() > cur_flags.as_bytes())
}

/// 1..MAX_NICK-1 bytes, and so is its escaped record form: '|' travels as
/// %7C (field_codec, plan H3), so each one costs two more bytes there.
pub fn is_valid_bot_nick(nick: &str) -> bool {
    // As IRC shows it; in records a '|' travels as %7C and every reader
    // decodes before it lands in a MAX_NICK buffer (plan H3).
    !nick.is_empty() && nick.len() < MAX_NICK
}

/// A nick every ircd accepts (RFC 2812), within is_valid_bot_nick's length.
pub fn is_rfc_nick(nick: &str) -> bool {
    if !is_valid_bot_nick(nick) {
        return false;
    }
    nick.bytes().enumerate().all(|(i, c)| {
        let letter = c.is_ascii_alphabetic();
        let special = b"[]\\`_^{}|".contains(&c);
        let later = c.is_ascii_digit() || c == b'-';
        letter || special || (later && i != 0)
    })
}

/// True if any C0 control byte or DEL is present.
pub fn has_control_bytes(buf: &[u8]) -> bool {
    buf.iter().any(|&b| b < 0x20 || b == 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_nicks() {
        assert!(is_rfc_nick("bot1"));
        assert!(is_rfc_nick("[x]-y"));
        assert!(!is_rfc_nick("1bot"));
        assert!(!is_rfc_nick("-bot"));
        assert!(is_rfc_nick("bot|x"));
        assert!(is_rfc_nick("|ab"));
        assert!(is_valid_bot_nick("abc|d"));
        assert!(is_valid_bot_nick("tnbot|abc")); // 9 as IRC shows it
        assert!(is_valid_bot_nick("|||||||||"));
        assert!(!is_valid_bot_nick("abcdefghij")); // 10
        assert!(is_valid_bot_nick("||||"));
        assert!(!is_rfc_nick("abcdefghij"));
    }

    #[test]
    fn lww_rules() {
        assert!(lww_accepts(2, true, 1, false));
        assert!(lww_accepts(1, false, 1, true));
        assert!(!lww_accepts(1, true, 1, false));
        // ST-2: same stamp, same activity: the greater "<key>|<op>" wins
        assert!(lww_accepts_ckey(5, true, "b", 5, true, "a"));
        assert!(!lww_accepts_ckey(5, true, "a", 5, true, "b"));
        assert!(!lww_accepts_ckey(5, true, "a", 5, true, "a"));
        assert!(lww_accepts_ckey(5, false, "a", 5, true, "z")); // a del still beats an add
        assert!(!lww_accepts_ckey(5, true, "z", 5, false, "a")); // an add never beats a del
        // C|/B| tails (TIE-CB): equal stamp + activity -> greater tail wins
        assert!(lww_accepts_tail(5, true, "m|s|add", 5, true, "m|r|add"));
        assert!(!lww_accepts_tail(5, true, "m|r|add", 5, true, "m|s|add"));
        assert!(!lww_accepts_tail(5, true, "m|s|add", 5, true, "m|s|add"));
        assert!(!lww_accepts_tail(5, true, "z", 5, false, "a")); // an add never beats a del
        assert!(lww_accepts_tail(5, false, "a", 5, true, "z"));
        assert!(lww_accepts_tail(6, true, "a", 5, true, "z"));
        assert!(opt_accepts(5, "h", 5, ""));
        assert!(!opt_accepts(5, "", 5, "h"));
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    /// BA-1 (fix1224b_bot_clock_probe): a wall clock set back or forward keeps
    /// every age and remaining wait, 0 stays 0, nothing ends later than now
    #[test]
    fn clock_step_keeps_ages_and_waits() {
        for d in [-3600i64, 7200] {
            let mut s = BotState::for_test();
            let t = now() + d; // the clock after the step
            let before = now();
            s.last_hub_activity = before - 10;
            s.last_pong_time = before - 7;
            s.last_hub_connect_attempt = before - 20;
            s.net_check_deadline = before + 30;
            s.hub_net_refused[0] = before + 3600;
            s.server_blocks.push(Default::default());
            s.server_blocks[0].until = before + 300;
            s.server_blocks[0].last_fail = before - 40;
            let c = crate::channel::add(&mut s, "#c").unwrap();
            s.chans[c].last_join_attempt = before - 15;
            s.unban_jobs[0].started = before - 25;
            s.user_records.push(UserRecord {
                last_auth_reply: before - 6,
                ..Default::default()
            });
            s.offences[0].when = before - 9;
            s.shift_stamps(d, t);
            assert_eq!(t - s.unban_jobs[0].started, 25);
            assert_eq!(t - s.user_records[0].last_auth_reply, 6);
            assert_eq!(t - s.offences[0].when, 9);
            assert_eq!(t - s.last_hub_activity, 10);
            assert_eq!(t - s.last_pong_time, 7);
            assert_eq!(t - s.last_hub_connect_attempt, 20);
            assert_eq!(s.net_check_deadline - t, 30);
            assert_eq!(s.hub_net_refused[0] - t, 3600);
            assert_eq!(s.server_blocks[0].until - t, 300);
            assert_eq!(t - s.server_blocks[0].last_fail, 40);
            assert_eq!(t - s.chans[c].last_join_attempt, 15);
            assert_eq!(s.last_hub_ping_time, 0, "0 = never stays 0");
            assert_eq!(s.chans[c].last_who_request, 0);
            assert!(s.last_hub_activity <= t && s.connection_time <= t);
        }
    }
}
