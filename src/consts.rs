//! Compile-time settings, limits and the wire contract shared with irchub.
//! Opcodes and protocol labels mirror irchub/hub.h. Bot limits mirror bot.h.

// ---- Identity / files (the "only edit this section" block of bot.h) -------
pub const BOT_NAME: &str = "ircbot.rs by trojanman";
/// Overridable at build time (`IRCBOT_VERSION=2.4.0 cargo build --release`)
/// so a release build can stamp its own version without editing the tree —
/// the testnet builds a bumped-version artifact this way.  Mirrors the
/// `#ifndef BOT_VERSION` guard in bot.h.  This is the version the bot
/// reports in CMD_BOT_PRESENCE, and the one every upgrade comparison is
/// made against.
pub const BOT_VERSION: &str = match option_env!("IRCBOT_VERSION") {
    Some(v) => v,
    None => "2.5.7",
};
pub const PASS_FILE: &str = ".ircbot.pass"; // machine-bound password file
/// PBKDF2-HMAC-SHA256 rounds for the .ircbot.cnf and .ircbot.pass keys
/// (OWASP's 2023 figure).  2.5.0 moved both files here from 100k; every
/// release since carries min_from 2.5.0 or later, so only this count is read.
pub const PBKDF2_ITERATIONS: u32 = 600_000;
pub const VERSION_RESPONSE: &str = "A robot may not injure a human being";
pub const CONFIG_FILE: &str = ".ircbot.cnf";
pub const PID_FILE: &str = ".ircbot.pid";
/// Phase 4 (presence v2 J): a monotonic counter bumped and persisted each time
/// the bot links to a hub, reported in CMD_BOT_PRESENCE so a moved bot's two
/// sightings are ordered by this, not the hubs' clocks (fallback for old bots).
pub const LINK_ORD_FILE: &str = ".ircbot.epoch";
/// 2.5.6: the counter's file was .ircbot.linkord; read once when the new one
/// is missing, removed after the first write of LINK_ORD_FILE.
pub const LINK_ORD_FILE_OLD: &str = ".ircbot.linkord";
pub const SALT_SIZE: usize = 16;
/// The log FILE is off by default: a production bot writes nothing to disk
/// until `setlog` (l| in the config) turns it on.  The in-memory ring that
/// `getlog` reads is fed at every level.
pub const DEFAULT_LOG_LEVEL: u32 = 0;
/// Every log type (L_MSG..L_DEBUG): the largest mask `setlog` takes.
pub const LOG_LEVEL_MAX: u32 = 63;
pub const LOGFILE: &str = ".ircbot.log";
/// Default LOGFILE cap; the config's L|<bytes> line overrides it.
pub const BOT_LOG_FILE_SIZE: u64 = 10 * 1024 * 1024;
/// Bounds on L| ('setlog <level> <maxbytes>'): the hub's SET_LOG_SIZE range.
pub const BOT_LOG_SIZE_MIN: u64 = 1024;
pub const BOT_LOG_SIZE_MAX: u64 = 1024 * 1024 * 1024;
/// Hand-off note written just before a hub-driven upgrade execs the new
/// binary: the restarted process reads the upgrade id from here and
/// answers CMD_UPGRADE_RESULT (bot.h UPGRADE_MARKER_FILE).
pub const UPGRADE_MARKER_FILE: &str = ".ircbot.upgrade";
/// Retained previous binary/config, kept (not deleted) after a hub-driven
/// upgrade so CMD_UPGRADE_ABORT can put the node back.
pub const UPGRADE_PREV_SUFFIX: &str = ".prev";
/// How long an upgrade's leftovers stay (<exe>.prev, .ircbot.cnf.prev — what
/// an abort and the failback restore — and any .upgrade.stage.old.*): from the
/// newest of them, then updater::tidy_tick removes them once no upgrade runs
/// here (bot.h UPGRADE_TIDY_SECS).
pub const UPGRADE_TIDY_SECS: i64 = 7 * 86400;
/// How long a CMD_UPGRADE_PREPARE stays commitable.
pub const UPGRADE_PREPARE_TTL: i64 = 900;
/// The absolute bound on one PREPARE: a COMMIT this long after it is refused
/// whatever else holds (bot.h UPGRADE_PREPARE_MAX).
pub const UPGRADE_PREPARE_MAX: i64 = 21600;
/// The upgrade ops list's buffer, NUL included (bot.h UPGRADE_OPS_MAX).
pub const UPGRADE_OPS_MAX: usize = 1024;
/// Per-transfer budget (seconds) for the manifest read a PREPARE answer
/// makes: the bot serves nothing else while it blocks.
pub const UPGRADE_QUICK_TIMEOUT: u64 = 8;
/// The updater's ordinary transfer budget (seconds), COMMIT's download
/// included (bot.h UPDATE_FETCH_TIMEOUT).
pub const UPDATE_FETCH_TIMEOUT: u64 = 300;
/// The upgrade script's startup watchdog: how long the new build's daemon
/// has to be up before the script keeps it (bot.h UPGRADE_WATCH_SECS).
pub const UPGRADE_WATCH_SECS: u32 = 20;
/// After an upgrade restart the bot holds its "ok" until it is back in every
/// channel it held ops in before, opped — at most this long (seconds), then
/// it reports "ok" anyway with what is missing (bot.h UPGRADE_OPS_WAIT).
pub const UPGRADE_OPS_WAIT: i64 = 180;
/// The oldest upgrade target: anything below 2.5.6 cannot link with a 2.5.7
/// hub (MESH_MIN_VERSION 2.5.6), and below 2.5.0 cannot read this config or
/// pass file (PBKDF2 600k since 2.5.0; bot.h UPGRADE_TARGET_MIN).
pub const UPGRADE_TARGET_MIN: &str = "2.5.6";

/// Fragments of the updater errors that mean a bad RELEASE (not this bot's own
/// refusal).  The updater builds its messages from these and
/// `hub_client::commit_err_is_integrity` classifies on them, so a rewording
/// cannot silently turn an integrity failure into a skip (HC-13).
pub const UPD_MARK_SHA: &str = "SHA-256 mismatch";
pub const UPD_MARK_SIG: &str = "signature INVALID";
pub const UPD_MARK_PRODUCT: &str = "is not a ircbot release";
pub const UPD_MARK_URL: &str = "untrusted artifact URL";
/// Config version line (irchub/docs/plans/2026-12-06_config_version_plan.md):
/// every config starts "cv|<product>|<writer>|<min_reader>" and config::load checks it
/// before any line is parsed.  CFG_READ_FLOOR is the oldest writer this build
/// reads: the newest MIN_FROM floor below BOT_VERSION, raised with every legacy
/// removal.  CFG_MIN_READER goes into every config this build writes and never
/// exceeds CFG_READ_FLOOR, so a build an upgrade fails back to reads it.
/// CFG_VERSION_LINE_SINCE: the first version that writes the line; a config
/// without one predates it and is refused once the floor reaches it (bot.h).
/// 2.5.7 keeps CFG_READ_FLOOR at 2.5.5 on purpose: a 2.5.6 node writes the
/// line only with its first config write after it starts (no write at load),
/// so it can still hold a config without one when 2.5.7 replaces it.
pub const CFG_READ_FLOOR: &str = "2.5.5";
pub const CFG_MIN_READER: &str = "2.5.5";
pub const CFG_VERSION_LINE_SINCE: &str = "2.5.6";
pub const CFG_VERSION_MAX: usize = 15; // "NNNNN.NNNNN.NNN"
/// The line's first field: a config of the other program (renamed or copied)
/// is refused before anything in it is read or written.
pub const CFG_PRODUCT: &str = "ircbot";
pub const CFG_PRODUCT_MAX: usize = 6;
/// How long a staged build's `-selftest` may run before it is killed.
pub const SELFTEST_TIMEOUT: u64 = 15;
/// The release tree ROOT; one variant subdirectory below it holds that build's
/// manifest.  Keeping the root separate is what lets a hub-driven upgrade flip
/// a node between the C and Rust builds: `updater::hub_commit` appends the
/// variant it was told to install, so one network-wide run can leave each node
/// on its own kind of build, or move it across.  Mirrors `BOT_UPDATE_BASE` in
/// bot.h.
pub const BOT_UPDATE_BASE: &str =
    "https://raw.githubusercontent.com/robertclemens/ircbot-releases/main/ircbot";
/// The variant THIS build is: the standalone `update` command stays on it.
pub const BOT_UPDATE_VARIANT: &str = "rs";
/// Base64 of the raw Ed25519 public key that signs releases.txt.  Empty
/// disables the self-updater (fail closed).
pub const BOT_UPDATE_PUBKEY_B64: &str = "qkXMh/F8TC+cnKuIwrP5TJIynfrLBD+MDUwvkyh9lBU=";

// ---- Timeouts (seconds) ----------------------------------------------------
pub const JOIN_RETRY_TIME: i64 = 10;
pub const NICK_TAKE_TIME: i64 = 20;
pub const NICK_RETRY_TIME: i64 = 10;
pub const DEAD_SERVER_TIMEOUT: i64 = 120;
pub const CHECK_LAG_TIMEOUT: i64 = 60;
/// Connected but no 001 by then: drop, try the next server.
pub const IRC_REGISTER_TIMEOUT: i64 = 90;
/// Still under a nick over 9 bytes by then: reconnect (10b).
pub const NICK_OVERLONG_TIMEOUT: i64 = 60;
pub const ROSTER_REFRESH_INTERVAL: i64 = 120;
/// Hub dialing (2.5.4): each known hub once per round, in random order; a
/// failed dial / handshake moves on to the next untried hub at once.  Only a
/// whole round that failed waits: HUB_RECONNECT_DELAY, doubling per failed
/// round up to HUB_ROUND_BACKOFF_MAX, plus 0..HUB_ROUND_JITTER-1 s.  A link
/// that was up and dropped redials a different hub within HUB_DROP_JITTER s.
pub const HUB_RECONNECT_DELAY: i64 = 30;
pub const HUB_ROUND_BACKOFF_MAX: i64 = 120;
pub const HUB_ROUND_JITTER: usize = 10;
pub const HUB_DROP_JITTER: usize = 3;
/// A link forgives the round backoff only after it stayed up this long (s);
/// one that authenticates and drops sooner counts as a failed attempt.
pub const LINK_STABLE_SECS: i64 = 30;
/// A hub link not authenticated this long after its connect is dropped: an
/// endpoint that took the TCP connection and never finished the handshake
/// kept the bot on it for good (`connect` waits while a link is set).
pub const HUB_AUTH_TIMEOUT: i64 = 10;
/// A hub address that does not take the TCP connect in this long is given up
/// for the next; so is a hub that took it and sent no challenge (frozen).
pub const HUB_DIAL_TIMEOUT: i64 = 5;
/// 2.5.7 (HC-1): the bot's first frame is uuid(BOT_UUID_TEXT_LEN) ||
/// nonce(BOT_AUTH_NONCE_LEN); the hub's challenge signature, the bot's answer
/// and the session KDF all cover the nonce.  A 2.5.6 hub drops that frame: it
/// is then dialed once with the bare 36-byte uuid (no pin holds a hub to the
/// new frame; the legacy frame itself goes in 2.5.8, Robert 2026-12-15).
pub const BOT_UUID_TEXT_LEN: usize = 36;
pub const BOT_AUTH_NONCE_LEN: usize = 32;
pub const BOT_AUTH_V2_FRAME_LEN: usize = BOT_UUID_TEXT_LEN + BOT_AUTH_NONCE_LEN;
/// 2.5.7 (HC-5): a hub link that has not both seen the hub's CMD_LINK_SEQ
/// "offer" and the hub's "go" for ours this long after authentication is
/// dropped (a stripped offer/go would leave it unsequenced).
pub const LINK_SEQ_DEADLINE: i64 = 15;
pub const IRC_RECONNECT_MIN_INTERVAL: i64 = 10;
pub const IRC_THROTTLE_BACKOFF: i64 = 60;
pub const IRC_THROTTLE_BACKOFF_MAX: i64 = 1800;
pub const IRC_BAN_BACKOFF: i64 = 900;
pub const IRC_BAN_BACKOFF_MAX: i64 = 86400;
pub const IRC_BAN_STATED_MAX: i64 = 2_592_000;
pub const IRC_BAN_GRACE: i64 = 30;
/// Timeout for an IRC TCP dial attempt.
pub const CONNECT_TIMEOUT_SECS: u64 = 10;

// ---- Limits ------------------------------------------------------------------
/// Server pool (irchub docs/plans/2026-10-29_server_pool_plan.md, 2.5.4).
/// Mirrors irchub/hub.h: one N| per network, live S| entries and their
/// tombstones, as the hub sends them (the whole set, replaced wholesale).
pub const MAX_NETWORKS: usize = 4;
pub const MAX_POOL_SERVERS: usize = 64;
pub const MAX_POOL_TOMBS: usize = 64;
/// pool_rec::POOL_N_LINE_MAX / POOL_S_LINE_MAX, spelled out here: the
/// testnet's config tools build this file on its own (no crate::pool_rec).
/// pool.rs tests that the two agree.
pub const POOL_N_LINE_MAX_CFG: usize = 2 + 16 + 32 + 64 + 8 * (64 + 1) + 4 + 3 + 3 + 20 + 16;
pub const POOL_S_LINE_MAX_CFG: usize = 2 + 36 + 16 + 253 + 5 + 3 + 4 + 8 + 64 + 3 + 20 + 16;
/// pool_rec::POOL_J_LINE_MAX (2.5.7): one J| per S| entry.
pub const POOL_J_LINE_MAX_CFG: usize = 2 + 36 + 1 + 8 + 1 + 5 + 1 + 3 + 1 + 20 + 16;
/// pool_rec::POOL_R_LINE_MAX: the hubs' R| server order.
pub const POOL_R_LINE_MAX_CFG: usize = 2 + 8 + 4 + 4 + 3 + 4 + 64 * (36 + 1) + 20 + 16;
/// pool_rec::POOL_IU_LINES_MAX: the hub's I| and U| lines (2.5.7 PL-2, HP-1).
pub const POOL_IU_LINES_MAX_CFG: usize =
    (2 + 3 * (46 + 1 + 253 + 1) + 20 + 16) + (2 + 1 + 1 + 20 + 16);
pub const POOL_RECORDS_MAX: usize = MAX_NETWORKS * POOL_N_LINE_MAX_CFG
    + (MAX_POOL_SERVERS + MAX_POOL_TOMBS) * POOL_S_LINE_MAX_CFG
    + (MAX_POOL_SERVERS + MAX_POOL_TOMBS) * POOL_J_LINE_MAX_CFG // 2.5.7: one J| per S|
    + MAX_SERVERS * POOL_J_LINE_MAX_CFG // the local servers' j| settings (.cnf only)
    + POOL_R_LINE_MAX_CFG;
/// s between "no usable server" warnings
pub const POOL_IDLE_WARN_EVERY: i64 = 3600;
/// IRC servers a bot holds: its local s| list (standalone) and its dial list
/// (the hub pool when hub-managed).  = MAX_POOL_SERVERS (server pool plan D16:
/// the largest public networks run a few dozen client servers).
pub const MAX_SERVERS: usize = 64;
/// Hubs a bot links to (hubs[], the hl| list).  Was MAX_SERVERS before 2.5.4;
/// kept at 10 so the hl| value the hubs validate (HL_ENTRIES_MAX) is unchanged.
pub const MAX_HUBS: usize = 10;
pub const MAX_USER_RECORDS: usize = 40;
pub const MAX_USER_MASKS: usize = 200;
/// Admin flags and oper channel bindings (irchub docs/plans/
/// 2026-10-16_user_flags_plan.md §3.1), mirrored from irchub/hub.h: the
/// letters in canonical order, one uf| per user, uc| live + tombstones, the
/// migration stamp.
pub const USER_FLAG_LETTERS: &str = "abchosu"; // s: server pool (2.5.4)
pub const MAX_USER_FLAGS: usize = MAX_USER_RECORDS;
pub const MAX_CHAN_BINDS: usize = 400;
pub const USER_ACCESS_MIGRATE_TS: i64 = 1;
pub const MAX_CHAN: usize = 65; // buffer size incl. NUL: names up to 64 bytes
pub const MAX_BUFFER: usize = 16384;
pub const MAX_NICK: usize = 10; // 9 chars + NUL
/// Other people's nicks (roster, flood tracking): the server's NICKLEN, which
/// is 30 and more on today's networks, not this bot's own 9-character limit.
pub const MAX_MEMBER_NICK: usize = 40;
pub const MAX_PASS: usize = 128;
pub const MAX_KEY: usize = 31; // channel key: up to 30 bytes
/// A K| line (and its body): an escaped channel name is up to 3x its length (RCH-3).
pub const CHAN_K_LINE_MAX: usize = 3 * MAX_CHAN + MAX_KEY + 48;
/// The server's key as seen (KEYLEN is up to ~64 on some ircds): larger than
/// our own MAX_KEY, so a hostile long one is reverted exactly (CL-1).
pub const MAX_LIVE_KEY: usize = 96;
pub const MAX_MASK_LEN: usize = 256;
pub const MAX_TRUSTED_BOTS: usize = 200;
pub const UUID_BUF: usize = 37; // 36 chars + NUL
pub const USER_NAME_BUF: usize = 64;

pub const CFG_GLOBAL_LINE_MAX: usize = 1088;
pub const CFG_BOT_FIELD_LINE: usize = 320;
pub const CFG_USER_LINE_MAX: usize = 384;
pub const CFG_MASK_LINE_MAX: usize = 352;
pub const CFG_UF_LINE_MAX: usize = 96; // uf|<uuid>|<flags>|<ts>
pub const CFG_UC_LINE_MAX: usize = 160; // uc|<uuid>|<chan>|add/del|<ts>
pub const CFG_BLINE_MAX: usize = 448;
/// hm|<ts>|<mask>: the bot's own mask as its hub holds it.
pub const CFG_HM_LINE_MAX: usize = 3 + 20 + 1 + MAX_MASK_LEN + 1;
pub const CFG_MAX_GLOBALS: usize = 64;
/// hl|<addr>/<fp>,...: the hubs this bot dials, in every config push, for the
/// hub console's hub del preview.  Mirrors irchub's hub.h.
pub const HL_ADDR_MAX: usize = 80;
/// hex of SHA-256(hub Ed25519 key)[0..8]
pub const HL_FP_LEN: usize = 16;
/// hub.h BOT_SYNC_FIELDS: {t,n,h,pub,seen,d,hl,pm} + slack
pub const CFG_BOT_SYNC_FIELDS: usize = 9;
pub const CFG_PAYLOAD_SLACK: usize = 8192;
// modes.md section 2: C| (per channel), D| (one) and B| (bans) lines.  The
// ceiling stays derived from these macros, so the C| / D| / B| ingest caps
// below are what make it a hard bound.
pub const C_MODES_MAX: usize = 64; // modes field of C| / D|
pub const C_SETTINGS_MAX: usize = 512; // settings field of C|
pub const D_SETTINGS_MAX: usize = 512; // settings field of D|
pub const BAN_REASON_MAX: usize = 120;
pub const BAN_MASK_MAX: usize = 120;
pub const BAN_SETTER_MAX: usize = 63; // admin name or bot uuid
pub const MAX_BANS_PER_CHAN: usize = 100;
pub const MAX_GLOBAL_BANS: usize = 100; // bans with channel "*"
pub const CFG_MAX_CHANNELS: usize = CFG_MAX_GLOBALS;
pub const C_LINE_MAX: usize = 2 + MAX_CHAN + 1 + C_MODES_MAX + 1 + C_SETTINGS_MAX + 24;
pub const D_LINE_MAX: usize = 2 + C_MODES_MAX + 1 + D_SETTINGS_MAX + 24;
pub const B_LINE_MAX: usize =
    2 + MAX_CHAN + 1 + BAN_MASK_MAX + 1 + 24 + 8 + BAN_SETTER_MAX + 1 + BAN_REASON_MAX + 40;
pub const CFG_MAX_BANS: usize = MAX_GLOBAL_BANS + CFG_MAX_CHANNELS * MAX_BANS_PER_CHAN;
pub const MAX_CONFIG_PAYLOAD: usize = CFG_MAX_GLOBALS * CFG_GLOBAL_LINE_MAX
    + CFG_MAX_CHANNELS * C_LINE_MAX
    + D_LINE_MAX
    + CFG_MAX_BANS * B_LINE_MAX
    + MAX_USER_RECORDS * CFG_USER_LINE_MAX
    + MAX_USER_MASKS * CFG_MASK_LINE_MAX
    + MAX_USER_FLAGS * CFG_UF_LINE_MAX
    + MAX_CHAN_BINDS * CFG_UC_LINE_MAX
    + CFG_BOT_SYNC_FIELDS * CFG_BOT_FIELD_LINE
    + MAX_TRUSTED_BOTS * CFG_BLINE_MAX
    + CFG_HM_LINE_MAX
    + POOL_RECORDS_MAX
    + POOL_IU_LINES_MAX_CFG
    + CFG_PAYLOAD_SLACK;
/// Largest inbound hub frame = envelope(5) + payload + GCM tag, plus margin.
pub const MAX_HUB_FRAME: usize = MAX_CONFIG_PAYLOAD + 64;
pub const MAX_ROSTER_SIZE: usize = 500;
pub const MAX_SEEN_HASHES: usize = 4096;
pub const NONCE_CACHE_SIZE: usize = 4096;
/// Entries older than this are treated as empty.  A frame is accepted while
/// its stamp is within ±B2_TS_SKEW of our clock, so for 2·skew seconds: a
/// nonce must be remembered at least that long or a frame stamped ahead of us
/// replays once it is forgotten (it was 60 against a 120 s window).
pub const NONCE_TTL_SECONDS: i64 = 2 * B2_TS_SKEW + 1;
pub const CONFIG_WRITE_DEBOUNCE_S: i64 = 5;
/// Pause (monotonic) after a failed save, BA-2.
pub const CONFIG_SAVE_RETRY_S: i64 = 30;

// ---- Passwordless transport labels (shared with utils/ and irchub) ---------
pub const A2A_LABEL: &str = "ircbot-A2A-v1";
pub const A2K_LABEL: &str = "ircbot-A2K-v1";
// The plain-reply ~A2 frame ("ircbot-A2-v1") is refused since 2.5.7 (CM-8).
pub const A2S_LABEL: &str = "ircbot-A2S-v1";
pub const A2R_LABEL: &str = "ircbot-A2R-v1";
pub const B2_LABEL: &str = "ircbot-B2-v1";
pub const A2_TS_SKEW: i64 = 30;
pub const B2_TS_SKEW: i64 = 60;
pub const A2_AUTH_REPLY_MIN_INTERVAL: i64 = 3;
pub const A2_AUTH_REPLY_GLOBAL_INTERVAL: i64 = 1;
pub const SEAL_OVERHEAD: usize = 32 + 12 + 16;
pub const SEAL_MAX_PLAINTEXT: usize = 1024;
pub const A2_NICK_MAX: usize = 64;
pub const A2_B64_MAX: usize = 4 * (SEAL_MAX_PLAINTEXT + SEAL_OVERHEAD).div_ceil(3);
pub const A2_LINE_MAX: usize = 5 + A2_B64_MAX;
#[cfg(test)]
pub const A2R_OVERHEAD: usize = 12 + 16;
pub const A2R_TEXT_MAX: usize = 240;
pub const A2R_PT_MAX: usize = A2R_TEXT_MAX + 24;

// ---- DCC CHAT (outbound only) ----------------------------------------------
pub const DCC_MAX_SESSIONS: usize = 4;
pub const DCC_OFFER_TIMEOUT: i64 = 120;
pub const DCC_CONNECT_TIMEOUT: i64 = 20;
pub const DCC_IDLE_TIMEOUT: i64 = 3600;
pub const DCC_MIN_PORT: u32 = 1024;
pub const DCC_OUTBUF_MAX: usize = 512 * 1024;

/// 3 = knows admin flags / oper channel bindings (uf| / uc|): below that the
/// hub never sends a restricted user (user_flags plan §3.2).
pub const BOT_PROTO_VERSION: i32 = 3;

// ---- Crypto sizes --------------------------------------------------------------
pub const GCM_IV_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;
pub const HUB_KEY_RAW_LEN: usize = 64; // Ed25519(32) || X25519(32)
pub const COMBINED_KEY_B64: usize = 88;
pub const MAX_HUB_KEY_SIZE: usize = 128;
pub const MAX_OPT_FLAGS: usize = 32;
/// The saved file: what the hub may push plus this bot's own records (BA-3).
pub const CFG_LOCAL_SLACK: usize = 64 * 1024;
pub const MAX_CONFIG_SIZE: usize = MAX_CONFIG_PAYLOAD + CFG_LOCAL_SLACK;

// ---- Logging --------------------------------------------------------------------
pub const NUM_LOG_LEVELS: usize = 6;
pub const LOG_BUFFER_LINES: usize = 50;
pub const MAX_LOG_LINE_LEN: usize = 256;
pub const DEFAULT_LOG_LINES: i32 = 10;
pub const MAX_LOG_LINES: i32 = 20;
pub const BOT_STATUS_MAX_LINES: usize = 30;
/// Keep IRC PING/PONG and hub CMD_PING out of the RAW/DEBUG logs.
pub const HIDEPINGPONG: bool = true;

pub const L_MSG: u32 = 1;
pub const L_CTCP: u32 = 2;
pub const L_INFO: u32 = 4;
pub const L_CMD: u32 = 8;
pub const L_RAW: u32 = 16;
pub const L_DEBUG: u32 = 32;

pub const OP_REQUEST_MIN_INTERVAL: i64 = 5;
/// Network option: refuse local mutations of hub-authoritative records.
pub const OPT_HUB_ONLY_MUTATIONS: char = 'h';

// ---- Hub protocol opcodes (must match irchub/hub.h) -------------------------
pub const CMD_PING: u8 = 0x01;
pub const CMD_CONFIG_PUSH: u8 = 0x02;
pub const CMD_CONFIG_PULL: u8 = 0x03;
pub const CMD_CONFIG_DATA: u8 = 0x04;
pub const CMD_UPDATE_PUBKEY: u8 = 0x05;
// 0x09 was CMD_INVITE_REQUEST (a hub asking every bot to invite a nick); removed
// in 2.5.3, the channel-request election does invites.  Never reuse the value.
pub const CMD_BOT_KEY_UPDATE: u8 = 0x40;
pub const CMD_BOT_DELTA: u8 = 0x45;
// 0x28-0x2A (CMD_OP_REQUEST / _GRANT / _FAILED, and hub to hub 0x33-0x35) were
// the pre-election op path; removed in 2.5.5 (the channel-request election
// does own op).  Never reuse the values.  Mirrors irchub/hub.h.
pub const CMD_BOT_RELAY: u8 = 0x50;
pub const CMD_BOT_MSG: u8 = 0x51;
pub const CMD_BOT_PRESENCE: u8 = 0x56;
pub const CMD_BOT_TREE: u8 = 0x58;
/// Hub -> Bot: on|off, this bot's production crontab line.
pub const CMD_CRON_SET: u8 = 0x8B;
/// Phase 5 (presence v2 K): the bots tree arrives as row deltas with the new
/// tree's hash; a bot whose hash mismatches pulls the whole tree.
pub const CMD_BOT_TREE_DELTA: u8 = 0x8F;
pub const CMD_BOT_TREE_PULL: u8 = 0x90;
/// 2.5.4: the hub sends our config as a line edit of the text we hold
/// (cfg_delta.rs).  We check the base hash, patch into scratch, check the
/// result hash, then run the same full-config apply as CMD_CONFIG_DATA; any
/// doubt is a CMD_CONFIG_PULL.  A keepalive's "c|<sha256hex>" line is the
/// hash of the text we should hold; a mismatch pulls too.
pub const CMD_CONFIG_DELTA: u8 = 0x91;
/// Seconds between two CMD_CONFIG_PULLs.
pub const CFG_PULL_MIN_GAP: i64 = 5;
/// Hub -> Bot: id, get the build ready while the old one runs.
pub const CMD_UPGRADE_STAGE: u8 = 0x88;
/// Bot -> Hub: id|uuid|phase|code|note.
pub const CMD_UPGRADE_PROGRESS: u8 = 0x89;
pub const CMD_CHAN_REQUEST: u8 = 0x59;
// 0x5A (CMD_CHAN_ACTION, the old blind fan-out) is gone in 2.5.5; never reuse it.
pub const CMD_CHAN_REPLY: u8 = 0x5B;
// Channel-request election (irchub docs/plans/2026-10-07_chan_election_plan.md).
// The hub asks whether we could do a channel request right now (PROBE; we
// answer at once from our own state), then hands it to ONE bot that said yes
// (DO), which reports back (DONE).  Mirrors ircbot/bot.h.
//   PROBE      hub->bot  eid|kind|channel
//   PROBE_ACK  bot->hub  eid|1| or eid|0|reason
//   DO         hub->bot  eid|kind|channel|requester|nick|hostmask
//   DONE       bot->hub  eid|ok|detail or eid|fail|detail
// kind = op / invite / unban / key / mode / kick / ban / who.
pub const CMD_CHAN_PROBE: u8 = 0x6D;
pub const CMD_CHAN_PROBE_ACK: u8 = 0x6E;
pub const CMD_CHAN_DO: u8 = 0x6F;
pub const CMD_CHAN_DONE: u8 = 0x70;
/// A nick the hub hands us, any network.
pub const CHAN_DO_NICK_MAX: usize = MAX_MEMBER_NICK - 1;
// 2.5.4 `channel who` (irchub docs/plans/2026-11-21_channel_who_plan.md):
// election kind "who" -- any bot in the channel whose WHO list is complete
// (315 seen) is ready, ops not needed.  The picked bot sends its view as
// CMD_CHAN_WHO chunks, then DONE.  Mirrors ircbot/bot.h.
//   CHAN_WHO   bot->hub  eid|seq|more|<body>, body lines:
//              t|<topic known 0/1>|<set_at>
//              B|<setter>          T|<topic>
//              M|<modes known 0/1>|<limit>|<+modes>
//              K|<key>             C|<members>|<capped 0/1>
//              N|<@%+ prefix><nick> ...  (space separated, highest prefix)
//              Free text (setter, topic, key) is the rest of its own line.
//              The body is split anywhere into chunks; the hub joins them.
pub const CMD_CHAN_WHO: u8 = 0x95;
/// Server pool (2.5.4).  Bot -> hub, only to a hub that sent this link an N|
/// (pool_hub_seen): what the NETWORK= check found on a pool entry.
///   <entry_uuid>|<kind>|<network>|<server>   kind ok / wrongnet / unverified
/// Mirrors irchub/hub.h.
pub const CMD_SERVER_REPORT: u8 = 0x86;
/// Bot -> hub, volatile, gated like CMD_SERVER_REPORT: the IRC link's state.
///   net|entry|link|network|why (link: connecting/up/down/idle).
/// Entry may be empty or "-", and network and why may be empty, "-" or
/// omitted (unknown network or no reason).
/// Mirrors irchub/hub.h.
pub const CMD_BOT_IRC_LINK: u8 = 0x96;
// 0x85: reserved (an unreleased load view, replaced by the R| order).
/// Hub -> bot (2.5.4, payload = the bot's uuid): `server rebalance force` --
/// reconnect to the first server of the R| order unless on it already.
/// Mirrors irchub/hub.h.
pub const CMD_BOT_MOVE: u8 = 0x98;
// 0x99 is CMD_CHAN_ELECT_END (hub <-> hub only).
/// Bot -> Hub: its channels, one token each (bot show).
pub const CMD_BOT_CHAN_STATE: u8 = 0x9A;
/// Hub -> Bot: dial this pinned hub next (bot move).
pub const CMD_BOT_HUB_MOVE: u8 = 0x9B;
/// 2.5.5 network id (irchub docs/plans/2026-11-28_network_id_plan.md).
/// CMD_NET_ID "<hex>|<P|S>": the hub's network id, the first frame after the
/// auth ACK.  The bot keeps it in W|<hex>|<P|S>|<ts> and names it in every
/// full push as ni|<hex>|<P|S>.  Sealed and different: the link is dropped
/// and that hub skipped for NETID_BOT_RETRY s.  CMD_PEER_NETID (0xA0) is
/// hub-only.
pub const CMD_NET_ID: u8 = 0xA1;
/// CMD_NET_HELD "<addr>/<fp>,...": the hub holds this bot's config because
/// its hub list names hubs the network does not know; "" = hold lifted.
pub const CMD_NET_HELD: u8 = 0xA2;
/// CMD_BOT_IRC_SRC "<ip>|-": the address this bot dials IRC from, its vhost
/// (an IPv4/IPv6 literal) or "-" for none (the hub then takes the address
/// the link comes from).  Sent when CMD_NET_ID arrives.  Volatile on the
/// hub: maxperhost
/// counts bots by it (irchub server order plan §12).
pub const CMD_BOT_IRC_SRC: u8 = 0xA4;
/// CMD_REKEY_ACK "ok|<pub_b64>" / "no|<pub_b64>" (hub -> bot, 2.5.7, review
/// 2026-12-13 CM-4): the answer to a "pub" CMD_BOT_DELTA: "ok" when the key
/// the hub now stores for us is that one.  Sent only on a link that came up
/// with the 68-byte hello (a 2.5.7 bot).
pub const CMD_REKEY_ACK: u8 = 0xA6;
/// CMD_BOT_FLOOD "<kind>|<source>|<n>:<s>|<since>|<until>" (bot -> hub, 2.5.7,
/// review BF-3): a bot-wide ignore added or extended -- kind cmd (source: the
/// user record's name), msg / ctcp (source: the host), quiet (source "*");
/// since/until unix seconds, until 0 = lifted.  "reset|*|0:0|0|0": the bot's
/// table is empty now; sent first at every link-up, then each live ignore.
/// Only on a link to a 2.5.7 hub (the v2 auth frame); an older hub still gets
/// the "ignore" CMD_CHAN_EVENT of msg / ctcp / cmd ignores.
pub const CMD_BOT_FLOOD: u8 = 0xA7;
/// CMD_FLOOD_CLEAR "<source>" or "*" (hub -> bot, 2.5.7, BF-3): drop the
/// ignores of that host or user name ("*": every ignore, and quiet mode ends);
/// the bot answers with CMD_BOT_FLOOD lines, until 0 (or "reset" for "*").
pub const CMD_FLOOD_CLEAR: u8 = 0xA8;
/// A CMD_BOT_FLOOD source (host or user name).
pub const FLOOD_SRC_MAX: usize = 128;
pub const FLOOD_REPORT_WINDOW_SECS: i64 = 60;
/// Per window; a link-up replay starts a fresh one, at most once per window (RBF-2).
pub const FLOOD_REPORT_MAX: i32 = MAX_IGNORES as i32 + 16;
/// No rekey answer this long (s) -> the link is dropped (CM-4).
pub const REKEY_ACK_WAIT: i64 = 30;
/// Pushes of one pending key before it is withdrawn (CM-4).
pub const REKEY_PUSH_MAX: i32 = 2;
/// s: "every hub refuses" warning interval
pub const NETID_REFUSED_LOG: i64 = 3600;
pub const NETID_HEX_LEN: usize = 32;
pub const NETID_BOT_RETRY: i64 = 600;
/// no R| under an older hub: 0..5 s
pub const POOL_DIAL_JITTER: i64 = 6;
/// s: a hub-managed bot with no R| order yet waits 0..29 s before a dial, so
/// siblings that start together without a hub do not burst one server
pub const POOL_NO_ORDER_JITTER: i64 = 30;
/// s after start a hub-managed bot waits for its hub's config before the
/// first IRC dial -- only while a hub link is coming up or up, or the round's
/// next hub is about to be dialed
pub const HUB_SYNC_WAIT: i64 = 10;
/// s after 001 to decide without 376/422
pub const NETCHECK_WAIT: i64 = 30;
/// s a wrong-network server is skipped
pub const WRONGNET_HOLD: i64 = 3600;
/// s a server whose TLS failed is skipped, doubling per strike
pub const TLS_HOLD_BASE: i64 = 300;
pub const TLS_HOLD_MAX: i64 = 3600;
/// s a TLS-only port is skipped after a plain connect met an alert
pub const NEEDS_TLS_HOLD: i64 = 3600;
/// TLS failures tried on one attempt (one name's addresses)
pub const TLS_ADDR_MAX: i32 = 8;
/// s a slot that failed is passed over
pub const POOL_FAIL_AVOID: i64 = 120;
/// S| push frames split at line boundaries
pub const POOL_PUSH_CHUNK: usize = 8192;
/// Body bytes per CHAN_WHO frame.
pub const CHAN_WHO_CHUNK: usize = 8192;
/// A topic is kept to this (IRC caps ~390).
pub const CHAN_TOPIC_MAX: usize = 512;
// ---- Channel modes / settings / bans / floods (irchub docs/modes.md) -----------
// The 0x76-0x7A ops are console->hub only; a bot never sends or handles them
// and they are declared so the numbers stay reserved on both sides.
// CMD_CHAN_EVENT is the one bot-originated frame: one enforcement action
// (D42), `#chan|<action>|<target>|<detail>`, rate-limited by the bot
// (hub_client::chan_event) and logged by the hub.  Mirrors irchub/hub.h.
pub const CMD_ADMIN_CHAN_MODE: u8 = 0x76; // console -> hub: channel mode
pub const CMD_ADMIN_CHAN_SET: u8 = 0x77; // console -> hub: channel set
pub const CMD_ADMIN_BAN: u8 = 0x78; // console -> hub: ban list / add / del
pub const CMD_ADMIN_NET_SET: u8 = 0x79; // console -> hub: network set
pub const CMD_ADMIN_SET_SSH: u8 = 0x7A; // console -> hub: hub set ssh / conn
pub const CMD_CHAN_EVENT: u8 = 0x7B; // bot -> hub: #chan|action|target|detail
pub const CMD_ADMIN_USER_ACCESS: u8 = 0x7C; // console -> hub only (reserved here)
// A person's channel request (irchub user_flags plan section 5): when this bot
// cannot op / invite / unban an admin or oper itself it asks the hub, which
// re-checks the user and runs the channel-request election.
//   CMD_USER_CHAN_REQUEST bot->hub  rid|kind|#chan|user_uuid|nick|nick!user@host
//   CMD_USER_CHAN_RESULT  hub->bot  rid|ok|detail  or  rid|fail|detail
// No answer within USER_CHAN_REPLY_WAIT (the request was lost) and the bot
// asks its trusted bots directly over ~B2 instead.
pub const CMD_USER_CHAN_REQUEST: u8 = 0x7D;
pub const CMD_USER_CHAN_RESULT: u8 = 0x7E;
// Revoked bots (irchub docs/plans/2026-10-17_bot_revoke_plan.md).  A bot
// deleted on the hub is told to wipe its config and exit:
//   CMD_BOT_RETIRE      hub->bot  empty; a sealed frame in session, or the
//                                 handshake's 1-byte sealed ACK is 0x7F
//   CMD_BOT_RETIRE_ACK  bot->hub  "1" config wiped, "0" wipe failed
// Mirrors irchub/hub.h (0x81 CMD_ADMIN_LIST_REVOKED is console->hub only).
pub const CMD_BOT_RETIRE: u8 = 0x7F;
pub const CMD_BOT_RETIRE_ACK: u8 = 0x80;
pub const CMD_ADMIN_LIST_REVOKED: u8 = 0x81;
/// Review 6: sequenced link framing (irchub's hub.h has the full contract).
/// After the ACK each side sends "offer"; seeing the other's, it answers
/// "go", and every frame it seals after its go carries 13 bytes of AAD:
/// "LNK1" || direction (B bot->hub, H hub->bot) || 64-bit big-endian counter
/// from 0, not sent.
pub const CMD_LINK_SEQ: u8 = 0x83;
pub const HUB_LINK_AAD_LEN: usize = 13;
pub const USER_CHAN_RID_MAX: usize = 32;
pub const USER_CHAN_PENDING: usize = 8;
pub const USER_CHAN_REPLY_WAIT: i64 = 45; // s: the hub's CHAN_ELECT_TTL (40) + margin
pub const CHAN_EVENT_TARGET_MAX: usize = 120;
pub const CHAN_EVENT_DETAIL_MAX: usize = 160;
pub const CHAN_EVENT_DEDUPE_SECS: i64 = 10; // per (chan, action, target)
pub const CHAN_EVENT_WINDOW_SECS: i64 = 60; // total-rate window
pub const CHAN_EVENT_WINDOW_MAX: usize = 20; // events per window
pub const CHAN_EVENT_TRACK: usize = 32; // dedupe slots (oldest replaced)

// 005 (RPL_ISUPPORT) values this bot uses; reset on every disconnect.
pub const ISUPPORT_MODES_DEFAULT: i32 = 3;
pub const CHANTYPES_DEFAULT: &str = "#&";
pub const CHANTYPES_MAX: usize = 16;
pub const ISUPPORT_MODES_MAX: i32 = 12;
pub const NICKLEN_DEFAULT: i32 = 30;
pub const MAXLIST_DEFAULT: i32 = 100;
pub const BAN_LIST_CAP: i32 = 200; // our own ceiling on a stored list

// In-channel elections and set-option enforcement (chanenf.rs, modes.md
// sections 4, 6, 7).  The five jobs, in deal order:
pub const JOB_KICK: usize = 0;
pub const JOB_BAN: usize = 1;
pub const JOB_OP: usize = 2;
pub const JOB_MODE: usize = 3;
pub const JOB_LIMIT: usize = 4;
pub const JOB_COUNT: usize = 5;
pub const JOB_STEP_MS: i64 = 1500; // backup delay = backup index x this
pub const MAX_PENDING_JOBS: usize = 32;
pub const JOB_MAX_AGE_MS: i64 = 30000; // a pending job older than this is dropped
/// A join flood's kick+ban waits this long first: a bot's own join lands
/// before the hub has told the other bots its hostmask, and the job's
/// run-time check drops it once the joiner turns out to be a trusted bot.
pub const JOIN_FLOOD_GRACE_MS: i64 = 5000;
/// The join gate (channel::join_gate_ready): a hub-linked bot joins no
/// channel until the other bots can know its displayed mask.  Its own 352
/// first; a mask its hub already holds (hm|) joins at once; a new one waits
/// for the hub's hm| to carry it, then JOIN_GATE_SETTLE for the mesh fan-out.
/// A hub that sends no hm| (older than 2.5.4) gets the settle alone.
/// JOIN_GATE_MAX caps the wait so a lost confirmation only delays joins.
pub const JOIN_GATE_SETTLE: i64 = 3;
/// CMD_BOT_CHAN_STATE (channel::chan_state_tick): one token per managed
/// channel, `@#a` opped, `%#a` halfop, `+#a` voiced, `#a` in, `-#a:<why>` out;
/// sent when it changes, at most once per CHAN_STATE_DEBOUNCE seconds, and
/// again after every hub link.  RFC 2812 channel names hold no ',' ':' ' ';
/// a list that does not fit ends ",~N" (N more).
pub const CHAN_STATE_DEBOUNCE: i64 = 5;
pub const CHAN_STATE_WHY_MAX: usize = 12;
pub const BOT_CHAN_STATE_MAX: usize = CFG_MAX_CHANNELS * (MAX_CHAN + CHAN_STATE_WHY_MAX + 3) + 1;
pub const JOIN_GATE_MAX: i64 = 20;
/// Automatic bans this bot placed (flood, revenge), kept so it can lift its
/// own ban when the banned nick!user@host becomes a trusted bot later.
pub const AUTO_BAN_TRACK: usize = 16;
/// Contributors remembered per host's join window (chanflood::trusted
/// subtracts only a trusted bot's own joins).
pub const FLOOD_JOIN_CONTRIB: usize = 4;
/// NETWORK= link proof (pool::netproof_*): a server whose NETWORK= is not the
/// pool's is used anyway once a trusted bot on a verified server, reached
/// over IRC, WHOISes us and names our own server; else WRONGNET_HOLD.
pub const NETPROOF_WAIT: i64 = 20;
pub const NETPROOF_PEERS: usize = 3;
pub const NETPROOF_PEND: usize = 4;
pub const NETPROOF_NONCE_HEX: usize = 32;
pub const AUTO_BAN_KEEP_MS: i64 = 600_000; // 10 min
pub const ENF_SWEEP_SECS: i64 = 5; // per-channel state sweep when nothing happened
/// Idle clocks (ban_track, grown on demand): one per channel x listed ban, so a
/// network ban on "*" costs one per channel.  The ceiling covers every
/// channel's own bans plus every global ban in every channel; the table is
/// pruned by minute_sweep and only the oldest-matched clock goes if it is
/// ever full.
pub const MAX_BAN_TRACK: usize = CFG_MAX_BANS + MAX_GLOBAL_BANS * CFG_MAX_CHANNELS;
pub const ENF_RESWEEP_MS: i64 = 2000; // a dirty channel is swept at most this often
pub const ENF_KICKS_PER_SWEEP: usize = 4; // kicks queued per channel per ban sweep
/// CE-7: ban sweeps glob only marked members / bans; a full pass (every ban x
/// member) runs at least this often as a backstop.
pub const ENF_FULL_SECS: i64 = 300;
pub const MAX_OFFENCES: usize = 64;
pub const ENF_RECENT: usize = 32;
pub const ENF_CYCLE_MIN_SECS: i64 = 600; // +cycle: at most one part/rejoin per this

// Flood counters (chanflood.rs, botflood.rs; modes.md sections 8, 9.1).
pub const MAX_FLOOD_TRACK: usize = 64; // sources tracked per channel, oldest replaced
pub const MAX_IGNORES: usize = 64; // bot ignore table (runtime only)
pub const MAX_HOST_TRACK: usize = 64; // hosts tracked for the bot msg / ctcp floods
pub const FLOOD_HOST_MAX: usize = 128; // a tracked host (cut, lower-cased), buffer size
pub const QUIET_FILL_MS: i64 = 60000; // a table full within this -> quiet mode

// Output send queue (sendq.rs): three lanes, drained by pacing.
pub const MAX_SENDQ: usize = 256; // lines held, all lanes together
pub const SENDQ_LANES: usize = 3;
pub const SENDQ_LANE_PROTO: usize = 0; // PONG, registration
pub const SENDQ_LANE_PROT: usize = 1; // MODE / KICK
pub const SENDQ_LANE_REST: usize = 2; // everything else (dropped first)
pub const SENDQ_DEF_BURST: i64 = 10; // lines sent back to back (D| sendq B)
pub const SENDQ_DEF_INTERVAL_MS: i64 = 100; // then one line per this (D| sendq I)
pub const SENDQ_MIN_BURST: i64 = 1;
pub const SENDQ_MAX_BURST: i64 = 100;
pub const SENDQ_MIN_INTERVAL_MS: i64 = 0; // 0 = unpaced
pub const SENDQ_MAX_INTERVAL_MS: i64 = 10000;
pub const SENDQ_LINE_MAX: usize = 510; // IRC line body; CR LF is added after

// Network-wide upgrade coordination (mirrors irchub/hub.h + ircbot/bot.h).
pub const CMD_UPGRADE_PREPARE: u8 = 0x5E;
pub const CMD_UPGRADE_READY: u8 = 0x5F;
pub const CMD_UPGRADE_COMMIT: u8 = 0x60;
pub const CMD_UPGRADE_RESULT: u8 = 0x61;
pub const CMD_UPGRADE_ABORT: u8 = 0x62;

// ---- Activity (last seen / last used), mirrors ircbot/bot.h + irchub/hub.h.
// last_seen / last_used are max-merged outside LWW.  auth::mark_used stores
// the exact time and, on a record's first use within an ACTIVITY_BUCKET (a
// clock hour), reports that time to the hub as CMD_ACTIVITY; with no hub link
// the latest such time waits per record and goes out after the next hub
// authentication.  admins / opers / match ask the hub for the network-wide
// times (CMD_ACTIVITY_QUERY), park the command for up to
// ACTIVITY_QUERY_TIMEOUT seconds, and show max(hub, local) per row; with no
// hub or no answer they show the local times.  A listed, non-sticky ban's
// last use (an unauthorised member matched it in the ban sweep) is stamped
// and reported the same way by chancfg::ban_mark_used; bots keep it in memory
// only, the hub stores it (console `ban list` LAST USED).
//   CMD_ACTIVITY        a|<user_uuid>|<ts>  /  m|<user_uuid>|<mask>|<ts>
//                       B|<#chan|*>|<mask>|<ts>
//   CMD_ACTIVITY_QUERY  <req_id>|users  /  <req_id>|masks|<user_uuid or *>
//   CMD_ACTIVITY_REPLY  <req_id>|<more>, then a|/m| lines; more=0 last
pub const CMD_ACTIVITY: u8 = 0x69;
pub const CMD_ACTIVITY_QUERY: u8 = 0x6A;
pub const CMD_ACTIVITY_REPLY: u8 = 0x6B;
pub const ACTIVITY_BUCKET: i64 = 3600;
/// Hub times further ahead than this are refused.
pub const ACTIVITY_MAX_FUTURE: i64 = 300;
/// How far ahead of its clock a hub accepts a replicated record's stamp.
pub const LWW_MAX_FUTURE: i64 = 300;
pub const ACTIVITY_QUERY_TIMEOUT: i64 = 3;
pub const MAX_ACTIVITY_QUERIES: usize = 4;
pub const ACTIVITY_REQ_ID_MAX: usize = 32;

// ---- Channel-access requests (unban / invite / key) -----------------------------
pub const CHAN_REQUEST_MIN_INTERVAL: i64 = 5;
pub const CHAN_REQUEST_RETRY_TIME: i64 = 60;
pub const CHAN_REQUEST_MAX_RETRIES: i32 = 5;
pub const CHAN_REQUEST_COOLOFF: i64 = 300;
pub const CHAN_REPLY_ACCEPT_WINDOW: i64 = 45;
pub const MAX_UNBAN_JOBS: usize = 8;
pub const UNBAN_JOB_TTL: i64 = 30;
pub const UNBAN_MAX_REMOVALS: i32 = 6;

// ---- Bot tree ('bots') ------------------------------------------------------------
pub const MAX_BOT_TREE_ROWS: usize = 256;
/// Phase 5: the raw tree kept for deltas, as C's bot_tree_raw[TREE_RAW_MAX].  A
/// larger tree still renders; only the delta fast-path turns off for it.
pub const TREE_RAW_MAX: usize = MAX_BOT_TREE_ROWS * 288;
/// Rows a delta is applied over (C DROWS_MAX).
pub const TREE_DELTA_ROWS_MAX: usize = MAX_BOT_TREE_ROWS + 8;
/// Deepest row we draw.  A hub hangs every hub further out beneath the hub
/// that links to it, so a chain of N hubs is N levels deep (plus its bots);
/// a deeper row is drawn at this depth rather than dropped.
pub const MAX_TREE_DEPTH: i32 = 32;
pub const TREE_VERSION_MAX: usize = 15;
/// "c" / "rs" -- the code base a node runs (bot_tree_row_t.variant).
pub const TREE_VARIANT_MAX: usize = 7;
pub const TREE_SERVER_MAX: usize = 63;
/// yes, silent, manual, no, failed:<why>: the cap irchub reads (hub.h).
pub const CRON_STATUS_MAX: usize = 31;
pub const TREE_NAME_MAX: usize = 64;
pub const BOT_TREE_STALE_AFTER: i64 = 660;
pub const BOT_PRESENCE_REPORT_INTERVAL: i64 = 120;

pub const IRC_REFUSAL_LEN: usize = 256;

/// What preflight asks of the disk, in bytes.  A build's own needs come from
/// the manifest's size column; these cover what it cannot say.
pub const UPGRADE_SPACE_MARGIN: u64 = 16 * 1024 * 1024;
pub const UPGRADE_SPACE_BIN_DEFAULT: u64 = 64 * 1024 * 1024; // no size column
pub const UPGRADE_SPACE_BUILD_C: u64 = 256 * 1024 * 1024; // objects, make
pub const UPGRADE_SPACE_BUILD_RS: u64 = 1536 * 1024 * 1024; // cargo's target dir
pub const UPGRADE_MIN_INODES: u64 = 64;

/// The failback's limits, in seconds (see FAILBACK_BODY).  A source build's limit
/// and the confirm window are the reliability plan's agreed values.
pub const UPGRADE_INSTALL_SECS: u64 = 120;
pub const UPGRADE_BUILD_SECS: u64 = 1800;
pub const UPGRADE_CONFIRM_SECS: u64 = 300;
pub const UPGRADE_FAILBACK_EXPIRY: u64 = 1800;
pub const CRON_HELPER_TIMEOUT: u64 = 60; // a crontab edit that takes longer is killed
pub const CRON_CHECK_SECS: u64 = 3600; // how often a node looks at its line
pub const CRON_SILENT_SECS: u64 = 900; // no stamp for this long: no cron daemon
/// Every node of one account edits its one crontab under one lock: a helper that
/// cannot get it exits `CRON_RC_BUSY` and is run again this soon, spread by pid so
/// a queue of nodes does not meet again at the same second.
pub const CRON_RC_BUSY: i32 = 5;
pub const CRON_BUSY_RETRY_MIN: u64 = 10;
pub const CRON_BUSY_RETRY_SPAN: u64 = 21; // 10..30 s
/// A node says it is staging this often.
pub const UPGRADE_STAGE_BEAT: u64 = 20;
/// A stage no COMMIT came for is removed.
/// Kept as long as its PREPARE can still be committed (M-12).
pub const UPGRADE_STAGE_KEEP: u64 = UPGRADE_PREPARE_MAX as u64;
