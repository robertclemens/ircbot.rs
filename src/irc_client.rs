//! The IRC server link (irc_client.c): connect (plain or TLS on 6697),
//! buffered non-blocking I/O on the poll loop, keepalive, nick reclaim, and
//! the server ban/throttle holds.
//!
//! A server that refuses the bot says why in a 465 / 463 numeric and/or the
//! ERROR line before it closes the link.  The parser hands that text to
//! [`note_refusal`]; when the link drops, [`disconnect`] classifies it once
//! and puts a hold on that server_list slot, which [`connect`] then skips:
//!
//!   ban wording + stated length -> held that long (+IRC_BAN_GRACE), never
//!                                  less than the throttle backoff
//!   ban wording + "permanent"   -> never retried automatically
//!   ban wording alone           -> IRC_BAN_BACKOFF doubling to _MAX
//!   "throttled", "too fast", "too many" -> IRC_THROTTLE_BACKOFF doubling
//!
//! The text is server-controlled: sanitized, bounded, parsed without
//! overflow.  Holds are runtime-only.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use crate::consts::*;
use crate::cstr::{irc_eq, now, trunc, trunc_string};
use crate::net::{self, ReadOutcome};
use crate::pool_rec::{self, PoolTlsMode};
use crate::state::{
    BotState, S_AUTHED, S_CONNECTED, ServerBlock, ServerBlockKind, SlotTls, is_rfc_nick,
};
use crate::{
    bot_resolve, ca_certs, certder, chanlive, channel, crypto, dcc, hub_client, irc_parser, logm,
    pool, sendq,
};

/// Unsent bytes past which a server that stopped reading is dropped.
const IRC_WBUF_MAX: usize = 1024 * 1024;
/// Receive buffer (C: MAX_BUFFER * 2); a line longer than this is dropped.
const IRC_RBUF_CAP: usize = MAX_BUFFER * 2 - 1;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct IrcConn {
    pub sock: mio::net::TcpStream,
    pub token: mio::Token,
    pub tls: Option<Box<ClientConnection>>,
    rbuf: Vec<u8>,
    /// After an overlong line was dropped: bytes are skipped up to the next
    /// CRLF, so the tail of that line is never parsed as a fresh one (IC-3).
    discarding: bool,
    wbuf: Vec<u8>,
    /// 2.5.7: a plain link nothing has been read from yet: its first bytes
    /// may be a TLS alert ("this port expects TLS")
    plain_first: bool,
    /// `pool::tls_sig` of the setting the plain link was dialed under
    plain_sig: u8,
    /// test-hooks only: keep what is queued instead of writing it, so a fuzz
    /// replay takes it all, in order (IrcConn::test_new sets it).
    #[cfg(feature = "test-hooks")]
    capture: bool,
}

/// The testnet's fuzz replays only (feature `test-hooks`, never a release):
/// a plain link over a socket the harness made that keeps what the bot sends
/// (nothing is written to the socket: a loopback read would race), and that
/// output, taken -- so the C and the Rust bot's IRC output can be compared
/// byte for byte (fuzz plan D5).
#[cfg(feature = "test-hooks")]
impl IrcConn {
    pub fn test_new(sock: mio::net::TcpStream, token: mio::Token) -> IrcConn {
        IrcConn {
            sock,
            token,
            tls: None,
            rbuf: Vec::new(),
            discarding: false,
            wbuf: Vec::new(),
            plain_first: false,
            plain_sig: 0,
            capture: true,
        }
    }

    /// Everything a capture link sent so far, in order, kept outside the
    /// link (a QUIT just before a disconnect is not lost with it).
    pub fn test_take_written() -> Vec<u8> {
        std::mem::take(&mut *IRC_CAPTURED.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

#[cfg(feature = "test-hooks")]
static IRC_CAPTURED: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

impl IrcConn {
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    fn queue(&mut self, data: &[u8]) -> io::Result<()> {
        if self.wbuf.len() + data.len() > IRC_WBUF_MAX {
            return Err(io::Error::other("send queue overflow"));
        }
        self.wbuf.extend_from_slice(data);
        #[cfg(feature = "test-hooks")]
        if self.capture {
            IRC_CAPTURED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .append(&mut self.wbuf);
            return Ok(());
        }
        self.flush()
    }

    fn flush(&mut self) -> io::Result<()> {
        let IrcConn {
            sock, tls, wbuf, ..
        } = self;
        let Some(tls) = tls else {
            return net::flush(sock, wbuf);
        };
        loop {
            if !wbuf.is_empty() {
                let n = tls.writer().write(wbuf)?;
                wbuf.drain(..n);
            }
            while tls.wants_write() {
                match tls.write_tls(sock) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                    Err(e) => return Err(e),
                }
            }
            if wbuf.is_empty() {
                return Ok(());
            }
        }
    }

    /// Pull whatever arrived into rbuf.
    fn read(&mut self) -> io::Result<ReadOutcome> {
        let IrcConn {
            sock, tls, rbuf, ..
        } = self;
        let Some(tls) = tls else {
            return net::read_available(sock, rbuf, IRC_RBUF_CAP);
        };
        let mut chunk = [0u8; 8192];
        loop {
            // Decrypted data first: rustls refuses more ciphertext while its
            // plaintext buffer is full.
            loop {
                if rbuf.len() >= IRC_RBUF_CAP {
                    return Ok(ReadOutcome::Full);
                }
                let want = chunk.len().min(IRC_RBUF_CAP - rbuf.len());
                match tls.reader().read(&mut chunk[..want]) {
                    Ok(0) => return Ok(ReadOutcome::Eof), // close_notify
                    Ok(n) => rbuf.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        return Ok(ReadOutcome::Eof);
                    }
                    Err(e) => return Err(e),
                }
            }
            match tls.read_tls(sock) {
                // EOF is reported by the reader above on the next pass.
                Ok(_) => {
                    tls.process_new_packets().map_err(io::Error::other)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(ReadOutcome::Drained),
                Err(e) => return Err(e),
            }
        }
    }
}

// ---- TLS -------------------------------------------------------------------

/// Review 9: the server's certificate is checked (the host's CA list, the name
/// it was dialled by) but never enforced: IRC networks run self-signed
/// certificates, and a bot must not lose its server over one.  The outcome
/// is recorded in LAST_VERIFY for tls_check_result, which logs it and keeps it for
/// `status`.  The bot is single-threaded and runs one IRC handshake at a
/// time, so one slot is enough.  The handshake signatures are still checked
/// against the presented certificate.
/// The verifier's marker for "there is no CA list": the verdict words it.
const NO_CAS: &str = "\0no CA certificates";

#[derive(Debug)]
struct SoftVerify {
    provider: Arc<CryptoProvider>,
    inner: Option<Arc<rustls::client::WebPkiServerVerifier>>,
}

/// What the verifier saw of a certificate: Ok, or why it failed in OpenSSL's
/// words, and the names the certificate carries (clean).
struct VerifyRec {
    result: Result<(), String>,
    names: String,
}

/// The last handshake's certificate check.
static LAST_VERIFY: std::sync::Mutex<Option<VerifyRec>> = std::sync::Mutex::new(None);

/// rustls' certificate errors in the words OpenSSL's X509_verify_cert_error_string
/// uses, so the log, the reports and the hub's detail read the same from a C
/// bot and a Rust bot.  Anything not mapped keeps rustls' own text.
fn openssl_words(
    e: &rustls::Error,
    name: &ServerName<'_>,
    end: &[u8],
    inter: &[CertificateDer<'_>],
) -> String {
    use rustls::CertificateError as C;
    let rustls::Error::InvalidCertificate(c) = e else {
        return e.to_string();
    };
    match c {
        C::UnknownIssuer => {
            // OpenSSL tells a lone self-signed certificate (18), a chain that
            // ends in one (19) and a missing issuer (20) apart
            let top = inter.last().map_or(end, |c| c.as_ref());
            if certder::self_issued(top) == Some(true) {
                if inter.is_empty() {
                    "self-signed certificate".into()
                } else {
                    "self-signed certificate in certificate chain".into()
                }
            } else {
                "unable to get local issuer certificate".into()
            }
        }
        C::Expired | C::ExpiredContext { .. } => "certificate has expired".into(),
        C::NotValidYet | C::NotValidYetContext { .. } => "certificate is not yet valid".into(),
        C::NotValidForName | C::NotValidForNameContext { .. } => match name {
            ServerName::IpAddress(_) => "IP address mismatch".into(),
            _ => "hostname mismatch".into(),
        },
        C::Revoked => "certificate revoked".into(),
        C::BadSignature => "certificate signature failure".into(),
        // webpki refuses a CA-flagged certificate as the server's before it looks
        // for an issuer; for a self-issued one OpenSSL says "self-signed certificate"
        _ if format!("{c:?}").contains("CaUsedAsEndEntity")
            && inter.is_empty()
            && certder::self_issued(end) == Some(true) =>
        {
            "self-signed certificate".into()
        }
        _ => e.to_string(),
    }
}

/// A failed handshake in OpenSSL's reason words (ERR_reason_error_string).
fn handshake_words(e: &rustls::Error) -> String {
    use rustls::Error as E;
    match e {
        // a plain-text greeting where a TLS record should be
        E::InvalidMessage(rustls::InvalidMessage::InvalidContentType) => {
            "wrong version number".into()
        }
        E::AlertReceived(a) => {
            use rustls::AlertDescription as A;
            match a {
                A::ProtocolVersion => "tlsv1 alert protocol version".into(),
                A::HandshakeFailure => "sslv3 alert handshake failure".into(),
                A::InternalError => "tlsv1 alert internal error".into(),
                A::AccessDenied => "tlsv1 alert access denied".into(),
                other => format!("tlsv1 alert {other:?}").to_lowercase(),
            }
        }
        E::PeerIncompatible(_) => "unsupported protocol".into(),
        other => other.to_string(),
    }
}

impl ServerCertVerifier for SoftVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = match &self.inner {
            Some(v) => v
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .map(|_| ())
                .map_err(|e| openssl_words(&e, server_name, end_entity.as_ref(), intermediates)),
            None => Err(NO_CAS.to_string()),
        };
        let names = pool_rec::tls_clean_names(
            &certder::names(end_entity.as_ref()),
            pool_rec::POOL_TLS_NAMES_MAX + 1,
        );
        if let Ok(mut slot) = LAST_VERIFY.lock() {
            *slot = Some(VerifyRec { result, names });
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Unit tests only: a root store (and "the SSL_CERT_FILE was unusable" flag)
/// that replaces the process-wide ca_certs choice, so one test process can
/// try several lists.  Not compiled into the daemon.
#[cfg(test)]
pub(crate) static TEST_CA: std::sync::Mutex<Option<(rustls::RootCertStore, bool)>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn test_roots() -> Option<rustls::RootCertStore> {
    TEST_CA.lock().ok()?.as_ref().map(|t| t.0.clone())
}
#[cfg(not(test))]
fn test_roots() -> Option<rustls::RootCertStore> {
    None
}

fn ca_explicit_bad() -> bool {
    #[cfg(test)]
    if let Some(t) = TEST_CA.lock().ok().and_then(|g| g.as_ref().map(|t| t.1)) {
        return t;
    }
    ca_certs::choice().src == ca_certs::CaSrc::ExplicitBad
}

fn tls_config() -> Option<Arc<ClientConfig>> {
    // unit tests build a fresh one each time (they swap the CA list)
    #[cfg(test)]
    let cfg = tls_config_build();
    #[cfg(not(test))]
    let cfg = {
        static CFG: std::sync::OnceLock<Option<Arc<ClientConfig>>> = std::sync::OnceLock::new();
        CFG.get_or_init(tls_config_build).clone()
    };
    cfg
}

fn tls_config_build() -> Option<Arc<ClientConfig>> {
    {
        // graviola asserts its CPU features on the first handshake; on a CPU
        // that lacks one, refuse TLS here (the connect fails and is logged)
        // instead of letting that assert take the whole bot down.
        if crate::updater::tls_cpu_missing().is_some() {
            return None;
        }
        // Also the process default, which is what ureq's rustls-no-provider
        // build reads for the updater's HTTPS fetches.
        let _ = rustls_graviola::default_provider().install_default();
        let provider = Arc::new(rustls_graviola::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SoftVerify {
                inner: {
                    // the one CA rule of ca_certs: the host's list; no usable list or an
                    // unusable SSL_CERT_FILE is an empty store, so nothing
                    // verifies
                    let roots = test_roots().unwrap_or_else(ca_certs::root_store);
                    rustls::client::WebPkiServerVerifier::builder_with_provider(
                        Arc::new(roots),
                        provider.clone(),
                    )
                    .build()
                    .ok()
                },
                provider,
            }))
            .with_no_client_auth();
        // No session resumption (TLS 1.3 tickets or TLS 1.2 ids/tickets): a
        // resumed handshake skips verify_server_cert, so the link would show
        // as unverified.  C never resumes; every handshake checks the cert.
        cfg.resumption = rustls::client::Resumption::disabled();
        Some(Arc::new(cfg))
    }
}

// ---- Server refusals ---------------------------------------------------------

/// Server text with control bytes (a lone CR or LF too) replaced by '?'.
fn refusal_sanitize(src: &str, cap: usize) -> String {
    let s: String = src
        .chars()
        .map(|c| {
            if (c as u32) < 0x20 || c as u32 == 0x7f {
                '?'
            } else {
                c
            }
        })
        .collect();
    trunc_string(&s, cap)
}

/// Lower-cased, '-' dropped: "K-Lined", "k-line" and "KLINE" all read "kline".
fn refusal_fold(src: &str) -> Vec<u8> {
    src.bytes()
        .filter(|&b| b != b'-')
        .map(|b| b.to_ascii_lowercase())
        .take(IRC_REFUSAL_LEN - 1)
        .collect()
}

fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// `needle` at a word start (not preceded by a letter), so "unbanned" does
/// not read as "banned".  Returns the position just past the match.
fn refusal_find(hay: &[u8], needle: &str) -> Option<usize> {
    let n = needle.as_bytes();
    let mut at = find_from(hay, n, 0);
    while let Some(p) = at {
        if p == 0 || !hay[p - 1].is_ascii_alphabetic() {
            return Some(p + n.len());
        }
        at = find_from(hay, n, p + 1);
    }
    None
}

/// A length such as "60 min", "2 hours", "1h30m" starting at the first digit
/// within 48 bytes.  Only a known unit counts; capped at IRC_BAN_STATED_MAX.
fn refusal_parse_duration(s: &[u8]) -> i64 {
    const UNITS: &[(&str, i64)] = &[
        ("s", 1),
        ("sec", 1),
        ("secs", 1),
        ("second", 1),
        ("seconds", 1),
        ("m", 60),
        ("min", 60),
        ("mins", 60),
        ("minute", 60),
        ("minutes", 60),
        ("h", 3600),
        ("hr", 3600),
        ("hrs", 3600),
        ("hour", 3600),
        ("hours", 3600),
        ("d", 86400),
        ("day", 86400),
        ("days", 86400),
        ("w", 604800),
        ("wk", 604800),
        ("week", 604800),
        ("weeks", 604800),
        ("mo", 2592000),
        ("month", 2592000),
        ("months", 2592000),
        ("y", 31536000),
        ("yr", 31536000),
        ("year", 31536000),
        ("years", 31536000),
    ];
    let mut p = 0usize;
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut skipped = 0;
    while at(p) != 0 && !at(p).is_ascii_digit() {
        skipped += 1;
        if skipped > 48 {
            return 0;
        }
        p += 1;
    }
    let mut total: i64 = 0;
    let mut pairs = 0;
    while pairs < 4 && at(p).is_ascii_digit() {
        pairs += 1;
        let mut n: i64 = 0;
        while at(p).is_ascii_digit() {
            if n < 1_000_000_000 {
                n = n * 10 + i64::from(at(p) - b'0');
            }
            p += 1;
        }
        while at(p) == b' ' {
            p += 1;
        }
        let mut word = Vec::new();
        while at(p).is_ascii_alphabetic() {
            if word.len() < 11 {
                word.push(at(p));
            }
            p += 1;
        }
        let unit = UNITS
            .iter()
            .find(|(w, _)| w.as_bytes() == word.as_slice())
            .map_or(0, |u| u.1);
        if unit == 0 {
            break;
        }
        total += n * unit;
        if total >= IRC_BAN_STATED_MAX {
            return IRC_BAN_STATED_MAX;
        }
        while at(p) == b' ' || at(p) == b',' {
            p += 1;
        }
    }
    total
}

fn refusal_classify(text: &str, ban_numeric: bool) -> (ServerBlockKind, i64) {
    const BAN_WORDS: &[&str] = &[
        "kline",
        "gline",
        "zline",
        "dline",
        "akill",
        "autokill",
        "banned",
        "not welcome",
    ];
    const THROTTLE_WORDS: &[&str] = &["throttl", "too fast", "too many"];
    let t = refusal_fold(text);
    // An oper KILL or the echo of our own QUIT is not a ban.
    if !ban_numeric
        && (find_from(&t, b"killed (", 0).is_some() || find_from(&t, b"(quit:", 0).is_some())
    {
        return (ServerBlockKind::None, 0);
    }
    let ban = ban_numeric || BAN_WORDS.iter().any(|w| refusal_find(&t, w).is_some());
    if ban {
        if let Some(after) = refusal_find(&t, "temporar").or_else(|| refusal_find(&t, "expire")) {
            let secs = refusal_parse_duration(&t[after..]);
            return if secs > 0 {
                (ServerBlockKind::BannedTemp, secs)
            } else {
                (ServerBlockKind::Banned, 0)
            };
        }
        return if refusal_find(&t, "permanent").is_some() {
            (ServerBlockKind::BannedPerm, 0)
        } else {
            (ServerBlockKind::Banned, 0)
        };
    }
    if THROTTLE_WORDS.iter().any(|w| refusal_find(&t, w).is_some()) {
        return (ServerBlockKind::Throttled, 0);
    }
    (ServerBlockKind::None, 0)
}

fn refusal_backoff(base: i64, strikes: i32, cap: i64) -> i64 {
    let mut s = base;
    let mut i = 1;
    while i < strikes && s < cap {
        s *= 2;
        i += 1;
    }
    s.min(cap)
}

fn fmt_secs(s: i64) -> String {
    if s >= 86400 {
        format!("{}d{}h", s / 86400, (s % 86400) / 3600)
    } else if s >= 3600 {
        format!("{}h{:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 && s % 60 != 0 {
        format!("{}m{:02}s", s / 60, s % 60)
    } else if s >= 60 {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

/// Record what the server said (465/463 numeric or ERROR); classified when
/// the link drops.
pub fn note_refusal(state: &mut BotState, text: &str, ban_numeric: bool) {
    let clean = refusal_sanitize(text, IRC_REFUSAL_LEN);
    if ban_numeric {
        state.irc_refusal_ban = true;
    }
    logm!(
        state,
        L_INFO,
        "[IRC] Server {}: {}\n",
        if ban_numeric {
            "refused registration"
        } else {
            "ERROR"
        },
        clean
    );
    // A 465 is usually followed by an ERROR; keep both for the classifier.
    let cap = IRC_REFUSAL_LEN;
    if !state.irc_refusal.is_empty() && state.irc_refusal.len() + 3 + 1 < cap {
        state.irc_refusal.push_str(" | ");
    }
    let room = cap - 1 - state.irc_refusal.len().min(cap - 1);
    let add = trunc(&clean, room + 1).to_string();
    state.irc_refusal.push_str(&add);
}

/// Classify what this link was told, once, as it goes down.
fn apply_refusal(state: &mut BotState) {
    if state.irc_refusal.is_empty() && !state.irc_refusal_ban {
        return;
    }
    let (kind, stated) = refusal_classify(&state.irc_refusal, state.irc_refusal_ban);
    if let Some(idx) = state
        .irc_server_idx
        .filter(|&i| i < state.server_list.len())
        && kind != ServerBlockKind::None
    {
        let now = now();
        let b = &mut state.server_blocks[idx];
        if b.strikes < 32 {
            b.strikes += 1;
        }
        let hold = match kind {
            ServerBlockKind::Throttled => {
                refusal_backoff(IRC_THROTTLE_BACKOFF, b.strikes, IRC_THROTTLE_BACKOFF_MAX)
            }
            ServerBlockKind::Banned => {
                refusal_backoff(IRC_BAN_BACKOFF, b.strikes, IRC_BAN_BACKOFF_MAX)
            }
            ServerBlockKind::BannedTemp => {
                // Honour the stated length, but never redial faster than
                // a throttle would.
                let floor = refusal_backoff(IRC_THROTTLE_BACKOFF, b.strikes, IRC_BAN_BACKOFF_MAX);
                (stated + IRC_BAN_GRACE).max(floor)
            }
            _ => 0,
        };
        b.kind = kind;
        b.until = if kind == ServerBlockKind::BannedPerm {
            0
        } else {
            now + hold
        };
        b.reason = state.irc_refusal.clone();
        let strikes = b.strikes;
        let srv = state.server_list[idx].clone();
        match kind {
            ServerBlockKind::BannedPerm => logm!(
                state,
                L_INFO,
                "[BAN] {}: PERMANENT ban - will not reconnect to it until restart, 'jump {}', or re-adding it.\n",
                srv,
                srv
            ),
            ServerBlockKind::BannedTemp => logm!(
                state,
                L_INFO,
                "[BAN] {}: temporary ban, server says {} - holding {} (strike {}).\n",
                srv,
                fmt_secs(stated),
                fmt_secs(hold),
                strikes
            ),
            _ => logm!(
                state,
                L_INFO,
                "[BAN] {}: {} - holding {} (strike {}).\n",
                srv,
                if kind == ServerBlockKind::Throttled {
                    "throttled"
                } else {
                    "banned, no length given"
                },
                fmt_secs(hold),
                strikes
            ),
        }
    }
    state.irc_refusal.clear();
    state.irc_refusal_ban = false;
}

/// 001: this server took us; forget any hold and strike count it had.
pub fn note_registered(state: &mut BotState) {
    let Some(idx) = state
        .irc_server_idx
        .filter(|&i| i < state.server_list.len())
    else {
        return;
    };
    if state.server_blocks[idx].strikes > 0 {
        let srv = state.server_list[idx].clone();
        logm!(state, L_INFO, "[BAN] {} accepted us; hold cleared.\n", srv);
    }
    // Keep last_dial: the R| pace gap still counts from this attempt if the
    // link is dropped quickly (review IC-4).
    let keep_dial = state.server_blocks[idx].last_dial;
    state.server_blocks[idx] = ServerBlock {
        last_dial: keep_dial,
        ..ServerBlock::default()
    };
}

pub fn server_block_clear(state: &mut BotState, idx: usize) {
    if idx < MAX_SERVERS {
        state.server_blocks[idx] = ServerBlock::default();
        state.irc_blocked_logged = false;
    }
}

/// "banned 42m", "throttled 55s", "banned, permanent", or "" if eligible.
pub fn server_block_desc(state: &BotState, idx: usize) -> String {
    let Some(b) = state.server_blocks.get(idx) else {
        return String::new();
    };
    if b.kind == ServerBlockKind::BannedPerm {
        return "banned, permanent".into();
    }
    if b.kind == ServerBlockKind::WrongNet && b.until > now() {
        return format!("wrong network: {}", trunc(&b.reason, 41));
    }
    let now = now();
    if b.kind == ServerBlockKind::None || b.until <= now {
        return String::new();
    }
    format!(
        "{} {}",
        match b.kind {
            ServerBlockKind::Throttled => "throttled",
            ServerBlockKind::Tls => "TLS refused",
            ServerBlockKind::NeedsTls => "needs TLS",
            _ => "banned",
        },
        fmt_secs(b.until - now)
    )
}

/// First slot at or after current_server_index (wrapping) that is not held.
fn pick_server(state: &mut BotState, now: i64) -> Option<usize> {
    let n = state.server_list.len();
    if n == 0 {
        return None;
    }
    let start = if state.current_server_index < n {
        state.current_server_index
    } else {
        0
    };
    let mut soonest = 0i64;
    let mut n = n;
    if !state.hubs.is_empty() && !pool::local_fallback(state) {
        // Hub-managed: the first slot in dial order that is free (pool.rs).
        let (pick, s) = pool::pick_slot(state, now);
        soonest = s;
        if let Some(p) = pick {
            state.irc_blocked_logged = false;
            return Some(p);
        }
        n = 0; // every slot held: the report below
    }
    for k in 0..n {
        let i = (start + k) % n;
        let b = &state.server_blocks[i];
        if b.kind == ServerBlockKind::BannedPerm {
            continue;
        }
        if b.kind != ServerBlockKind::None && b.until > now {
            if soonest == 0 || b.until < soonest {
                soonest = b.until;
            }
            continue;
        }
        state.irc_blocked_logged = false;
        return Some(i);
    }
    if !state.irc_blocked_logged {
        state.irc_blocked_logged = true;
        if soonest != 0 {
            logm!(
                state,
                L_INFO,
                "[BAN] Every configured server is refusing this bot; next attempt in {}.\n",
                fmt_secs(soonest - now)
            );
        } else {
            logm!(
                state,
                L_INFO,
                "[BAN] Every configured server has permanently banned this bot; not reconnecting to IRC until restarted.\n"
            );
        }
    }
    None
}

// ---- Link lifecycle ------------------------------------------------------------

pub fn disconnect(state: &mut BotState) {
    dial_abort(state); // a dial in flight goes with it
    state.overlong_nick.clear();
    state.overlong_since = 0;
    // Last chance for queued lines (a parting PRIVMSG, a restart notice) to
    // go out on whatever credit is left; a write error here already
    // disconnected.
    if state.status & S_CONNECTED != 0 && state.irc.is_some() {
        sendq::drain(state);
        if state.status & S_CONNECTED == 0 && state.irc.is_none() {
            return;
        }
    }
    apply_refusal(state);
    if let Some(mut conn) = state.irc.take() {
        // QUIT first so the server drops the nick now rather than at
        // ping-timeout.
        if state.status & S_CONNECTED != 0 {
            let _ = conn.queue(b"QUIT :bye\r\n");
        }
        if let Some(tls) = conn.tls.as_mut() {
            tls.send_close_notify();
            let _ = conn.flush();
        }
        let _ = state.registry.deregister(&mut conn.sock);
        let _ = conn.sock.shutdown(std::net::Shutdown::Both);
    }
    state.status = 0;
    sendq::clear(state);
    chanlive::isupport_reset(state);
    state.net_check = 0; // the next link is checked afresh
    // 2.5.5 F1: a mask this link never verified is not carried to the next
    // (its own 352 says what the next server shows).
    if state.own_mask_held {
        state.actual_hostname.clear();
        state.actual_hostname_ts = 0;
        state.own_mask_held = false;
    }
    pool::link_note(state, "down", None);
    channel::join_gate_irc_down(state);
    channel::reset_status(state);
}

/// True if `line` is exactly one IRC line: ends in "\r\n", no CR, LF or NUL
/// before that.
fn is_single_line(line: &str) -> bool {
    let b = line.as_bytes();
    b.len() >= 2
        && b[b.len() - 2] == b'\r'
        && b[b.len() - 1] == b'\n'
        && !b[..b.len() - 2]
            .iter()
            .any(|&c| c == b'\r' || c == b'\n' || c == 0)
}

/// irc_printf(): send one formatted line ("...\r\n").  One command per call,
/// always: a line with an embedded break or no terminator is refused.
pub fn irc_printf(state: &mut BotState, line: &str) -> i32 {
    if state.status & S_CONNECTED == 0 && state.dcc_reply.is_none() {
        return -1;
    }
    if line.len() >= MAX_BUFFER || !is_single_line(line) {
        let verb_len = line.find([' ', '\r', '\n']).unwrap_or(line.len()).min(16);
        logm!(
            state,
            L_INFO,
            "[IRC] Refused to send {} line: embedded line break or no terminator\n",
            trunc(line, verb_len + 1)
        );
        return -1;
    }
    if state.a2r.active
        && let Some(r) = a2r_seal_reply(state, line)
    {
        return r;
    }
    send_line(state, line)
}

/// The formatted line of `ircf!`: written into one buffer allocated at
/// MAX_BUFFER and never regrown, so no prefix of a ~A2S reply's plaintext is
/// freed unwiped (C formats into a wiped stack buffer).  A line that would
/// not fit keeps the prefix that fits and is padded with spaces to
/// MAX_BUFFER bytes: irc_printf refuses it, logging the same verb as the
/// full line would have.
struct IrcLine {
    buf: zeroize::Zeroizing<String>,
    over: bool,
}

impl std::fmt::Write for IrcLine {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.over {
            return Ok(());
        }
        let room = MAX_BUFFER - self.buf.len();
        if s.len() <= room {
            self.buf.push_str(s);
        } else {
            let mut cut = room;
            while !s.is_char_boundary(cut) {
                cut -= 1;
            }
            self.buf.push_str(&s[..cut]);
            self.over = true;
        }
        Ok(())
    }
}

/// format! for `ircf!`, into an [`IrcLine`] buffer (see there).
pub fn irc_fmt(args: std::fmt::Arguments<'_>) -> zeroize::Zeroizing<String> {
    let mut w = IrcLine {
        buf: zeroize::Zeroizing::new(String::with_capacity(MAX_BUFFER)),
        over: false,
    };
    let _ = std::fmt::Write::write_fmt(&mut w, args);
    if w.over {
        while w.buf.len() < MAX_BUFFER {
            w.buf.push(' ');
        }
    }
    w.buf
}

/// `ircf!(state, "FMT\r\n", args...)` -- irc_printf with format!.
#[macro_export]
macro_rules! ircf {
    // Zeroizing and never regrown (irc_fmt): a ~A2S reply's plaintext is
    // wiped once the line is sent (sealed or not), as C wipes irc_printf's
    // buffer (review 2026-10-25 L1).
    ($st:expr, $($arg:tt)*) => {
        $crate::irc_client::irc_printf($st, &$crate::irc_client::irc_fmt(format_args!($($arg)*)))
    };
}

/// While a ~A2S command runs, its replies to the asker leave as ~A2R frames
/// ("<seq>:<more>:<text>" sealed under the command's reply key, the text cut
/// into A2R_TEXT_MAX-byte pieces).  CTCP stays plain.  None for any other
/// line; else the last send's result.
fn a2r_seal_reply(state: &mut BotState, line: &str) -> Option<i32> {
    let verb = if line.starts_with("PRIVMSG ") {
        "PRIVMSG"
    } else if line.starts_with("NOTICE ") {
        "NOTICE"
    } else {
        return None;
    };
    let lb = line.as_bytes();
    let vl = verb.len() + 1;
    let nick = state.a2r.nick.clone();
    let nl = nick.len();
    let head = vl + nl + 2;
    if lb.len() < head + 2
        || &lb[vl..vl + nl] != nick.as_bytes()
        || &lb[vl + nl..vl + nl + 2] != b" :"
    {
        return None;
    }
    let text = &lb[head..lb.len() - 2];
    if text.first() == Some(&0x01) {
        return None;
    }
    let tlen = text.len();
    let mut ret;
    let mut off = 0usize;
    loop {
        let mut cut = tlen - off;
        if cut > A2R_TEXT_MAX {
            cut = A2R_TEXT_MAX;
            while cut > 1 && (text[off + cut] & 0xC0) == 0x80 {
                cut -= 1;
            }
        }
        let more = if off + cut < tlen { 1 } else { 0 };
        let mut pt = zeroize::Zeroizing::new(format!("{}:{}:", state.a2r.seq, more).into_bytes());
        let frame = if pt.len() + cut <= A2R_PT_MAX {
            pt.extend_from_slice(&text[off..off + cut]);
            crypto::reply_seal(&state.a2r.key, &state.a2r.aad, &pt)
        } else {
            None
        };
        drop(pt);
        let Some(frame) = frame else {
            logm!(
                state,
                L_INFO,
                "[CMD] Could not seal a reply to {}; the rest of it is dropped\n",
                nick
            );
            return Some(-1);
        };
        let out = format!("{} {} :~A2R {}\r\n", verb, nick, crypto::b64_encode(&frame));
        if out.len() >= 640 {
            return Some(-1);
        }
        ret = send_line(state, &out);
        if ret < 0 {
            return Some(ret);
        }
        state.a2r.seq += 1;
        off += cut;
        if off >= tlen {
            break;
        }
    }
    Some(ret)
}

/// PING or PONG as the command of a finished line (either direction), for
/// HIDEPINGPONG.  A CTCP PING rides inside PRIVMSG and never matches.
fn line_is_keepalive(line: &str) -> bool {
    let mut l = line.trim_start_matches(' ');
    if l.starts_with(':') {
        l = l.find(' ').map_or("", |i| &l[i..]).trim_start_matches(' ');
    }
    let b = l.as_bytes();
    if b.len() < 4
        || !(b[..4].eq_ignore_ascii_case(b"PING") || b[..4].eq_ignore_ascii_case(b"PONG"))
    {
        return false;
    }
    matches!(b.get(4), None | Some(b' ') | Some(b':') | Some(b'\r'))
}

/// One finished line to the server -- or down a DCC chat for a reply to a
/// command that came from one, even while the IRC link is down.  Lines for
/// the server go through the paced send queue (sendq.rs).
fn send_line(state: &mut BotState, line: &str) -> i32 {
    if dcc::divert_reply(state, line) {
        return line.len() as i32;
    }
    if state.status & S_CONNECTED == 0 {
        return -1;
    }
    sendq::enqueue(state, line.as_bytes())
}

/// The write itself, for a line the send queue has decided may go now.  A
/// write error drops the link (which also empties the queue).
pub fn write_raw(state: &mut BotState, line: &[u8]) -> i32 {
    if state.status & S_CONNECTED == 0 {
        return -1;
    }
    if !HIDEPINGPONG || !line_is_keepalive(&String::from_utf8_lossy(line)) {
        let s = zeroize::Zeroizing::new(String::from_utf8_lossy(line).into_owned());
        state.log.log_raw(&state.isup, "[RAW_SEND] ", &s);
    }
    let res = match state.irc.as_mut() {
        Some(c) => c.queue(line),
        None => return -1,
    };
    match res {
        Ok(_) => line.len() as i32,
        Err(_) => {
            let tls = state.irc.as_ref().is_some_and(|c| c.is_tls());
            logm!(
                state,
                L_INFO,
                "[INFO] Lost connection to server ({}write error).\n",
                if tls { "SSL " } else { "" }
            );
            // Nothing queued can be written to a dead link: empty the queue
            // first so disconnect()'s last-chance drain does not retry.
            sendq::clear(state);
            if state.irc.as_ref().is_some_and(|c| c.plain_first) && !state.irc_attempt_ok {
                plain_closed_first(state);
            }
            disconnect(state);
            -1
        }
    }
}

/// Dial the next eligible server: its stored port, else 6667 (IC-6: no fallback).
/// Port 6697 is TLS.
pub fn connect(state: &mut BotState) {
    if state.irc.is_some() || state.irc_dial.is_some() {
        return;
    }
    let attempt_now = now();
    // 'jump <host>' to a host outside a hub-managed bot's pool: once, no slot.
    let once = !state.jump_once.is_empty();
    // 'jump <server>': that slot, once
    let jumped = state
        .jump_slot1
        .checked_sub(1)
        .filter(|&j| j < state.server_list.len());
    state.jump_slot1 = 0;
    // The last attempt never registered (refused, unreachable, dropped before
    // 001): the load-based pick passes over that slot for POOL_FAIL_AVOID.
    if !state.irc_attempt_ok
        && let Some(i) = state.irc_server_idx
        && i < state.server_list.len()
        && i < state.server_blocks.len()
        && state.last_irc_attempt != 0
        && state.server_blocks[i].last_fail < state.last_irc_attempt
    {
        state.server_blocks[i].last_fail = attempt_now;
    }
    let managed =
        !state.hubs.is_empty() && !once && jumped.is_none() && !state.server_list.is_empty();
    // Hub-managed: hub first, then IRC.  After start the bot waits up to
    // HUB_SYNC_WAIT for its hub's config (channels, bans, trusted bots, the
    // pool and its R| server order, all current before the first JOIN) --
    // only while a hub link is coming up or up, or the round's next hub is
    // about to be dialed: a bot whose hubs all fail must not stay off IRC
    // (test_80 restart storm).  2.5.5: the hub's pool with no R| yet waits
    // too -- a bot added a moment ago gets its first config before the hubs
    // computed its order (2 s debounce), and dialing by HRW then could put a
    // host over maxperhost before the order says so.
    if managed
        && (!state.hub_cfg_synced || (!state.pool.is_empty() && !state.pool_order_known))
        && attempt_now - state.bot_start_time < HUB_SYNC_WAIT
        && (state.hub_connecting || state.hub_connected || state.hub_retry_delay == 0)
    {
        return;
    }
    // Before each dial: with an order, the bot's turn -- slot k of m bots of
    // this host that share a first server dials only at a second t with
    // t % (m * gap) == k * gap (one host, one clock: two of them never dial
    // closer than the gap); alone in its group (most bots) at once.  With no
    // order: while a hub link is up or coming up (an older hub sends none;
    // a new one's is on its way) the old 0..5 s jitter; with no hub link at
    // all a random 0..29 s, so bots of one host that start together do not
    // burst one server.  A new order clears a wait drawn before it.
    // A bot move (D6, RPL-2) keeps the slot wait and the pace gap: one host's
    // bots moved to the same server dial a gap apart.  An operator `jump`
    // stays immediate.  A moved bot's pending slot is kept while it waits.
    let moved = jumped.is_some() && state.jump_why == "move";
    let hub_managed = !state.hubs.is_empty() && !once && !state.server_list.is_empty();
    if managed || (moved && hub_managed) {
        if state.pool_dial_at == 0 {
            let wait = if state.pool_order_known {
                let o = &state.pool_order;
                if o.slots > 1 && o.gap > 0 {
                    let period = i64::from(o.slots) * i64::from(o.gap);
                    let at = attempt_now % period;
                    (i64::from(o.slot) * i64::from(o.gap) - at + period) % period
                } else {
                    0
                }
            } else if state.hub_connected || state.hub_connecting {
                crypto::random_index(POOL_DIAL_JITTER as usize) as i64
            } else {
                crypto::random_index(POOL_NO_ORDER_JITTER as usize) as i64
            };
            state.pool_dial_at = attempt_now + wait;
            if state.pool_dial_at > attempt_now {
                if moved {
                    state.jump_slot1 = jumped.map_or(0, |j| j + 1);
                }
                return;
            }
        } else if attempt_now < state.pool_dial_at {
            if moved {
                state.jump_slot1 = jumped.map_or(0, |j| j + 1);
            }
            return;
        }
        state.pool_dial_at = 0;
    }
    if moved
        && hub_managed
        && state.pool_order_known
        && state.pool_order.gap > 0
        && let Some(j) = jumped
        && let Some(b) = state.server_blocks.get(j)
        && b.last_dial != 0
        && attempt_now - b.last_dial < i64::from(state.pool_order.gap)
    {
        state.jump_slot1 = j + 1; // the pace gap: try again at the next tick
        return;
    }
    let pick = if once {
        None
    } else if jumped.is_some() {
        jumped
    } else {
        pick_server(state, attempt_now)
    };
    if pick.is_none() && !once {
        // Hub-managed with nothing to dial (server pool plan §5.6): stay
        // linked to the hub and wait; servers_rebuild logged the start, this
        // repeats it hourly.
        if !state.hubs.is_empty()
            && state.server_list.is_empty()
            && attempt_now - state.pool_idle_warned >= POOL_IDLE_WARN_EVERY
        {
            state.pool_idle_warned = attempt_now;
            pool::idle_warn(state);
        }
        return; // everything held; pick_server logged why
    }
    pool::dial_why(state, pick, once, jumped, attempt_now);
    state.irc_attempt_ok = false; // set again by 001
    if let Some(p) = pick {
        state.current_server_index = p;
    }
    state.irc_server_idx = pick;
    // Counted as on this entry before the dial, so other bots picking now see
    // it (plan §5.3).
    let entry = pick
        .and_then(|p| state.dial_uuid.get(p).cloned())
        .unwrap_or_default();
    pool::link_note(state, "connecting", Some(&entry));
    if let Some(p) = pick
        && let Some(b) = state.server_blocks.get_mut(p)
    {
        b.last_dial = attempt_now; // the pace gap
    }
    state.last_irc_attempt = attempt_now;
    state.irc_refusal.clear();
    state.irc_refusal_ban = false;
    state.nick_refused.clear();

    let server_str = trunc_string(
        match pick {
            Some(p) => &state.server_list[p],
            None => &state.jump_once,
        },
        crate::pool_rec::POOL_HOST_MAX + 16,
    );
    state.jump_once.clear();
    // host[:port], or [v6] / [v6]:port: a bracketed literal's own ':'s are
    // not the port separator, and the resolver wants it without the brackets.
    let (host, port): (&str, Option<&str>) = if server_str.starts_with('[') {
        match server_str.find(']') {
            Some(rb) => (&server_str[1..rb], server_str[rb + 1..].strip_prefix(':')),
            None => (server_str.as_str(), None),
        }
    } else {
        match server_str.rfind(':') {
            Some(i) => (&server_str[..i], Some(&server_str[i + 1..])),
            None => (server_str.as_str(), None),
        }
    };
    // IC-6: the admin's port, else 6667; never another port behind it
    let ports: Vec<&str> = match port.filter(|p| !p.is_empty()) {
        Some(p) => vec![p],
        None => vec!["6667"],
    };
    if host.len() >= 256 {
        // > POOL_HOST_MAX: never from a valid entry
        logm!(state, L_INFO, "[WARN] Server name too long; skipped.\n");
        // move on, or pick() picks this same slot every attempt (IC-5)
        if !once {
            state.current_server_index += 1;
        }
        return;
    }

    let vhost = match net::vhost_addr(&state.vhost) {
        Some(Ok(ip)) => Some(ip),
        Some(Err(())) => {
            logm!(
                state,
                L_INFO,
                "[WARN] Invalid VHOST IP '{}'. Ignoring.\n",
                state.vhost
            );
            None
        }
        None => None,
    };

    // 2.5.7: how this slot is dialed (its J| record; none: 6697 "checking",
    // any other port plain), and the pool entry reports are about
    let slot = if once { None } else { pick };
    let first_port: i32 = ports[0].parse().unwrap_or(0);
    let tlsm = pool::slot_tls(state, slot, host, first_port);
    let entry_uuid = match pick {
        Some(p) if !once && pool::entry_of_slot(state, Some(p)).is_some() => {
            state.dial_uuid.get(p).cloned().unwrap_or_default()
        }
        _ => String::new(),
    };
    state.irc_dial = Some(IrcDial {
        rid: 0,
        tlsm,
        slot,
        entry: entry_uuid,
        tls_refused: 0,
        tls_reason: String::new(),
        host: host.to_string(),
        ports: ports.iter().map(|p| p.to_string()).collect(),
        port_idx: None,
        addrs: Vec::new(),
        next: 0,
        fam_skip: 0,
        fam_ok: 0,
        vhost,
        conn: None,
        tls: None,
        started: 0,
    });
    dial_next(state);
    if !once {
        state.current_server_index += 1;
    }
}

/// Review 16: the IRC dial in flight (C irc_client.c `g_dial`).  connect()
/// picks the server and starts it: each address of the server's port (the
/// one the admin stored, else 6667; IC-6: no 6697 fallback) gets a
/// non-blocking connect, and port 6697 (TLS) then a non-blocking handshake, both driven by poll events on the
/// dial's token and bounded per step by dial_tick (CONNECT_TIMEOUT_SECS a
/// connect, TLS_HANDSHAKE_TIMEOUT the handshake).  The blocking connect froze
/// the bot up to 10 s per dead address.  state.irc stays None until the link
/// is up, so nothing else sees a half-open one.  Name resolution runs on a
/// resolver thread (bot_resolve.rs, 2.5.7): the dial waits for its answer with
/// `rid` set, bounded by bot_resolve::WAIT_SECS; an IP literal needs no lookup
/// and is answered on the spot.
pub struct IrcDial {
    /// the port's name lookup on a resolver thread (bot_resolve), 0 = none
    rid: u64,
    /// 2.5.7: the TLS setting of the slot being dialed
    tlsm: SlotTls,
    /// the slot dialed, None for a jump outside the list
    slot: Option<usize>,
    /// its pool entry (reports), "" = none
    entry: String,
    /// addresses whose TLS failed or was refused this attempt
    tls_refused: i32,
    /// the last one's reason
    tls_reason: String,
    host: String,
    ports: Vec<String>,
    /// ports[port_idx] is the port being tried.
    port_idx: Option<usize>,
    /// Its addresses; addrs[next..] still to try.
    addrs: Vec<std::net::SocketAddr>,
    next: usize,
    /// This port's addresses outside / inside the vhost's family (2.5.5 C6).
    fam_skip: usize,
    fam_ok: usize,
    vhost: Option<std::net::IpAddr>,
    /// The address in flight: its socket (registered) and token.
    conn: Option<(mio::net::TcpStream, mio::Token, std::net::SocketAddr)>,
    /// Some: the connect is done and the TLS handshake is running.
    tls: Option<Box<ClientConnection>>,
    /// When the current step began.
    pub(crate) started: i64,
}

/// Close the address in flight (and its half-done TLS session).
fn dial_drop(state: &mut BotState) {
    let Some(d) = state.irc_dial.as_mut() else {
        return;
    };
    d.tls = None;
    if let Some((mut sock, _, _)) = d.conn.take() {
        let _ = state.registry.deregister(&mut sock);
    }
}

/// Start a connect to the next address that takes one, resolving the next
/// port when this one's run out; nothing left: the attempt is over.
fn dial_next(state: &mut BotState) {
    loop {
        let Some(d) = state.irc_dial.as_mut() else {
            return;
        };
        if d.next < d.addrs.len() {
            let addr = d.addrs[d.next];
            d.next += 1;
            let vhost = d.vhost;
            if let Some(v) = vhost
                && v.is_ipv4() != addr.is_ipv4()
            {
                d.fam_skip += 1;
                continue;
            }
            d.fam_ok += 1;
            let sock = match net::new_socket(&addr, vhost) {
                Ok(s) => s,
                Err(e) if vhost.is_some() => {
                    logm!(
                        state,
                        L_INFO,
                        "[WARN] Failed to bind VHOST {}: {}\n",
                        state.vhost,
                        e
                    );
                    continue;
                }
                Err(_) => continue,
            };
            let Ok(mut sock) = net::start_connect(sock, &addr) else {
                continue;
            };
            let token = state.new_token(net::SLOT_IRC);
            if state
                .registry
                .register(&mut sock, token, net::INTEREST)
                .is_err()
            {
                continue;
            }
            if let Some(d) = state.irc_dial.as_mut() {
                d.conn = Some((sock, token, addr));
                d.tls = None;
                d.started = now();
            }
            return;
        }
        // 2.5.5 C6: a vhost of one family and a server with addresses only in
        // the other would otherwise end the attempt with no word at all.
        let warn = match (d.port_idx, d.vhost) {
            (Some(pi), Some(v)) if d.fam_skip > 0 && d.fam_ok == 0 => Some((
                d.host.clone(),
                d.ports[pi].clone(),
                if v.is_ipv6() { "IPv6" } else { "IPv4" },
            )),
            _ => None,
        };
        d.fam_skip = 0;
        d.fam_ok = 0;
        let idx = d.port_idx.map_or(0, |i| i + 1);
        if let Some((h, p, fam)) = warn {
            logm!(
                state,
                L_INFO,
                "[WARN] {}:{} has no {} address for VHOST {}: skipped\n",
                h,
                p,
                fam,
                state.vhost
            );
        }
        let Some(d) = state.irc_dial.as_mut() else {
            return;
        };
        if idx >= d.ports.len() {
            dial_attempt_end(state);
            state.irc_dial = None;
            return;
        }
        d.port_idx = Some(idx);
        d.addrs.clear();
        d.next = 0;
        let (host, port) = (d.host.clone(), d.ports[idx].clone());
        logm!(
            state,
            L_INFO,
            "[INFO] Attempting to connect to {}:{}...\n",
            host,
            port
        );
        if !dial_resolve_begin(state) {
            return; // the lookup's answer starts the connects
        }
    }
}

/// The addresses of the port now in ports[port_idx]: a literal at once, a name
/// on a resolver thread.  True = d.addrs is set (empty when the lookup could
/// not start); false = the answer is awaited (d.rid).
fn dial_resolve_begin(state: &mut BotState) -> bool {
    let Some(d) = state.irc_dial.as_mut() else {
        return true;
    };
    let port = d.port_idx.map(|i| d.ports[i].clone()).unwrap_or_default();
    d.addrs.clear();
    d.next = 0;
    if bot_resolve::literal(&d.host) {
        d.addrs = bot_resolve::numeric(&d.host, &port).unwrap_or_default();
        return true;
    }
    d.rid = bot_resolve::start(bot_resolve::Class::Irc, &d.host, &port);
    if d.rid == 0 {
        let host = d.host.clone();
        logm!(
            state,
            L_INFO,
            "[WARN] Cannot start a lookup of {}: skipped\n",
            host
        );
        return true;
    }
    d.started = now();
    false
}

/// The resolver's answer for the port in flight, or its bound: on with the
/// dial.  Called every tick.
fn dial_resolve_poll(state: &mut BotState) {
    let Some(d) = state.irc_dial.as_mut() else {
        return;
    };
    if d.rid == 0 {
        return;
    }
    match bot_resolve::take(d.rid) {
        bot_resolve::Take::Running => {
            if now() - d.started <= bot_resolve::WAIT_SECS {
                return;
            }
            bot_resolve::cancel(d.rid);
            let host = d.host.clone();
            logm!(
                state,
                L_INFO,
                "[WARN] DNS lookup of {} timed out after {} seconds.\n",
                host,
                bot_resolve::WAIT_SECS
            );
        }
        bot_resolve::Take::Done(Ok(addrs)) => {
            d.addrs = addrs;
            d.next = 0;
        }
        // a failed lookup: no addresses, the next port or the end of the attempt
        bot_resolve::Take::Done(Err(_)) | bot_resolve::Take::Unknown => {}
    }
    if let Some(d) = state.irc_dial.as_mut() {
        d.rid = 0;
    }
    dial_next(state);
}

/// The slot's TLS setting is no longer the one (`sig`) a dial or plain connect
/// used: a pool or setting push corrected it meanwhile, so a hold would belong
/// to the old one.
fn setting_changed(state: &BotState, idx: usize, sig: u8) -> bool {
    pool::slot_tls_sig(state, idx).is_some_and(|now| now != sig)
}

/// The attempt is over with no link: when TLS failed or was refused on any
/// address, the slot is held (300 s, doubling to an hour per strike; cleared
/// by the next 001), so a bad certificate is not redialed fast.
fn dial_attempt_end(state: &mut BotState) {
    let Some(d) = state.irc_dial.as_mut() else {
        return;
    };
    if d.tls_refused <= 0 {
        return;
    }
    let n = d.tls_refused;
    d.tls_refused = 0;
    let reason = d.tls_reason.clone();
    let sig = pool::tls_sig(&d.tlsm);
    // the slot as the list is now: a pool or order push during the dial moved
    // it (servers_rebuild follows irc_server_idx; None = a one-off dial)
    let Some(idx) = d
        .slot
        .and(state.irc_server_idx)
        .filter(|&i| i < state.server_list.len() && i < state.server_blocks.len())
    else {
        return;
    };
    if setting_changed(state, idx, sig) {
        return; // corrected during the dial: no hold
    }
    let b = &mut state.server_blocks[idx];
    let strikes = if b.kind == ServerBlockKind::Tls && b.strikes < 32 {
        b.strikes + 1
    } else {
        1
    };
    let mut hold = TLS_HOLD_BASE;
    for _ in 1..strikes {
        if hold >= TLS_HOLD_MAX {
            break;
        }
        hold *= 2;
    }
    hold = hold.min(TLS_HOLD_MAX);
    b.kind = ServerBlockKind::Tls;
    b.tls_sig = sig;
    b.strikes = strikes;
    b.until = now() + hold;
    b.reason = trunc_string(&reason, pool_rec::POOL_TLS_REASON_MAX);
    let name = state.server_list[idx].clone();
    logm!(
        state,
        L_INFO,
        "[WARN] {}: TLS failed on {} address{} ({}): skipped for {} (strike {})\n",
        name,
        n,
        if n == 1 { "" } else { "es" },
        reason,
        fmt_secs(hold),
        strikes
    );
}

/// One address's TLS failed or was refused: counted, and when TLS_ADDR_MAX
/// have gone the attempt's other addresses are not tried.
fn dial_tls_refused(state: &mut BotState, reason: &str) {
    if let Some(d) = state.irc_dial.as_mut() {
        d.tls_refused += 1;
        d.tls_reason = trunc_string(reason, pool_rec::POOL_TLS_REASON_MAX);
    }
    dial_drop(state);
    if let Some(d) = state.irc_dial.as_mut()
        && d.tls_refused >= TLS_ADDR_MAX
    {
        d.next = d.addrs.len();
    }
    dial_next(state);
}

/// A poll event on the dial's token.
fn dial_event(state: &mut BotState) {
    let Some(d) = state.irc_dial.as_mut() else {
        return;
    };
    if d.tls.is_none() {
        // The connect: done once the socket has a peer, failed on an error.
        let Some((sock, _, addr)) = d.conn.as_ref() else {
            return;
        };
        let addr = *addr;
        match sock.take_error() {
            Ok(None) => {}
            _ => {
                dial_drop(state);
                dial_next(state);
                return;
            }
        }
        if sock.peer_addr().is_err() {
            return; // still in flight
        }
        // 2.5.7: the slot's setting decides, on any port
        if d.tlsm.mode == PoolTlsMode::Off {
            logm!(state, L_INFO, "[INFO] Insecure connection established.\n");
            dial_up(state);
            return;
        }
        let host = d.host.clone();
        let conn = tls_config().and_then(|cfg| {
            let name = ServerName::try_from(host)
                .unwrap_or_else(|_| ServerName::IpAddress(addr.ip().into()));
            ClientConnection::new(cfg, name).ok()
        });
        let Some(conn) = conn else {
            dial_tls_unusable(state);
            return;
        };
        if let Ok(mut slot) = LAST_VERIFY.lock() {
            *slot = None;
        }
        if let Some(d) = state.irc_dial.as_mut() {
            d.tls = Some(Box::new(conn));
            d.started = now();
        }
    }
    // The TLS handshake: as far as the socket lets it go.
    let Some(d) = state.irc_dial.as_mut() else {
        return;
    };
    let (Some((sock, _, _)), Some(tls)) = (d.conn.as_mut(), d.tls.as_mut()) else {
        return;
    };
    match tls_step(sock, tls) {
        Ok(true) => dial_tls_done(state),
        Ok(false) => {}
        Err(why) => dial_tls_error(state, &why),
    }
}

/// What the certificate check says of the handshake that just finished (C
/// `tls_verdict_t`).
struct Verdict {
    /// a certificate, a CA list, a good chain, the right name
    ok: bool,
    /// no CA certificates on this host: neither good nor bad
    noca: bool,
    reason: String,
    names: String,
}

fn tls_verdict() -> Verdict {
    let rec = LAST_VERIFY.lock().ok().and_then(|mut s| s.take());
    let Some(r) = rec else {
        return Verdict {
            ok: false,
            noca: false,
            reason: "no certificate".into(),
            names: String::new(),
        };
    };
    match r.result {
        Ok(()) => Verdict {
            ok: true,
            noca: false,
            reason: "ok".into(),
            names: r.names,
        },
        Err(w) if w == NO_CAS => Verdict {
            ok: false,
            noca: true,
            reason: if ca_explicit_bad() {
                "SSL_CERT_FILE is not usable".into()
            } else {
                "no CA certificates on this host".into()
            },
            names: r.names,
        },
        Err(w) => Verdict {
            ok: false,
            noca: false,
            reason: trunc_string(&w, pool_rec::POOL_TLS_REASON_MAX),
            names: r.names,
        },
    }
}

/// The handshake is done.  Whatever the setting, the verdict is reported;
/// verify refuses a certificate that is not good before a byte of IRC goes
/// out (the name's next address, then the next server); noverify and
/// "checking" accept it and keep the result for `status`.
fn dial_tls_done(state: &mut BotState) {
    let v = tls_verdict();
    let (host, port0, entry, mode, checking) = {
        let Some(d) = state.irc_dial.as_ref() else {
            return;
        };
        (
            d.host.clone(),
            d.ports.first().cloned().unwrap_or_default(),
            d.entry.clone(),
            d.tlsm.mode,
            d.tlsm.checking,
        )
    };
    let kind = if v.ok {
        "tlsok"
    } else if v.noca {
        "tlsnoca"
    } else {
        "tlsbad"
    };
    pool::tls_report(state, &entry, kind, &v.reason, &v.names);
    let names = if v.names.is_empty() {
        String::new()
    } else {
        format!("; names: {}", v.names)
    };
    if mode == PoolTlsMode::Verify && !v.ok {
        logm!(
            state,
            L_INFO,
            "[WARN] TLS certificate of {}:{} NOT accepted ({}{}): tls is verify, so nothing was sent\n",
            host,
            port0,
            v.reason,
            names
        );
        dial_tls_refused(state, &v.reason);
        return;
    }
    logm!(state, L_INFO, "[INFO] Secure TLS connection established.\n");
    state.irc_tls_verified = v.ok;
    state.irc_tls_why = trunc_string(&v.reason, 96);
    if v.ok {
        logm!(
            state,
            L_INFO,
            "[INFO] TLS certificate of {} verified.\n",
            host
        );
    } else {
        logm!(
            state,
            L_INFO,
            "[WARN] TLS certificate of {} NOT verified ({}{}): the link is encrypted, but the server's identity is unchecked{}\n",
            host,
            v.reason,
            names,
            if checking {
                " (no tls setting yet: checking)"
            } else {
                ""
            }
        );
    }
    dial_up(state);
}

/// The handshake failed outright (a plain server on a TLS setting, a bad
/// protocol): reported, counted, the name's next address.
fn dial_tls_error(state: &mut BotState, why: &str) {
    let (host, port0, entry) = {
        let Some(d) = state.irc_dial.as_ref() else {
            return;
        };
        (
            d.host.clone(),
            d.ports.first().cloned().unwrap_or_default(),
            d.entry.clone(),
        )
    };
    let why = if why.is_empty() {
        "TLS handshake failed".to_string()
    } else {
        trunc_string(
            &format!("TLS handshake failed: {why}"),
            pool_rec::POOL_TLS_REASON_MAX,
        )
    };
    logm!(state, L_INFO, "[WARN] {}:{}: {}\n", host, port0, why);
    pool::tls_report(state, &entry, "tlserr", &why, "");
    dial_tls_refused(state, &why);
}

/// One pass of a non-blocking TLS handshake: Ok(true) done, Ok(false) the
/// socket would block, Err on a failure or EOF.
fn tls_step(sock: &mut mio::net::TcpStream, tls: &mut ClientConnection) -> Result<bool, String> {
    loop {
        while tls.wants_write() {
            match tls.write_tls(sock) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        if !tls.is_handshaking() {
            return Ok(true);
        }
        match tls.read_tls(sock) {
            Ok(0) => return Err("unexpected eof while reading".into()),
            Ok(_) => {
                if let Err(e) = tls.process_new_packets() {
                    // the alert rustls queued for the peer goes out, best effort
                    while tls.wants_write() && tls.write_tls(sock).is_ok() {}
                    return Err(handshake_words(&e));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// No TLS session could be made (this CPU lacks a feature the TLS library
/// needs): counted as a refused address.
fn dial_tls_unusable(state: &mut BotState) {
    if let Some(why) = crate::updater::tls_unusable_reason() {
        logm!(state, L_INFO, "[INFO] No TLS: {}.\n", why);
    }
    dial_tls_refused(state, "TLS could not start");
}

/// Up: the dial's socket becomes the IRC link and the registration goes out.
fn dial_up(state: &mut BotState) {
    let Some(mut d) = state.irc_dial.take() else {
        return;
    };
    let Some((sock, token, _)) = d.conn.take() else {
        return;
    };
    state.nick_generation_attempt = 0; // a new link starts the alternates over
    let tls_none = d.tls.is_none();
    if d.tls.is_none() {
        state.irc_tls_verified = false;
        state.irc_tls_why.clear();
    }
    state.irc = Some(IrcConn {
        sock,
        token,
        tls: d.tls.take(),
        rbuf: Vec::new(),
        discarding: false,
        wbuf: Vec::new(),
        plain_first: tls_none,
        plain_sig: pool::tls_sig(&d.tlsm),
        #[cfg(feature = "test-hooks")]
        capture: false,
    });
    sendq::clear(state); // new link: empty queue, full burst
    chanlive::isupport_reset(state);
    let t = now();
    state.status = S_CONNECTED;
    state.last_pong_time = t;
    state.pong_pending = false;
    state.connection_time = t;
    state.current_nick = state.target_nick.clone();
    let nick = state.current_nick.clone();
    let (user, gecos) = (state.user.clone(), state.gecos.clone());
    crate::ircf!(state, "NICK {}\r\n", nick);
    crate::ircf!(state, "USER {} 0 * :{}\r\n", user, gecos);
}

/// A step that has not finished in its bound: on to the next address (a TLS
/// port that stalls is given up like one that fails).
pub fn dial_tick(state: &mut BotState) {
    dial_resolve_poll(state);
    let Some(d) = state.irc_dial.as_ref() else {
        return;
    };
    if d.conn.is_none() {
        return;
    }
    let tls = d.tls.is_some();
    let bound = if tls {
        TLS_HANDSHAKE_TIMEOUT.as_secs() as i64
    } else {
        CONNECT_TIMEOUT_SECS as i64
    };
    if now() - d.started <= bound {
        return;
    }
    if tls {
        logm!(
            state,
            L_INFO,
            "[INFO] TLS handshake timeout after {} seconds.\n",
            bound
        );
        // a handshake that stalls is a failed one: counted, the next address
        let entry = state
            .irc_dial
            .as_ref()
            .map(|d| d.entry.clone())
            .unwrap_or_default();
        pool::tls_report(state, &entry, "tlserr", "TLS handshake timed out", "");
        dial_tls_refused(state, "TLS handshake timed out");
        return;
    } else {
        logm!(
            state,
            L_INFO,
            "[INFO] Connection timeout after {} seconds.\n",
            bound
        );
        dial_drop(state);
    }
    dial_next(state);
}

pub fn dialing(state: &BotState) -> bool {
    state.irc_dial.is_some()
}

/// Give the dial up entirely (a disconnect, a server change, shutdown).
pub fn dial_abort(state: &mut BotState) {
    dial_drop(state);
    if let Some(d) = state.irc_dial.as_ref() {
        bot_resolve::cancel(d.rid); // a late answer is dropped by its thread
    }
    state.irc_dial = None;
}

/// A plain link answered with a TLS alert: the port expects TLS.  Logged,
/// reported to the hub, the server left for an hour and the next one dialed;
/// the bot never switches to TLS by itself (the admin sets tls=).
fn plain_tls_alert(state: &mut BotState) {
    let idx = state.irc_server_idx;
    let name = idx
        .and_then(|i| state.server_list.get(i).cloned())
        .unwrap_or_else(|| "server".to_string());
    // a hub-managed bot cannot set it itself: the hub keeps the record it holds
    let (how, word) = if state.hubs.is_empty() {
        ("set tls=verify or tls=noverify with: +server", "verify")
    } else {
        (
            "set tls=verify or tls=noverify on the hub: server set",
            "tls=verify",
        )
    };
    logm!(
        state,
        L_INFO,
        "[WARN] {} answered a plain connect with a TLS alert: this port expects TLS but tls is off; leaving it ({} {} {})\n",
        name,
        how,
        name,
        word
    );
    if let Some(e) = pool::entry_of_slot(state, idx) {
        let uuid = state.pool[e].s.uuid.clone();
        pool::tls_report(
            state,
            &uuid,
            "tlsneeds",
            "plain connect answered with a TLS alert",
            "",
        );
    }
    if let Some(i) = idx.filter(|&i| i < state.server_list.len() && i < state.server_blocks.len()) {
        // the setting the plain connect was made under; a setting corrected
        // while it was in flight (the pool changed after the dial began) has no
        // hold: the next dial uses the new one at once
        let sig = state.irc.as_ref().map_or(0, |c| c.plain_sig);
        if setting_changed(state, i, sig) {
            disconnect(state);
            return;
        }
        let b = &mut state.server_blocks[i];
        b.kind = ServerBlockKind::NeedsTls;
        b.tls_sig = sig;
        b.strikes = 1;
        b.until = now() + NEEDS_TLS_HOLD;
        b.reason = "expects TLS".into();
    }
    disconnect(state);
}

/// A plain link closed before the server sent a byte: only a hint.
fn plain_closed_first(state: &mut BotState) {
    let name = state
        .irc_server_idx
        .and_then(|i| state.server_list.get(i).cloned())
        .unwrap_or_else(|| "server".to_string());
    logm!(
        state,
        L_INFO,
        "[INFO] {} closed the plain connection without a word: it may be a TLS port\n",
        name
    );
}

/// A poll event for the IRC socket.
pub fn handle_event(state: &mut BotState, token: mio::Token, readable: bool, writable: bool) {
    if state
        .irc_dial
        .as_ref()
        .and_then(|d| d.conn.as_ref())
        .is_some_and(|c| c.1 == token)
    {
        dial_event(state);
        return;
    }
    if state.irc.as_ref().map(|c| c.token) != Some(token) {
        return;
    }
    if writable {
        let res = state.irc.as_mut().map(|c| c.flush());
        if let Some(Err(_)) = res {
            logm!(
                state,
                L_INFO,
                "[INFO] Lost connection to server (write error).\n"
            );
            if state.irc.as_ref().is_some_and(|c| c.plain_first) && !state.irc_attempt_ok {
                plain_closed_first(state);
            }
            disconnect(state);
            return;
        }
    }
    if readable {
        handle_read(state, token);
    }
}

fn handle_read(state: &mut BotState, token: mio::Token) {
    loop {
        let (outcome, lines, alert, first_eof) = {
            let Some(conn) = state.irc.as_mut().filter(|c| c.token == token) else {
                return;
            };
            let outcome = conn.read();
            // 2.5.7: the first bytes of a plain link; a TLS alert record (0x15
            // 0x03 ...) is the server saying it speaks TLS here
            let was_first = conn.plain_first;
            let got = !conn.rbuf.is_empty();
            let alert =
                was_first && conn.rbuf.len() >= 2 && conn.rbuf[0] == 0x15 && conn.rbuf[1] == 0x03;
            // C sees a hang-up on the NICK/USER write or as EOF; here the queued
            // lines leave at once, so the same hang-up often arrives as a reset
            let first_eof = was_first
                && !got
                && match &outcome {
                    Ok(ReadOutcome::Eof) => true,
                    Err(e) => matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                    ),
                    _ => false,
                };
            if got || !matches!(outcome, Ok(ReadOutcome::Drained)) {
                conn.plain_first = false;
            }
            let _ = conn.flush();
            let mut lines = Vec::new();
            let mut start = 0;
            if conn.discarding {
                match conn.rbuf.windows(2).position(|w| w == b"\r\n") {
                    Some(p) => {
                        conn.rbuf.drain(..p + 2);
                        conn.discarding = false;
                    }
                    None => {
                        // still inside the overlong line: drop it, keep only
                        // a trailing CR (the CRLF may straddle this read)
                        let keep = conn.rbuf.last() == Some(&b'\r');
                        conn.rbuf.clear();
                        if keep {
                            conn.rbuf.push(b'\r');
                        }
                    }
                }
            }
            let buf = &conn.rbuf;
            while let Some(p) = buf[start..].windows(2).position(|w| w == b"\r\n") {
                let bytes = &buf[start..start + p];
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                lines.push(String::from_utf8_lossy(&bytes[..end]).into_owned());
                start += p + 2;
            }
            conn.rbuf.drain(..start);
            (outcome, lines, alert, first_eof)
        };
        if alert {
            plain_tls_alert(state);
            return;
        }
        if first_eof && !state.irc_attempt_ok {
            plain_closed_first(state);
        }
        if !lines.is_empty() {
            state.last_pong_time = now();
        }
        for line in lines {
            if state.irc.as_ref().map(|c| c.token) != Some(token) {
                return;
            }
            if !HIDEPINGPONG || !line_is_keepalive(&line) {
                state.log.log_raw(&state.isup, "[RAW_RECV] ", &line);
            }
            irc_parser::handle_line(state, &line);
        }
        let Some(conn) = state.irc.as_mut().filter(|c| c.token == token) else {
            return;
        };
        if conn.rbuf.len() >= IRC_RBUF_CAP {
            // keep a trailing CR: the CRLF may straddle the next read
            let keep = conn.rbuf.last() == Some(&b'\r');
            conn.rbuf.clear();
            if keep {
                conn.rbuf.push(b'\r');
            }
            conn.discarding = true;
            logm!(
                state,
                L_INFO,
                "[WARN] Receive buffer full (line too long). Flushing buffer.\n"
            );
        }
        match outcome {
            Ok(ReadOutcome::Full) => continue,
            Ok(ReadOutcome::Drained) => return,
            Ok(ReadOutcome::Eof) | Err(_) => {
                disconnect(state);
                return;
            }
        }
    }
}

/// Once per loop tick: hub watchdog, reconnect, keepalive, nick reclaim.
/// The CA-list line ca_certs makes on its first use waits here (the logger
/// has no bot state); check_status logs it.
static CA_LOG: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// ca_certs' logger: the line is queued for the bot's log.
pub fn ca_log(line: &str) {
    if let Ok(mut q) = CA_LOG.lock() {
        q.push(line.to_string());
    }
}

fn ca_log_drain(state: &mut BotState) {
    let lines = std::mem::take(&mut *CA_LOG.lock().unwrap_or_else(|e| e.into_inner()));
    for l in lines {
        logm!(state, L_INFO, "{}\n", l);
    }
}

/// 2026-12-23 #7: the handshake limits count from the TCP link coming up, not
/// from the dial's start (a slow name lookup used up the whole budget).  The
/// lookup and the connect phase stay bounded in hub_client (`hub_resolve_poll`,
/// `hub_dial_tick`: bot_resolve::WAIT_SECS and HUB_DIAL_TIMEOUT per address).
fn hub_link_ref(state: &BotState) -> i64 {
    if state.hub_link_up_at != 0 {
        state.hub_link_up_at
    } else {
        state.last_hub_connect_attempt
    }
}

pub fn check_status(state: &mut BotState) {
    ca_log_drain(state);
    let now = now();

    // A hub link with no PONG or data for 120 s has zombied.
    if !state.hubs.is_empty()
        && state.hub.is_some()
        && state.hub_authenticated
        && now - state.last_hub_activity > 120
    {
        logm!(
            state,
            L_INFO,
            "[HUB] Connection timed out (Watchdog). Reconnecting...\n"
        );
        hub_client::drop_link(state);
    } else if !state.hubs.is_empty()
        && state.hub_connected
        && !state.hub_authenticated
        && hub_client::awaiting_challenge(state)
        && now - hub_link_ref(state) > HUB_DIAL_TIMEOUT
        && !hub_client::data_waiting(state)
    {
        logm!(
            state,
            L_INFO,
            "[HUB] No challenge from the hub in {} s — dropping the link\n",
            HUB_DIAL_TIMEOUT
        );
        hub_client::disconnect(state);
    } else if !state.hubs.is_empty()
        && state.hub.is_some()
        && state.hub_connected
        && !state.hub_authenticated
        && now - hub_link_ref(state) > HUB_AUTH_TIMEOUT
        && !hub_client::data_waiting(state)
    {
        logm!(
            state,
            L_INFO,
            "[HUB] Handshake not finished in {} s — dropping the link\n",
            HUB_AUTH_TIMEOUT
        );
        hub_client::disconnect(state);
    }

    if state.status & S_CONNECTED == 0 {
        // Floor between attempts: a server that drops us before registration
        // must not be redialled every tick.
        dial_tick(state);
        if !dialing(state) && now - state.last_irc_attempt >= IRC_RECONNECT_MIN_INTERVAL {
            connect(state);
        }
        return;
    }

    // Registration watchdog.  A complete received line refreshes last_pong_time, and
    // a server answers an unregistered client's PING (451 or PONG), so without
    // this a link that never reaches 001 is held open forever, off IRC.
    if state.status & S_AUTHED == 0 && now - state.connection_time > IRC_REGISTER_TIMEOUT {
        logm!(
            state,
            L_INFO,
            "[INFO] No registration (001) after {} seconds. Disconnecting.\n",
            IRC_REGISTER_TIMEOUT
        );
        disconnect(state);
        return;
    }

    if now - state.last_pong_time > DEAD_SERVER_TIMEOUT {
        logm!(state, L_INFO, "[INFO] Server timed out. Disconnecting.\n");
        disconnect(state);
        return;
    }

    if !state.pong_pending && now - state.last_pong_time > CHECK_LAG_TIMEOUT {
        crate::ircf!(state, "PING :{}\r\n", now);
        state.pong_pending = true;
    }

    if state.status & S_AUTHED != 0
        && state.overlong_since != 0
        && now - state.overlong_since > NICK_OVERLONG_TIMEOUT
    {
        logm!(
            state,
            L_INFO,
            "[INFO] Still under {} (over {} characters) after {}s: reconnecting\n",
            state.overlong_nick,
            MAX_NICK - 1,
            NICK_OVERLONG_TIMEOUT
        );
        disconnect(state);
        return;
    }
    if state.status & S_AUTHED != 0 {
        pool::netcheck_tick(state);
        if state.status & S_CONNECTED == 0 {
            return; // the check dropped this link
        }
        // channel::check_joins() runs once per tick from the main loop, right
        // after this function (MN-4).

        if !irc_eq(&state.current_nick, &state.target_nick)
            && !irc_eq(&state.nick_refused, &state.target_nick)
        {
            if now - state.nick_release_time > NICK_TAKE_TIME {
                if now - state.last_nick_attempt > NICK_RETRY_TIME {
                    let t = state.target_nick.clone();
                    logm!(
                        state,
                        L_INFO,
                        "[INFO] Attempting to reclaim primary nick '{}'.\n",
                        t
                    );
                    attempt_nick_change(state, &t);
                }
            } else {
                // once per hold, not once per loop tick (IC-7)
                static HOLD_LOGGED_FOR: std::sync::atomic::AtomicI64 =
                    std::sync::atomic::AtomicI64::new(0);
                if HOLD_LOGGED_FOR.swap(
                    state.nick_release_time,
                    std::sync::atomic::Ordering::Relaxed,
                ) != state.nick_release_time
                {
                    logm!(
                        state,
                        L_INFO,
                        "[INFO] Nick reclaim on hold for {} seconds.\n",
                        NICK_TAKE_TIME
                    );
                }
            }
        }
    }
}

pub fn attempt_nick_change(state: &mut BotState, new_nick: &str) {
    logm!(state, L_DEBUG, "[DEBUG] Attemping NICK to {}\n", new_nick);
    crate::ircf!(state, "NICK {}\r\n", new_nick);
    state.last_nick_attempt = now();
}

/// Review 10b: the server put us under `nick`, over the 9 bytes a bot nick
/// may be (a long 001, a services rename to Guest123456).  Nothing longer is
/// stored or sent to the hub: the bot renames itself back to its target now,
/// and with current_nick empty the reclaim in check_status keeps trying; a
/// refused target falls back to the 9-byte alternates (on_nick_refused).
/// Still over 9 after NICK_OVERLONG_TIMEOUT, it reconnects.
pub fn nick_overlong(state: &mut BotState, nick: &str) {
    if state.overlong_since == 0 {
        state.overlong_since = now();
    }
    state.overlong_nick = trunc_string(nick, MAX_MEMBER_NICK);
    state.current_nick.clear();
    logm!(
        state,
        L_INFO,
        "[INFO] Server put me under {}, over {} characters: renaming back to {}\n",
        state.overlong_nick,
        MAX_NICK - 1,
        state.target_nick
    );
    let target = state.target_nick.clone();
    attempt_nick_change(state, &target);
}

/// Next alternate nick: the target's RFC characters cut to 8 plus one
/// suffix ("_`^", then 0-9); wraps back to the start after that.
pub fn generate_new_nick(state: &mut BotState) {
    const SUFFIXES: &[u8] = b"_`^";
    let attempt = state.nick_generation_attempt;
    let mut base = String::new();
    for ch in state.target_nick.chars() {
        if base.len() >= 8 {
            break;
        }
        let one = ch.to_string();
        let probe = format!("a{ch}");
        if if base.is_empty() {
            is_rfc_nick(&one)
        } else {
            is_rfc_nick(&probe)
        } {
            base.push(ch);
        }
    }
    if base.is_empty() {
        base = "bot".into();
    }
    // Every alternate refused: wrap around and send the first again, so
    // registration is never left silent until the timeout (IC-9).  dial_up()
    // starts each link from 0.
    let attempt = if attempt >= SUFFIXES.len() + 10 {
        0
    } else {
        attempt
    };
    let new_nick = if attempt < SUFFIXES.len() {
        format!("{}{}", base, SUFFIXES[attempt] as char)
    } else {
        format!("{base}{}", attempt - SUFFIXES.len())
    };
    let new_nick = trunc_string(&new_nick, MAX_NICK);
    state.current_nick = new_nick.clone();
    state.nick_generation_attempt = attempt + 1;
    attempt_nick_change(state, &new_nick);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_refusals() {
        assert_eq!(
            refusal_classify("Closing Link: (K-Lined: go away)", false).0,
            ServerBlockKind::Banned
        );
        let (k, s) = refusal_classify("You are banned. Temporary K-line 60 min.", false);
        assert_eq!((k, s), (ServerBlockKind::BannedTemp, 3600));
        assert_eq!(
            refusal_classify("Permanently banned", true).0,
            ServerBlockKind::BannedPerm
        );
        assert_eq!(
            refusal_classify("Throttled: Reconnecting too fast", false).0,
            ServerBlockKind::Throttled
        );
        assert_eq!(
            refusal_classify("Closing Link: (Ping timeout)", false).0,
            ServerBlockKind::None
        );
        assert_eq!(
            refusal_classify("Killed (oper (banned))", false).0,
            ServerBlockKind::None
        );
        assert_eq!(
            refusal_classify("you were unbanned", false).0,
            ServerBlockKind::None
        );
        assert_eq!(refusal_parse_duration(b" in 1h30m"), 5400);
        assert_eq!(fmt_secs(5400), "1h30m");
        assert_eq!(fmt_secs(90), "1m30s");
    }

    #[test]
    fn keepalive_detection() {
        assert!(line_is_keepalive("PING :123\r\n"));
        assert!(line_is_keepalive(":irc.x PONG irc.x :1"));
        assert!(!line_is_keepalive("PINGX"));
        assert!(!line_is_keepalive(":a!b@c PRIVMSG x :\u{1}PING 1\u{1}"));
    }

    #[test]
    fn single_line_rule() {
        assert!(is_single_line("PRIVMSG a :b\r\n"));
        assert!(!is_single_line("PRIVMSG a :b\r\nQUIT\r\n"));
        assert!(!is_single_line("PRIVMSG a :b"));
    }
}

#[cfg(test)]
#[path = "irc_dial_tests.rs"]
mod dial_tests;
