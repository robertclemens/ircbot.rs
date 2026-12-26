//! The bot's IRC and hub dial through the real irc_client.rs / hub_client.rs
//! (tools/unit/tls1222_dial_probe.c, case by case): the name lookup is on a
//! resolver thread, the certificate list is the one rule of ca_certs, and the
//! TLS setting of the server decides the dial.
//!
//! Throwaway certificates are made at test time with the `openssl` command (a
//! CA, a second CA, a valid leaf, a wrong-name leaf, an expired leaf, a
//! self-signed one) in a directory that is removed afterwards; no key is kept.
//! A test that cannot make them (no openssl, or one without `-not_after`) is
//! skipped and says so.  The listeners are rustls servers on 127.0.0.1 / ::1.
//! One resolver and one verifier slot exist per process, so the tests take
//! turns (bot_resolve::TEST_SERIAL).

use super::*;
use crate::state::ServerBlockKind;
use std::io::{Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::MutexGuard;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Instant;

static GATE: AtomicBool = AtomicBool::new(false);
/// lookups inside the stand-in now (stuck ones): a test ends when none is left
static IN_STUCK: AtomicUsize = AtomicUsize::new(0);

/// The lookup stand-in: "stuck*" never answers until released, "ok.test" and
/// "other.test" are 127.0.0.1, "multi.test" is ::1 then 127.0.0.1, anything
/// else fails.
fn lookup(host: &str, port: &str) -> bot_resolve::Answer {
    let p: u16 = port.parse().map_err(|_| "bad port".to_string())?;
    if host.starts_with("stuck") {
        IN_STUCK.fetch_add(1, SeqCst);
        for _ in 0..3000 {
            if GATE.load(SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        IN_STUCK.fetch_sub(1, SeqCst);
        return Err("Temporary failure in name resolution".into());
    }
    let v4: SocketAddr = ([127, 0, 0, 1], p).into();
    match host {
        "ok.test" | "other.test" => Ok(vec![v4]),
        "multi.test" => Ok(vec![SocketAddr::new(Ipv6Addr::LOCALHOST.into(), p), v4]),
        _ => Err("Name or service not known".into()),
    }
}

// ---- throwaway certificates (the openssl command) -----------------------

struct Certs {
    dir: PathBuf,
    expired_ok: bool,
}

fn openssl(dir: &Path, args: &[&str]) -> bool {
    Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Certs {
    fn new() -> Option<Certs> {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ircbot-dial-{}-{}",
            std::process::id(),
            N.fetch_add(1, SeqCst)
        ));
        std::fs::create_dir_all(&dir).ok()?;
        let c = Certs {
            dir,
            expired_ok: true,
        };
        let d = c.dir.clone();
        let key = |n: &str| {
            openssl(
                &d,
                &[
                    "genpkey",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-out",
                    n,
                ],
            )
        };
        for k in [
            "ca.key",
            "ca2.key",
            "ok.key",
            "wrong.key",
            "expired.key",
            "self.key",
            "cn.key",
        ] {
            if !key(k) {
                return None;
            }
        }
        let ca = |key: &str, out: &str, cn: &str| {
            openssl(
                &d,
                &[
                    "req",
                    "-x509",
                    "-new",
                    "-key",
                    key,
                    "-sha256",
                    "-days",
                    "30",
                    "-subj",
                    cn,
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-out",
                    out,
                ],
            )
        };
        if !ca("ca.key", "ca.pem", "/CN=dial CA") || !ca("ca2.key", "ca2.pem", "/CN=dial CA 2") {
            return None;
        }
        std::fs::write(
            d.join("ext-ok"),
            "subjectAltName=DNS:ok.test,DNS:multi.test,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n",
        )
        .ok()?;
        std::fs::write(
            d.join("ext-wrong"),
            "subjectAltName=DNS:other.name\nbasicConstraints=CA:FALSE\n",
        )
        .ok()?;
        std::fs::write(d.join("ext-cn"), "basicConstraints=CA:FALSE\n").ok()?; // no SAN
        let leaf = |name: &str, cn: &str, ext: &str, extra: &[&str]| {
            let csr = format!("{name}.csr");
            let pem = format!("{name}.pem");
            let keyf = format!("{name}.key");
            let mut args = vec![
                "x509",
                "-req",
                "-in",
                &csr,
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-sha256",
                "-extfile",
                ext,
                "-out",
                &pem,
            ];
            args.extend_from_slice(extra);
            openssl(
                &d,
                &["req", "-new", "-key", &keyf, "-subj", cn, "-out", &csr],
            ) && openssl(&d, &args)
        };
        if !leaf("ok", "/CN=ok.test", "ext-ok", &["-days", "30"])
            || !leaf("wrong", "/CN=other.name", "ext-wrong", &["-days", "30"])
            || !leaf("cn", "/CN=ok.test", "ext-cn", &["-days", "30"])
        {
            return None;
        }
        let mut c = c;
        c.expired_ok = leaf(
            "expired",
            "/CN=ok.test",
            "ext-ok",
            &[
                "-not_before",
                "20200101000000Z",
                "-not_after",
                "20200102000000Z",
            ],
        );
        if !openssl(
            &d,
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                "self.key",
                "-sha256",
                "-days",
                "30",
                "-subj",
                "/CN=ok.test",
                "-addext",
                "subjectAltName=DNS:ok.test,DNS:multi.test,IP:127.0.0.1",
                "-addext",
                "basicConstraints=CA:FALSE",
                "-out",
                "self.pem",
            ],
        ) {
            return None;
        }
        Some(c)
    }

    fn p(&self, f: &str) -> PathBuf {
        self.dir.join(f)
    }

    /// A root store trusting the CA file `ca`.
    fn roots(&self, ca: &str) -> rustls::RootCertStore {
        use rustls::pki_types::pem::PemObject;
        let mut st = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(self.p(ca)).unwrap().flatten() {
            st.add(c).unwrap();
        }
        st
    }
}

impl Drop for Certs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---- the listeners ---------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// TLS with the leaf certificate
    Tls,
    /// plain text, reads what the bot sends
    Plain,
    /// a plain server that answers a TLS alert record
    Alert,
    /// a TLS-only port that hangs up on plain text
    Hangup,
}

struct Srv {
    port: u16,
    acc4: Arc<AtomicUsize>,
    acc6: Arc<AtomicUsize>,
    read: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    v6: bool,
}

impl Drop for Srv {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
    }
}

fn server_cfg(c: &Certs, name: &str) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(c.p(&format!("{name}.pem")))
            .unwrap()
            .flatten()
            .collect();
    let key = PrivateKeyDer::from_pem_file(c.p(&format!("{name}.key"))).unwrap();
    let provider = Arc::new(rustls_graviola::default_provider());
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    )
}

/// A server on 127.0.0.1:`port` (0 = ephemeral), and on ::1 on the same port
/// when `want6` and the host has IPv6 loopback.  `leaf` / `leaf6` name the
/// certificate files (without .pem) each side presents.
fn listen(
    mode: Mode,
    c: Option<&Certs>,
    leaf: &str,
    leaf6: Option<&str>,
    port: u16,
    want6: bool,
) -> Option<Srv> {
    let l4 = TcpListener::bind(("127.0.0.1", port)).ok()?;
    let port = l4.local_addr().ok()?.port();
    let l6 = if want6 { socket2_v6(port) } else { None };
    let srv = Srv {
        port,
        acc4: Arc::new(AtomicUsize::new(0)),
        acc6: Arc::new(AtomicUsize::new(0)),
        read: Arc::new(AtomicUsize::new(0)),
        stop: Arc::new(AtomicBool::new(false)),
        v6: l6.is_some(),
    };
    let cfg4 = c.filter(|_| mode == Mode::Tls).map(|c| server_cfg(c, leaf));
    let cfg6 = c
        .filter(|_| mode == Mode::Tls)
        .map(|c| server_cfg(c, leaf6.unwrap_or(leaf)));
    for (l, six) in [(Some(l4), false), (l6, true)] {
        let Some(l) = l else { continue };
        l.set_nonblocking(true).ok()?;
        let (acc, read, stop) = (
            if six {
                srv.acc6.clone()
            } else {
                srv.acc4.clone()
            },
            srv.read.clone(),
            srv.stop.clone(),
        );
        let cfg = if six { cfg6.clone() } else { cfg4.clone() };
        std::thread::spawn(move || {
            while !stop.load(SeqCst) {
                match l.accept() {
                    Ok((st, _)) => {
                        acc.fetch_add(1, SeqCst);
                        let (cfg, read, stop) = (cfg.clone(), read.clone(), stop.clone());
                        std::thread::spawn(move || handle(mode, st, cfg, read, stop));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
    }
    Some(srv)
}

fn socket2_v6(port: u16) -> Option<TcpListener> {
    let s = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .ok()?;
    s.set_only_v6(true).ok()?;
    s.set_reuse_address(true).ok()?;
    s.bind(&SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port).into())
        .ok()?;
    s.listen(8).ok()?;
    Some(s.into())
}

fn handle(
    mode: Mode,
    mut st: TcpStream,
    cfg: Option<Arc<rustls::ServerConfig>>,
    read: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    let _ = st.set_nonblocking(false);
    let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 64];
    match mode {
        Mode::Hangup => return, // no word
        Mode::Alert => {
            let _ = st.read(&mut buf);
            let _ = st.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);
            return;
        }
        Mode::Plain => {
            if let Ok(n) = st.read(&mut buf) {
                read.fetch_add(n, SeqCst);
            }
        }
        Mode::Tls => {
            let Some(cfg) = cfg else { return };
            let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                return;
            };
            let mut tls = rustls::StreamOwned::new(conn, st.try_clone().unwrap());
            // the bot's NICK / USER after the handshake, then it hangs up
            if let Ok(n) = tls.read(&mut buf)
                && n > 0
            {
                read.fetch_add(n, SeqCst);
            }
            hold(&stop);
            return;
        }
    }
    hold(&stop); // held open: the bot's side is looked at while the link is up
}

fn hold(stop: &AtomicBool) {
    for _ in 0..400 {
        if stop.load(SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

// ---- a bot state with one server, and the main loop's dial steps ------------

struct Bot {
    s: BotState,
    poll: mio::Poll,
}

fn mkstate(server: &str) -> Bot {
    let poll = mio::Poll::new().unwrap();
    let mut s = BotState::new(poll.registry().try_clone().unwrap());
    s.log.level = 0; // the in-memory ring only: no log file
    s.retired = true; // and no config file
    s.server_list = vec![server.to_string()];
    s.target_nick = "probebot".into();
    s.user = "probe".into();
    s.gecos = "probe".into();
    bot_resolve::set_waker(mio::Waker::new(poll.registry(), net::WAKE_TOKEN).unwrap());
    Bot { s, poll }
}

fn log_has(s: &BotState, needle: &str) -> bool {
    (0..6).any(|i| s.log.ring_entries(i).iter().any(|l| l.contains(needle)))
}

fn dump(s: &BotState) -> String {
    let mut o = String::new();
    for i in 0..6 {
        for l in s.log.ring_entries(i) {
            if !l.is_empty() {
                o += &l;
                o += "\n";
            }
        }
    }
    o
}

fn step(b: &mut Bot, ms: u64) {
    let mut ev = mio::Events::with_capacity(16);
    let _ = b.poll.poll(&mut ev, Some(Duration::from_millis(ms)));
    for e in ev.iter() {
        if e.token() == net::WAKE_TOKEN {
            continue;
        }
        let r = e.is_readable() || e.is_read_closed() || e.is_error();
        let w = e.is_writable() || e.is_write_closed() || e.is_error();
        match net::slot_of(e.token()) {
            net::SLOT_IRC => handle_event(&mut b.s, e.token(), r, w),
            net::SLOT_HUB => hub_client::handle_event(&mut b.s, e.token(), r, w),
            _ => {}
        }
    }
    dial_tick(&mut b.s);
}

/// The loop until the link is up or the dial is over (or ms ran out).
fn pump(b: &mut Bot, ms: u64) {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end && b.s.irc.is_none() && dialing(&b.s) {
        step(b, 50);
    }
}

fn settle(b: &mut Bot, ms: u64) {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {
        step(b, 20);
    }
}

fn is_tls(b: &Bot) -> bool {
    b.s.irc.as_ref().is_some_and(|c| c.is_tls())
}

struct Env {
    _g: MutexGuard<'static, ()>,
}

fn env() -> Env {
    let g = bot_resolve::TEST_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    GATE.store(false, SeqCst);
    bot_resolve::test_set_lookup(Some(lookup));
    Env { _g: g }
}

impl Drop for Env {
    fn drop(&mut self) {
        GATE.store(true, SeqCst);
        // every stuck lookup has let go before the next test takes its turn
        let end = Instant::now() + Duration::from_secs(5);
        while IN_STUCK.load(SeqCst) != 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        bot_resolve::test_set_lookup(None);
        *TEST_CA.lock().unwrap() = None;
    }
}

/// Trust the CA file `ca` of `c` (the host's list); `bad` = SSL_CERT_FILE
/// unusable (nothing verifies).
fn trust(c: &Certs, ca: &str) {
    *TEST_CA.lock().unwrap() = Some((c.roots(ca), false));
}

macro_rules! need_certs {
    () => {
        match Certs::new() {
            Some(c) => c,
            None => {
                eprintln!("skip: openssl cannot make the throwaway certificates");
                return;
            }
        }
    };
}

/// A TLS server on an ephemeral port, a bot with one server "host:port" at the
/// given setting (None = no record), the dial run until it is up or over.
fn tls_dial(host: &str, setting: Option<&str>, srv: &Srv) -> Bot {
    let server = format!("{host}:{}", srv.port);
    let mut b = mkstate(&server);
    if let Some(w) = setting {
        assert!(pool::local_tls_set_word(&mut b.s, &server, Some(w)));
    }
    connect(&mut b.s);
    pump(&mut b, 6000);
    b
}

// ---- the IRC dial ------------------------------------------------------------

#[test]
fn dial_stuck_lookup_returns_loop_runs_disconnect_drops_it() {
    let _e = env();
    let mut b = mkstate("stuck1.test:6667");
    let t0 = Instant::now();
    connect(&mut b.s);
    assert!(t0.elapsed() < Duration::from_millis(300)); // the call returns at once
    assert!(dialing(&b.s) && b.s.irc.is_none());
    let t0 = Instant::now();
    let mut ticks = 0;
    while t0.elapsed() < Duration::from_millis(1500) {
        step(&mut b, 50); // the loop keeps going, the dial waits
        ticks += 1;
    }
    assert!(ticks >= 20 && dialing(&b.s));
    connect(&mut b.s); // a second call while resolving does nothing
    assert!(dialing(&b.s));
    disconnect(&mut b.s); // a server change / jump gives the dial up
    assert!(!dialing(&b.s));
    GATE.store(true, SeqCst); // the late answer must go nowhere
    for _ in 0..10 {
        step(&mut b, 30);
    }
    assert!(!dialing(&b.s) && b.s.irc.is_none());
}

#[test]
fn dial_irc_and_hub_lookups_that_never_answer_are_given_up_after_the_bound() {
    let _e = env();
    let mut h = mkhub("stuck6.test:4000");
    let mut i = mkstate("stuck9.test:6667");
    let t0 = Instant::now();
    hub_client::connect(&mut h.s);
    connect(&mut i.s);
    assert!(t0.elapsed() < Duration::from_millis(300));
    assert!(h.s.hub_connecting && h.s.hub.is_none() && dialing(&i.s));
    while (h.s.hub_connecting || dialing(&i.s))
        && t0.elapsed() < Duration::from_secs(bot_resolve::WAIT_SECS as u64 + 3)
    {
        step(&mut h, 50);
        hub_client::connect(&mut h.s);
        dial_tick(&mut i.s);
    }
    let took = t0.elapsed();
    assert!(!h.s.hub_connecting && !dialing(&i.s));
    assert!(
        took >= Duration::from_secs(bot_resolve::WAIT_SECS as u64) - Duration::from_millis(200)
            && took < Duration::from_secs(bot_resolve::WAIT_SECS as u64 + 2),
        "{took:?}"
    );
    assert!(log_has(
        &h.s,
        "[HUB] Cannot resolve hub address 'stuck6.test': the lookup timed out"
    ));
    assert!(log_has(
        &i.s,
        "DNS lookup of stuck9.test timed out after 15 seconds"
    ));
}

#[test]
fn dial_failed_lookup_ends_the_attempt() {
    let _e = env();
    let mut b = mkstate("nonesuch.test:6667");
    connect(&mut b.s);
    assert!(dialing(&b.s));
    pump(&mut b, 3000);
    assert!(!dialing(&b.s) && b.s.irc.is_none());
    assert!(log_has(&b.s, "Attempting to connect to nonesuch.test:6667"));
}

fn link_case(host: &str, port: u16, vhost: Option<&str>) -> Bot {
    let mut b = mkstate(&format!("{host}:{port}"));
    if let Some(v) = vhost {
        b.s.vhost = v.into();
    }
    connect(&mut b.s);
    pump(&mut b, 5000);
    assert!(b.s.irc.is_some(), "{}", dump(&b.s));
    assert!(!is_tls(&b));
    assert!(log_has(&b.s, "Insecure connection established"));
    b
}

#[test]
fn dial_name_dials_through_the_resolver_thread() {
    let _e = env();
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let before = bot_resolve::test_started_threads();
    let b = link_case("ok.test", srv.port, None);
    drop(b);
    assert!(bot_resolve::test_started_threads() >= before.max(bot_resolve::THREADS));
}

#[test]
fn dial_ip_literal_dials_with_no_lookup() {
    let _e = env();
    // a lookup that fails the test if it is ever called for the literal
    fn never(_: &str, _: &str) -> bot_resolve::Answer {
        panic!("a literal reached the resolver");
    }
    bot_resolve::test_set_lookup(Some(never));
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let b = link_case("127.0.0.1", srv.port, None);
    drop(b);
}

#[test]
fn dial_family_order_and_vhost_filter_are_kept() {
    let _e = env();
    let Some(srv) = listen(Mode::Plain, None, "", None, 0, true).filter(|s| s.v6) else {
        eprintln!("skip: no IPv6 loopback");
        return;
    };
    // the answer's order is kept: ::1 is dialed before 127.0.0.1
    let b = link_case("multi.test", srv.port, None);
    wait_accepted(&srv, 1);
    assert_eq!((srv.acc6.load(SeqCst), srv.acc4.load(SeqCst)), (1, 0));
    drop(b);
    // a v4 vhost passes over the v6 address without dialing it
    srv.acc6.store(0, SeqCst);
    let b = link_case("multi.test", srv.port, Some("127.0.0.1"));
    wait_accepted(&srv, 1);
    assert_eq!((srv.acc4.load(SeqCst), srv.acc6.load(SeqCst)), (1, 0));
    drop(b);
}

/// The listener counts an accept on its own thread: give it a moment.
fn wait_accepted(srv: &Srv, n: usize) {
    for _ in 0..100 {
        if srv.acc4.load(SeqCst) + srv.acc6.load(SeqCst) >= n {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn up_case(host: &str, setting: &str, cert: &str, ca: &str, verified: bool, needle: &str) {
    let c = need_certs!();
    let _e = env();
    if cert == "expired" && !c.expired_ok {
        eprintln!("skip: this openssl cannot make an expired certificate");
        return;
    }
    trust(&c, ca);
    let srv = listen(Mode::Tls, Some(&c), cert, None, 0, false).unwrap();
    let mut b = tls_dial(host, Some(setting), &srv);
    assert!(b.s.irc.is_some() && is_tls(&b), "{}", dump(&b.s)); // TLS on an ephemeral port, not 6697
    assert_eq!(b.s.irc_tls_verified, verified, "{}", dump(&b.s));
    assert!(log_has(&b.s, needle), "{}", dump(&b.s));
    for _ in 0..30 {
        if srv.read.load(SeqCst) > 0 {
            break;
        }
        settle(&mut b, 50);
    }
    assert!(srv.read.load(SeqCst) > 0); // NICK / USER went out after the certificate was accepted
    assert_eq!(b.s.server_blocks[0].kind, ServerBlockKind::None);
}

#[test]
fn dial_verify_ok_name_on_a_port_that_is_not_6697() {
    up_case("ok.test", "verify", "ok", "ca.pem", true, "verified.");
}

#[test]
fn dial_verify_ok_ip_literal_with_an_ip_san() {
    let _e = env();
    fn never(_: &str, _: &str) -> bot_resolve::Answer {
        panic!("a literal reached the resolver");
    }
    drop(_e);
    let c = need_certs!();
    let _e = env();
    bot_resolve::test_set_lookup(Some(never));
    trust(&c, "ca.pem");
    let srv = listen(Mode::Tls, Some(&c), "ok", None, 0, false).unwrap();
    let mut b = tls_dial("127.0.0.1", Some("verify"), &srv);
    assert!(
        b.s.irc.is_some() && is_tls(&b) && b.s.irc_tls_verified,
        "{}",
        dump(&b.s)
    );
    settle(&mut b, 100);
}

fn refused_case(cert: &str, ca: &str, reason: &str) {
    let c = need_certs!();
    let _e = env();
    if cert == "expired" && !c.expired_ok {
        eprintln!("skip: this openssl cannot make an expired certificate");
        return;
    }
    trust(&c, ca);
    let srv = listen(Mode::Tls, Some(&c), cert, None, 0, false).unwrap();
    let mut b = tls_dial("ok.test", Some("verify"), &srv);
    let d = dump(&b.s);
    assert!(b.s.irc.is_none() && !dialing(&b.s) && !is_tls(&b), "{d}");
    assert!(
        log_has(&b.s, "NOT accepted") && log_has(&b.s, reason),
        "{d}"
    );
    assert!(log_has(&b.s, "tls is verify, so nothing was sent"));
    settle(&mut b, 400);
    assert_eq!(srv.read.load(SeqCst), 0); // not a byte of NICK / USER reached the server
    assert_eq!(srv.acc4.load(SeqCst), 1); // the one address
    let blk = &b.s.server_blocks[0];
    assert!(blk.kind == ServerBlockKind::Tls && blk.until > now() + 200 && blk.strikes == 1);
    assert!(server_block_desc(&b.s, 0).contains("TLS refused"));
    // held: the next attempt does not dial it
    connect(&mut b.s);
    assert!(!dialing(&b.s) && srv.acc4.load(SeqCst) == 1);
    // the hold lapses: dialed again, refused again, the hold doubles
    b.s.server_blocks[0].until = now() - 1;
    connect(&mut b.s);
    pump(&mut b, 6000);
    let blk = &b.s.server_blocks[0];
    assert!(srv.acc4.load(SeqCst) == 2 && blk.strikes == 2 && blk.until > now() + 500);
}

#[test]
fn dial_verify_self_signed_refused_held_hold_doubles() {
    refused_case("self", "ca.pem", "self-signed certificate");
}

#[test]
fn dial_verify_wrong_name_refused() {
    refused_case("wrong", "ca.pem", "hostname mismatch");
}

/// 2026-12-23: a certificate whose only name is its common name (no SAN) does
/// not pass, whatever the CN says (the C bot sets NEVER_CHECK_SUBJECT).
#[test]
fn dial_verify_common_name_only_certificate_refused() {
    refused_case("cn", "ca.pem", "hostname mismatch");
}

#[test]
fn dial_verify_expired_refused() {
    refused_case("expired", "ca.pem", "certificate has expired");
}

#[test]
fn dial_verify_ca_not_in_the_hosts_list_refused() {
    refused_case("ok", "ca2.pem", "unable to get local issuer certificate");
}

#[test]
fn dial_verify_ssl_cert_file_unusable_refused_without_fallback() {
    let c = need_certs!();
    let _e = env();
    // the host's list was named and is unusable: an empty store, no fallback
    *TEST_CA.lock().unwrap() = Some((rustls::RootCertStore::empty(), true));
    let srv = listen(Mode::Tls, Some(&c), "ok", None, 0, false).unwrap();
    let mut b = tls_dial("ok.test", Some("verify"), &srv);
    assert!(b.s.irc.is_none(), "{}", dump(&b.s));
    assert!(log_has(&b.s, "SSL_CERT_FILE is not usable"));
    settle(&mut b, 300);
    assert_eq!(srv.read.load(SeqCst), 0);
}

#[test]
fn dial_noverify_self_signed_up_unverified_reason_logged() {
    up_case(
        "ok.test",
        "noverify",
        "self",
        "ca.pem",
        false,
        "self-signed certificate",
    );
}

#[test]
fn dial_noverify_wrong_name_up_unverified() {
    up_case(
        "ok.test",
        "noverify",
        "wrong",
        "ca.pem",
        false,
        "hostname mismatch",
    );
}

#[test]
fn dial_noverify_expired_up_unverified() {
    up_case(
        "ok.test",
        "noverify",
        "expired",
        "ca.pem",
        false,
        "has expired",
    );
}

#[test]
fn dial_noverify_valid_up_verified() {
    up_case("ok.test", "noverify", "ok", "ca.pem", true, "verified.");
}

#[test]
fn dial_no_record_on_6697_is_checking_any_certificate() {
    let c = need_certs!();
    let _e = env();
    trust(&c, "ca.pem");
    let Some(srv) = listen(Mode::Tls, Some(&c), "self", None, 6697, false) else {
        eprintln!("skip: 127.0.0.1:6697 busy");
        return;
    };
    let mut b = mkstate("ok.test:6697");
    connect(&mut b.s);
    pump(&mut b, 6000);
    assert!(
        b.s.irc.is_some() && is_tls(&b) && !b.s.irc_tls_verified,
        "{}",
        dump(&b.s)
    );
    assert!(log_has(&b.s, "no tls setting yet: checking"));
    drop(srv);
}

#[test]
fn dial_off_on_6697_is_plain_text() {
    let _e = env();
    let Some(srv) = listen(Mode::Plain, None, "", None, 6697, false) else {
        eprintln!("skip: 127.0.0.1:6697 busy");
        return;
    };
    let mut b = mkstate("ok.test:6697");
    assert!(pool::local_tls_set_word(
        &mut b.s,
        "ok.test:6697",
        Some("off")
    ));
    connect(&mut b.s);
    pump(&mut b, 6000);
    assert!(b.s.irc.is_some() && !is_tls(&b));
    assert!(log_has(&b.s, "Insecure connection established"));
    drop(srv);
}

fn read_until_gone(b: &mut Bot) {
    for _ in 0..80 {
        if b.s.irc.is_none() {
            return;
        }
        step(b, 50);
    }
}

#[test]
fn dial_off_on_a_port_that_answers_a_tls_alert_is_left_for_an_hour() {
    let _e = env();
    let srv = listen(Mode::Alert, None, "", None, 0, false).unwrap();
    let server = format!("ok.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("off")));
    connect(&mut b.s);
    pump(&mut b, 6000);
    assert!(b.s.irc.is_some() && !is_tls(&b));
    read_until_gone(&mut b);
    assert!(b.s.irc.is_none(), "{}", dump(&b.s));
    assert!(
        log_has(&b.s, "answered a plain connect with a TLS alert") && log_has(&b.s, "expects TLS")
    );
    let blk = &b.s.server_blocks[0];
    assert!(blk.kind == ServerBlockKind::NeedsTls && blk.until > now() + 3000);
    assert!(server_block_desc(&b.s, 0).contains("needs TLS"));
    connect(&mut b.s); // held an hour: not dialed again, and never switched to TLS by itself
    assert!(!dialing(&b.s) && srv.acc4.load(SeqCst) == 1 && !is_tls(&b));
}

#[test]
fn dial_alert_after_the_tls_setting_was_corrected_sets_no_hold() {
    let _e = env();
    let srv = listen(Mode::Alert, None, "", None, 0, false).unwrap();
    let server = format!("ok.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("off")));
    connect(&mut b.s);
    pump(&mut b, 6000);
    assert!(b.s.irc.is_some() && !is_tls(&b));
    // corrected in the same second the plain link is refused (FC-2)
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("verify")));
    read_until_gone(&mut b);
    assert!(b.s.irc.is_none(), "{}", dump(&b.s));
    assert!(log_has(&b.s, "answered a plain connect with a TLS alert"));
    assert_eq!(b.s.server_blocks[0].kind, ServerBlockKind::None);
}

#[test]
fn dial_off_on_a_port_that_hangs_up_silently_is_only_a_hint() {
    let _e = env();
    let srv = listen(Mode::Hangup, None, "", None, 0, false).unwrap();
    let server = format!("ok.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("off")));
    connect(&mut b.s);
    pump(&mut b, 6000);
    assert!(!is_tls(&b));
    read_until_gone(&mut b);
    assert!(b.s.irc.is_none(), "{}", dump(&b.s));
    assert!(log_has(&b.s, "it may be a TLS port"), "{}", dump(&b.s));
    assert_eq!(b.s.server_blocks[0].kind, ServerBlockKind::None);
}

#[test]
fn dial_off_on_an_ordinary_plain_server_keeps_the_link() {
    let _e = env();
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let server = format!("ok.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("off")));
    connect(&mut b.s);
    pump(&mut b, 5000);
    assert!(b.s.irc.is_some() && !is_tls(&b) && b.s.server_blocks[0].kind == ServerBlockKind::None);
}

#[test]
fn dial_verify_one_name_two_addresses_the_first_bad_the_second_used() {
    let c = need_certs!();
    let _e = env();
    trust(&c, "ca.pem");
    let Some(srv) = listen(Mode::Tls, Some(&c), "ok", Some("self"), 0, true).filter(|s| s.v6)
    else {
        eprintln!("skip: no IPv6 loopback");
        return;
    };
    let server = format!("multi.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("verify")));
    connect(&mut b.s);
    pump(&mut b, 8000);
    assert!(
        b.s.irc.is_some() && is_tls(&b) && b.s.irc_tls_verified,
        "{}",
        dump(&b.s)
    );
    // the bad address was tried first and did not end the attempt
    assert_eq!((srv.acc6.load(SeqCst), srv.acc4.load(SeqCst)), (1, 1));
    assert!(log_has(&b.s, "self-signed certificate"));
    for _ in 0..30 {
        if srv.read.load(SeqCst) > 0 {
            break;
        }
        settle(&mut b, 50);
    }
    assert!(srv.read.load(SeqCst) > 0 && b.s.server_blocks[0].kind == ServerBlockKind::None);
}

#[test]
fn dial_verify_every_address_bad_all_refused_one_hold_nothing_sent() {
    let c = need_certs!();
    let _e = env();
    trust(&c, "ca.pem");
    let Some(srv) = listen(Mode::Tls, Some(&c), "self", Some("wrong"), 0, true).filter(|s| s.v6)
    else {
        eprintln!("skip: no IPv6 loopback");
        return;
    };
    let server = format!("multi.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("verify")));
    connect(&mut b.s);
    pump(&mut b, 8000);
    assert!(b.s.irc.is_none() && !dialing(&b.s), "{}", dump(&b.s));
    assert_eq!((srv.acc6.load(SeqCst), srv.acc4.load(SeqCst)), (1, 1));
    let blk = &b.s.server_blocks[0];
    assert!(blk.kind == ServerBlockKind::Tls && blk.strikes == 1);
    assert!(log_has(&b.s, "TLS failed on 2 addresses"));
    settle(&mut b, 300);
    assert_eq!(srv.read.load(SeqCst), 0);
}

#[test]
fn dial_tls_setting_against_a_plain_server_counts_the_failure_and_holds() {
    let _e = env();
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let server = format!("ok.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(
        &mut b.s,
        &server,
        Some("noverify")
    ));
    connect(&mut b.s);
    pump(&mut b, 20000);
    assert!(b.s.irc.is_none() && !dialing(&b.s));
    assert_eq!(b.s.server_blocks[0].kind, ServerBlockKind::Tls);
    assert!(log_has(&b.s, "TLS handshake"), "{}", dump(&b.s));
}

// ---- the hub dial (hub_client.rs) ---------------------------------------------

fn mkhub(addr: &str) -> Bot {
    let mut b = mkstate("unused.test:6667");
    b.s.hubs.push(crate::state::HubEntry {
        addr: addr.into(),
        ed_pub_set: true,
        ..Default::default()
    });
    b.s.bot_uuid = "01234567-89ab-cdef-0123-456789abcdef".into();
    b.s.hub_key.set_str(&"A".repeat(COMBINED_KEY_B64));
    b
}

fn hub_link(addr: &str, expect_up: bool) -> Bot {
    let mut b = mkhub(addr);
    hub_client::connect(&mut b.s);
    let end = Instant::now() + Duration::from_secs(4);
    while Instant::now() < end && !b.s.hub_connected && (b.s.hub_connecting || b.s.hub.is_some()) {
        step(&mut b, 50);
        hub_client::connect(&mut b.s);
    }
    assert_eq!(b.s.hub_connected, expect_up, "{}", dump(&b.s));
    b
}

#[test]
fn dial_hub_name_dials_through_the_resolver_thread() {
    let _e = env();
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let b = hub_link(&format!("ok.test:{}", srv.port), true);
    assert!(log_has(&b.s, "[HUB] Connected to ") || b.s.hub_connected);
    assert!(bot_resolve::test_started_threads() >= bot_resolve::THREADS);
}

#[test]
fn dial_hub_ip_literal_dials_with_no_lookup() {
    let _e = env();
    fn never(_: &str, _: &str) -> bot_resolve::Answer {
        panic!("a literal reached the resolver");
    }
    bot_resolve::test_set_lookup(Some(never));
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let _b = hub_link(&format!("127.0.0.1:{}", srv.port), true);
}

#[test]
fn dial_hub_failed_lookup_is_logged_and_the_attempt_fails() {
    let _e = env();
    let mut b = mkhub("nonesuch.test:4000");
    hub_client::connect(&mut b.s);
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end && b.s.hub_connecting {
        step(&mut b, 50);
        hub_client::connect(&mut b.s);
    }
    assert!(!b.s.hub_connecting && b.s.hub.is_none());
    assert!(log_has(
        &b.s,
        "[HUB] Cannot resolve hub address 'nonesuch.test':"
    ));
}

/// fix1223_bot_hub_probe slow (#7, botrs.md M1): the handshake limits count from
/// the TCP link coming up, not from the dial's start; a lookup is left to its own
/// bound (bot_resolve::WAIT_SECS) and is not cut by the 10 s handshake check.
#[test]
fn dial_hub_handshake_limits_count_from_the_link_up() {
    let _e = env();
    // a link that came up just now after an 8 s lookup + dial: stays
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let mut b = hub_link(&format!("ok.test:{}", srv.port), true);
    assert!(b.s.hub.is_some() && b.s.hub_link_up_at != 0);
    b.s.last_hub_connect_attempt = now() - 12;
    check_status(&mut b.s);
    assert!(b.s.hub.is_some(), "{}", dump(&b.s));
    // 6 s after the link came up and no challenge: dropped (5 s limit)
    b.s.hub_link_up_at = now() - 6;
    check_status(&mut b.s);
    assert!(b.s.hub.is_none() && log_has(&b.s, "No challenge from the hub in 5 s"));
    // a link 11 s old that never finished the handshake: dropped (10 s limit)
    let mut b = hub_link(&format!("ok.test:{}", srv.port), true);
    b.s.hub_auth_state = crate::state::HubAuthState::None; // not waiting for a challenge
    b.s.hub_link_up_at = now() - 11;
    check_status(&mut b.s);
    assert!(b.s.hub.is_none() && log_has(&b.s, "Handshake not finished in 10 s"));
    // a name lookup 12 s old (the bound is 15 s) is not cut by the handshake check
    let mut h = mkhub("stuck6.test:4000");
    hub_client::connect(&mut h.s);
    assert!(h.s.hub_connecting && h.s.hub.is_none());
    h.s.last_hub_connect_attempt = now() - 12;
    check_status(&mut h.s);
    assert!(
        h.s.hub_connecting && hub_client::dialing(&h.s),
        "{}",
        dump(&h.s)
    );
    assert!(!log_has(&h.s, "Handshake not finished"));
    hub_client::disconnect(&mut h.s);
}

#[test]
fn dial_two_stuck_irc_lookups_do_not_hold_up_a_hub_lookup() {
    let _e = env();
    let mut i1 = mkstate("stuck7.test:6667");
    let mut i2 = mkstate("stuck8.test:6667");
    connect(&mut i1.s);
    connect(&mut i2.s);
    assert!(dialing(&i1.s) && dialing(&i2.s));
    let srv = listen(Mode::Plain, None, "", None, 0, false).unwrap();
    let t0 = Instant::now();
    let _b = hub_link(&format!("ok.test:{}", srv.port), true);
    assert!(t0.elapsed() < Duration::from_secs(2));
}

// ---- the certificate verdict and the OpenSSL words -----------------------------

#[test]
fn dial_handshake_words_and_certificate_words() {
    // a plain-text greeting where a TLS record should be
    assert_eq!(
        handshake_words(&rustls::Error::InvalidMessage(
            rustls::InvalidMessage::InvalidContentType
        )),
        "wrong version number"
    );
    assert_eq!(
        handshake_words(&rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure
        )),
        "sslv3 alert handshake failure"
    );
    let name = ServerName::try_from("ok.test").unwrap();
    let ip = ServerName::try_from("127.0.0.1").unwrap();
    let e = |c: rustls::CertificateError| rustls::Error::InvalidCertificate(c);
    use rustls::CertificateError as C;
    assert_eq!(
        openssl_words(&e(C::Expired), &name, &[], &[]),
        "certificate has expired"
    );
    assert_eq!(
        openssl_words(&e(C::NotValidYet), &name, &[], &[]),
        "certificate is not yet valid"
    );
    assert_eq!(
        openssl_words(&e(C::NotValidForName), &name, &[], &[]),
        "hostname mismatch"
    );
    assert_eq!(
        openssl_words(&e(C::NotValidForName), &ip, &[], &[]),
        "IP address mismatch"
    );
    assert_eq!(
        openssl_words(&e(C::Revoked), &name, &[], &[]),
        "certificate revoked"
    );
    assert_eq!(
        openssl_words(&e(C::UnknownIssuer), &name, b"not a certificate", &[]),
        "unable to get local issuer certificate"
    );
}

/// DL-08: a bad certificate under verify while a pool push puts a second
/// server in front of the dialed one: the hold goes to the dialed server.
#[test]
fn dial_tls_hold_follows_the_dialed_server_after_a_reorder() {
    let c = need_certs!();
    let _e = env();
    trust(&c, "ca.pem");
    let srv = listen(Mode::Tls, Some(&c), "self", None, 0, false).unwrap();
    let server = format!("ok.test:{}", srv.port);
    let mut b = mkstate(&server);
    assert!(pool::local_tls_set_word(&mut b.s, &server, Some("verify")));
    connect(&mut b.s);
    assert!(dialing(&b.s) && b.s.irc_server_idx == Some(0));
    // the list reordered: the dialed server is now slot 1 (servers_rebuild's move)
    b.s.server_list.insert(0, "b.test:6667".to_string());
    let moved = b.s.server_blocks[0].clone();
    b.s.server_blocks.insert(0, moved);
    b.s.server_blocks[0].kind = ServerBlockKind::None;
    b.s.irc_server_idx = Some(1);
    pump(&mut b, 6000);
    assert!(b.s.irc.is_none() && !dialing(&b.s), "{}", dump(&b.s));
    assert!(
        b.s.server_blocks[1].kind == ServerBlockKind::Tls
            && b.s.server_blocks[1].until > now() + 200
    );
    assert!(b.s.server_blocks[0].kind == ServerBlockKind::None);
}

/// FC-2: verify changed to noverify while the dial runs: the bad certificate it
/// meets sets no hold under the old setting (the control keeps the hold).
#[test]
fn dial_tls_setting_changed_during_the_dial_sets_no_hold() {
    for change in [true, false] {
        let c = need_certs!();
        let _e = env();
        trust(&c, "ca.pem");
        let srv = listen(Mode::Tls, Some(&c), "self", None, 0, false).unwrap();
        let server = format!("ok.test:{}", srv.port);
        let mut b = mkstate(&server);
        assert!(pool::local_tls_set_word(&mut b.s, &server, Some("verify")));
        connect(&mut b.s);
        assert!(dialing(&b.s));
        if change {
            assert!(pool::local_tls_set_word(
                &mut b.s,
                &server,
                Some("noverify")
            ));
        }
        pump(&mut b, 6000);
        assert!(b.s.irc.is_none() && !dialing(&b.s), "{}", dump(&b.s));
        if change {
            assert_eq!(b.s.server_blocks[0].kind, ServerBlockKind::None);
        } else {
            assert!(
                b.s.server_blocks[0].kind == ServerBlockKind::Tls
                    && b.s.server_blocks[0].until > now() + 200
            );
        }
    }
}

/// DL-09: the TLS alert's hint names `+server` hubless and the hub console when
/// hub-managed.
#[test]
fn dial_alert_hint_fits_the_bot() {
    for hub in [false, true] {
        let _e = env();
        let srv = listen(Mode::Alert, None, "", None, 0, false).unwrap();
        let server = format!("ok.test:{}", srv.port);
        let mut b = mkstate(&server);
        assert!(pool::local_tls_set_word(&mut b.s, &server, Some("off")));
        connect(&mut b.s);
        pump(&mut b, 6000);
        if hub {
            b.s.hubs.push(Default::default());
        }
        read_until_gone(&mut b);
        assert!(log_has(&b.s, "answered a plain connect with a TLS alert"));
        if hub {
            assert!(
                log_has(&b.s, "on the hub: server set ok.test") && log_has(&b.s, "tls=verify)")
            );
            assert!(!log_has(&b.s, "+server ok.test"));
        } else {
            assert!(log_has(&b.s, "with: +server ok.test") && log_has(&b.s, " verify)"));
            assert!(!log_has(&b.s, "server set"));
        }
    }
}
