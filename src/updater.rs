//! Signed self-update (utils.c): the release manifest is fetched with its
//! detached Ed25519 signature and verified against BOT_UPDATE_PUBKEY_B64
//! before any field in it is trusted.  Fail closed: an unconfigured key, an
//! unreachable server or a bad signature all stop the update.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};

use crate::consts::*;
use crate::cstr::{Tok, eq_ic};
use crate::state::BotState;
use crate::{config, crypto, dcc, irc_client, ircf, logm};

/// Largest manifest, signature or archive the updater will take.
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_ARCHIVE: u64 = 256 * 1024 * 1024;

/// glibc strverscmp for the version strings ("v2.10.0" > "v2.9.1").
pub fn strverscmp(s1: &str, s2: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let a = s1.as_bytes();
    let b = s2.as_bytes();
    let at = |v: &[u8], i: usize| v.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while at(a, i) == at(b, i) {
        if at(a, i) == 0 {
            return Ordering::Equal;
        }
        i += 1;
    }
    let (mut c1, mut c2) = (at(a, i), at(b, i));
    if c1.is_ascii_digit() && c2.is_ascii_digit() {
        let mut state = Ordering::Equal;
        let (mut p1, mut p2) = (i + 1, i + 1);
        loop {
            if state == Ordering::Equal {
                state = c1.cmp(&c2);
            }
            c1 = if at(a, p1).is_ascii_digit() {
                p1 += 1;
                at(a, p1 - 1)
            } else {
                0
            };
            c2 = if at(b, p2).is_ascii_digit() {
                p2 += 1;
                at(b, p2 - 1)
            } else {
                0
            };
            if c1 == 0 && c2 == 0 {
                break;
            }
            if c1 == 0 {
                return Ordering::Less;
            }
            if c2 == 0 {
                return Ordering::Greater;
            }
        }
        return state;
    }
    c1.cmp(&c2)
}

/// Release manifests spell versions with a leading 'v' ("v2.3.0") while
/// BOT_VERSION does not ("2.3.0"), and an admin may type either.  Compare
/// them on the numeric part alone: strverscmp("v0.0.1", "2.3.0") would
/// otherwise compare 'v' against '2' and report a downgrade as an upgrade,
/// which is exactly what the downgrade guard exists to stop.
fn strip_v(v: &str) -> &str {
    v.strip_prefix('v')
        .or_else(|| v.strip_prefix('V'))
        .unwrap_or(v)
}

/// updater_version_cmp() in utils.c.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    strverscmp(strip_v(a), strip_v(b))
}

fn version_eq(a: &str, b: &str) -> bool {
    eq_ic(strip_v(a), strip_v(b))
}

/// ---- Host capability probe (answered in CMD_UPGRADE_READY) --------------
/// The running binary’s compile-time Rust architecture name. On x86_64
/// and aarch64 it matches the name C gets from runtime uname -m.
pub fn host_arch() -> String {
    std::env::consts::ARCH.to_string()
}

/// The host's C library, at run time (2.5.4, irchub
/// docs/plans/2026-11-20_artifact_choice_plan.md §3): on Linux "gnu" when a
/// glibc program loader is present — whatever libc this build itself uses, so
/// a static (musl) build on Ubuntu can still take a gnu artifact — else
/// "musl"; elsewhere the OS name in lower case (freebsd, netbsd, openbsd,
/// darwin), which no Linux row ever matches.  C `updater_host_libc`.
pub fn host_libc() -> String {
    if cfg!(target_os = "linux") {
        const LOADERS: [&str; 5] = [
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/ld-linux-x86-64.so.2",
            "/lib/ld-linux-aarch64.so.1",
            "/lib/ld-linux-armhf.so.3",
            "/lib/ld-linux.so.2",
        ];
        return if LOADERS.iter().any(|l| std::path::Path::new(l).exists()) {
            "gnu".to_string()
        } else {
            "musl".to_string()
        };
    }
    nix::sys::utsname::uname()
        .ok()
        .map(|u| {
            u.sysname()
                .to_string_lossy()
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// The host's glibc version (the highest GLIBC_x.y its libc.so.6 defines,
/// read from that file's version table — elf_needs.rs), or None; asked once.
/// The same in a static and a glibc build, and in the C trees.  A pre-filter
/// only: the new build's -selftest decides.  C `host_glibc`.
fn host_glibc() -> Option<String> {
    static GLIBC: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    GLIBC.get_or_init(crate::elf_needs::glibc).clone()
}

/// The variant this binary was built from.  The C twin answers "c"; both are
/// wire- and config-compatible, so a node may be flipped either way.  Same
/// value the compiled release URL carries, so "keep my variant" and the URL
/// can never disagree.
pub fn host_variant() -> &'static str {
    BOT_UPDATE_VARIANT
}

/// The first CPU feature graviola needs that this host lacks, or `None`.
///
/// graviola (the rustls provider, for TLS IRC and the updater's HTTPS)
/// *asserts* its CPU features lazily, on the first crypto call — deep inside
/// a handshake, where a panic takes the whole bot down.  That is how an
/// Ivy Bridge node (no BMI1/ADX/AVX2) died mid-upgrade in run 96e79880:
/// building the provider does no crypto, so wrapping only that proved
/// nothing.  The list mirrors graviola 0.4.1's verify_cpu_features(), in its
/// order, so the name reported matches graviola's own message.
pub fn tls_cpu_missing() -> Option<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::is_x86_feature_detected as has;
        let checks: [(&'static str, bool); 6] = [
            ("aes", has!("aes")),
            ("pclmulqdq", has!("pclmulqdq")),
            ("bmi1", has!("bmi1")),
            ("adx", has!("adx")),
            ("avx", has!("avx")),
            ("avx2", has!("avx2")),
        ];
        checks.iter().find(|(_, ok)| !ok).map(|(name, _)| *name)
    }
    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::is_aarch64_feature_detected as has;
        let checks: [(&'static str, bool); 4] = [
            ("neon", has!("neon")),
            ("aes", has!("aes")),
            ("pmull", has!("pmull")),
            ("sha2", has!("sha2")),
        ];
        checks.iter().find(|(_, ok)| !ok).map(|(name, _)| *name)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Some("a supported CPU architecture")
    }
}

/// Why HTTPS cannot be used on this host, for an operator-facing reason.
pub fn tls_unusable_reason() -> Option<String> {
    tls_cpu_missing()
        .map(|f| format!("this CPU lacks {f}, which the Rust build's TLS needs — use the C build"))
}

/// Install the rustls provider once, and say whether HTTPS is usable at all.
///
/// ureq is built with `rustls-no-provider`, so it reads the process default
/// and panics if there is none.  irc_client installs it too, but only on the
/// first TLS IRC connection -- a bot on a plaintext server reaches the
/// updater without one.  A CPU graviola cannot run on is refused here, before
/// any crypto, instead of the bot dying mid-download.
fn tls_ready() -> bool {
    use std::sync::OnceLock;
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        if tls_cpu_missing().is_some() {
            return false;
        }
        let _ = rustls_graviola::default_provider().install_default();
        true
    })
}

/// `quick`: a read answered from the event loop (a PREPARE check) runs on a
/// short budget — the bot serves neither IRC nor its hub link while ureq
/// blocks, and "unable: net: ..." beats a dropped link (C `g_fetch_quick`).
/// Passed per call, never a global, so the stage thread's download keeps
/// the full budget whatever the event loop is doing.
fn agent(quick: bool) -> ureq::Agent {
    // Always bounded: an unbounded transfer would wedge the bot, which
    // serves neither IRC nor its hub link while it blocks.
    let (connect, global) = if quick {
        (5, UPGRADE_QUICK_TIMEOUT)
    } else {
        (30, UPDATE_FETCH_TIMEOUT)
    };
    // https only, redirects included (C CURLOPT_REDIR_PROTOCOLS https, UT-14).
    ureq::Agent::config_builder()
        .user_agent("ircbot-updater/1.0")
        .https_only(true)
        // 2.5.7: the one CA rule (the host's list, never one of our own); no
        // usable list fails the fetch, verification is never off
        .tls_config(crate::ca_certs::ureq_tls())
        .timeout_connect(Some(std::time::Duration::from_secs(connect)))
        .timeout_global(Some(std::time::Duration::from_secs(global)))
        .build()
        .into()
}

/// A `file://` URL is read straight off disk: ureq speaks HTTP only, while
/// the C updater gets this for free from libcurl.  Reachable only under the
/// IRCBOT_UPDATE_BASE override (validate_url() still rejects it otherwise),
/// and the signature and hash checks are unchanged either way.
/// The file scheme is for the testnet's file:// release base only (UT-14); a
/// production build speaks https alone.
#[cfg(feature = "test-hooks")]
fn file_url_path(url: &str) -> Option<&str> {
    url.strip_prefix("file://")
}

#[cfg(not(feature = "test-hooks"))]
fn file_url_path(_url: &str) -> Option<&str> {
    None
}

/// An empty body is a failed fetch, not a document (matches C `fetch_url`).
fn fetch(url: &str, limit: u64, quick: bool) -> Option<Vec<u8>> {
    let body = if let Some(path) = file_url_path(url) {
        let meta = std::fs::metadata(path).ok()?;
        if meta.len() > limit {
            return None;
        }
        std::fs::read(path).ok()?
    } else {
        if !tls_ready() {
            return None;
        }
        let mut resp = agent(quick).get(url).call().ok()?;
        resp.body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .ok()?
    };
    (!body.is_empty()).then_some(body)
}

/// Create/truncate `path` for writing, never through a symlink (review
/// UT-5).  `mode` is the creation mode; `force_mode` also applies it to an
/// existing file (C `fchmod`), which `open` leaves with its old mode.
fn open_nofollow(path: &str, mode: u32, force_mode: bool) -> std::io::Result<std::fs::File> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)?;
    if force_mode {
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    Ok(f)
}

/// C `copy_file`: `src` to `dst`, created with `mode` (set on an existing
/// `dst` too), never through a symlink at `dst`.  A failed copy removes
/// `dst`: a truncated snapshot must never be restored later (C `copy_file`).
fn copy_file(src: &str, dst: &str, mode: u32) -> bool {
    let Ok(mut i) = std::fs::File::open(src) else {
        return false;
    };
    let Ok(mut o) = open_nofollow(dst, mode, true) else {
        return false;
    };
    let ok = std::io::copy(&mut i, &mut o).is_ok() && o.flush().is_ok() && o.sync_all().is_ok();
    drop(o);
    if !ok {
        let _ = std::fs::remove_file(dst);
    }
    ok
}

fn download(url: &str, path: &str) -> bool {
    download_with(url, path, &mut |_, _| true)
}

/// `std::io::copy`, telling `tick` the bytes so far and the size the server
/// gave (0 = unknown) after every chunk; `tick` returning false stops the copy
/// (a stage called off), and the copy fails.
fn copy_with(
    r: &mut dyn std::io::Read,
    w: &mut dyn std::io::Write,
    total: u64,
    tick: &mut dyn FnMut(u64, u64) -> bool,
) -> bool {
    let mut buf = [0u8; 65536];
    let mut got = 0u64;
    loop {
        match r.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                if w.write_all(&buf[..n]).is_err() {
                    return false;
                }
                got += n as u64;
                if !tick(got, total) {
                    return false;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// As `download`; `tick` hears the bytes so far against the size the server
/// gave, and stops the download by returning false (see `copy_with`).
fn download_with(url: &str, path: &str, tick: &mut dyn FnMut(u64, u64) -> bool) -> bool {
    if let Some(src) = file_url_path(url) {
        return std::fs::metadata(src).is_ok_and(|m| m.len() <= MAX_ARCHIVE)
            && std::fs::File::open(src).is_ok_and(|mut i| {
                open_nofollow(path, 0o600, false)
                    .is_ok_and(|mut o| std::io::copy(&mut i, &mut o).is_ok())
            });
    }
    if !tls_ready() {
        return false;
    }
    let Ok(mut resp) = agent(false).get(url).call() else {
        return false;
    };
    let total = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let Ok(mut f) = open_nofollow(path, 0o600, false) else {
        return false;
    };
    let mut reader = resp.body_mut().with_config().limit(MAX_ARCHIVE).reader();
    copy_with(&mut reader, &mut f, total, tick) && f.flush().is_ok()
}

/// Test hook, compiled in only with the `test-hooks` feature (the testnet's
/// builds; never a release): a non-empty IRCBOT_UPDATE_BASE overrides the
/// compiled release ROOT (`BOT_UPDATE_BASE`) so the sandbox can read a local
/// ircbot-releases tree over file://, and IRCBOT_UPDATE_PUBKEY then names the
/// throwaway key that signs it.  A production binary has no code that reads
/// either: its root and key are the compiled-in ones, so nobody who can set
/// the daemon's environment can point it at their own signed releases.
/// Nothing a hub sends can set or move the root either.
#[cfg(feature = "test-hooks")]
fn env_root() -> Option<String> {
    std::env::var("IRCBOT_UPDATE_BASE")
        .ok()
        .filter(|s| !s.is_empty())
}

#[cfg(not(feature = "test-hooks"))]
fn env_root() -> Option<String> {
    None
}

#[cfg(feature = "test-hooks")]
fn env_pubkey() -> Option<String> {
    env_root()?;
    std::env::var("IRCBOT_UPDATE_PUBKEY")
        .ok()
        .filter(|s| !s.is_empty())
}

#[cfg(not(feature = "test-hooks"))]
fn env_pubkey() -> Option<String> {
    None
}

fn update_root() -> String {
    env_root().unwrap_or_else(|| BOT_UPDATE_BASE.to_string())
}

/// The release tree `<root>/<variant>` the next manifest read uses; empty =
/// this build's own variant.  A hub-driven run or -checkupdate names the
/// variant (set_tree); the root is never the hub's to choose.
static UPDATE_TREE: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

fn set_tree(variant: &str) -> bool {
    if variant.is_empty()
        || variant.len() > 7
        || variant.contains(['/', ';', '|', '&', '`', '$', ' ', '\t', '\r', '\n'])
    {
        return false;
    }
    match UPDATE_TREE.write() {
        Ok(mut slot) => {
            *slot = format!("{}/{variant}", update_root());
            true
        }
        Err(_) => false,
    }
}

fn update_tree() -> String {
    match UPDATE_TREE.read() {
        Ok(t) if !t.is_empty() => t.clone(),
        _ => format!("{}/{}", update_root(), host_variant()),
    }
}

/// C: "release manifest " UPD_MARK_SIG " — possible tampering".
static SIG_INVALID: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("release manifest {UPD_MARK_SIG} — possible tampering"));

/// `quick`: see `agent`.
fn fetch_verified_manifest(quick: bool) -> Result<String, &'static str> {
    // Pinned key; only a test-hooks build takes a throwaway one (env_pubkey).
    let pubkey_b64 = env_pubkey().unwrap_or_else(|| BOT_UPDATE_PUBKEY_B64.to_string());
    if pubkey_b64.is_empty() {
        return Err("self-updater disabled (no signing key configured)");
    }
    let pk = crypto::update_pubkey_b64_decode(&pubkey_b64)
        .ok_or("configured update public key is malformed")?;
    let tree = update_tree();
    let (man_url, sig_url) = (
        format!("{tree}/releases.txt"),
        format!("{tree}/releases.sig"),
    );
    let man = fetch(&man_url, MAX_MANIFEST, quick).ok_or("failed to download release manifest")?;
    let sig = fetch(&sig_url, MAX_MANIFEST, quick)
        .ok_or("failed to download release signature (releases.txt.sig)")?;
    let sig_text = String::from_utf8_lossy(&sig);
    let sig_bytes = crypto::b64_decode(sig_text.trim_end());
    let ok = sig_bytes.is_some_and(|s| s.len() == 64 && crypto::ed25519_verify(&pk, &man, &s));
    if !ok {
        return Err(SIG_INVALID.as_str());
    }
    Ok(String::from_utf8_lossy(&man).into_owned())
}

/// One manifest line: version date url sha256 deps.
fn parse_release(line: &str) -> Option<[&str; 5]> {
    let mut t = Tok::new(line);
    let f = [
        t.next(" \t")?,
        t.next(" \t")?,
        t.next(" \t")?,
        t.next(" \t")?,
        t.next(" \t")?,
    ];
    let caps = [63, 63, 511, 127, 255];
    f.iter().zip(caps).all(|(s, c)| s.len() <= c).then_some(f)
}

fn valid_dependency_name(dep: &str) -> bool {
    !dep.is_empty()
        && dep.len() <= 64
        && !dep.starts_with('-') // pkg-config / gcc would read it as an option
        && dep
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.+".contains(&c))
}

/// A build tool on PATH, or a library pkg-config (or the compiler) knows.
fn check_dependency(dep: &str) -> bool {
    if !valid_dependency_name(dep) {
        return false;
    }
    let script = if ["gcc", "make", "tar", "bash", "cargo", "rustc"].contains(&dep) {
        format!("command -v {dep} >/dev/null 2>&1")
    } else {
        format!(
            "pkg-config --exists {dep} >/dev/null 2>&1 || echo '#include <{dep}.h>' | gcc -E - >/dev/null 2>&1"
        )
    };
    Command::new("sh")
        .arg("-c")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// `update`: list the signed releases newer than this build.
/// `ircbot -checkupdate [variant]`: fetch the release manifest and its
/// signature exactly as a hub-driven upgrade does — the release tree
/// `<base>/<variant>`, the compiled-in base and pinned key unless
/// IRCBOT_UPDATE_BASE says otherwise — verify one against the other, and
/// report.  Nothing past the manifest is downloaded and nothing is installed,
/// so an operator (or the testnet) can prove a host reaches and trusts the
/// real release channel — TLS, CA store, pinned key — without upgrading
/// anything.  Returns the process exit code: 0 = verified.
pub fn check_cli(variant: Option<&str>) -> i32 {
    let want = variant.filter(|v| !v.is_empty()).unwrap_or(host_variant());
    if want.len() > 7 || want.contains(['/', ';', '|', '&', '`', '$', ' ', '\t', '\r', '\n']) {
        println!("checkupdate: FAIL malformed variant");
        return 1;
    }
    if !set_tree(want) {
        println!("checkupdate: FAIL could not record the release base");
        return 1;
    }
    let base = update_tree();
    let manifest = match fetch_verified_manifest(false) {
        Ok(m) => m,
        Err(e) => {
            println!("checkupdate: FAIL {e} ({base})");
            return 1;
        }
    };
    let mut rows = 0;
    let mut newest = String::new();
    for line in manifest.lines() {
        let Some(version) = line.split_whitespace().next() else {
            continue;
        };
        if line.starts_with('#') {
            continue;
        }
        rows += 1;
        if newest.is_empty() || version_cmp(version, &newest) == std::cmp::Ordering::Greater {
            newest = version.to_string();
        }
    }
    println!(
        "checkupdate: OK {want} manifest verified: {rows} release row(s), newest {}, running {BOT_VERSION}",
        if newest.is_empty() { "-" } else { &newest }
    );
    0
}

pub fn check_for_updates(state: &mut BotState, nick: &str) {
    logm!(
        state,
        L_DEBUG,
        "[DEBUG] updater_check_for_updates called.\n"
    );
    // A hub PREPARE/COMMIT may have left the other variant's tree set.
    if !set_tree(host_variant()) {
        ircf!(
            state,
            "PRIVMSG {} :Update check failed: release base URL too long.\r\n",
            nick
        );
        return;
    }
    let manifest = match fetch_verified_manifest(true) {
        Ok(m) => m,
        Err(e) => {
            ircf!(state, "PRIVMSG {} :Update check failed: {}.\r\n", nick, e);
            return;
        }
    };
    ircf!(
        state,
        "PRIVMSG {} :--- Available Updates (Current: {}) ---\r\n",
        nick,
        BOT_VERSION
    );
    let mut found = 0;
    for line in manifest
        .split('\n')
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let Some([version, date, _url, _hash, deps]) = parse_release(line) else {
            continue;
        };
        if version_cmp(version, BOT_VERSION) != std::cmp::Ordering::Greater {
            continue;
        }
        found += 1;
        let failed: Vec<&str> = deps
            .split(',')
            .filter(|d| !d.is_empty() && !eq_ic(d, "none") && !check_dependency(d))
            .collect();
        let status = if failed.is_empty() {
            "[OK]".to_string()
        } else {
            format!("[FAILED: {}]", failed.join(", "))
        };
        ircf!(
            state,
            "PRIVMSG {} :{} ({}) - Dependencies: {}\r\n",
            nick,
            version,
            date,
            status
        );
    }
    if found == 0 {
        ircf!(state, "PRIVMSG {} :Bot is up-to-date.\r\n", nick);
    } else {
        ircf!(
            state,
            "PRIVMSG {} :To upgrade, type: update <version>. IE: update v2.0.0\r\n",
            nick
        );
    }
}

/// An https:// URL whose host is exactly github.com, githubusercontent.com
/// or a subdomain of it (raw. for manifests; downloads redirect to
/// objects.).  "Contains github.com" let https://evil.example/github.com
/// through; userinfo (github.com@evil.example) is refused outright.
fn url_host_trusted(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    // No '@' anywhere in the authority: a ':' before it would hide userinfo
    // (https://github.com:x@evil.example/, review UT-1).
    let alen = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest[..alen].contains('@') {
        return false;
    }
    let end = rest.find(['/', ':', '?', '#']).unwrap_or(rest.len());
    let host = rest[..end].to_ascii_lowercase();
    host == "github.com"
        || host == "githubusercontent.com"
        || host.ends_with(".githubusercontent.com")
}

fn validate_url(url: &str) -> bool {
    if url.contains([';', '|', '&', '`', '$']) {
        return false;
    }
    if let Some(b) = env_root()
        && url.starts_with(&b)
    {
        return true;
    }
    url_host_trusted(url)
}

/// Only [A-Za-z0-9._-] pass and the result must end in ".tar.gz"; anything
/// else is refused, never stripped ("a/b.tar.gz" must not become
/// "ab.tar.gz", UT-12).
fn sanitize_filename(input: &str) -> Option<String> {
    if input.len() >= 255
        || !input
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    {
        return None;
    }
    (input.len() >= 8 && input.ends_with(".tar.gz")).then(|| input.to_string())
}

/// `update <version>`: download, verify, build and exec the new release.
pub fn perform_upgrade(state: &mut BotState, nick: &str, version: &str) {
    logm!(
        state,
        L_DEBUG,
        "[DEBUG] updater_perform_upgrade called for {}.\n",
        version
    );
    // Downgrade protection: a replayed old manifest cannot roll us back.
    if version_cmp(version, BOT_VERSION) == std::cmp::Ordering::Less {
        ircf!(
            state,
            "PRIVMSG {} :Refusing downgrade: {} is older than the running version {}.\r\n",
            nick,
            version,
            BOT_VERSION
        );
        return;
    }
    // One install path: the same checks, staging, script and failback as a
    // hub-driven upgrade, with this id instead of a run's.  On success this does
    // not return.
    let id = format!("local-{}", cron_now());
    ircf!(state, "PRIVMSG {} :Installing {}...\r\n", nick, version);
    if let Err(err) = hub_commit(state, &id, version, "", false) {
        ircf!(state, "PRIVMSG {} :Upgrade aborted: {}.\r\n", nick, err);
    }
}

/// A bot with no hub: there is no link to report on, so the first time it is on
/// IRC it settles its own upgrade.  Once per process.
pub fn standalone_tick(state: &mut BotState) {
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    use std::sync::atomic::Ordering::Relaxed;
    if CONFIRM_RETRY.load(Relaxed) {
        failback_confirm();
    }
    if DONE.load(Relaxed) || !state.hubs.is_empty() || state.status & crate::state::S_AUTHED == 0 {
        return;
    }
    DONE.store(true, Relaxed);
    let Some(p) = take_pending_upgrade() else {
        return;
    };
    if version_cmp(BOT_VERSION, &p.version) == std::cmp::Ordering::Equal {
        failback_confirm();
        logm!(state, L_INFO, "[UPGRADE] Now running {}\n", BOT_VERSION);
        return;
    }
    let note = failback_note().unwrap_or_else(|| "reason unknown".to_string());
    logm!(
        state,
        L_INFO,
        "[UPGRADE] The upgrade to {} did not hold, back on {}: {}\n",
        p.version,
        BOT_VERSION,
        note
    );
}

// ======================================================================
// Hub-driven upgrade (CMD_UPGRADE_COMMIT) — mirrors utils.c
//
// A hub-configured bot never upgrades itself from an IRC command (see the
// gate in commands.rs); its hub drives the whole network in a rolling plan.
// This entry point is kept PARALLEL to perform_upgrade() rather than folded
// into it: that function's QUIT/exec sequence is delicate and is still the
// entire story for standalone bots, while this path differs in nearly every
// other respect —
//   - no admin nick to answer: progress goes to the log, and the outcome to
//     the hub as CMD_UPGRADE_RESULT after the restart,
//   - the artifact is chosen by {kind,arch,libc} rather than "first row with
//     this version" — a prebuilt binary matching this host beats a source
//     build, and a source build needs its dependencies present,
//   - the old binary and config are RETAINED as <exe>.prev / <config>.prev,
//     never deleted, so the hub can order a rollback after the new build is
//     already running.
// ======================================================================

/// One artifact row of the release manifest.  Columns 1-5 are the legacy
/// format `parse_release` already reads; 6-9 were appended for the network
/// upgrade and are absent from older manifests, which is why they default to
/// a source build that fits anything.
struct ManifestRow {
    url: String,
    hash: String,
    deps: String,
    kind: String,
    arch: String,
    libc: String,
    min_from: String,
    /// Column 10: the CPU features this artifact needs ("-" = none).
    cpu: String,
    /// Column 11: archive + unpacked bytes, 0 = unknown.
    size: u64,
    /// Column 12: a gnu row's minimum glibc, "-" = none.
    libc_min: String,
    /// Column 13: a gnu row's libraries + versions, "-" = none.
    needs: String,
}

impl ManifestRow {
    /// Ok when this host can take the row, else why not.  A binary row with
    /// libc "any" is a static Linux build: only Linux hosts (gnu / musl) take
    /// it; a source row with "any" fits every host.  A gnu row whose libc_min
    /// is newer than this host's known glibc is skipped without a download;
    /// unknown leaves it to -selftest.  C `row_fits_host`.
    fn fits_host(&self) -> Result<(), String> {
        let libc = host_libc();
        let nofit = || "no artifact for this host arch/libc".to_string();
        if self.arch != "any" && !eq_ic(&self.arch, &host_arch()) {
            return Err(nofit());
        }
        let linux_host = libc == "gnu" || libc == "musl";
        let bin = eq_ic(&self.kind, "bin");
        if if self.libc == "any" {
            bin && !linux_host
        } else {
            !eq_ic(&self.libc, &libc)
        } {
            return Err(nofit());
        }
        if bin
            && eq_ic(&self.libc, "gnu")
            && !self.libc_min.is_empty()
            && self.libc_min != "-"
            && let Some(g) = host_glibc()
            && version_cmp(&g, &self.libc_min) == std::cmp::Ordering::Less
        {
            return Err(format!(
                "this host's glibc {g} is older than the gnu build's {}",
                self.libc_min
            ));
        }
        // Column 13: every library the gnu build needs, with the versions it
        // requires, present here — read from the host's own files, nothing
        // downloaded (plan §4a).
        if bin && self.libc != "any" {
            crate::elf_needs::check(&self.needs).map_err(|m| format!("the gnu build needs {m}"))?;
        }
        Ok(())
    }

    /// The host's own libc's build first (gnu: distro-patched shared
    /// libraries), then the static Linux build, then source.  C `row_rank`.
    fn rank(&self) -> u8 {
        if !eq_ic(&self.kind, "bin") {
            2
        } else if self.libc == "any" {
            1
        } else {
            0
        }
    }

    /// What a candidate is called in logs: gnu, static or src.
    fn label(&self) -> &'static str {
        ["gnu", "static", "src"][usize::from(self.rank())]
    }

    /// Every dependency the row names must be present; a prebuilt binary
    /// carries "none".  Returns the missing ones.
    fn missing_deps(&self) -> Vec<&str> {
        if eq_ic(&self.deps, "none") {
            return Vec::new();
        }
        self.deps
            .split(',')
            .filter(|d| !d.is_empty() && !check_dependency(d))
            .collect()
    }
}

// ---- Preflight (PREPARE) ----------------------------------------------
//
// Can this host take the build at all?  Asked before anything changes, so a
// full disk or a read-only directory is an "unable" with a reason an admin can
// act on, not a failed restart.  Each reason starts with a fixed code word
// (disk:, dir:, exe:, exec:, tool:, net:).  Only a probe file is written, and
// it is gone again before this returns.  The instance dir is the cwd.

fn preflight_tool(name: &str) -> bool {
    let path = std::env::var("PATH").ok().filter(|p| !p.is_empty());
    path.as_deref()
        .unwrap_or("/usr/bin:/bin")
        .split(':')
        .filter(|d| !d.is_empty())
        .any(|d| {
            let c = format!("{d}/{name}");
            nix::unistd::access(c.as_str(), nix::unistd::AccessFlags::X_OK).is_ok()
        })
}

fn io_text(e: &std::io::Error) -> String {
    nix::errno::Errno::from_raw(e.raw_os_error().unwrap_or(0))
        .desc()
        .to_string()
}

fn preflight_dir_probe(dir: &str) -> Result<(), String> {
    let (probe, moved) = (".upgrade.probe", ".upgrade.probe2");
    let done = (|| -> std::io::Result<()> {
        let mut f = open_nofollow(probe, 0o600, false)?;
        f.write_all(b"x")?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(probe, moved)
    })();
    let _ = std::fs::remove_file(probe);
    let _ = std::fs::remove_file(moved);
    done.map_err(|e| format!("dir: cannot write {}: {}", clip(dir, 160), io_text(&e)))
}

/// The binary must be ours, and not immutable: a hard link fails on that where
/// a rename could not be tried without moving it.  A filesystem with no hard
/// links at all still passes: it is a different errno.
fn preflight_exe(exe: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(exe)
        .map_err(|e| format!("exe: cannot read {}: {}", clip(exe, 160), io_text(&e)))?;
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(format!(
            "exe: cannot replace {}: owned by another user",
            clip(exe, 160)
        ));
    }
    let probe = ".upgrade.probe3";
    let _ = std::fs::remove_file(probe);
    let linked = std::fs::hard_link(exe, probe);
    let _ = std::fs::remove_file(probe);
    if let Err(e) = linked
        && [nix::errno::Errno::EPERM, nix::errno::Errno::EACCES]
            .map(|n| n as i32)
            .contains(&e.raw_os_error().unwrap_or(0))
    {
        return Err(format!(
            "exe: cannot replace {}: {}",
            clip(exe, 160),
            io_text(&e)
        ));
    }
    Ok(())
}

/// A stage note's length, as C `stage_say` (`char clean[192]`).
const STAGE_NOTE_MAX: usize = 191;

fn clip(s: &str, cap: usize) -> &str {
    let mut end = s.len().min(cap);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Everything the swap will write, plus a margin.  A manifest row without the
/// size column gets a fixed allowance; a source build always gets one on top,
/// for its objects.
fn preflight_space(
    dir: &str,
    exe: &str,
    cfg: &str,
    size: u64,
    is_bin: bool,
    variant: &str,
) -> Result<(), String> {
    use nix::sys::statvfs::{FsFlags, statvfs};
    let Ok(sv) = statvfs(".") else {
        return Ok(()); // unknown: the stage will tell
    };
    if sv.flags().contains(FsFlags::ST_NOEXEC) {
        return Err(format!("exec: {} is mounted noexec", clip(dir, 160)));
    }
    if sv.files() > 0 && sv.files_available() < UPGRADE_MIN_INODES {
        return Err(format!("disk: no free inodes in {}", clip(dir, 160)));
    }
    // Saturating sums: a size column near u64::MAX reads as "needs more
    // than there is", never a panic (overflow checks are on) — C sat_add_ull.
    let mut need = size;
    if need == 0 && is_bin {
        need = UPGRADE_SPACE_BIN_DEFAULT;
    }
    if !is_bin {
        need = need.saturating_add(if variant == "rs" {
            UPGRADE_SPACE_BUILD_RS
        } else {
            UPGRADE_SPACE_BUILD_C
        });
    }
    need = need.saturating_add(std::fs::metadata(cfg).map(|m| m.len()).unwrap_or(0));
    need = need.saturating_add(std::fs::metadata(exe).map(|m| m.len()).unwrap_or(0));
    need = need.saturating_add(UPGRADE_SPACE_MARGIN);
    let have = sv.blocks_available().saturating_mul(sv.fragment_size());
    if have < need {
        return Err(format!(
            "disk: needs {} MB in {}, has {} MB",
            need / (1024 * 1024) + 1,
            clip(dir, 160),
            have / (1024 * 1024)
        ));
    }
    Ok(())
}

/// HEAD on the artifact.  A server that does not do HEAD says nothing either
/// way, so it passes and the download decides.
fn preflight_artifact(url: &str) -> Result<(), String> {
    let name = clip(url.rsplit('/').next().unwrap_or(url), 120);
    if let Some(path) = file_url_path(url) {
        return std::fs::metadata(path)
            .map(|_| ())
            .map_err(|e| format!("net: cannot reach {name}: {}", io_text(&e)));
    }
    if !tls_ready() {
        return Ok(()); // the manifest read has already said why
    }
    match agent(true).head(url).call() {
        Ok(_) | Err(ureq::Error::StatusCode(405 | 501)) => Ok(()),
        Err(ureq::Error::StatusCode(code)) => Err(format!("net: {code} from {name}")),
        Err(e) => Err(format!("net: cannot reach {name}: {e}")),
    }
}

fn preflight_host(
    exe: &str,
    cfg: &str,
    url: &str,
    size: u64,
    kind: &str,
    variant: &str,
) -> Result<(), String> {
    let dir = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    preflight_space(
        &dir,
        exe,
        cfg,
        size,
        kind.eq_ignore_ascii_case("bin"),
        variant,
    )?;
    preflight_dir_probe(&dir)?;
    preflight_exe(exe)?;
    if nix::unistd::access("/bin/bash", nix::unistd::AccessFlags::X_OK).is_err() {
        return Err("tool: /bin/bash not found".to_string());
    }
    if !preflight_tool("tar") {
        return Err("tool: tar not found".to_string());
    }
    preflight_artifact(url)
}

/// Parse one manifest line, tolerating the 5-column legacy form.
fn parse_row(line: &str) -> Option<(String, ManifestRow)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 5 {
        return None;
    }
    let caps = [63, 63, 511, 127, 255, 7, 31, 15, 63, 255, 20, 15, 511];
    if f.iter().zip(caps).any(|(s, c)| s.len() > c) {
        return None;
    }
    let at = |i: usize, dflt: &str| f.get(i).copied().unwrap_or(dflt).to_string();
    Some((
        f[0].to_string(),
        ManifestRow {
            url: f[2].to_string(),
            hash: f[3].to_string(),
            deps: f[4].to_string(),
            kind: at(5, "src"),
            arch: at(6, "any"),
            libc: at(7, "any"),
            min_from: at(8, "*"),
            cpu: at(9, "-"),
            // Too many digits saturates, as C's %llu (glibc strtoull) does.
            size: f
                .get(10)
                .and_then(|v| match v.parse::<u64>() {
                    Ok(n) => Some(n),
                    Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => Some(u64::MAX),
                    Err(_) => None,
                })
                .unwrap_or(0),
            libc_min: at(11, "-"),
            needs: at(12, "-"),
        },
    ))
}

/// Candidates manifest_candidates keeps per version (C MANIFEST_CANDIDATES_MAX).
const MANIFEST_CANDIDATES_MAX: usize = 8;

/// Every artifact for `version` this host can take, best first (rank: the
/// host's own libc's build, the static build, a source tarball whose build
/// dependencies are installed; manifest order within a rank), or why there is
/// none.  The caller tries them in turn: the first whose download, hash and
/// -selftest pass is installed (irchub plan §2).  C `manifest_candidates`.
fn manifest_candidates(
    manifest: &str,
    version: &str,
    variant: &str,
) -> Result<Vec<ManifestRow>, String> {
    let mut why = "requested version is not in the manifest".to_string();
    let mut rows: Vec<ManifestRow> = Vec::new();

    for line in manifest
        .split('\n')
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let Some((row_ver, row)) = parse_row(line) else {
            continue;
        };
        if !version_eq(&row_ver, version) {
            continue;
        }
        if !validate_url(&row.url) {
            why = format!("manifest: {UPD_MARK_URL}");
            continue;
        }
        if let Err(e) = row.fits_host() {
            why = e;
            continue;
        }
        if let Some(f) = cpu_missing(&row.cpu, &host_arch(), host_cpu_features()) {
            why = format!("this CPU lacks {f}, which the {variant} build needs");
            continue;
        }
        if row.min_from != "*"
            && version_cmp(BOT_VERSION, &row.min_from) == std::cmp::Ordering::Less
        {
            why = format!(
                "running version is below the artifact's min_from {}",
                row.min_from
            );
            continue;
        }
        if rows.len() >= MANIFEST_CANDIDATES_MAX {
            continue; // cheap cut first: deps fork shells
        }
        let missing = row.missing_deps();
        if !missing.is_empty() {
            why = format!("missing build dependencies: {}", missing.join(", "));
            continue;
        }
        rows.push(row);
    }
    // Stable: manifest order within a rank.
    rows.sort_by_key(ManifestRow::rank);
    if rows.is_empty() { Err(why) } else { Ok(rows) }
}

/// The best candidate alone (the checks that only need to know one fits).
fn manifest_select(manifest: &str, version: &str, variant: &str) -> Result<ManifestRow, String> {
    manifest_candidates(manifest, version, variant).map(|mut v| v.remove(0))
}

/// One upgrade's failback script, the same text in all four trees.  A node must
/// recover by itself: its admin may have no shell on the host.  It is called from
/// the upgrade script's background loop every 10 s and from a temporary crontab
/// line every minute, which outlives a reboot or a killed loop.  It holds no
/// secrets, and removes itself and the line once the new build confirms or the
/// old one is back.
const FAILBACK_BODY: &str = r##"umask 077
PATH="${PATH:-}:/usr/bin:/bin"; export PATH
cd "$D" 2>/dev/null || exit 1
STATE=.upgrade.state; CONF=.upgrade.confirmed; SELF=${SELF:-.upgrade.failback}
FAILF=.upgrade.failback
LOCK=.upgrade.lock; TRIES=.upgrade.tries; PREV="$EXE.prev"
FAILTAG="# $PRODUCT:failback:$D:"; PRODTAG="# $PRODUCT:production:$D:"
# A hardened daemon is not dumpable, so its /proc/<pid>/exe cannot be read: the
# pid file and the process name say whether it is ours.
COMM=$(basename "$EXE" | cut -c1-15)
HLOCK="${HOME:-$D}/.irc-cron.lock"
HELD=""

take_lock() {
  i=0; e=0
  while :; do
    if ( set -C; echo $$ >"$1" ) 2>/dev/null; then HELD="$HELD $1"; return 0; fi
    h=$(cat "$1" 2>/dev/null)
    # Empty: its holder may be between create and write; look once more first.
    if [ -z "$h" ] && [ "$e" = 0 ]; then e=1; sleep 1; continue; fi
    e=0
    if [ -n "$h" ] && kill -0 "$h" 2>/dev/null; then
      i=$((i + 1)); [ "$i" -ge "$2" ] && return 1
      sleep 1
    elif { rm -f "$1.tk$$"; ( set -C; echo $$ >"$1.tk$$" ) 2>/dev/null; } &&
         [ -s "$1.tk$$" ] && ln "$1.tk$$" "$1.take" 2>/dev/null; then
      # $1.take is only ever linked in with its pid already written, so it is
      # never empty (a full disk fails the write, and no name appears).  Only its
      # holder clears a stale $1, and only while it still names the dead holder it
      # saw: two waiters can never both take over.
      rm -f "$1.tk$$"
      [ "$(cat "$1" 2>/dev/null)" = "$h" ] && rm -f "$1"
      rm -f "$1.take"
    else
      rm -f "$1.tk$$"
      t=$(cat "$1.take" 2>/dev/null)
      # An empty .take can only be an older script's, left by a failed write: look
      # once more, then remove it.
      if [ -z "$t" ] && [ -e "$1.take" ]; then
        sleep 1; t=$(cat "$1.take" 2>/dev/null)
        [ -z "$t" ] && rm -f "$1.take"
      elif [ -n "$t" ] && ! kill -0 "$t" 2>/dev/null; then rm -f "$1.take"; fi
      i=$((i + 1)); [ "$i" -ge "$2" ] && return 1
      sleep 1
    fi
  done
}
drop_locks() { for l in $HELD; do rm -f "$l"; done; HELD=""; }
trap drop_locks EXIT

clean() { printf '%s' "$1" | tr -d '|\r\n' | cut -c1-160; }
set_state() { # phase pid note
  printf '%s|%s|%s|%s|%s\n' "$ID" "$1" "$(date +%s)" "$2" "$(clean "$3")" >"$STATE.tmp" &&
    mv -f "$STATE.tmp" "$STATE"
}
read_state() {
  rid=""; phase=""; since=0; spid=""; note=""
  [ -f "$STATE" ] || return 1
  IFS='|' read -r rid phase since spid note <"$STATE" || return 1
  [ "$rid" = "$ID" ]
}
pid_now() { [ -f "$PIDF" ] && tr -dc 0-9 <"$PIDF"; }
alive() {
  p=$(pid_now)
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null && [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$COMM" ]
}
start_exe() { "$EXE" </dev/null >/dev/null 2>&1 & }

# Read, change, write, read back, compare.  Only an answer that says there is
# no crontab counts as empty: any other read error writes nothing, so a bad read
# can never wipe an admin's jobs.  Only a line holding this tag changes, along with
# tagged lines whose directory is gone; every other line stays as it was.
cron_read() { # file
  if ! crontab -l >"$1" 2>"$1.err"; then
    grep -Eqi 'no crontab|no such file|does not exist' "$1.err" || return 1
    : >"$1"
  fi
}
cron_sweep() { # in out
  sed -nE 's/.*# (ircbot|irchub):(production|failback):(\/[^:]*):$/\3/p' "$1" |
    while IFS= read -r dd; do [ -d "$dd" ] || printf ':%s:\n' "$dd"; done >"$2.dead" || return 1
  if [ -s "$2.dead" ]; then
    grep -vF -f "$2.dead" "$1" >"$2"
    gst=$?
    [ "$gst" -le 1 ] || return "$gst"
  else
    cp "$1" "$2" || return 1
  fi
}
cron_edit() { # add|remove|orphan tag line
  command -v crontab >/dev/null 2>&1 || return 3
  take_lock "$HLOCK" 15 || return 5  # busy: the binary runs it again soon
  T=".upgrade.cron.$$"; rc=1; n=0
  # orphan: remove, but only while no upgrade script is here.  Looked at under
  # the lock, so an upgrade that is starting keeps its line.
  if [ "$1" = orphan ]; then
    [ -e "$FAILF" ] && n=3 && rc=0
    set -- remove "$2"
  fi
  while [ "$n" -lt 3 ]; do
    n=$((n + 1))
    cron_read "$T.cur" || break
    if [ "$1" = remove ]; then
      grep -qF "$2" "$T.cur"
      gst=$?
      [ "$gst" -eq 1 ] && { rc=0; break; }
      [ "$gst" -eq 0 ] || { sleep 1; continue; }
    fi
    if [ "$1" = add ] && grep -qxF "$3" "$T.cur"; then rc=0; break; fi
    cron_sweep "$T.cur" "$T.swept" || { sleep 1; continue; }
    grep -vF "$2" "$T.swept" >"$T.rest"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    cp "$T.rest" "$T.new" || { sleep 1; continue; }
    if [ "$1" = add ]; then
      printf '%s\n' "$3" >>"$T.new" || { sleep 1; continue; }
    fi
    crontab "$T.new" >/dev/null 2>&1 || { sleep 1; continue; }
    crontab -l >"$T.chk" 2>/dev/null || { sleep 1; continue; }
    grep -vF "$2" "$T.chk" >"$T.filt"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    grep -v '^# \(DO NOT EDIT\|(\)' "$T.filt" >"$T.a"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    grep -v '^# \(DO NOT EDIT\|(\)' "$T.rest" >"$T.b"
    gst=$?
    [ "$gst" -le 1 ] || { sleep 1; continue; }
    if cmp -s "$T.a" "$T.b"; then
      if [ "$1" = add ]; then grep -qF "$2" "$T.chk" && { rc=0; break; }
      else grep -qF "$2" "$T.chk" || { rc=0; break; }; fi
    fi
    sleep 1
  done
  rm -f "$T".*
  rm -f "$HLOCK"; HELD=$(printf '%s' "$HELD" | sed "s| $HLOCK||")
  return "$rc"
}
# An upgrade's line whose script is gone: a "done" that found the crontab lock
# busy left it behind.  A helper that finds the lock busy here exits 5 (busy),
# and the binary runs it again in 10-30 s.
orphan_or_busy() {
  [ -e "$FAILF" ] && return 0
  command -v crontab >/dev/null 2>&1 || return 0
  T=".upgrade.cron.$$"
  cron_read "$T.fo" || { rm -f "$T".*; return 0; }
  grep -qF "$FAILTAG" "$T.fo"; f=$?
  rm -f "$T".*
  [ "$f" = 0 ] || return 0
  cron_edit orphan "$FAILTAG"
  [ $? = 5 ] && { rm -f "$SELF"; exit 5; }
  return 0
}
fail_line() {
  printf "* * * * * [ -x '%s/%s' ] && '%s/%s' tick >/dev/null 2>&1 %s\n" \
    "$D" "$SELF" "$D" "$SELF" "$FAILTAG"
}
prod_line() {
  printf "*/5 * * * * [ -x '%s' ] && IRC_CRON=1 '%s' >/dev/null 2>&1 %s\n" \
    "$EXE" "$EXE" "$PRODTAG"
}
# What this instance's production line is: 0 ours, 10 a hand-written line runs
# this binary, 11 none, 3 no crontab tool, 1 it cannot be read.
cron_status() {
  command -v crontab >/dev/null 2>&1 || return 3
  T=".upgrade.cron.$$"
  cron_read "$T.st" || { rm -f "$T".*; return 1; }
  rc=11
  if grep -qF "$PRODTAG" "$T.st"; then rc=0
  elif grep -vE '^[[:space:]]*#' "$T.st" | grep -qF "$EXE"; then rc=10
  fi
  rm -f "$T".*
  return "$rc"
}
safe_path() { case "$D" in *[!A-Za-z0-9._/-]*) return 1 ;; esac; }
# 2.5.6: a tagged line in an older form (it touched .cron.seen) is rewritten;
# the copy cron starts now stamps the pid file instead (IRC_CRON=1).
cron_fresh() {
  safe_path || return 0
  T=".upgrade.cron.$$"
  if cron_read "$T.ln" && ! grep -qxF "$(prod_line)" "$T.ln"; then
    rm -f "$T".*
    [ -f "$PIDF" ] && touch "$PIDF"
    rm -f .cron.seen
    cron_edit add "$PRODTAG" "$(prod_line)"
  fi
  rm -f "$T".*
}

# keep = leave the state file, for the build that has to report it
finish() {
  cron_edit remove "$FAILTAG"
  [ "${1:-}" = keep ] || rm -f "$STATE"
  rm -f "$CONF" "$TRIES" "$SELF" "./$SCRIPT"
  drop_locks
  exit 1
}

# CL-25: a saved pid is the installer's only while its command line says so.
ours() { # pid
  [ -n "$SCRIPT" ] && [ -r "/proc/$1/cmdline" ] || return 1
  case "$(tr '\0' ' ' <"/proc/$1/cmdline" 2>/dev/null)" in *"$SCRIPT"*) return 0 ;; esac
  return 1
}

restore() { # reason
  read_state
  [ -n "$spid" ] && [ "$spid" != "$PPID" ] && [ "$spid" != "$$" ] && ours "$spid" && kill "$spid" 2>/dev/null
  if alive; then
    p=$(pid_now); kill "$p" 2>/dev/null
    i=0
    while kill -0 "$p" 2>/dev/null && [ "$i" -lt 5 ]; do sleep 1; i=$((i + 1)); done
    kill -9 "$p" 2>/dev/null
  fi
  if [ ! -f "$PREV" ]; then
    [ -x "$EXE" ] && ! alive && start_exe
    set_state failback-gave-up "" "$1; no previous build retained"
    return
  fi
  mv -f "$EXE" "$EXE.failed" 2>/dev/null
  if ! mv -f "$PREV" "$EXE"; then
    mv -f "$EXE.failed" "$EXE" 2>/dev/null
    set_state failback-gave-up "" "$1; could not restore the previous build"
    return
  fi
  cn=""
  if [ -s "$CFG.prev" ]; then
    chmod 600 "$CFG.prev" && mv -f "$CFG.prev" "$CFG" || cn="; could not restore the previous config"
  fi
  rm -f "$PIDF"
  set_state restored "" "$1$cn"
  start_exe
}

tick() {
  # Another upgrade's state: it is about to replace this script, so leave it be.
  read_state || { [ -n "$rid" ] && exit 1; finish; }
  now=$(date +%s); age=$((now - since))
  if [ "$now" -ge "$HARD" ]; then
    case "$phase" in
      restored|failback-gave-up) ;;
      *) set_state failback-gave-up "" "the upgrade never finished" ;;
    esac
    finish keep
  fi
  case "$phase" in
    installing)
      if ! kill -0 "$spid" 2>/dev/null; then restore "the install was interrupted"
      elif [ "$age" -ge "$INSTALL_LIMIT" ]; then restore "the install took over $INSTALL_LIMIT s"
      fi ;;
    started)
      if [ -f "$CONF" ] && [ "$(cat "$CONF" 2>/dev/null)" = "$ID" ] && alive; then finish
      elif ! alive; then
        [ "$age" -ge "$WATCH" ] && restore "the new build did not stay up"
      elif [ "$age" -ge "$CONFIRM_LIMIT" ]; then restore "$NOTE within $CONFIRM_LIMIT s"
      fi ;;
    restored)
      alive && finish keep
      t=$(cat "$TRIES" 2>/dev/null); t=$((${t:-0} + 1)); echo "$t" >"$TRIES"
      if [ "$t" -ge 5 ]; then
        set_state failback-gave-up "" "$note; the previous build will not start"
        finish keep
      fi
      start_exe ;;
    failback-gave-up) finish keep ;;
    *) finish ;;
  esac
  return 0
}

# The cron-* arguments are a one-shot helper's: it runs once and removes itself.
case "${1:-tick}" in
  install)
    safe_path || exit 3
    cron_edit add "$FAILTAG" "$(fail_line)"; exit $? ;;
  phase) take_lock "$LOCK" 20 && set_state "$2" "$3" "" ;;
  restore) take_lock "$LOCK" 20 && restore "$2" ;;
  done) take_lock "$LOCK" 20 || exit 5; finish ;;
  # A loop names its upgrade: a loop that outlived it stops here, touching nothing.
  tick) [ -n "${2:-}" ] && [ "$2" != "$ID" ] && exit 1
    take_lock "$LOCK" 2 || exit 0; tick ;;
  cron-status) orphan_or_busy; cron_status; rc=$?
    [ "$rc" = 0 ] && { cron_fresh; cron_status; rc=$?; }
    rm -f "$SELF"; exit "$rc" ;;
  cron-on)
    orphan_or_busy
    cron_status; rc=$?
    [ "$rc" = 0 ] && { cron_fresh; cron_status; rc=$?; }
    if [ "$rc" = 11 ]; then
      if safe_path; then
        [ -f "$PIDF" ] && touch "$PIDF"  # the stamp starts now
        cron_edit add "$PRODTAG" "$(prod_line)" && cron_status; rc=$?
      else
        rc=4
      fi
    fi
    rm -f "$SELF"; exit "$rc" ;;
  cron-off)
    orphan_or_busy
    rc=0
    cron_edit remove "$PRODTAG" || rc=$?
    if [ "$rc" = 0 ]; then cron_status; rc=$?; fi
    rm -f "$SELF"; exit "$rc" ;;
  cron-drop)
    rc=0
    cron_edit remove "$PRODTAG" || rc=$?
    cron_edit remove "$FAILTAG" || rc=$?
    if [ "$rc" = 0 ]; then
      cron_status; [ $? = 10 ] && rc=10
    fi
    rm -f "$SELF"; exit "$rc" ;;
esac
exit 0
"##;
const FAILBACK_FILE: &str = ".upgrade.failback";
const FAILBACK_STATE: &str = ".upgrade.state";
const FAILBACK_CONFIRM: &str = ".upgrade.confirmed";

fn failback_quoted(name: &str, value: &str) -> String {
    format!("{name}='{}'\n", value.replace('\'', "'\\''"))
}

/// Run the script with one argument; its exit status, -1 if it could not run.
fn failback_run(arg: &str) -> i32 {
    Command::new(format!("./{FAILBACK_FILE}"))
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .and_then(|s| s.code())
        .unwrap_or(-1)
}

/// Takes the upgrade back out of cron and off the disk.
/// False when the script stays busy twice (exit 5): a tick holds its lock inside finish()
/// and would delete what a new upgrade lays down (DL-27, as the Rust hub).
fn failback_clear_checked() -> bool {
    if std::path::Path::new(FAILBACK_FILE).exists() {
        let mut rc = failback_run("done");
        if rc == 5 {
            rc = failback_run("done");
        }
        if rc == 5 {
            return false;
        }
    }
    failback_state_remove();
    true
}

fn failback_state_remove() {
    let _ = std::fs::remove_file(FAILBACK_STATE);
    let _ = std::fs::remove_file(FAILBACK_CONFIRM);
}

fn failback_clear() {
    if !failback_clear_checked() {
        failback_state_remove();
    }
}

/// CL-26: an in-process rollback must not take its own safety net away before the
/// old build is running.  The script is left in place with the state set to
/// "restored": its tick starts the old build if the exec that follows fails or the
/// build exits at once, and cleans up once it is alive.  No script, or a state
/// that cannot be rewritten: the plain clear, as before.
fn failback_mark_restored(why: &str) {
    let text = if std::path::Path::new(FAILBACK_FILE).exists() {
        std::fs::read_to_string(FAILBACK_STATE).ok()
    } else {
        None
    };
    let first = text.as_deref().and_then(|t| t.lines().next());
    let Some((id, rest)) = first
        .and_then(|l| l.split_once('|'))
        .filter(|(id, _)| !id.is_empty())
    else {
        failback_clear();
        return;
    };
    if rest.starts_with("restored|") || rest.starts_with("failback-gave-up|") {
        return; // the script is already on it
    }
    let note: String = why
        .chars()
        .filter(|c| !matches!(c, '|' | '\r' | '\n'))
        .take(160)
        .collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let tmp = format!("{FAILBACK_STATE}.tmp");
    let _ = std::fs::remove_file(&tmp);
    let wrote = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(&tmp)
        .and_then(|mut f| f.write_all(format!("{id}|restored|{now}||{note}\n").as_bytes()))
        .is_ok();
    if wrote && std::fs::rename(&tmp, FAILBACK_STATE).is_ok() {
        return;
    }
    let _ = std::fs::remove_file(&tmp);
    failback_clear();
}

/// CL-24: set when the confirm could not be written; tried again until the
/// state moves on, or a good build is rolled back.
static CONFIRM_RETRY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The new build is up and has proved it can do its job.
pub fn failback_confirm() {
    CONFIRM_RETRY.store(false, std::sync::atomic::Ordering::Relaxed);
    let line = match std::fs::read_to_string(FAILBACK_STATE) {
        Ok(line) => line,
        Err(e) => {
            // a state that could not be read is tried again; none at all is not
            if e.kind() != std::io::ErrorKind::NotFound {
                CONFIRM_RETRY.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            return;
        }
    };
    let Some((id, rest)) = line.split_once('|') else {
        return;
    };
    if !rest.starts_with("started|") {
        return;
    }
    let tmp = format!("{FAILBACK_CONFIRM}.tmp");
    if std::fs::write(&tmp, format!("{id}\n")).is_err()
        || std::fs::rename(&tmp, FAILBACK_CONFIRM).is_err()
    {
        CONFIRM_RETRY.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Why this build is running instead of the one asked for: the note the script
/// wrote when it restored it.  Taken once.
pub fn failback_note() -> Option<String> {
    let line = std::fs::read_to_string(FAILBACK_STATE).ok()?;
    let line = line.lines().next()?;
    let (_, rest) = line.split_once('|')?;
    if !rest.starts_with("restored|") && !rest.starts_with("failback-gave-up|") {
        return None;
    }
    let note = rest.rsplit('|').next()?;
    if note.is_empty() {
        return None;
    }
    let out = note.to_string();
    let _ = std::fs::remove_file(FAILBACK_STATE);
    Some(out)
}

// ---- Production crontab line ---------------------------------------------
//
// An instance's keepalive line, tagged "# <product>:production:<dir>:".  Off
// unless a hub says otherwise, and only ever this one tagged line: everything
// else in the crontab is read and left alone.  The script runs as a child, so a
// slow crontab never holds up the event loop.
const CRON_HELPER: &str = ".cron.helper";

struct CronState {
    child: Option<std::process::Child>,
    started: u64,
    next: u64,
    stat: u64,
    wanted: i8, // -1 no hub has said, 0 off, 1 on
    status: String,
    ours: bool,
}

static CRON: std::sync::Mutex<CronState> = std::sync::Mutex::new(CronState {
    child: None,
    started: 0,
    next: 0,
    stat: 0,
    wanted: -1,
    status: String::new(),
    ours: false,
});

fn cron_now() -> u64 {
    // time(NULL): the clock-step test hook is in cstr::now
    u64::try_from(crate::cstr::now()).unwrap_or(0)
}

/// Reaped after the tick killed it for CRON_HELPER_TIMEOUT (UT-6).
const CRON_RC_TIMEOUT: i32 = 124;

fn cron_note(c: &mut CronState, rc: i32, now: u64) {
    c.ours = rc == 0;
    c.status = match rc {
        0 => "yes",
        10 => "manual",
        _ if rc == 11 || (rc == 3 && c.wanted != 1) => "no",
        3 => "failed:no crontab tool",
        4 => "failed:unsafe path",
        CRON_RC_BUSY => "busy",
        CRON_RC_TIMEOUT => "failed:timed out",
        _ => "failed:cannot read crontab",
    }
    .to_string();
    // Ours: look at the stamp in this same pass, so a host whose cron is dead
    // stays "silent" instead of reading "yes" for a minute after every check.
    c.stat = if c.ours { 0 } else { now };
    // Another node held the lock: soon, not in an hour, and never later than an
    // order that arrived meanwhile has already asked for.
    if rc == CRON_RC_BUSY {
        let spread = u64::from(std::process::id())
            .wrapping_mul(2_654_435_761)
            .wrapping_add(now)
            % CRON_BUSY_RETRY_SPAN;
        c.next = c.next.min(now + CRON_BUSY_RETRY_MIN + spread);
    }
}

/// The helper's work files are `.upgrade.cron.<its pid>.*`: a helper that was
/// killed could not remove them, and they hold a copy of the crontab.
fn cron_work_rm(pid: u32) {
    let pre = format!(".upgrade.cron.{pid}.");
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if e.file_name().to_str().is_some_and(|n| n.starts_with(&pre)) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// What `cron_tick` last found: yes, silent, manual, no, busy or failed:<why>.
pub fn cron_status() -> String {
    CRON.lock().map(|c| c.status.clone()).unwrap_or_default()
}

/// A hub's order.
pub fn cron_set(on: bool) {
    if let Ok(mut c) = CRON.lock() {
        let want = i8::from(on);
        if want != c.wanted {
            c.next = 0;
        }
        c.wanted = want;
    }
}

/// True when the status changed, so the hub should hear it.
pub fn cron_tick(exe: &str) -> bool {
    let Ok(mut c) = CRON.lock() else {
        return false;
    };
    let now = cron_now();
    let before = c.status.clone();
    if let Some(child) = c.child.as_mut() {
        let pid = child.id();
        match child.try_wait() {
            Ok(None) => {
                if now.saturating_sub(c.started) > CRON_HELPER_TIMEOUT
                    && let Some(ch) = c.child.as_mut()
                {
                    kill_group(ch);
                }
                return false;
            }
            Ok(Some(st)) => {
                // killed by the tick for CRON_HELPER_TIMEOUT: "timed out" (UT-6)
                let rc = st.code().unwrap_or(if st.signal().is_some() {
                    CRON_RC_TIMEOUT
                } else {
                    1
                });
                cron_work_rm(pid);
                c.child = None;
                let _ = std::fs::remove_file(CRON_HELPER);
                cron_note(&mut c, rc, now);
            }
            Err(_) => {
                cron_work_rm(pid);
                c.child = None;
                let _ = std::fs::remove_file(CRON_HELPER);
                cron_note(&mut c, 1, now);
            }
        }
    }
    if now >= c.next && !exe.is_empty() {
        let mut fail = None;
        if c.wanted == 1 && !std::path::Path::new(PASS_FILE).exists() {
            fail = Some(format!("no {}", PASS_FILE));
        } else if !failback_write(
            CRON_HELPER,
            exe,
            "",
            true,
            CONFIG_FILE,
            PID_FILE,
            "upgrade.sh",
            "",
            CRON_HELPER,
        ) {
            fail = Some("cannot write here".to_string());
        }
        if let Some(why) = fail {
            // C: snprintf into g_cron_status[CRON_STATUS_MAX + 1]
            c.status = crate::cstr::trunc_string(&format!("failed:{why}"), CRON_STATUS_MAX + 1);
            c.ours = false; // a failed check is not "ours": no later line may overwrite it
            c.next = now + CRON_CHECK_SECS;
        } else {
            let arg = match c.wanted {
                1 => "cron-on",
                0 => "cron-off",
                _ => "cron-status",
            };
            if let Ok(child) = Command::new(format!("./{CRON_HELPER}"))
                .arg(arg)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
            {
                c.child = Some(child);
                c.started = now;
            } else {
                let _ = std::fs::remove_file(CRON_HELPER);
                c.status = "failed:cannot start the helper".to_string();
                c.ours = false;
            }
            // Set before it finishes: an order that arrives meanwhile clears this,
            // and must not be overwritten when this child ends.
            c.next = now + CRON_CHECK_SECS;
        }
    }
    // Each run of the line (IRC_CRON=1) stamps the pid file: the copy cron
    // starts finds it locked and sets its mtime before it exits, and a start
    // by cron writes it afresh.  No stamp for CRON_SILENT_SECS: no cron daemon.
    if c.ours && now.saturating_sub(c.stat) >= 60 {
        c.stat = now;
        let seen = std::fs::metadata(PID_FILE)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let quiet = seen.is_none_or(|s| now.saturating_sub(s) > CRON_SILENT_SECS);
        c.status = if quiet { "silent" } else { "yes" }.to_string();
    }
    before != c.status
}

/// The node is being deleted: both tagged lines go.  0 gone, 10 gone but a
/// hand-written line still runs this binary, anything else could not.
pub fn cron_drop(exe: &str) -> i32 {
    if let Ok(mut c) = CRON.lock()
        && let Some(mut child) = c.child.take()
    {
        kill_group(&mut child);
        let _ = child.wait();
        cron_work_rm(child.id());
    }
    if !failback_write(
        CRON_HELPER,
        exe,
        "",
        true,
        CONFIG_FILE,
        PID_FILE,
        "upgrade.sh",
        "",
        CRON_HELPER,
    ) {
        return 1;
    }
    let rc = Command::new(format!("./{CRON_HELPER}"))
        .arg("cron-drop")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .and_then(|s| s.code())
        .unwrap_or(1);
    let _ = std::fs::remove_file(CRON_HELPER);
    rc
}

/// A keepalive line can fire while an upgrade installs, when no daemon holds the
/// pid lock.  Starting the old build then would make the new one refuse to start,
/// so a start waits that out.  A stale file past its limits stops nothing.
pub fn install_in_progress() -> bool {
    let Ok(line) = std::fs::read_to_string(FAILBACK_STATE) else {
        return false;
    };
    let f: Vec<&str> = line.trim_end().split('|').collect();
    if f.get(1) != Some(&"installing") {
        return false;
    }
    let (Some(since), Some(pid)) = (
        f.get(2).and_then(|v| v.parse::<u64>().ok()),
        f.get(3).and_then(|v| v.parse::<i32>().ok()),
    ) else {
        return false;
    };
    if pid <= 0 || cron_now().saturating_sub(since) > UPGRADE_BUILD_SECS + 60 {
        return false;
    }
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Lay the script down, before anything changes.  The state goes first: a tick
/// that finds none takes the script away again, and exec keeps this pid, so it
/// already names the upgrade script.
/// The script, for one upgrade (FAILBACK_FILE) or one crontab change (CRON_HELPER).
#[allow(clippy::too_many_arguments)]
fn failback_write(
    path: &str,
    exe: &str,
    id: &str,
    is_bin: bool,
    cfg: &str,
    pidf: &str,
    script: &str,
    note: &str,
    self_name: &str,
) -> bool {
    let Some(slash) = exe.rfind('/') else {
        return false;
    };
    let dir = &exe[..slash];
    let install = if is_bin {
        UPGRADE_INSTALL_SECS
    } else {
        UPGRADE_BUILD_SECS
    };
    let now = cron_now();
    let mut text =
        String::from("#!/bin/sh\n# Written by ircbot: removes itself.  See its README.\n");
    for (name, value) in [
        ("PRODUCT", "ircbot"),
        ("SELF", self_name),
        ("D", dir),
        ("EXE", exe),
        ("ID", id),
        ("CFG", cfg),
        ("PIDF", pidf),
        ("SCRIPT", script),
        ("NOTE", note),
    ] {
        text.push_str(&failback_quoted(name, value));
    }
    text.push_str(&format!(
        "INSTALL_LIMIT={install}\nCONFIRM_LIMIT={UPGRADE_CONFIRM_SECS}\nWATCH={UPGRADE_WATCH_SECS}\nHARD={}\n",
        now + install + UPGRADE_CONFIRM_SECS + UPGRADE_FAILBACK_EXPIRY
    ));
    text.push_str(FAILBACK_BODY);
    // On disk before it is renamed into place: cron runs it after a crash.
    let wrote = open_nofollow(path, 0o700, true)
        .and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })
        .is_ok();
    if !wrote {
        let _ = std::fs::remove_file(path);
    }
    wrote
}

fn failback_stage(
    exe: &str,
    id: &str,
    is_bin: bool,
    cfg: &str,
    pidf: &str,
    script: &str,
    note: &str,
) -> bool {
    // The state first: a tick that finds none takes the script away again, and
    // the previous upgrade's loop may still tick.  Its script, finding this
    // upgrade's state, leaves it be.
    let now = cron_now();
    let _ = std::fs::remove_file(FAILBACK_CONFIRM);
    let tmp = format!("{FAILBACK_STATE}.tmp");
    let state = format!("{id}|installing|{now}|{}|\n", std::process::id());
    let wrote = std::fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(state.as_bytes())?;
        f.sync_all()
    });
    if wrote.is_err() || std::fs::rename(&tmp, FAILBACK_STATE).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    // Then the script, whole or not at all: a tick never runs a half-written one.
    let stmp = format!("{FAILBACK_FILE}.tmp");
    if !failback_write(
        &stmp,
        exe,
        id,
        is_bin,
        cfg,
        pidf,
        script,
        note,
        FAILBACK_FILE,
    ) || std::fs::rename(&stmp, FAILBACK_FILE).is_err()
    {
        let _ = std::fs::remove_file(&stmp);
        let _ = std::fs::remove_file(FAILBACK_STATE);
        return false;
    }
    // Last of the commit's files (marker, upgrade.sh, .prev copies, state,
    // script): one sync of the instance directory makes their names durable.
    let _ = crypto::fsync_parent(FAILBACK_FILE);
    true
}

// ---- Staging -------------------------------------------------------------
//
// Get the new build ready and proven while the old one keeps running.  A thread
// does the work in a generation directory under STAGE_DIR and notes each phase; the event loop reads that
// and tells the hub.  COMMIT then only swaps a file.  Nothing here touches <exe>,
// and everything here is gone again if no COMMIT comes.
const STAGE_DIR: &str = ".upgrade.stage";

#[derive(Default)]
struct StageState {
    gen_id: u64,
    id: String,
    ver: String,
    phase: String,
    code: String,
    note: String,
    started: u64,
    said: u64,
    done: u64,
    ready: bool,
    running: bool,
    changed: bool,
}

static STAGE: std::sync::Mutex<Option<StageState>> = std::sync::Mutex::new(None);
static STAGE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Child process groups by generation, locked across spawn and cancellation.
static STAGE_BUILD_PGIDS: std::sync::Mutex<std::collections::BTreeMap<u64, i32>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn stage_dir(id: u64) -> String {
    format!("{STAGE_DIR}/g{id}")
}

/// Kill a child and everything it started: it leads a process group of its own.
fn kill_group(child: &mut std::process::Child) {
    let killed = i32::try_from(child.id()).is_ok_and(|p| {
        nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(p),
            nix::sys::signal::Signal::SIGKILL,
        )
        .is_ok()
    });
    if !killed {
        let _ = child.kill();
    }
}

/// The daemon is exiting, or the stage was called off: the running build goes
/// now, not when the stage thread next looks (the thread dies with the process
/// and would leave it running).
pub fn stage_kill_build() {
    let mut groups = STAGE_BUILD_PGIDS.lock().unwrap_or_else(|e| e.into_inner());
    STAGE_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    for (_, pgid) in std::mem::take(&mut *groups) {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pgid),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
}

const STAGE_ASIDE: &str = ".upgrade.stage.old.";

/// The stage directory goes at once: renamed aside (so a new stage can start in
/// a clean one straight away, and nothing still writing lands in it), then
/// removed on a thread of its own so the event loop does not sit through a
/// cargo `target/` tree.  If it cannot be renamed, removed here as before.
fn stage_rm() {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if !std::path::Path::new(STAGE_DIR).exists() {
        return;
    }
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let aside = format!("{STAGE_ASIDE}{}.{n}", std::process::id());
    if std::fs::rename(STAGE_DIR, &aside).is_ok() {
        stage_rm_detached(aside);
    } else {
        let _ = std::fs::remove_dir_all(STAGE_DIR);
    }
}

fn stage_rm_detached(dir: String) {
    if std::thread::Builder::new()
        .spawn({
            let dir = dir.clone();
            move || {
                let _ = std::fs::remove_dir_all(dir);
            }
        })
        .is_err()
    {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// In the thread: one note, unless a newer stage has replaced this one.
fn stage_say(id: u64, phase: &str, code: &str, note: &str) {
    if let Ok(mut g) = STAGE.lock()
        && let Some(s) = g.as_mut()
        && s.gen_id == id
    {
        if s.phase != phase {
            s.changed = true;
        }
        s.phase = phase.to_string();
        s.code = code.to_string();
        // C cuts to 191 bytes on write (status line) and read.
        s.note = clip(note, STAGE_NOTE_MAX).replace(['|', '\r', '\n'], " ");
    }
}

fn stage_cancelled(id: u64) -> bool {
    STAGE_GEN.load(std::sync::atomic::Ordering::Relaxed) != id
}

/// A child with a limit, and a way out if the stage is called off.  Err is the
/// first line it wrote, or that it ran out of time.
fn stage_run(id: u64, cmd: &mut Command, limit: u64) -> Result<(), String> {
    let log = format!("{}/run.log", stage_dir(id));
    let mut child = {
        let mut groups = STAGE_BUILD_PGIDS.lock().unwrap_or_else(|e| e.into_inner());
        if stage_cancelled(id) {
            return Err("ran past its limit".to_string());
        }
        let out = std::fs::File::create(&log).map_err(|e| e.to_string())?;
        let err = out.try_clone().map_err(|e| e.to_string())?;
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .process_group(0)
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Ok(pgid) = i32::try_from(child.id()) {
            groups.insert(id, pgid);
        }
        child
    };
    let res = stage_wait(id, &mut child, &log, limit);
    STAGE_BUILD_PGIDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
    res
}

fn stage_wait(
    id: u64,
    child: &mut std::process::Child,
    log: &str,
    limit: u64,
) -> Result<(), String> {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(limit);
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => return Ok(()),
            Ok(Some(_)) => {
                let text = std::fs::read_to_string(log).unwrap_or_default();
                return Err(text
                    .lines()
                    .next()
                    .unwrap_or("it exited with an error")
                    .to_string());
            }
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if stage_cancelled(id) || std::time::Instant::now() > end {
            kill_group(child);
            let _ = child.wait();
            return Err("ran past its limit".to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// One stage's download, in the stage's own thread, saying how far it has got.
fn download_said(id: u64, url: &str, path: &str) -> bool {
    let mut last = -1i64;
    // None until the first report, which goes out at once.  (Back-dating
    // Instant::now() instead panics on a host up for less than that long.)
    let mut said: Option<std::time::Instant> = None;
    download_with(url, path, &mut |got, total| {
        // Called off (a newer stage, a stop, the time limit): drop the download.
        if stage_cancelled(id) {
            return false;
        }
        if total == 0 {
            return true;
        }
        let pct = (got.saturating_mul(100) / total) as i64;
        if pct != last && said.is_none_or(|t| t.elapsed().as_secs() >= 2) {
            last = pct;
            said = Some(std::time::Instant::now());
            stage_say(id, "fetching", "", &format!("{pct}%"));
        }
        true
    })
}

/// Files make has compiled so far: a top-level .c with its object in place.
fn stage_count_c(dir: &str) -> (usize, usize) {
    let (mut total, mut done) = (0, 0);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(base) = name.to_str().and_then(|n| n.strip_suffix(".c")) else {
            continue;
        };
        if base.is_empty() || base.len() > 198 {
            continue;
        }
        total += 1;
        if ["", "build/", "build/obj/", "obj/"]
            .iter()
            .any(|w| std::path::Path::new(&format!("{dir}/{w}{base}.o")).exists())
        {
            done += 1;
        }
    }
    (total, done)
}

/// Crates cargo has got to, against the packages its lock file names.
fn stage_count_crates(dir: &str) -> (usize, usize) {
    let total = std::fs::read_to_string(format!("{dir}/Cargo.lock"))
        .map(|t| t.lines().filter(|l| l.starts_with("[[package]]")).count())
        .unwrap_or(0);
    let done = std::fs::read_dir(format!("{dir}/target/release/.fingerprint"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                .count()
        })
        .unwrap_or(0);
    (total, done)
}

/// How far a build has got, in the words of the note: "40% 18 of 45 files", or
/// "~60% 120 of 200 crates", whose sizes differ too much for more than an estimate.
fn stage_build_note(dir: &str) -> Option<String> {
    let crates = std::path::Path::new(&format!("{dir}/Cargo.toml")).exists();
    let (total, done) = if crates {
        stage_count_crates(dir)
    } else {
        stage_count_c(dir)
    };
    if total == 0 {
        return None;
    }
    let done = done.min(total);
    let pct = (done * 100 / total).min(99);
    Some(if crates {
        format!("~{pct}% {done} of {total} crates")
    } else {
        format!("{pct}% {done} of {total} files")
    })
}

/// `stage_run` for a build: at most one look every 5 s, and a word only on a change.
fn stage_run_build(id: u64, dir: &str, cmd: &mut Command, limit: u64) -> Result<(), String> {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // The progress watcher is a nicety: without a thread the build still runs,
    // only without its "n of m files" notes (never a panic).
    let watcher = {
        let (stop, dir) = (stop.clone(), dir.to_string());
        std::thread::Builder::new().spawn(move || {
            let mut last = String::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some(note) = stage_build_note(&dir)
                    && note != last
                {
                    stage_say(id, "building", "src", &note);
                    last = note;
                }
                for _ in 0..25 {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
        })
    };
    let r = stage_run(id, cmd, limit);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Ok(w) = watcher {
        let _ = w.join();
    }
    r
}

/// A stage called off (a newer stage, a stop, the time limit) stops before it
/// touches its generation directory again.
/// Nobody hears the error: `stage_say` drops an old generation's notes.
fn stage_go_on(id: u64) -> Result<(), (&'static str, String)> {
    if stage_cancelled(id) {
        Err(("stopped", "the stage was called off".to_string()))
    } else {
        Ok(())
    }
}

/// The whole job, on its own thread.
fn stage_job(id: u64, ver: &str, variant: &str) -> Result<(), (&'static str, String)> {
    let dir = stage_dir(id);
    // A run names no variant unless the admin chose one: this host's own, as at PREPARE.
    let variant = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    stage_say(id, "fetching", "", "");
    hub_set_tree(variant).map_err(|e| ("net", e))?;
    let manifest = fetch_verified_manifest(false).map_err(|e| {
        let t = e.to_string();
        (
            if t.contains("signature") {
                "sig"
            } else {
                "net"
            },
            t,
        )
    })?;
    let rows = manifest_candidates(&manifest, ver, variant).map_err(|e| ("build", e))?;
    stage_go_on(id)?;
    // Every candidate in turn (gnu, static, src — irchub plan §2) until one
    // builds and passes its -selftest here.  C `stage_child`.
    let mut last = ("build", String::new());
    // What failed before the build that is staged: the "staged" note carries
    // it ("static; the gnu build: <why>"), since the "trying" notes in between
    // can be replaced before the daemon reads them.  C `fell` (191 bytes).
    let mut fell = String::new();
    for (i, row) in rows.iter().enumerate() {
        stage_go_on(id)?;
        let _ = std::fs::remove_dir_all(format!("{dir}/build"));
        let _ = std::fs::remove_file(format!("{dir}/archive.tar.gz"));
        match stage_one(id, row) {
            Ok(()) => {
                let word = if row.kind.eq_ignore_ascii_case("bin") {
                    "bin"
                } else {
                    "src"
                };
                let note = format!("{}{}", row.label(), fell);
                stage_say(id, "staged", word, clip(&note, STAGE_NOTE_MAX));
                return Ok(());
            }
            Err(e) => {
                stage_go_on(id)?;
                let _ = std::fs::remove_dir_all(format!("{dir}/build"));
                let _ = std::fs::remove_file(format!("{dir}/archive.tar.gz"));
                if let Some(next) = rows.get(i + 1) {
                    let note = format!(
                        "the {} build: {}; trying the {} build",
                        row.label(),
                        clip(&e.1, 300),
                        next.label()
                    );
                    stage_say(id, "fetching", "", &note);
                    if fell.len() < STAGE_NOTE_MAX {
                        fell.push_str(&format!("; the {} build: {}", row.label(), clip(&e.1, 120)));
                        fell.truncate(clip(&fell, STAGE_NOTE_MAX).len());
                    }
                }
                last = e;
            }
        }
    }
    Err(last)
}

/// One candidate, in the stage job: fetch, verify, unpack, build (source),
/// -selftest, and keep it in the generation directory.  C `stage_one`.
fn stage_one(id: u64, row: &ManifestRow) -> Result<(), (&'static str, String)> {
    let dir = stage_dir(id);
    let is_bin = row.kind.eq_ignore_ascii_case("bin");
    let word = if is_bin { "bin" } else { "src" };
    let archive = format!("{dir}/archive.tar.gz");
    if !download_said(id, &row.url, &archive) {
        stage_go_on(id)?;
        return Err(("net", "artifact download failed".to_string()));
    }
    stage_go_on(id)?;
    stage_say(id, "verifying", word, "");
    if !crypto::sha256_file_hex(&archive).is_some_and(|h| h.eq_ignore_ascii_case(&row.hash)) {
        return Err(("hash", format!("artifact {UPD_MARK_SHA}")));
    }
    stage_go_on(id)?;
    let bdir = format!("{dir}/build");
    std::fs::create_dir(&bdir)
        .map_err(|_| ("dir", "could not make the build directory".to_string()))?;
    stage_run(
        id,
        Command::new("tar").args(["-xzf", &archive, "--strip-components=1", "-C", &bdir]),
        120,
    )
    .map_err(|_| ("archive", "could not unpack the artifact".to_string()))?;
    stage_go_on(id)?;
    let mut bin = format!("{bdir}/ircbot");
    if !is_bin {
        stage_say(id, "building", "src", "");
        let cargo = format!("{bdir}/Cargo.toml");
        let limit = UPGRADE_BUILD_SECS - 60;
        let ran = if std::path::Path::new(&cargo).exists() {
            bin = format!("{bdir}/target/release/ircbot");
            stage_run_build(
                id,
                &bdir,
                Command::new("cargo").args(["build", "--release", "--manifest-path", &cargo]),
                limit,
            )
        } else {
            stage_run_build(id, &bdir, Command::new("make").args(["-C", &bdir]), limit)
        };
        match ran {
            Err(e) if e.contains("past its limit") => {
                stage_go_on(id)?;
                return Err(("build", "the build ran past its limit".to_string()));
            }
            Err(e) => return Err(("build", format!("the build failed: {}", clip(&e, 200)))),
            Ok(()) => {}
        }
        stage_go_on(id)?;
    }
    if !std::path::Path::new(&bin).exists() {
        return Err(("archive", "the artifact holds no ircbot binary".to_string()));
    }
    let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700));
    stage_say(id, "testing", word, "");
    stage_run(id, Command::new(&bin).arg("-selftest"), SELFTEST_TIMEOUT).map_err(|e| {
        (
            "selftest",
            format!("new build failed its selftest: {}", clip(&e, 200)),
        )
    })?;
    stage_go_on(id)?;
    // CL-04: on the disk before it counts as staged.
    std::fs::File::open(&bin)
        .and_then(|f| f.sync_all())
        .map_err(|_| ("dir", "could not sync the staged build".to_string()))?;
    std::fs::rename(&bin, format!("{dir}/new"))
        .map_err(|_| ("dir", "could not keep the staged build".to_string()))?;
    let _ = crypto::fsync_parent(&format!("{dir}/new"));
    let _ = std::fs::remove_dir_all(&bdir);
    let _ = std::fs::remove_file(&archive);
    Ok(())
}

/// A hub's STAGE.  Starting again for the same run and version is a no-op, so a
/// repeat costs nothing; a changed version restarts the stage.
/// The same run and version, still working or ready with its files; a stage
/// marked ready whose files are gone is restarted (2026-12-23).
fn stage_start_is_noop(s: &StageState, id: &str, ver: &str) -> bool {
    s.id == id && s.ver == ver && (s.running || stage_file_ready(s))
}

pub fn stage_start(id: &str, ver: &str, variant: &str) {
    if let Ok(g) = STAGE.lock()
        && let Some(s) = g.as_ref()
        && stage_start_is_noop(s, id, ver)
    {
        return;
    }
    stage_clear();
    stage_rm();
    let gen_id = STAGE_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let mut s = StageState {
        gen_id,
        id: id.to_string(),
        ver: ver.to_string(),
        phase: "fetching".to_string(),
        started: cron_now(),
        running: true,
        ..Default::default()
    };
    if std::fs::create_dir(STAGE_DIR)
        .and_then(|()| std::fs::create_dir(stage_dir(gen_id)))
        .is_err()
    {
        s.phase = "failed".to_string();
        s.code = "dir".to_string();
        s.note = format!("could not make {STAGE_DIR}");
        s.running = false;
    }
    let go = s.running;
    if let Ok(mut g) = STAGE.lock() {
        *g = Some(s);
    }
    if !go {
        return;
    }
    let (ver, variant) = (ver.to_string(), variant.to_string());
    let spawned = std::thread::Builder::new().spawn(move || {
        let done = stage_job(gen_id, &ver, &variant);
        if let Err((code, note)) = &done {
            stage_say(gen_id, "failed", code, note);
        }
        if let Ok(mut g) = STAGE.lock()
            && let Some(s) = g.as_mut()
            && s.gen_id == gen_id
        {
            s.running = false;
            s.changed = true;
            s.ready = done.is_ok();
            s.done = cron_now();
        }
    });
    // No thread (EAGAIN at RLIMIT_NPROC): C's failed fork, never a panic.
    if spawned.is_err()
        && let Ok(mut g) = STAGE.lock()
        && let Some(s) = g.as_mut()
        && s.gen_id == gen_id
    {
        s.phase = "failed".to_string();
        s.code = "fork".to_string();
        s.note = "could not start the stage".to_string();
        s.running = false;
    }
}

pub fn stage_clear() {
    stage_kill_build();
    let had = STAGE.lock().ok().and_then(|mut g| g.take()).is_some();
    if had {
        stage_rm();
    }
}

/// The last report could not be sent (link unavailable or send rejected);
/// say the current state again on the next tick.
pub fn stage_unsaid() {
    if let Ok(mut g) = STAGE.lock()
        && let Some(s) = g.as_mut()
    {
        s.said = 0;
    }
}

/// When the hub should hear: the run's id and "phase|code|note".
pub fn stage_tick() -> Option<(String, String)> {
    let now = cron_now();
    let mut expired = false;
    let out = {
        let mut g = STAGE.lock().ok()?;
        let s = g.as_mut()?;
        if s.running && now.saturating_sub(s.started) > UPGRADE_BUILD_SECS {
            s.running = false;
            s.phase = "failed".to_string();
            s.code = "limit".to_string();
            s.note = "the stage ran past its limit".to_string();
            s.changed = true;
            // The thread is called off and no longer this stage's: its later
            // notes and its end-of-job report must not overwrite "limit"
            // (gen ids start at 1).  Its build goes now, as C stage_stop.
            s.gen_id = 0;
            stage_kill_build();
        }
        // A failed stage holds nothing worth keeping, and the run may not come back to say so.
        if s.changed && !s.running && s.phase == "failed" {
            stage_rm();
        }
        if s.ready && now.saturating_sub(s.done) > UPGRADE_STAGE_KEEP {
            expired = true;
            None
        } else if s.changed
            || s.said == 0
            || (s.running && now.saturating_sub(s.said) >= UPGRADE_STAGE_BEAT)
        {
            // A beat while it works: silence is how the driver tells a stage has died.
            s.changed = false;
            s.said = now;
            Some((s.id.clone(), format!("{}|{}|{}", s.phase, s.code, s.note)))
        } else {
            None
        }
    };
    if expired {
        stage_clear();
    }
    out
}

/// A stage belongs to one process: whatever a dead one left is rubbish.
pub fn stage_boot_clean() {
    // On this thread, before daemonize(): a removal thread would die with
    // the parent at the fork and leave .upgrade.stage.old.* behind for good
    // (seen on a production hub, 2026-12-06).  The C build forks a detached
    // rm, which outlives its parent; a dead stage is small enough to wait for.
    let _ = std::fs::remove_dir_all(STAGE_DIR);
    // and what an earlier process had set aside but not finished removing
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str()
                && n.starts_with(STAGE_ASIDE)
            {
                let _ = std::fs::remove_dir_all(n);
            }
        }
    }
}

/// Upgrade tidy (2.5.6, utils.c updater_tidy_tick): <exe>.prev and
/// .ircbot.cnf.prev (abort / failback) and any set-aside stage go
/// UPGRADE_TIDY_SECS after the newest of them, once no upgrade runs here.  The
/// files' own times are the clock.
fn tidy_newest(exe: &str) -> (i64, String, String) {
    use std::os::unix::fs::MetadataExt;
    let prev_exe = format!("{exe}{UPGRADE_PREV_SUFFIX}");
    let prev_cfg = format!("{CONFIG_FILE}{UPGRADE_PREV_SUFFIX}");
    let mut t = 0i64;
    if !exe.is_empty()
        && let Ok(m) = std::fs::symlink_metadata(&prev_exe)
    {
        t = t.max(m.mtime());
    }
    if let Ok(m) = std::fs::symlink_metadata(&prev_cfg) {
        t = t.max(m.mtime());
    }
    // the build a failback took out (the script's mv "$EXE" "$EXE.failed")
    if !exe.is_empty()
        && let Ok(m) = std::fs::symlink_metadata(format!("{exe}.failed"))
    {
        t = t.max(m.mtime());
    }
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(STAGE_ASIDE))
                && let Ok(m) = std::fs::symlink_metadata(e.path())
            {
                t = t.max(m.ctime()); // rename sets ctime
            }
        }
    }
    (t, prev_exe, prev_cfg)
}

/// Removes one kept file: Ok(true) when it was removed, Ok(false) when it was
/// not there.
fn tidy_remove(path: &str) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

static TIDY_NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// bot_clock_rebase (state.rs): the updater's timers, moved by a wall-clock step
/// (C `updater_clock_shift`).  Past stamps never end later than now; the cron
/// `next` and the tidy `NEXT` are deadlines and keep their distance; 0 stays 0.
pub fn clock_shift(d: i64, now: i64) {
    use std::sync::atomic::Ordering::Relaxed;
    let past = |t: &mut u64| {
        if *t > 0 {
            *t = (i64::try_from(*t).unwrap_or(i64::MAX).saturating_add(d)).clamp(1, now.max(1))
                as u64;
        }
    };
    let fut = |t: &mut u64| {
        if *t > 0 {
            *t = i64::try_from(*t)
                .unwrap_or(i64::MAX)
                .saturating_add(d)
                .max(1) as u64;
        }
    };
    {
        let mut c = CRON.lock().unwrap_or_else(|e| e.into_inner());
        past(&mut c.started);
        past(&mut c.stat);
        fut(&mut c.next);
    }
    if let Some(s) = STAGE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        past(&mut s.started);
        past(&mut s.said);
        past(&mut s.done);
    }
    let n = TIDY_NEXT.load(Relaxed);
    if n > 0 {
        TIDY_NEXT.store(n.saturating_add(d).max(1), Relaxed);
    }
}

/// Once a minute from the main loop.  True when it removed a file or
/// scheduled a stage removal.
pub fn tidy_tick(state: &BotState, exe: &str) -> bool {
    let now = crate::cstr::now();
    if now < TIDY_NEXT.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    TIDY_NEXT.store(now + 60, std::sync::atomic::Ordering::Relaxed);
    let staging = STAGE
        .lock()
        .ok()
        .is_some_and(|g| g.as_ref().is_some_and(|s| s.running));
    if staging || std::path::Path::new(UPGRADE_MARKER_FILE).exists() || install_in_progress() {
        return false;
    }
    let (t, prev_exe, prev_cfg) = tidy_newest(exe);
    if t == 0 || now < t + UPGRADE_TIDY_SECS {
        return false;
    }
    let mut errs = 0;
    let mut rm = |p: &str| match tidy_remove(p) {
        Ok(b) => b,
        Err(e) => {
            errs += 1;
            logm!(state, L_INFO, "[UPGRADE] Could not remove {p}: {e}\n");
            false
        }
    };
    let had_exe = !exe.is_empty() && rm(&prev_exe);
    let had_cfg = rm(&prev_cfg);
    let had_failed = !exe.is_empty() && rm(&format!("{exe}.failed"));
    let mut stages = 0;
    if let Ok(rd) = std::fs::read_dir(".") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str()
                && n.starts_with(STAGE_ASIDE)
            {
                stage_rm_detached(n.to_string());
                stages += 1;
            }
        }
    }
    if errs > 0 {
        // A file that will not go: look again in an hour, not every minute.
        TIDY_NEXT.store(now + 3600, std::sync::atomic::Ordering::Relaxed);
    }
    if !(had_exe || had_cfg || had_failed || stages > 0) {
        return false;
    }
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Removed what the last upgrade kept for rollback (previous build: {}, previous config: {}, failed build: {}, set-aside stages scheduled: {}) after {} days\n",
        if had_exe { "yes" } else { "no" },
        if had_cfg { "yes" } else { "no" },
        if had_failed { "yes" } else { "no" },
        stages,
        UPGRADE_TIDY_SECS / 86400
    );
    true
}

/// The staged build for this run, ready to swap in.
fn stage_ready_for(id: &str, ver: &str) -> Option<u64> {
    let g = STAGE.lock().ok()?;
    let s = g.as_ref().filter(|s| s.id == id && s.ver == ver)?;
    stage_file_ready(s).then_some(s.gen_id)
}

fn stage_file_ready(s: &StageState) -> bool {
    s.ready
        && !stage_cancelled(s.gen_id)
        && (can_x(&format!("{}/new", stage_dir(s.gen_id))) || can_x(&format!("{STAGE_DIR}/new")))
}

/// C `access(path, X_OK) == 0`.
fn can_x(path: &str) -> bool {
    nix::unistd::access(path, nix::unistd::AccessFlags::X_OK).is_ok()
}

/// C `access(path, R_OK) == 0`.
fn can_r(path: &str) -> bool {
    nix::unistd::access(path, nix::unistd::AccessFlags::R_OK).is_ok()
}

/// Where the stage of this run stands (review UT-4): Ok(true) staged and
/// ready, Ok(false) still working (or its last change not yet reported, so
/// the hub hears it first), Err((code, note)) failed or gone.  C
/// `updater_stage_state`.
pub fn stage_state(id: &str, ver: &str) -> Result<bool, (String, String)> {
    let gone = || {
        Err((
            "stopped".to_string(),
            "the stage for this commit is gone".to_string(),
        ))
    };
    let Ok(g) = STAGE.lock() else {
        return gone();
    };
    let Some(s) = g.as_ref().filter(|s| s.id == id && s.ver == ver) else {
        return gone();
    };
    if s.running || s.changed {
        return Ok(false);
    }
    if stage_file_ready(s) {
        return Ok(true);
    }
    let code = if s.code.is_empty() {
        "stopped"
    } else {
        &s.code
    };
    let note = if s.note.is_empty() {
        "the stage stopped before it finished"
    } else {
        &s.note
    };
    Err((code.to_string(), note.to_string()))
}

/// The upgrade script for a hub-driven commit.  `kind` decides the middle of
/// it: a prebuilt binary is unpacked and moved into place, a source tarball
/// is compiled first.  Either way the previous binary stays at <exe>.prev —
/// the hub, not the script, decides whether to keep it.
fn hub_upgrade_script(pid: u32, kind: &str, archive: &str, exe: &str) -> String {
    // One rollback path for every failure: put <exe>.prev back and run it, so
    // a bot that cannot upgrade still comes back on the old build.  The marker
    // is kept, so the old build reports "version-mismatch" to its hub at once.
    //
    // Startup watchdog: the new build daemonizes, so the script outlives it.
    // It starts it, waits UPGRADE_WATCH_SECS, and if the daemon is not alive
    // puts the retained binary (and config) back and starts that instead — a
    // build that cannot come up on this host costs one restart, not a dead
    // node only an admin can revive.  The bot execs this script, so OLD_PID
    // is normally the script itself: no point waiting 30 s on it.
    let staged = kind.eq_ignore_ascii_case("staged");
    let tar = if staged {
        String::new()
    } else {
        "tar -xzf \"$ARCHIVE\" --strip-components=1 -C \"$UPGRADE_DIR\" 2>/dev/null || rollback \"could not extract artifact\"\n".to_string()
    };
    let build = if staged {
        // Fetched, built and selftested while the old build ran: only the swap is left.
        format!(
            "NEW_BIN=\"{STAGE_DIR}/new\"\n[ -x \"$NEW_BIN\" ] || rollback \"the staged build is gone\""
        )
    } else if eq_ic(kind, "bin") {
        // Prebuilt: the tarball holds the binary itself, no toolchain needed.
        // No "run it once" probe — ircbot has no --version flag and starting a
        // second instance would fight the one we are replacing.  The hub is
        // the health monitor: it waits for this node to reappear announcing
        // the new version and sends CMD_UPGRADE_ABORT if it never does.
        r#"NEW_BIN="$UPGRADE_DIR/ircbot"
chmod 700 "$NEW_BIN" 2>/dev/null
[ -x "$NEW_BIN" ] || rollback "artifact binary is not executable""#
            .to_string()
    } else {
        r#"cd "$UPGRADE_DIR" || rollback "build directory vanished"
if [ -f Cargo.toml ]; then
  cargo build --release --bin ircbot >build.log 2>&1
  BUILT=target/release/ircbot
else
  make clean >/dev/null 2>&1
  make >make.log 2>&1
  BUILT=ircbot
fi
cd ..
NEW_BIN="$UPGRADE_DIR/$BUILT"
[ -f "$NEW_BIN" ] || rollback "build failed (see $UPGRADE_DIR)""#
            .to_string()
            // A source build is only testable once built: its -selftest runs
            // here, before the mv.
            + "\n\"$NEW_BIN\" -selftest </dev/null >/dev/null 2>&1 || rollback \"new build failed its selftest\""
    };
    // single-quoted once: no path byte ($, backtick, quote) expands (UT-2)
    let quoted = format!(
        "{}{}",
        failback_quoted("EXE", exe),
        failback_quoted("ARCHIVE", archive)
    );
    format!(
        r#"#!/bin/bash
set -u
{quoted}OLD_PID={pid}
for i in $(seq 1 30); do
  [ "$OLD_PID" = "$$" ] && break
  kill -0 $OLD_PID 2>/dev/null || break
  sleep 1
done
UPGRADE_DIR="./bot_build_tmp"
rollback() {{
  echo "[UPGRADE] FAILED: $1 — restoring previous build"
  ./{FAILBACK_FILE} restore "$1"
  rm -rf "$UPGRADE_DIR" "$ARCHIVE"
  wait
  grep -qx "OLD_PID=$OLD_PID" ./upgrade.sh 2>/dev/null && rm -f ./upgrade.sh
  exit 0
}}
./{FAILBACK_FILE} phase installing $$
FB_ID=$(cut -d'|' -f1 <"{FAILBACK_STATE}" 2>/dev/null)
( while ./{FAILBACK_FILE} tick "$FB_ID"; do sleep 10; done ) </dev/null >/dev/null 2>&1 &
rm -rf "$UPGRADE_DIR"
mkdir "$UPGRADE_DIR" || rollback "could not make the work directory"
{tar}{build}
mv -f "$NEW_BIN" "$EXE" || rollback "could not install new binary"
chmod 700 "$EXE"
rm -f "{PID_FILE}"
rm -rf "$UPGRADE_DIR" "$ARCHIVE" 2>/dev/null
rm -rf {STAGE_DIR} 2>/dev/null
./{FAILBACK_FILE} phase started $$
"$EXE" </dev/null >/dev/null 2>&1
wait
grep -qx "OLD_PID=$OLD_PID" ./upgrade.sh 2>/dev/null && rm -f ./upgrade.sh
exit 0
"#,
    )
}

/// ---- Upgrade hand-off marker -------------------------------------------
/// exec() throws away everything the old process knew, so the upgrade id and
/// the version we were aiming at are left in a file for the new binary to
/// find.  Read exactly once, on the first authenticated hub link after the
/// restart, and removed there.
pub fn marker_write(upgrade_id: &str, target_ver: &str, variant: &str, ops: &[String]) -> bool {
    open_nofollow(UPGRADE_MARKER_FILE, 0o600, true)
        // id|version|variant.  The variant is what makes a C<->Rust switch at
        // the same version checkable: without it the old build, restored by
        // the script's watchdog, would read the marker and report "ok".
        // Line 2, "ops #a #b": the channels to be back in, opped, before the
        // restarted build reports "ok".  Older builds read only line 1.
        .and_then(|mut f| {
            // Whole channels only, stopping at the first that would not fit
            // in UPGRADE_OPS_MAX (C's buffer, and what its reader takes).
            let mut joined = String::new();
            for c in ops
                .iter()
                .filter(|c| !c.is_empty() && !c.contains([' ', '\r', '\n']))
            {
                if joined.len() + c.len() + 2 >= UPGRADE_OPS_MAX {
                    break;
                }
                if !joined.is_empty() {
                    joined.push(' ');
                }
                joined.push_str(c);
            }
            let sep = if joined.is_empty() { "" } else { " " };
            f.write_all(
                format!("{upgrade_id}|{target_ver}|{variant}\nops{sep}{joined}\n").as_bytes(),
            )?;
            // On disk before the exec (the directory is synced at the end of
            // failback_stage).
            f.sync_all()
        })
        .is_ok()
}

/// The hand-off marker, as the restarted process reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingUpgrade {
    pub id: String,
    pub version: String,
    /// May be empty.
    pub variant: String,
    /// Channels opped in before the restart (line 2); empty when absent.
    pub ops: Vec<String>,
}

/// Read and consume the marker.  `None` for every ordinary start.
pub fn take_pending_upgrade() -> Option<PendingUpgrade> {
    let body = std::fs::read_to_string(UPGRADE_MARKER_FILE).ok();
    // Consumed whatever it said: a marker we cannot parse must not be retried
    // on every reconnect for the rest of this process's life.
    let _ = std::fs::remove_file(UPGRADE_MARKER_FILE);
    parse_marker(&body?)
}

fn parse_marker(body: &str) -> Option<PendingUpgrade> {
    let mut lines = body.lines();
    let line = lines.next()?.trim_end_matches(['\r', '\n']);
    let mut f = line.splitn(3, '|');
    let (id, ver) = (f.next()?, f.next()?);
    let variant = f.next().unwrap_or("");
    if id.is_empty() || ver.is_empty() || variant.len() > 7 {
        return None;
    }
    let ops = lines
        .find_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("ops")).then(|| w.map(str::to_string).collect::<Vec<_>>())
        })
        .unwrap_or_default();
    Some(PendingUpgrade {
        id: id.to_string(),
        version: ver.to_string(),
        variant: variant.to_string(),
        ops,
    })
}

/// The features this host's CPU reports, as C `host_cpu_has` keeps them:
/// the first `flags` (x86_64) / `Features` (aarch64) line's value as
/// " a b c ".  None when /proc/cpuinfo cannot be read or has no such line:
/// then nothing is refused here, and the staged -selftest and the upgrade
/// script's watchdog still stand between this host and a build it cannot run.
/// Read once.
fn host_cpu_features() -> Option<&'static str> {
    use std::sync::OnceLock;
    static FLAGS: OnceLock<Option<String>> = OnceLock::new();
    FLAGS
        .get_or_init(|| {
            let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
            cpuinfo_features(&text)
        })
        .as_deref()
}

fn cpuinfo_features(text: &str) -> Option<String> {
    text.lines()
        .filter(|l| l.starts_with("flags") || l.starts_with("Features"))
        .find_map(|l| l.split_once(':'))
        .map(|(_, v)| format!(" {} ", v.split(['\r', '\n']).next().unwrap_or("")))
}

/// C `host_cpu_has`: present when the flags are unknown; "neon" is cpuinfo's
/// "asimd"; a whole-word match, needle cut as C's 80-byte buffer cuts it.
fn cpu_has(flags: Option<&str>, f: &str) -> bool {
    let Some(flags) = flags else {
        return true;
    };
    let f = if f == "neon" { "asimd" } else { f };
    let needle = format!(" {f} ");
    flags.contains(clip(&needle, 79))
}

/// The first feature a manifest `cpu` column (column 10) needs that `have`
/// lacks on `arch`, or `None` (C `row_cpu_missing`).  "-" or empty = no
/// requirement; an entry may be arch-qualified ("x86_64:avx2", arch matched
/// case-insensitively) and then applies only on that arch; an empty feature
/// is skipped; the name reported is cut to C's 63 bytes.
fn cpu_missing<'a>(spec: &'a str, arch: &str, have: Option<&str>) -> Option<&'a str> {
    if spec.is_empty() || spec == "-" {
        return None;
    }
    spec.split(',').filter(|e| !e.is_empty()).find_map(|entry| {
        let feat = match entry.split_once(':') {
            Some((a, f)) if a.eq_ignore_ascii_case(arch) => f,
            Some(_) => return None,
            None => entry,
        };
        (!feat.is_empty() && !cpu_has(have, feat)).then(|| clip(feat, 63))
    })
}

/// A PREPARE refused because this CPU cannot run the wanted build: say so,
/// and when the OTHER build of the same version fits, say that too.  Never
/// switches — the admin decides (=c / =rs).
fn other_variant_hint(why: String, target_ver: &str, want_variant: &str) -> String {
    let other = if want_variant == "c" { "rs" } else { "c" };
    let fits = hub_set_tree(other).is_ok() && {
        let m = fetch_verified_manifest(true);
        m.is_ok_and(|m| manifest_select(&m, target_ver, other).is_ok())
    };
    let _ = hub_set_tree(want_variant);
    if fits {
        format!("{why} — the {other} build fits: select this node with ={other}")
    } else {
        why
    }
}

/// Unpack `archive` into a staging directory and run the binary in it with
/// `-selftest` from the working directory (so it reads this node's config and
/// pass file), killed after SELFTEST_TIMEOUT.  The staging directory is
/// always removed.  `Err` carries the first line of what the build printed.
fn staged_selftest(archive: &str) -> Result<(), String> {
    let dir = "./ircbot_selftest_tmp";
    let _ = std::fs::remove_dir_all(dir);
    let out = (|| {
        std::fs::create_dir(dir)
            .map_err(|_| "could not create the staging directory".to_string())?;
        let ok = Command::new("tar")
            .args(["-xzf", archive, "--strip-components=1", "-C", dir])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return Err("could not extract artifact".to_string());
        }
        run_selftest(&format!("{dir}/ircbot"))
    })();
    let _ = std::fs::remove_dir_all(dir);
    out
}

/// Run `bin -selftest`, polling for its exit and killing it at the timeout.
fn run_selftest(bin: &str) -> Result<(), String> {
    use std::io::Read;
    let mut child = Command::new(bin)
        .arg("-selftest")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run it ({e})"))?;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(SELFTEST_TIMEOUT);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if std::time::Instant::now() < end => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {SELFTEST_TIMEOUT} s"));
            }
        }
    };
    let mut text = String::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut text);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut text);
    }
    if status.success() {
        return Ok(());
    }
    let first = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    Err(if first.is_empty() {
        format!("exited with {status}")
    } else {
        first.chars().take(160).collect()
    })
}

/// Put back the binary and config a hub-driven upgrade retained, then restart
/// onto them.  Used for CMD_UPGRADE_ABORT: by the time it arrives the new
/// build is already the running process, so undoing it means another exec.
/// Returns false when there is nothing retained to go back to.
pub fn hub_rollback(state: &mut BotState, reason: &str) -> bool {
    let exe = state.executable_path.clone();
    let prev_exe = format!("{exe}{UPGRADE_PREV_SUFFIX}");
    let prev_cfg = format!("{CONFIG_FILE}{UPGRADE_PREV_SUFFIX}");
    if !can_x(&prev_exe) {
        logm!(
            state,
            L_INFO,
            "[UPGRADE] Rollback requested ({}) but no retained binary\n",
            reason
        );
        return false;
    }
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Rolling back to the retained build: {}\n",
        reason
    );
    // Binary first: if its rename fails nothing was touched, so the running
    // build keeps its own config and the retained config copy (UT-3).  The
    // restart below is ours (exec), so nothing starts between the two renames.
    if std::fs::rename(&prev_exe, &exe).is_err() {
        logm!(state, L_INFO, "[UPGRADE] Could not restore {}\n", prev_exe);
        return false;
    }
    if can_r(&prev_cfg) && std::fs::rename(&prev_cfg, CONFIG_FILE).is_err() {
        logm!(
            state,
            L_INFO,
            "[UPGRADE] Could not restore {}; keeping the current one\n",
            prev_cfg
        );
    }
    let _ = std::fs::remove_file(UPGRADE_MARKER_FILE);
    failback_mark_restored(reason);

    ircf!(
        state,
        "QUIT :Upgrade aborted; restoring previous build...\r\n"
    );
    irc_client::disconnect(state);
    dcc::close_all(state, "Bot rolling back; closing.");
    crate::hub_client::disconnect(state);
    state.pid_file = None;
    let _ = std::fs::remove_file(PID_FILE);
    std::thread::sleep(std::time::Duration::from_secs(1));
    let err = Command::new(&exe).exec();
    eprintln!("exec rollback failed: {err}");
    std::process::exit(1);
}

/// The checks a hub-driven upgrade needs that touch no network: version
/// order, the variant, min_from and the unattended-restart prerequisites.
/// The same version is only "already running" when the variant matches too —
/// a different variant is a switch between the C and Rust builds.
fn hub_local_check(
    state: &BotState,
    target_ver: &str,
    want_variant: &str,
    min_from: &str,
) -> Result<(), String> {
    if want_variant.len() > 7
        || want_variant.is_empty()
        || want_variant.contains(['/', ';', '|', '&', '`', '$', ' ', '\t', '\r', '\n'])
    {
        return Err("rejected malformed variant from hub".to_string());
    }
    // Same downgrade guard as the standalone path: a validly signed but stale
    // manifest must not be able to walk us back onto a known-bad build.
    match version_cmp(target_ver, BOT_VERSION) {
        std::cmp::Ordering::Less => {
            return Err("target is older than the running version".to_string());
        }
        std::cmp::Ordering::Equal if want_variant == host_variant() => {
            return Err("already running the target version".to_string());
        }
        _ => {}
    }
    if version_cmp(target_ver, UPGRADE_TARGET_MIN) == std::cmp::Ordering::Less {
        return Err(format!(
            "target predates {UPGRADE_TARGET_MIN}, the oldest the mesh links with"
        ));
    }
    if !min_from.is_empty()
        && min_from != "*"
        && version_cmp(BOT_VERSION, min_from) == std::cmp::Ordering::Less
    {
        // The hub walks the intermediate releases when it sees this.
        return Err("running version is below the target's min_from".to_string());
    }
    // An unattended restart needs the machine-bound password file; without it
    // the new binary would stop at a password prompt with nobody to answer.
    if !can_r(PASS_FILE) {
        return Err(format!("no {PASS_FILE}; cannot restart unattended"));
    }
    if !state.executable_path.starts_with('/') {
        return Err("executable path is not absolute".to_string());
    }
    Ok(())
}

/// Point the updater at the tree a hub-driven run names: <root>/<variant>.
/// The run picks only the variant — that is what lets one network-wide run
/// leave each node on its own kind of build, and lets an admin move a node
/// from the Rust build to the C one.  The root is this build's own (or the
/// operator's env override): the only tree its pinned key can verify.
fn hub_set_tree(want_variant: &str) -> Result<(), String> {
    if !set_tree(want_variant) {
        return Err("rejected malformed release variant".to_string());
    }
    Ok(())
}

/// CMD_UPGRADE_PREPARE: could this bot take `target_ver` as `variant`?
/// Everything COMMIT will need short of the download is checked here — the
/// signed manifest for the wanted build must verify and list an artifact
/// for this host, and this host must be able to fetch it at all.  A node
/// that answers "ready" and then fails at COMMIT is what turns a routine
/// run into an abort, so the question is asked in full up front.
pub fn hub_prepare_check(
    state: &BotState,
    target_ver: &str,
    variant: &str,
    min_from: &str,
) -> Result<(), String> {
    let want_variant = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    hub_local_check(state, target_ver, want_variant, min_from)?;
    // A local (file://) tree needs no TLS; anything else does, and on a CPU
    // graviola cannot run on the fetch itself would kill the bot.
    if file_url_path(&update_root()).is_none()
        && let Some(why) = tls_unusable_reason()
    {
        return Err(why);
    }
    hub_set_tree(want_variant)?;
    let manifest = fetch_verified_manifest(true);
    let row = match manifest_select(
        &manifest.map_err(|e| e.to_string())?,
        target_ver,
        want_variant,
    ) {
        Ok(row) => row,
        Err(why) if why.starts_with("this CPU lacks ") => {
            return Err(other_variant_hint(why, target_ver, want_variant));
        }
        Err(why) => return Err(why),
    };
    let name = row.url.rsplit('/').next().unwrap_or("");
    if !name.starts_with("ircbot-") {
        return Err(format!("manifest artifact {UPD_MARK_PRODUCT}"));
    }
    preflight_host(
        &state.executable_path,
        CONFIG_FILE,
        &row.url,
        row.size,
        &row.kind,
        want_variant,
    )
}

/// Run the upgrade the hub just committed us to.  `Err` means nothing was
/// touched (the caller answers CMD_UPGRADE_RESULT fail and stays on the
/// current build); on success this does not return — the process is replaced
/// and reports in after the restart.
pub fn hub_commit(
    state: &mut BotState,
    upgrade_id: &str,
    target_ver: &str,
    variant: &str,
    need_stage: bool,
) -> Result<(), String> {
    let want_variant = if variant.is_empty() {
        host_variant()
    } else {
        variant
    };
    hub_local_check(state, target_ver, want_variant, "")?;
    if file_url_path(&update_root()).is_none()
        && let Some(why) = tls_unusable_reason()
    {
        return Err(why);
    }
    hub_set_tree(want_variant)?;
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Hub commit {}: {} -> {} (variant {})\n",
        upgrade_id,
        BOT_VERSION,
        target_ver,
        want_variant
    );

    let staged = stage_ready_for(upgrade_id, target_ver);
    // A hub's COMMIT swaps in a staged build only (review UT-4): the download
    // and the selftest below would hold the event loop for minutes.
    if staged.is_none() && need_stage {
        return Err("no build is staged for this commit".to_string());
    }
    let (row_kind, archive) = if staged.is_some() {
        logm!(
            state,
            L_INFO,
            "[UPGRADE] Using the build staged for {}\n",
            target_ver
        );
        ("staged".to_string(), String::new())
    } else {
        stage_clear();
        let manifest = fetch_verified_manifest(false).map_err(|e| e.to_string())?;
        let rows = manifest_candidates(&manifest, target_ver, want_variant)?;
        // Every candidate in turn, best first (gnu, static, src: irchub plan
        // §2): the first whose download, hash and -selftest pass is the one.
        // A source build is checked by the script.  C updater_hub_commit.
        let mut last = String::new();
        let mut chosen: Option<(String, String)> = None;
        for (i, row) in rows.iter().enumerate() {
            let url_name = row
                .url
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("ircbot.tar.gz");
            let archive = sanitize_filename(url_name)
                .ok_or("artifact filename in manifest is not acceptable")?;
            // Every release artifact is named "<product>-…tar.gz" (see the
            // releases repo README).  A base override that names the OTHER
            // product's tree would otherwise hand this daemon the wrong binary
            // and install it over itself — fail closed here, where nothing has
            // been downloaded yet.
            if !archive.starts_with("ircbot-") {
                return Err(format!("manifest artifact {UPD_MARK_PRODUCT}"));
            }
            logm!(
                state,
                L_INFO,
                "[UPGRADE] Fetching the {} artifact {}\n",
                row.label(),
                archive
            );
            let no = if !download(&row.url, &archive) {
                Some("artifact download failed".to_string())
            } else if !crypto::sha256_file_hex(&archive)
                .is_some_and(|h| h.eq_ignore_ascii_case(&row.hash))
            {
                Some(format!("artifact {UPD_MARK_SHA}"))
            } else if eq_ic(&row.kind, "bin") {
                // Run the new build's own -selftest BEFORE anything is
                // renamed: a build that cannot run here (a CPU it needs, a
                // library, a config it cannot read) is refused with nothing
                // touched.
                logm!(
                    state,
                    L_INFO,
                    "[UPGRADE] Running the new build's selftest\n"
                );
                match staged_selftest(&archive) {
                    Err(e) => Some(format!("new build failed its selftest: {e}")),
                    Ok(()) => {
                        logm!(
                            state,
                            L_INFO,
                            "[UPGRADE] Staged {} ({}) passed its selftest\n",
                            target_ver,
                            row.label()
                        );
                        None
                    }
                }
            } else {
                None
            };
            match no {
                None => {
                    chosen = Some((row.kind.clone(), archive));
                    break;
                }
                Some(e) => {
                    let _ = std::fs::remove_file(&archive);
                    last = format!("the {} build: {e}", row.label());
                    if let Some(next) = rows.get(i + 1) {
                        logm!(
                            state,
                            L_INFO,
                            "[UPGRADE] {}; trying the {} build\n",
                            last,
                            next.label()
                        );
                    }
                }
            }
        }
        chosen.ok_or(last)?
    };

    // End the previous upgrade's failback before laying down anything of this
    // one.  Its loop may be inside finish(), which edits cron for a second or
    // more before removing the state, the script and upgrade.sh: whatever this
    // upgrade had written by then would go with them (nightly 2026-11-06).
    // "done" waits on the lock a tick holds, so that tick is over when it returns.
    if !failback_clear_checked() {
        return Err("previous failback cleanup incomplete".to_string());
    }

    // Flush the live config, then snapshot the pair we may have to restore.
    // The config is copied (the running bot still needs it); the binary is
    // renamed, which is atomic and leaves <exe>.prev ready for a rollback.
    let saves = config::saves();
    config::write_with_state_pass(state);
    if config::saves() == saves {
        if !archive.is_empty() {
            let _ = std::fs::remove_file(&archive);
        }
        return Err("could not save the config before the swap".to_string());
    }
    let exe = state.executable_path.clone();
    let prev_exe = format!("{exe}{UPGRADE_PREV_SUFFIX}");
    let prev_cfg = format!("{CONFIG_FILE}{UPGRADE_PREV_SUFFIX}");
    if !copy_file(CONFIG_FILE, &prev_cfg, 0o600) {
        let _ = std::fs::remove_file(&archive);
        return Err("could not snapshot config for rollback".to_string());
    }
    // Both are copied: <exe> stays in place until the new one is renamed over
    // it, so there is never a moment with no binary there.
    let prev_tmp = format!("{prev_exe}.tmp");
    if !copy_file(&exe, &prev_tmp, 0o700) || std::fs::rename(&prev_tmp, &prev_exe).is_err() {
        let _ = std::fs::remove_file(&prev_tmp);
        let _ = std::fs::remove_file(&prev_cfg);
        let _ = std::fs::remove_file(&archive);
        return Err("could not retain previous binary".to_string());
    }

    if let Some(gen_id) = staged {
        let final_path = format!("{STAGE_DIR}/new");
        if !can_x(&final_path) {
            std::fs::rename(format!("{}/new", stage_dir(gen_id)), &final_path)
                .map_err(|_| "could not keep the staged build".to_string())?;
        }
    }

    // From here a failure is the script's to handle: it restores <exe>.prev
    // and restarts the old build rather than leaving the node with no binary.
    let script = hub_upgrade_script(std::process::id(), &row_kind, &archive, &exe);
    // The channels we hold ops in now: after the restart the "ok" is held
    // until we are back in each of them, opped (hub_client::upgrade_ready_tick).
    let ops: Vec<String> = state
        .chans
        .iter()
        .filter(|c| c.status == crate::state::ChanStatus::In && c.i_am_opped)
        .map(|c| c.name.clone())
        .collect();
    let swap_prepared = marker_write(upgrade_id, target_ver, want_variant, &ops)
        && open_nofollow("upgrade.sh.tmp", 0o700, false)
            .and_then(|mut f| {
                f.write_all(script.as_bytes())?;
                f.set_permissions(std::fs::Permissions::from_mode(0o700))?;
                f.sync_all()
            })
            .and_then(|_| std::fs::rename("upgrade.sh.tmp", "upgrade.sh"))
            .map_err(|_| {
                let _ = std::fs::remove_file("upgrade.sh.tmp");
            })
            .is_ok()
        && failback_stage(
            &exe,
            upgrade_id,
            !row_kind.eq_ignore_ascii_case("src"),
            CONFIG_FILE,
            PID_FILE,
            "upgrade.sh",
            if !state.hubs.is_empty() {
                "no hub link and IRC"
            } else {
                "no IRC"
            },
        );
    if !swap_prepared {
        failback_clear();
        let _ = std::fs::remove_file(UPGRADE_MARKER_FILE);
        let _ = std::fs::remove_file(&prev_exe);
        let _ = std::fs::remove_file(&prev_cfg);
        let _ = std::fs::remove_file(&archive);
        return Err("could not stage the upgrade script".to_string());
    }

    let cron = failback_run("install");
    if cron != 0 {
        logm!(
            state,
            L_INFO,
            "[UPGRADE] No cron failback on this host ({}): it will not survive a reboot during this upgrade\n",
            cron
        );
    }
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Installing {} and restarting\n",
        target_ver
    );
    ircf!(
        state,
        "QUIT :Upgrading to {} (hub-managed)...\r\n",
        target_ver
    );
    irc_client::disconnect(state);
    dcc::close_all(state, "Bot upgrading; closing.");
    crate::hub_client::disconnect(state);
    state.pid_file = None;
    std::thread::sleep(std::time::Duration::from_secs(1));
    let err = Command::new("./upgrade.sh").exec();
    // exec failed: <exe> was never moved, so this node is still whole.
    logm!(
        state,
        L_INFO,
        "[UPGRADE] Could not run upgrade.sh: {}\n",
        err
    );
    failback_clear();
    let _ = std::fs::remove_file(&prev_exe);
    let _ = std::fs::remove_file(&prev_cfg);
    let _ = std::fs::remove_file(&archive);
    let _ = std::fs::remove_file(UPGRADE_MARKER_FILE);
    eprintln!("exec upgrade.sh failed: {err}");
    // CL-03: the old build is still in place, so start it rather than leave the node down.
    let _ = Command::new(&exe).exec();
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    /// fix1223_upg_bot_probe stage_gone: a ready stage whose `new` is gone is not
    /// a no-op (it is restarted); with the file it is; a working one is
    #[test]
    fn stage_marked_ready_with_its_files_gone_is_restarted() {
        let gen_id = STAGE_GEN.load(std::sync::atomic::Ordering::Relaxed);
        let s = StageState {
            gen_id,
            id: "r".into(),
            ver: "9.9.9".into(),
            ready: true,
            ..Default::default()
        };
        assert!(!stage_start_is_noop(&s, "r", "9.9.9"), "files gone");
        let d = stage_dir(gen_id);
        std::fs::create_dir_all(&d).unwrap();
        let f = format!("{d}/new");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        assert!(stage_start_is_noop(&s, "r", "9.9.9"), "files there");
        assert!(
            !stage_start_is_noop(&s, "r", "9.9.10"),
            "changed version restarts"
        );
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir(STAGE_DIR);
        let w = StageState { running: true, ..s };
        assert!(
            stage_start_is_noop(&w, "r", "9.9.9"),
            "working: a repeat is a no-op"
        );
    }

    /// M-26 / 2026-12-23 #6: the script text is the C bot's, byte for byte.  Reads
    /// `../ircbot/utils.c` (the C tree beside this one); skipped when it is absent.
    #[test]
    fn failback_take_lock_and_cron_text_equal_the_c_bots() {
        let Ok(c) =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../ircbot/utils.c"))
        else {
            eprintln!("skip: no C tree beside this one");
            return;
        };
        if !c.contains(".tk$$") || !c.contains("gst=$?") {
            eprintln!("skip: the C tree beside this one lacks the 2026-12-23 script text");
            return;
        }
        let a = c.find("\"take_lock() {").expect("take_lock in utils.c");
        let mut want = String::new();
        for l in c[a..].lines() {
            let Some(q) = l.trim().strip_prefix('"') else {
                continue;
            };
            let q = q.trim_end_matches(',').trim_end_matches('"');
            let mut it = q.chars();
            let mut line = String::new();
            while let Some(ch) = it.next() {
                match (ch, it.clone().next()) {
                    ('\\', Some('n')) => {
                        it.next();
                        line.push('\n');
                    }
                    ('\\', Some(x)) => {
                        it.next();
                        line.push(x);
                    }
                    _ => line.push(ch),
                }
            }
            if line.starts_with("orphan_or_busy() {") {
                break;
            }
            want += &line;
        }
        let a = FAILBACK_BODY.find("take_lock() {").unwrap();
        let b = FAILBACK_BODY.find("orphan_or_busy() {").unwrap();
        assert_eq!(want, FAILBACK_BODY[a..b]);
    }

    #[test]
    fn cron_edit_with_a_failing_cp_installs_nothing() {
        let a = FAILBACK_BODY.find("cron_read() {").expect("cron_read");
        let b = FAILBACK_BODY
            .find("orphan_or_busy() {")
            .expect("orphan_or_busy");
        let funcs = &FAILBACK_BODY[a..b];
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("fix1223-cron-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let put = |name: &str, body: &str| {
            let p = bin.join(name);
            std::fs::write(&p, body).unwrap();
            let mut m = std::fs::metadata(&p).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut m, 0o755);
            std::fs::set_permissions(&p, m).unwrap();
        };
        let tab = dir.join("tab");
        let jobs: String = (0..40)
            .map(|i| format!("{i} * * * * /bin/true job{i}\n"))
            .collect();
        put(
            "crontab",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = -l ]; then cat '{t}'; else cat \"$1\" >'{t}'; echo x >>'{t}.inst'; fi\n",
                t = tab.display()
            ),
        );
        put("sleep", "#!/bin/sh\nexit 0\n");
        let script = format!(
            "take_lock() {{ return 0; }}\nHLOCK=lock; HELD=\nFAILF=nofail\n{funcs}\ncron_edit add 'ircbot:failback:/x' '* * * * * echo new # ircbot:failback:/x:'\necho rc=$?\n"
        );
        let run = |fail_cp: bool| -> (String, String) {
            std::fs::write(&tab, &jobs).unwrap();
            let _ = std::fs::remove_file(dir.join("tab.inst"));
            if fail_cp {
                put("cp", "#!/bin/sh\nhead -n 3 \"$1\" >\"$2\"\nexit 1\n");
            } else {
                let _ = std::fs::remove_file(bin.join("cp"));
            }
            let path = format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let o = std::process::Command::new("bash")
                .arg("-c")
                .arg(&script)
                .current_dir(&dir)
                .env("PATH", path)
                .output()
                .unwrap();
            (
                String::from_utf8_lossy(&o.stdout).into_owned(),
                std::fs::read_to_string(&tab).unwrap(),
            )
        };
        let (out, after) = run(true);
        assert!(!out.contains("rc=0"), "{out}");
        assert_eq!(after, jobs, "a failed cp must leave the crontab as it was");
        assert!(!dir.join("tab.inst").exists(), "nothing may be installed");
        let (out, after) = run(false);
        assert!(out.contains("rc=0"), "{out}");
        assert_eq!(after.lines().count(), 41);
        assert!(after.starts_with(&jobs) && after.contains("echo new"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tidy_remove_tells_missing_from_failed() {
        let dir = std::env::temp_dir().join(format!("tidyrm{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let f = dir.join("f");
        std::fs::write(&f, b"x").unwrap();
        assert!(matches!(tidy_remove(f.to_str().unwrap()), Ok(true)));
        assert!(matches!(tidy_remove(f.to_str().unwrap()), Ok(false)));
        // a directory is not removable with remove_file: a real failure
        assert!(tidy_remove(dir.join("sub").to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejected_stage_report_is_retried() {
        let mut state = crate::state::BotState::for_test();
        state.hub_authenticated = true;
        *STAGE.lock().unwrap() = Some(StageState {
            id: "run".into(),
            phase: "staged".into(),
            changed: true,
            ..Default::default()
        });
        crate::hub_client::stage_tick(&mut state);
        assert_eq!(STAGE.lock().unwrap().as_ref().unwrap().said, 0);
        assert_eq!(stage_tick().unwrap().0, "run");
        *STAGE.lock().unwrap() = None;
    }

    use super::*;
    use std::cmp::Ordering::*;

    /// The marker carries the variant so a same-version C<->Rust switch is
    /// checkable; a marker with no variant still parses.
    #[test]
    fn marker_parse() {
        let p = parse_marker("abc-1|2.4.5|c\nops #a #B\n").unwrap();
        assert_eq!(
            (p.id.as_str(), p.version.as_str(), p.variant.as_str()),
            ("abc-1", "2.4.5", "c")
        );
        assert_eq!(p.ops, vec!["#a".to_string(), "#B".to_string()]);
        // An empty ops line, and a one-line marker with no variant.
        assert!(
            parse_marker("abc-1|2.4.5|rs\nops\n")
                .unwrap()
                .ops
                .is_empty()
        );
        let bare = parse_marker("abc-1|2.4.5\n").unwrap();
        assert_eq!((bare.variant.as_str(), bare.ops.len()), ("", 0));
        assert_eq!(parse_marker("|2.4.5|c"), None);
        assert_eq!(parse_marker("abc"), None);
    }

    #[test]
    fn cpu_column() {
        let have = cpuinfo_features(
            "processor\t: 0\nflags\t\t: fpu aes pclmulqdq avx\n\nprocessor\t: 1\nflags\t\t: fpu aes\n",
        );
        assert_eq!(cpu_missing("-", "x86_64", have.as_deref()), None);
        assert_eq!(cpu_missing("", "x86_64", have.as_deref()), None);
        assert_eq!(
            cpu_missing("aes,pclmulqdq,avx", "x86_64", have.as_deref()),
            None
        );
        assert_eq!(
            cpu_missing("aes,avx2,bmi1", "x86_64", have.as_deref()),
            Some("avx2")
        );
        // Arch-qualified entries apply only on their own arch.
        assert_eq!(
            cpu_missing("aarch64:sha2,x86_64:avx", "x86_64", have.as_deref()),
            None
        );
        assert_eq!(
            cpu_missing("aarch64:sha2,x86_64:adx", "x86_64", have.as_deref()),
            Some("adx")
        );
        let arm = cpuinfo_features("Features\t: fp asimd aes pmull sha2\n");
        assert_eq!(
            cpu_missing("neon,aes,pmull,sha2", "aarch64", arm.as_deref()),
            None
        );
        assert_eq!(
            cpu_missing("x86_64:avx2,aarch64:neon", "aarch64", arm.as_deref()),
            None
        );
        // As C: unreadable cpuinfo refuses nothing; arch case-insensitive;
        // an empty feature is no requirement; the first flags line only.
        assert_eq!(cpu_missing("aes,avx2", "x86_64", None), None);
        assert_eq!(
            cpu_missing("X86_64:avx2", "x86_64", have.as_deref()),
            Some("avx2")
        );
        assert_eq!(cpu_missing("x86_64:,aes", "x86_64", have.as_deref()), None);
        let two = cpuinfo_features("flags\t\t: fpu\nflags\t\t: fpu avx\n");
        assert_eq!(cpu_missing("avx", "x86_64", two.as_deref()), Some("avx"));
    }

    /// A 9-column row has no cpu column: no requirement.
    #[test]
    fn cpu_column_missing_is_none() {
        let (_, row) =
            parse_row("v9.0.0 2026-09-20 https://github.com/x/y/v9.tar.gz aa none src any any *")
                .unwrap();
        assert_eq!(row.cpu, "-");
        let (_, row) = parse_row(
            "v9.0.0 2026-09-20 https://github.com/x/y/v9.tar.gz aa none bin x86_64 any * aes,avx2",
        )
        .unwrap();
        assert_eq!(row.cpu, "aes,avx2");
    }

    /// The hub-driven script never waits on itself, keeps the marker on
    /// rollback, and holds the new build to the startup watchdog.
    #[test]
    fn hub_script_has_watchdog() {
        let sc = hub_upgrade_script(42, "bin", "a.tar.gz", "/x/ircbot");
        assert!(!sc.contains("-selftest"));
        let src = hub_upgrade_script(42, "src", "a.tar.gz", "/x/ircbot");
        assert!(src.contains(r#""$NEW_BIN" -selftest"#));
        assert!(sc.contains(r#"[ "$OLD_PID" = "$$" ] && break"#));
        assert!(sc.contains("phase started $$"));
        // Nothing retained: the binary in place is never moved aside.
        let rollback = sc.split("rollback() {").nth(1).unwrap();
        let rollback = rollback.split('}').next().unwrap();
        assert!(!rollback.contains(UPGRADE_MARKER_FILE));
    }

    /// The integrity classifier and the messages share one set of marks (HC-13);
    /// the one static message is checked here.
    #[test]
    fn integrity_marks_in_messages() {
        assert!(UPD_MARK_SIG.len() > 5);
        assert!("release manifest signature INVALID — possible tampering".contains(UPD_MARK_SIG));
        assert!(sanitize_filename("a/b.tar.gz").is_none());
        assert_eq!(
            sanitize_filename("a-b.tar.gz").as_deref(),
            Some("a-b.tar.gz")
        );
        assert!(!valid_dependency_name("-lfoo"));
        assert!(valid_dependency_name("libssl-dev"));
    }

    #[test]
    fn tls_cpu_reason_matches_probe() {
        assert_eq!(tls_cpu_missing().is_some(), tls_unusable_reason().is_some());
    }

    #[test]
    fn versions() {
        assert_eq!(strverscmp("v2.10.0", "v2.9.1"), Greater);
        assert_eq!(strverscmp("2.3.0", "2.3.0"), Equal);
        assert_eq!(strverscmp("2.3.0", "2.3.1"), Less);
        assert_eq!(strverscmp("v2.3.0", "2.3.0"), Greater);
    }

    /// The downgrade guard compares through version_cmp, which must ignore a
    /// leading 'v' on either side — strverscmp alone ranks "v0.0.1" above
    /// "2.3.0" because it compares 'v' against '2'.
    #[test]
    fn version_cmp_ignores_v_prefix() {
        assert_eq!(strverscmp("v0.0.1", "2.3.0"), Greater);
        assert_eq!(version_cmp("v0.0.1", "2.3.0"), Less);
        assert_eq!(version_cmp("v2.3.0", "2.3.0"), Equal);
        assert_eq!(version_cmp("2.4.0", "v2.3.0"), Greater);
        assert!(version_eq("v2.3.0", "2.3.0"));
    }

    /// A prebuilt binary for this host beats the source row; an unusable
    /// binary row falls back to source rather than failing the upgrade.
    #[test]
    fn manifest_prefers_matching_binary() {
        let src = "v9.0.0 2026-09-20 https://github.com/x/y/v9.tar.gz aa none src any any *";
        let bin = format!(
            "v9.0.0 2026-09-20 https://github.com/x/y/v9-bin.tar.gz bb none bin {} {} *",
            host_arch(),
            host_libc()
        );
        let other =
            "v9.0.0 2026-09-20 https://github.com/x/y/v9-sparc.tar.gz cc none bin sparc64 gnu *";

        let m = format!("# comment\n{src}\n{bin}\n");
        assert_eq!(manifest_select(&m, "9.0.0", "c").unwrap().kind, "bin");
        let m = format!("{other}\n{src}\n");
        assert_eq!(manifest_select(&m, "v9.0.0", "c").unwrap().kind, "src");
        let m = format!("{other}\n");
        assert!(manifest_select(&m, "v9.0.0", "c").is_err());
        assert!(manifest_select(&m, "v1.0.0", "c").is_err());
    }

    /// min_from is a floor on the version we may upgrade FROM: a row that
    /// demands more than we run is skipped, which is what makes the hub walk
    /// the intermediate releases.
    #[test]
    fn manifest_honors_min_from() {
        let row = "v9.0.0 2026-09-20 https://github.com/x/y/v9.tar.gz aa none src any any 99.0.0";
        assert!(manifest_select(row, "9.0.0", "c").is_err());
        let row = "v9.0.0 2026-09-20 https://github.com/x/y/v9.tar.gz aa none src any any 1.0.0";
        assert!(manifest_select(row, "9.0.0", "c").is_ok());
    }

    #[test]
    fn names_and_urls() {
        assert_eq!(
            sanitize_filename("v2.3.0.tar.gz").as_deref(),
            Some("v2.3.0.tar.gz")
        );
        assert!(sanitize_filename("evil.sh").is_none());
        assert!(validate_url("https://github.com/x/y/archive/v1.tar.gz"));
        assert!(!validate_url("https://github.com/x;rm"));
        assert!(!validate_url("http://github.com/x"));
    }
}
