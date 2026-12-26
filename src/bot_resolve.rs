//! Host-name lookups off the event loop (2.5.7, plan
//! docs/plans/2026-12-22_tls_and_hardening_plan.md section 3; closes RNET-1):
//! bot_resolve.c, rule for rule.
//!
//! getaddrinfo blocks (a dead DNS server holds it for tens of seconds), and the
//! IRC server dial and the hub dial both run on the bot's single event loop, so
//! a name's lookup goes to a worker thread: [`start`] queues one, a worker
//! calls the resolver, and the loop collects the answer with [`take`] on a
//! later pass.  The worker wakes the loop (a `mio::Waker`, see [`set_waker`]) so
//! an answer does not wait for the 1 s tick.
//!
//!  - The threads start with the first lookup (a bot whose servers and hubs
//!    are all IP literals never starts one; literals are answered at once on
//!    the caller by [`numeric`]).
//!  - A thread only ever sees a copy of one host name and port, and only ever
//!    produces the resolver's answer.  It touches no bot state, takes no
//!    secret, logs nothing.
//!  - Every job has an id.  [`take`] answers only for that id: a late answer
//!    for a job the caller cancelled or replaced is dropped by the worker and
//!    never reaches anybody.
//!  - At least one worker is always free for the hub: IRC lookups may occupy
//!    at most THREADS - 1 of them.  Workers block every signal (SIGTERM /
//!    SIGHUP stay the main thread's); a lookup that never returns costs one
//!    thread and nothing else, and does not delay exit.
//!  - A thread start that fails is not for good: the next lookup tries again.
//!  - All calls are made from the main thread.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use crate::cstr::now;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Irc,
    Hub,
}

/// queued, running or waiting to be taken
pub const JOBS: usize = 8;
/// workers; IRC lookups use at most one fewer
pub const THREADS: usize = 3;
pub const HOST_MAX: usize = 256;
pub const PORT_MAX: usize = 16;
/// an answer nobody took is dropped after this
pub const KEEP_SECS: i64 = 30;
/// what the callers wait for an answer
pub const WAIT_SECS: i64 = 15;

/// The lookup's failure, as the log says it (gai_strerror's words).
pub type Failure = String;
pub type Answer = Result<Vec<SocketAddr>, Failure>;

/// What [`take`] knows of a job.
#[derive(Debug, PartialEq, Eq)]
pub enum Take {
    /// the job finished; it is gone now
    Done(Answer),
    /// still running
    Running,
    /// no such job (never started, cancelled, already taken or dropped for age)
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Free,
    Queued,
    Running,
    Done,
}

struct Job {
    st: St,
    cls: Class,
    /// running, and nobody wants the answer
    orphan: bool,
    id: u64,
    host: String,
    port: String,
    ans: Option<Answer>,
    done_at: i64,
}

impl Job {
    fn free() -> Job {
        Job {
            st: St::Free,
            cls: Class::Irc,
            orphan: false,
            id: 0,
            host: String::new(),
            port: String::new(),
            ans: None,
            done_at: 0,
        }
    }
}

struct Shared {
    jobs: Vec<Job>,
    next_id: u64,
    /// worker threads running; 0 = none yet (tried again at the next lookup)
    started: usize,
    /// IRC lookups inside the resolver now
    irc_running: usize,
}

fn shared() -> &'static (Mutex<Shared>, Condvar) {
    static S: std::sync::OnceLock<(Mutex<Shared>, Condvar)> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        (
            Mutex::new(Shared {
                jobs: (0..JOBS).map(|_| Job::free()).collect(),
                next_id: 0,
                started: 0,
                irc_running: 0,
            }),
            Condvar::new(),
        )
    })
}

fn lock() -> MutexGuard<'static, Shared> {
    shared()
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

static WAKER: Mutex<Option<Arc<mio::Waker>>> = Mutex::new(None);

/// The event loop's waker: a finished lookup wakes it.
pub fn set_waker(w: mio::Waker) {
    *WAKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(w));
}

fn wake_loop() {
    let w = WAKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(w) = w {
        let _ = w.wake(); // a failed wake: the loop's tick finds the answer
    }
}

/// True when `host` is an IPv4 or IPv6 literal (no lookup, no thread).
pub fn literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// An address literal with its port: cannot block.  Err = getaddrinfo's words.
pub fn numeric(host: &str, port: &str) -> Answer {
    let ip: IpAddr = host
        .parse()
        .map_err(|_| "Name or service not known".to_string())?;
    let p: u16 = port
        .parse()
        .map_err(|_| "Servname not supported for ai_socktype".to_string())?;
    Ok(vec![SocketAddr::new(ip, p)])
}

/// getaddrinfo(host, port): every address, in resolver order.
fn system_lookup(host: &str, port: &str) -> Answer {
    let p: u16 = port
        .parse()
        .map_err(|_| "Servname not supported for ai_socktype".to_string())?;
    match (host, p).to_socket_addrs() {
        Ok(it) => Ok(it.collect()),
        Err(e) => {
            let t = e.to_string();
            Err(t
                .strip_prefix("failed to lookup address information: ")
                .unwrap_or(&t)
                .to_string())
        }
    }
}

#[cfg(test)]
type LookupFn = fn(&str, &str) -> Answer;

#[cfg(test)]
static TEST_LOOKUP: Mutex<Option<LookupFn>> = Mutex::new(None);

/// The resolver the workers call: the system's, or a test's stand-in.
fn lookup(host: &str, port: &str) -> Answer {
    #[cfg(test)]
    {
        let f = *TEST_LOOKUP
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(f) = f {
            return f(host, port);
        }
    }
    system_lookup(host, port)
}

#[cfg(test)]
pub fn test_set_lookup(f: Option<LookupFn>) {
    *TEST_LOOKUP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = f;
}

/// Under the lock: the next job a free worker may take.  The hub's go first,
/// and an IRC one only while one worker stays free for the hub.
fn pick(g: &Shared) -> Option<usize> {
    let mut irc = None;
    for (i, j) in g.jobs.iter().enumerate() {
        if j.st != St::Queued {
            continue;
        }
        if j.cls == Class::Hub {
            return Some(i);
        }
        if irc.is_none() {
            irc = Some(i);
        }
    }
    let quota = if g.started > 1 { g.started - 1 } else { 1 };
    irc.filter(|_| g.irc_running < quota)
}

fn worker_main() {
    // every signal blocked: SIGTERM / SIGHUP stay the main thread's
    let _ = nix::sys::signal::SigSet::all().thread_block();
    let (mu, cv) = shared();
    loop {
        let (idx, id, cls, host, port) = {
            let mut g = lock();
            let i = loop {
                if let Some(i) = pick(&g) {
                    break i;
                }
                g = cv
                    .wait(g)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            };
            g.jobs[i].st = St::Running;
            if g.jobs[i].cls == Class::Irc {
                g.irc_running += 1;
            }
            let j = &g.jobs[i];
            (i, j.id, j.cls, j.host.clone(), j.port.clone())
        };
        let ans = lookup(&host, &port);
        {
            let mut g = mu.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if cls == Class::Irc {
                g.irc_running -= 1;
            }
            let j = &mut g.jobs[idx];
            // the slot is this job's still (a job is freed only by its owner
            // or, orphaned, here)
            if j.id == id {
                if j.orphan {
                    // cancelled while it ran: nobody will ask
                    *j = Job::free();
                } else {
                    j.ans = Some(ans);
                    j.done_at = now();
                    j.st = St::Done;
                }
            }
            cv.notify_all(); // an IRC job may fit under the quota now
        }
        wake_loop();
    }
}

/// Under the lock, while no worker runs: the first lookup, or the next one
/// after a start that failed (out of threads or memory then is not for good).
fn start_threads(g: &mut Shared) {
    for _ in 0..THREADS {
        // counted before the thread can run: its first pick reads it
        g.started += 1;
        #[cfg(test)]
        if TEST_NO_THREADS.load(std::sync::atomic::Ordering::SeqCst) {
            g.started -= 1;
            break;
        }
        let r = std::thread::Builder::new()
            .name("bot-resolve".into())
            .stack_size(1024 * 1024)
            .spawn(worker_main);
        if r.is_err() {
            g.started -= 1;
            break;
        }
    }
}

/// Under the lock: answers nobody took in KEEP_SECS are dropped (a hub
/// removed from the list mid-lookup, for one).
fn reap(g: &mut Shared, t: i64) {
    for j in &mut g.jobs {
        if j.st == St::Done && t - j.done_at > KEEP_SECS {
            *j = Job::free();
        }
    }
}

/// Queue a lookup of host:port for the class.  The job id (> 0); 0 when the
/// queue is full or no thread could be started.
pub fn start(cls: Class, host: &str, port: &str) -> u64 {
    if host.len() >= HOST_MAX || port.len() >= PORT_MAX {
        return 0;
    }
    let cv = &shared().1;
    let mut g = lock();
    if g.started == 0 {
        start_threads(&mut g);
    }
    reap(&mut g, now());
    let mut id = 0;
    if g.started > 0
        && let Some(i) = g.jobs.iter().position(|j| j.st == St::Free)
    {
        g.next_id += 1;
        id = g.next_id;
        g.jobs[i] = Job {
            st: St::Queued,
            cls,
            orphan: false,
            id,
            host: host.to_string(),
            port: port.to_string(),
            ans: None,
            done_at: 0,
        };
        cv.notify_all();
    }
    id
}

/// The answer of job `id` if it has finished (the job is gone then), else
/// whether it still runs.
pub fn take(id: u64) -> Take {
    if id == 0 {
        return Take::Unknown;
    }
    let mut g = lock();
    for j in &mut g.jobs {
        if j.id != id || j.st == St::Free || j.orphan {
            continue;
        }
        if j.st == St::Done {
            let ans = j.ans.take().unwrap_or_else(|| Err("lookup lost".into()));
            *j = Job::free();
            return Take::Done(ans);
        }
        return Take::Running;
    }
    Take::Unknown
}

/// The caller no longer wants job `id`'s answer.  A running lookup cannot be
/// stopped: its thread drops the answer when it ends.
pub fn cancel(id: u64) {
    if id == 0 {
        return;
    }
    let mut g = lock();
    for j in &mut g.jobs {
        if j.id != id || j.st == St::Free || j.orphan {
            continue;
        }
        if j.st == St::Running {
            j.orphan = true; // its thread frees the answer and the slot
        } else {
            *j = Job::free();
        }
        break;
    }
}

#[cfg(test)]
fn test_started() -> usize {
    lock().started
}

/// Worker threads started so far (tests of the dials).
#[cfg(test)]
pub(crate) fn test_started_threads() -> usize {
    lock().started
}

/// One resolver per process: every test that uses it (here and the dial
/// tests of irc_client) takes this lock first.
#[cfg(test)]
pub(crate) static TEST_SERIAL: Mutex<()> = Mutex::new(());

#[cfg(test)]
static TEST_NO_THREADS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
mod tests {
    //! Mirrors tools/unit/tls1222_resolve_probe.c case by case.  The resolver
    //! is one per process, so these tests take turns (T) and use a stand-in
    //! lookup: "stuck*" never answers until released, "gate*" waits for its own
    //! gate, "ok.test" is 127.0.0.1, anything else fails.
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    use super::TEST_SERIAL as T;
    static RELEASE_STUCK: AtomicBool = AtomicBool::new(false);
    static RELEASE_GATE: AtomicBool = AtomicBool::new(false);
    static IN_STUCK: AtomicUsize = AtomicUsize::new(0);
    static CALLS_GATE: AtomicUsize = AtomicUsize::new(0);
    static CALLS_STUCK: AtomicUsize = AtomicUsize::new(0);

    fn wait(flag: &AtomicBool) {
        for _ in 0..3000 {
            if flag.load(SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn standin(host: &str, port: &str) -> Answer {
        if host.starts_with("stuck") {
            CALLS_STUCK.fetch_add(1, SeqCst);
            IN_STUCK.fetch_add(1, SeqCst);
            wait(&RELEASE_STUCK);
            IN_STUCK.fetch_sub(1, SeqCst);
            return Err("Temporary failure in name resolution".into());
        }
        if host.starts_with("gate") {
            CALLS_GATE.fetch_add(1, SeqCst);
            wait(&RELEASE_GATE);
        } else if host != "ok.test" {
            return Err("Name or service not known".into());
        }
        numeric("127.0.0.1", port)
    }

    /// One test at a time, from a clean stand-in; on drop every stuck lookup is
    /// let go and the workers are idle again for the next test.
    struct Guard(#[allow(dead_code)] MutexGuard<'static, ()>);
    fn guard() -> Guard {
        let g = T.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        RELEASE_STUCK.store(false, SeqCst);
        RELEASE_GATE.store(false, SeqCst);
        CALLS_GATE.store(0, SeqCst);
        CALLS_STUCK.store(0, SeqCst);
        test_set_lookup(Some(standin));
        Guard(g)
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            RELEASE_STUCK.store(true, SeqCst);
            RELEASE_GATE.store(true, SeqCst);
            let end = Instant::now() + Duration::from_secs(5);
            while IN_STUCK.load(SeqCst) != 0 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
            // a gate lookup still waiting or an answer nobody took
            while Instant::now() < end {
                let busy = {
                    let mut g = lock();
                    for j in &mut g.jobs {
                        if j.st == St::Done {
                            *j = Job::free();
                        }
                    }
                    g.jobs.iter().any(|j| j.st != St::Free)
                };
                if !busy {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            test_set_lookup(None);
        }
    }

    /// Wait up to `ms` for job `id` to finish.
    fn await_job(id: u64, ms: u64) -> Option<Answer> {
        let end = Instant::now() + Duration::from_millis(ms);
        loop {
            match take(id) {
                Take::Done(a) => return Some(a),
                Take::Running if Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => return None,
            }
        }
    }

    fn pause(ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    #[test]
    fn resolve_literals_never_reach_the_thread() {
        let _g = guard();
        assert!(literal("127.0.0.1") && literal("::1") && literal("2001:db8::1"));
        assert!(!literal("localhost") && !literal("irc.example.org"));
        assert!(!literal("1.2.3") && !literal(""));
        let a = numeric("127.0.0.1", "6667").unwrap();
        assert_eq!(a, vec!["127.0.0.1:6667".parse().unwrap()]);
        assert!(numeric("::1", "6697").unwrap()[0].is_ipv6());
        // a name is no literal: the numeric path refuses it, without a lookup
        assert!(numeric("ok.test", "6667").is_err());
        assert_eq!(CALLS_GATE.load(SeqCst) + CALLS_STUCK.load(SeqCst), 0);
    }

    #[test]
    fn resolve_answer_wakes_the_loop() {
        let _g = guard();
        let mut poll = mio::Poll::new().unwrap();
        let tok = mio::Token(usize::MAX);
        set_waker(mio::Waker::new(poll.registry(), tok).unwrap());
        let id = start(Class::Hub, "ok.test", "6667");
        let mut ev = mio::Events::with_capacity(4);
        poll.poll(&mut ev, Some(Duration::from_secs(3))).unwrap();
        assert!(ev.iter().any(|e| e.token() == tok), "no wake");
        assert!(await_job(id, 1000).is_some());
    }

    #[test]
    fn resolve_async_answer_once_with_its_own_id() {
        let _g = guard();
        let id = start(Class::Hub, "ok.test", "6667");
        assert!(id > 0);
        let a = await_job(id, 3000).expect("answer");
        assert_eq!(a.unwrap()[0].port(), 6667);
        assert_eq!(take(id), Take::Unknown); // taken once
        assert!(test_started() >= THREADS);
        let id = start(Class::Irc, "nonesuch.test", "6667");
        assert!(await_job(id, 3000).expect("answer").is_err());
    }

    #[test]
    fn resolve_loop_runs_and_hub_completes_while_irc_is_stuck() {
        let _g = guard();
        let stuck = start(Class::Irc, "stuck1.test", "6667");
        assert!(stuck > 0);
        let t0 = Instant::now();
        let mut ticks = 0;
        while t0.elapsed() < Duration::from_millis(1000) {
            pause(50);
            ticks += 1;
            assert_eq!(take(stuck), Take::Running); // the caller is never blocked
        }
        assert!(ticks >= 15);
        let hub = start(Class::Hub, "ok.test", "443");
        let t1 = Instant::now();
        assert!(await_job(hub, 2000).expect("hub answer").is_ok());
        assert!(t1.elapsed() < Duration::from_secs(1));
        assert_eq!(take(stuck), Take::Running); // still pending
        RELEASE_STUCK.store(true, SeqCst);
        let a = await_job(stuck, 3000).expect("released");
        assert!(a.is_err());
    }

    #[test]
    fn resolve_irc_cannot_take_every_worker() {
        let _g = guard();
        let s: Vec<u64> = (0..3)
            .map(|i| start(Class::Irc, &format!("stuck{i}.test"), "6667"))
            .collect();
        assert!(s.iter().all(|&i| i > 0));
        pause(300);
        // two inside the resolver, the third waits for a free one
        assert_eq!(IN_STUCK.load(SeqCst), THREADS - 1);
        let hub = start(Class::Hub, "ok.test", "443");
        assert!(await_job(hub, 2000).expect("free worker takes it").is_ok());
        assert_eq!(take(s[2]), Take::Running);
        RELEASE_STUCK.store(true, SeqCst);
        for id in s {
            assert!(await_job(id, 3000).is_some());
        }
    }

    #[test]
    fn resolve_late_answer_for_cancelled_or_replaced_is_dropped() {
        let _g = guard();
        let a = start(Class::Irc, "gate1.test", "6667");
        assert!(a > 0);
        pause(150);
        assert_eq!(CALLS_GATE.load(SeqCst), 1);
        cancel(a); // the dial was replaced...
        let b = start(Class::Irc, "gate1.test", "6667"); // ...by a new one
        assert!(b > a);
        assert_eq!(take(a), Take::Unknown); // gone at once
        RELEASE_GATE.store(true, SeqCst);
        assert!(await_job(b, 3000).expect("b").is_ok());
        pause(200); // the late answer for a arrives and is dropped
        assert_eq!(take(a), Take::Unknown);
        assert_eq!(take(b), Take::Unknown);
        // its slot is free again: all JOBS fit
        let ids: Vec<u64> = (0..JOBS)
            .map(|_| start(Class::Hub, "ok.test", "1"))
            .collect();
        assert!(ids.iter().all(|&i| i > 0));
        assert_eq!(start(Class::Hub, "ok.test", "1"), 0); // full: refused, not blocked
        for id in ids {
            assert!(await_job(id, 3000).is_some());
        }
        // a wrong id never gets somebody else's answer
        let c = start(Class::Hub, "ok.test", "2");
        pause(100);
        assert_eq!(take(c + 1000), Take::Unknown);
        assert_eq!(take(0), Take::Unknown);
        assert!(await_job(c, 3000).is_some());
    }

    #[test]
    fn resolve_cancelled_queued_job_never_runs() {
        let _g = guard();
        let s0 = start(Class::Irc, "stuck0.test", "1");
        let s1 = start(Class::Irc, "stuck1.test", "1");
        let q = start(Class::Irc, "gate9.test", "1"); // waits for a worker
        assert!(s0 > 0 && s1 > 0 && q > 0);
        pause(150);
        assert_eq!(CALLS_GATE.load(SeqCst), 0);
        cancel(q); // never ran: never will
        RELEASE_STUCK.store(true, SeqCst);
        RELEASE_GATE.store(true, SeqCst);
        assert!(await_job(s0, 3000).is_some() && await_job(s1, 3000).is_some());
        pause(200);
        assert_eq!(CALLS_GATE.load(SeqCst), 0);
        assert_eq!(take(q), Take::Unknown);
    }

    #[test]
    fn resolve_fork_exec_stay_safe_with_every_worker_blocked() {
        let _g = guard();
        for i in 0..THREADS - 1 {
            assert!(start(Class::Irc, &format!("stuck{i}.test"), "6667") > 0);
        }
        assert!(start(Class::Hub, "stuck9.test", "6667") > 0); // all three blocked
        pause(300);
        assert_eq!(IN_STUCK.load(SeqCst), THREADS);
        let t0 = Instant::now();
        for _ in 0..60 {
            // the updater's way: Command (fork, then exec)
            let st = std::process::Command::new("/bin/true").status().unwrap();
            assert!(st.success());
        }
        assert!(t0.elapsed() < Duration::from_secs(5));
    }

    /// The signal mask of every resolver thread (Linux /proc).
    fn worker_sigblk() -> Vec<u64> {
        let mut out = Vec::new();
        for e in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
            let p = e.path();
            let comm = std::fs::read_to_string(p.join("comm")).unwrap_or_default();
            if comm.trim() != "bot-resolve" {
                continue;
            }
            let st = std::fs::read_to_string(p.join("status")).unwrap_or_default();
            if let Some(l) = st.lines().find(|l| l.starts_with("SigBlk:")) {
                out.push(u64::from_str_radix(l[7..].trim(), 16).unwrap());
            }
        }
        out
    }

    #[test]
    fn resolve_workers_block_every_signal() {
        let _g = guard();
        let id = start(Class::Hub, "ok.test", "1");
        assert!(await_job(id, 3000).is_some());
        let m = worker_sigblk();
        assert_eq!(m.len(), THREADS);
        for mask in m {
            for sig in [1u32, 2, 15] {
                // SIGHUP, SIGINT, SIGTERM: a process-directed signal never lands on a worker
                assert!(mask & (1u64 << (sig - 1)) != 0, "signal {sig} not blocked");
            }
        }
    }

    /// Runs the scenario named by BOT_RESOLVE_CHILD inside a fresh process (the
    /// parent tests below start the test binary on this test).
    #[test]
    fn child_entry() {
        let Ok(name) = std::env::var("BOT_RESOLVE_CHILD") else {
            return;
        };
        test_set_lookup(Some(standin));
        match name.as_str() {
            "stuck_exit" | "sigterm" => {
                let flag = Arc::new(AtomicBool::new(false));
                let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, flag.clone());
                assert!(start(Class::Irc, "stuck7.test", "6667") > 0);
                println!("ready");
                if name == "sigterm" {
                    let end = Instant::now() + Duration::from_secs(10);
                    while !flag.load(SeqCst) && Instant::now() < end {
                        pause(50);
                    }
                    assert!(flag.load(SeqCst));
                }
                // returns with the lookup still blocked: the process must exit
            }
            "start_retry" => {
                TEST_NO_THREADS.store(true, SeqCst);
                assert_eq!(start(Class::Irc, "ok.test", "6667"), 0);
                assert_eq!(test_started(), 0);
                TEST_NO_THREADS.store(false, SeqCst);
                let id = start(Class::Irc, "ok.test", "6667");
                assert!(id != 0);
                assert!(await_job(id, 3000).expect("answer").is_ok());
                assert_eq!(test_started(), THREADS);
            }
            other => panic!("unknown scenario {other}"),
        }
    }

    fn run_child(name: &str, sigterm: bool) -> (bool, Duration) {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let mut c = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "bot_resolve::tests::child_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("BOT_RESOLVE_CHILD", name)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(c.stdout.take().unwrap());
        let mut line = String::new();
        if name != "start_retry" {
            while !line.contains("ready") {
                line.clear();
                if out.read_line(&mut line).unwrap() == 0 {
                    break;
                }
            }
        }
        let t0 = Instant::now();
        if sigterm {
            let pid = nix::unistd::Pid::from_raw(c.id() as i32);
            nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        }
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(st) = c.try_wait().unwrap() {
                return (st.success(), t0.elapsed());
            }
            if Instant::now() > end {
                let _ = c.kill();
                return (false, t0.elapsed());
            }
            pause(10);
        }
    }

    #[test]
    fn resolve_clean_exit_with_a_stuck_lookup() {
        let (ok, took) = run_child("stuck_exit", false);
        assert!(ok && took < Duration::from_secs(2), "{ok} {took:?}");
    }

    #[test]
    fn resolve_sigterm_is_handled_and_exit_passes_a_stuck_lookup() {
        let (ok, took) = run_child("sigterm", true);
        assert!(ok && took < Duration::from_secs(2), "{ok} {took:?}");
    }

    #[test]
    fn resolve_threads_that_could_not_start_are_tried_again() {
        let (ok, _) = run_child("start_retry", false);
        assert!(ok);
    }
}
