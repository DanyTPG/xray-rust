//! Auto hop measurement and the TTL verdict cache: a port of Patterniha's
//! `decoy/hops.go` plus the probing half of `decoy/conn.go`
//! (`measureHop`/`pathHop`/`probePath`/`searchHop`/`hopRound`).
//!
//! Everything here is blocking (probe dials, sleeps, cache waits); callers
//! run it on a blocking thread, as Go blocks the first write on it too.

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::plan;
use super::sys::{self, RawFd};
use super::{DecoyOption, DropKind};

pub(crate) const DECOY_ACK_WAIT: Duration = Duration::from_secs(5);
const HOP_WAIT: Duration = Duration::from_millis(500);
const HOP_WAIT_MOST: Duration = Duration::from_millis(2500);
/// Probe connections at a time: routers send single connections to one
/// server different ways, and those can differ by several hops.
const HOP_PATHS: usize = 3;
/// How many single bytes a probe sends first, each with a TTL `HOP_PATHS`
/// lower. With the ClientHello before them they are the 10 packets that
/// Linux sends without an answer.
const PATH_TTLS: usize = 9;
/// The highest of these TTLs, and the one for servers that are farther.
const PATH_NEAR: i32 = 34;
const PATH_FAR: i32 = 60;
/// Then it sends the TTLs between the last one that arrived and the first
/// missing one, each `HOP_COPIES` times, and the missing one again until
/// there are `PATH_AGAIN`.
const HOP_COPIES: i32 = 2;
const PATH_AGAIN: usize = 9;
/// How long after the last answer of a server the next one may come.
const HOP_SETTLE: Duration = Duration::from_millis(50);
/// The TTL of what has to arrive. Linux and Android send their packets
/// with it.
const FULL_TTL: i32 = 64;

/// The TTLs of single SYNs, for servers that do not answer the probes.
const HOP_COARSE: [i32; 6] = [4, 8, 12, 16, 20, 24];
const HOP_FAR: [i32; 6] = [28, 32, 36, 40, 48, 64];

const TTL_LIFETIME: Duration = Duration::from_secs(6 * 3600);
const TTL_RETRY: Duration = Duration::from_secs(30);
pub(crate) const TTL_NEAREST: i32 = 4;
const TTL_MARGIN: i32 = 2;
const TTL_FAIL_LIMIT: i32 = 2;
const TTL_STRIKE_LIMIT: i32 = 2;
/// The decoy goes no farther than this, unless the firewall is: the ways
/// of single connections to one server can differ by 10 hops.
const TTL_FAR: i32 = 10;
/// A search takes three round trips, on a slow line some seconds.
const TTL_WAIT: Duration = Duration::from_secs(10);
/// Searches at a time.
const TTL_SEARCHES: usize = 8;

/// How far the decoy's TTL stays below the hop. `far`: the firewall is
/// farther than `TTL_FAR`.
fn margin_for(hop: i32, far: bool) -> i32 {
    let mut margin = TTL_MARGIN.max(hop / 4);
    if !far {
        margin = margin.max(hop - TTL_FAR);
    }
    margin
}

/// Drop kinds index the bad/gone arrays as in Go: auto=0 (unused),
/// ttl=1, md5=2, ipopt=3.
fn kind_index(kind: DropKind) -> usize {
    match kind {
        DropKind::Ttl(_) => 1,
        DropKind::Md5 => 2,
        DropKind::IpOpt => 3,
    }
}

#[derive(Clone)]
struct TtlEntry {
    hop: i32,
    margin: i32,
    fails: i32,
    strikes: i32,
    /// A decoy with this TTL reached the server, so one path is not longer.
    most: i32,
    /// Taken from another port, not measured.
    guessed: bool,
    /// A TTL of at most `TTL_FAR` worked.
    near: bool,
    /// The decoy reached the server.
    bad: [bool; 4],
    /// Given up after decoys that got no answer.
    gone: [bool; 4],
    at: Option<Instant>,
    until: Option<Instant>,
    busy: bool,
}

impl Default for TtlEntry {
    fn default() -> Self {
        TtlEntry {
            hop: 0,
            margin: TTL_MARGIN,
            fails: 0,
            strikes: 0,
            most: 0,
            guessed: false,
            near: false,
            bad: [false; 4],
            gone: [false; 4],
            at: None,
            until: None,
            busy: false,
        }
    }
}

impl TtlEntry {
    fn ttl(&self) -> i32 {
        if self.hop < TTL_NEAREST || self.hop - self.margin < 1 {
            return 0;
        }
        self.hop - self.margin
    }
}

#[derive(Default)]
struct CacheInner {
    entries: HashMap<String, TtlEntry>,
    /// The last hop measured for each server IP (by local + server IP).
    hops: HashMap<(IpAddr, IpAddr), (i32, Instant)>,
    /// The local addresses from which a decoy had to go farther than
    /// `TTL_FAR`.
    far: HashMap<IpAddr, bool>,
    searches: usize,
}

struct TtlCache {
    inner: Mutex<CacheInner>,
    changed: Condvar,
}

fn cache() -> &'static TtlCache {
    static CACHE: OnceLock<TtlCache> = OnceLock::new();
    CACHE.get_or_init(|| TtlCache {
        inner: Mutex::new(CacheInner::default()),
        changed: Condvar::new(),
    })
}

pub(crate) fn ttl_key(local: SocketAddr, peer: SocketAddr) -> String {
    format!("{}>{}", local.ip(), peer)
}

fn hop_key_of(key: &str) -> Option<(IpAddr, IpAddr)> {
    let (local, remote) = key.split_once('>')?;
    let from: IpAddr = local.parse().ok()?;
    let to: SocketAddr = remote.parse().ok()?;
    Some((from, to.ip()))
}

fn prune(inner: &mut CacheInner, now: Instant) {
    inner.entries.retain(|_, e| {
        e.busy
            || e.at
                .is_some_and(|at| now.duration_since(at) <= 2 * TTL_LIFETIME)
    });
    inner
        .hops
        .retain(|_, (_, at)| now.duration_since(*at) <= TTL_LIFETIME);
}

/// Returns the TTL for a decoy, 0 when none is known. `measure` returns
/// the hop, 0 when it can't be told, -1 when the real socket is closed.
/// The cache lock is dropped around the measure; the entry stays busy so
/// same-key callers wait (up to `TTL_WAIT`) and verdicts skip it, as in Go.
pub(crate) fn decoy_ttl(key: &str, measure: impl FnOnce() -> i32) -> i32 {
    let cache = cache();
    let mut measure = Some(measure);
    let mut inner = cache.inner.lock().unwrap();
    loop {
        let busy = inner.entries.get(key).is_some_and(|e| e.busy);
        if !busy {
            break;
        }
        let (guard, timeout) = cache.changed.wait_timeout(inner, TTL_WAIT).unwrap();
        inner = guard;
        if timeout.timed_out() {
            return inner.entries.get(key).map_or(0, |e| e.ttl());
        }
    }
    let now = Instant::now();
    if let Some(e) = inner.entries.get(key) {
        if e.until.is_some_and(|until| now <= until) {
            return e.ttl();
        }
    }
    prune(&mut inner, now);
    let mut entry = inner.entries.get(key).cloned().unwrap_or_default();
    if entry
        .at
        .is_some_and(|at| now.duration_since(at) >= TTL_LIFETIME)
    {
        // A drop given up gets another try.
        entry.gone = [false; 4];
        entry.strikes = 0;
        entry.most = 0;
        entry.near = false;
    }
    entry.busy = true;
    inner.entries.insert(key.to_string(), entry.clone());

    // Only another port of the same IP takes a hop over: even two IPs of
    // one network can have different routes.
    let server = hop_key_of(key);
    let known_hop = |inner: &CacheInner, entry: &TtlEntry| -> Option<(i32, Instant)> {
        if entry.hop != 0 {
            return None;
        }
        server
            .and_then(|s| inner.hops.get(&s).copied())
            .filter(|(hop, _)| *hop > 0)
    };
    let mut hop = 0;
    if known_hop(&inner, &entry).is_none() {
        // Take a search slot: more of them fill a slow uplink.
        let deadline = Instant::now() + TTL_WAIT;
        let mut slot = false;
        loop {
            if inner.searches < TTL_SEARCHES {
                inner.searches += 1;
                slot = true;
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let (guard, _) = cache.changed.wait_timeout(inner, left).unwrap();
            inner = guard;
        }
        // The searches before this one may have told.
        if slot && known_hop(&inner, &entry).is_none() {
            if let Some(measure) = measure.take() {
                drop(inner);
                hop = measure();
                inner = cache.inner.lock().unwrap();
            }
            if hop > 0 {
                if entry.most > 0 {
                    hop = hop.min(entry.most);
                }
                if let Some(s) = server {
                    inner.hops.insert(s, (hop, Instant::now()));
                }
            }
        }
        if slot {
            inner.searches -= 1;
            cache.changed.notify_all();
        }
    }
    entry.at = Some(Instant::now());
    entry.guessed = hop == 0 && known_hop(&inner, &entry).is_some();
    if entry.guessed {
        if let Some((known, at)) = known_hop(&inner, &entry) {
            hop = known;
            entry.at = Some(at);
            tracing::debug!(
                "Decoy222: hop {hop} for {} taken from another port",
                key.split_once('>').map_or(key, |(_, r)| r)
            );
        }
    }
    let at = entry.at.unwrap_or(now);
    entry.until = Some(at + TTL_LIFETIME);
    if hop <= 0 {
        // Nothing learned, what was known stays.
        entry.until = Some(at + TTL_RETRY);
        entry.guessed = true;
        if hop < 0 {
            // The next connection measures.
            entry.until = at.checked_sub(Duration::from_secs(1));
        }
        hop = entry.hop;
    }
    if hop != entry.hop {
        let far = server.is_some_and(|(local, _)| inner.far.get(&local).copied().unwrap_or(false));
        entry.hop = hop;
        entry.margin = margin_for(hop, far);
        if entry.strikes > 0 {
            // A lower one got no answer.
            entry.margin = TTL_MARGIN;
        }
    }
    entry.fails = 0;
    entry.busy = false;
    let ttl = entry.ttl();
    inner.entries.insert(key.to_string(), entry);
    cache.changed.notify_all();
    ttl
}

fn settled<'a>(inner: &'a mut CacheInner, key: &str) -> Option<&'a mut TtlEntry> {
    inner.entries.get_mut(key).filter(|e| !e.busy)
}

/// The decoy got to the server. The TTL goes down and the hop is measured
/// afresh.
pub(crate) fn reached(key: &str, drop: DropKind) {
    let cache = cache();
    let mut inner = cache.inner.lock().unwrap();
    let Some(entry) = settled(&mut inner, key) else {
        return;
    };
    match drop {
        DropKind::Ttl(ttl) => {
            let ttl = ttl as i32;
            if ttl <= entry.ttl() {
                if ttl > TTL_FAR {
                    if let Some((local, _)) = hop_key_of(key) {
                        inner.far.remove(&local);
                    }
                }
                // Re-borrow after touching `far`.
                if let Some(entry) = settled(&mut inner, key) {
                    entry.hop = ttl;
                    entry.margin = margin_for(ttl, false);
                    entry.most = ttl;
                    entry.strikes = 0;
                    entry.until = None;
                }
                if let Some(s) = hop_key_of(key) {
                    inner.hops.remove(&s);
                }
            }
        }
        other => {
            entry.bad[kind_index(other)] = true;
        }
    }
}

pub(crate) fn works(key: &str, kind: DropKind) -> bool {
    let cache = cache();
    let inner = cache.inner.lock().unwrap();
    match inner.entries.get(key) {
        None => true,
        Some(e) => {
            let i = kind_index(kind);
            !e.bad[i] && !e.gone[i]
        }
    }
}

/// Counts a decoy that got no answer. `TTL_FAIL_LIMIT` in a row move the
/// TTL nearer to the server, or give a drop without a TTL up; the TTL drop
/// is given up once `TTL_STRIKE_LIMIT` TTLs ended that way. The hop is
/// measured afresh, without what `reached` told, unless that was just done.
pub(crate) fn failed(key: &str, drop: DropKind) {
    let cache = cache();
    let mut inner = cache.inner.lock().unwrap();
    let now = Instant::now();
    let Some(entry) = settled(&mut inner, key) else {
        return;
    };
    if let DropKind::Ttl(ttl) = drop {
        if ttl as i32 != entry.ttl() {
            return;
        }
    }
    entry.fails += 1;
    if entry.fails < TTL_FAIL_LIMIT {
        return;
    }
    entry.fails = 0;
    if matches!(drop, DropKind::Ttl(_)) {
        // Always another TTL: the connections of one burst fail together
        // and count once.
        if entry.margin != TTL_MARGIN {
            entry.margin = TTL_MARGIN;
        } else {
            entry.margin -= 1;
        }
        if entry.guessed
            || entry.most > 0
            || entry
                .at
                .is_some_and(|at| now.duration_since(at) > TTL_RETRY)
        {
            entry.most = 0;
            entry.until = None;
        }
        entry.strikes += 1;
        if entry.strikes < TTL_STRIKE_LIMIT {
            return;
        }
        entry.strikes = 0;
    }
    entry.gone[kind_index(drop)] = true;
    let server = key.split_once('>').map_or(key, |(_, r)| r);
    tracing::warn!(
        "Decoy222: no answer from {server} after several decoys sent with {drop}, auto tries another drop"
    );
}

pub(crate) fn worked(key: &str) {
    let cache = cache();
    let mut inner = cache.inner.lock().unwrap();
    let ttl_far_local = hop_key_of(key).map(|(local, _)| local);
    let mut mark_far = false;
    if let Some(entry) = settled(&mut inner, key) {
        if entry.ttl() <= TTL_FAR {
            entry.near = true;
        } else if entry.strikes > 0 && !entry.near {
            mark_far = true;
        }
        entry.fails = 0;
        entry.strikes = 0;
    }
    if mark_far {
        if let Some(local) = ttl_far_local {
            inner.far.insert(local, true);
        }
    }
}

/// Every drop was given up here, so the cause was likely not the drop.
pub(crate) fn forgive(key: &str) {
    let cache = cache();
    let mut inner = cache.inner.lock().unwrap();
    if let Some(entry) = inner.entries.get_mut(key) {
        entry.gone = [false; 4];
        entry.strikes = 0;
    }
}

// ---------------------------------------------------------------------------
// Probing
// ---------------------------------------------------------------------------

/// How long a round lasts: a probe completes one round trip after it left.
fn hop_time(rtt: Duration) -> Duration {
    (2 * rtt + Duration::from_millis(100)).clamp(HOP_WAIT, HOP_WAIT_MOST)
}

struct ProbeDial {
    local: SocketAddr,
    peer: SocketAddr,
    ipv6: bool,
    /// (mark, device) copied from the real socket; None when unreadable.
    route: Option<(i32, String)>,
    route_err: bool,
}

impl ProbeDial {
    /// Opens a plain TCP connection to the peer with `ttl` preset (and the
    /// real socket's mark/device), from the real socket's local IP so it
    /// takes its route. Probes never use the decoy wrapper.
    fn dial(&self, ttl: i32, timeout: Duration) -> io::Result<TcpStream> {
        if self.route_err {
            return Err(io::Error::other("can't read the real socket's route"));
        }
        let domain = if self.ipv6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = socket.as_raw_fd();
            if let Some((mark, dev)) = &self.route {
                #[cfg(target_os = "linux")]
                sys::set_mark_device(fd, *mark, dev)?;
                #[cfg(not(target_os = "linux"))]
                let _ = (mark, dev);
            }
            sys::set_ttl(fd, self.ipv6, ttl)?;
        }
        // Bind the local IP (any port) to take the real connection's route.
        if !self.local.ip().is_unspecified() {
            let bind = SocketAddr::new(self.local.ip(), 0);
            socket.bind(&socket2::SockAddr::from(bind))?;
        }
        socket.connect_timeout(&socket2::SockAddr::from(self.peer), timeout)?;
        Ok(socket.into())
    }
}

fn reset(stream: &TcpStream) {
    // Leave no probe half open at the server or in TIME_WAIT.
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        sys::set_linger_zero(stream.as_raw_fd());
    }
    #[cfg(not(unix))]
    let _ = stream;
}

/// Returns how many hops the server is away on the shortest path found, 0
/// when that can't be told, -1 when the real socket is closed already.
/// The probes leave from its local IP to take its route.
pub(crate) fn measure_hop(
    fd: RawFd,
    local: SocketAddr,
    peer: SocketAddr,
    opt: &DecoyOption,
) -> i32 {
    let ipv6 = peer.is_ipv6();
    let Some(info) = sys::tcp_info(fd) else {
        // Go: hopRoute fails only when the raw conn is unusable.
        #[cfg(target_os = "linux")]
        return -1;
        #[cfg(not(target_os = "linux"))]
        return 0;
    };
    let rtt = Duration::from_micros(info.rtt as u64);
    #[cfg(target_os = "linux")]
    let (route, route_err) = match sys::get_mark_device(fd) {
        Ok(route) => (Some(route), false),
        Err(_) => (None, true),
    };
    #[cfg(not(target_os = "linux"))]
    let (route, route_err) = (None, false);
    let dialer = std::sync::Arc::new(ProbeDial {
        local,
        peer,
        ipv6,
        route,
        route_err,
    });
    let mut limit = 2 * HOP_WAIT_MOST;
    if !rtt.is_zero() {
        limit = 2 * hop_time(rtt);
    }
    let (mut hop, mut sure) = (0, false);
    // A probe takes three round trips and some more. A hex decoy may be no
    // ClientHello.
    if 4 * rtt <= limit && plan::probe_hello(opt).is_some() {
        let opt = opt.clone();
        let dialer = dialer.clone();
        // A lost SYN goes out again after a second.
        let (h, s) = path_hop(limit + Duration::from_secs(1), move |top, first, cancel| {
            let hello = plan::probe_hello(&opt);
            probe_path(&dialer, hello, top, first, rtt, cancel)
        });
        hop = h;
        sure = s;
    }
    if sure {
        return hop;
    }
    search_hop(hop, |ttls| {
        let dialer = dialer.clone();
        hop_round(rtt, ttls, move |ttl, timeout| {
            match dialer.dial(ttl, timeout) {
                Ok(stream) => {
                    reset(&stream);
                    true
                }
                Err(_) => false,
            }
        })
    })
}

/// What a probe connection told.
#[derive(Clone, Copy, Default)]
struct HopPath {
    /// The lowest TTL known to reach the server and the highest known not
    /// to, 0 when there is none.
    hop: i32,
    short: i32,
    /// The connection was made.
    open: bool,
    /// `hop` is the distance.
    exact: bool,
    /// The server answered, but no TTL reached it.
    farther: bool,
    /// No more comes from this probe.
    last: bool,
}

/// Returns the lowest hop of `HOP_PATHS` connections, 0 when none is
/// known, and whether that is sure: else single SYNs have to tell more.
fn path_hop(
    limit: Duration,
    probe: impl Fn(i32, std::sync::mpsc::Sender<HopPath>, std::sync::Arc<AtomicBool>) -> HopPath
        + Send
        + Sync
        + 'static,
) -> (i32, bool) {
    let probe = std::sync::Arc::new(probe);
    let (mut open, mut exact) = (false, false);
    for top in [PATH_NEAR, PATH_FAR] {
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<HopPath>();
        let start = Instant::now();
        for i in 0..HOP_PATHS {
            let probe = probe.clone();
            let tx = tx.clone();
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                let mut p = probe(top - i as i32, tx.clone(), cancel);
                p.last = true;
                let _ = tx.send(p);
            });
        }
        drop(tx);
        let deadline = start + limit;
        let mut low = HopPath::default();
        let (mut told, mut reach, mut short) = (0usize, 0i32, 0i32);
        let (mut agreed, mut farther) = (false, false);
        let mut left = HOP_PATHS;
        let mut cancel_at: Option<Instant> = None;
        while left > 0 {
            let now = Instant::now();
            let wait_until = cancel_at.map_or(deadline, |c| c.min(deadline));
            if now >= wait_until {
                cancel.store(true, Ordering::Relaxed);
                // Drain the final reports (probes check the flag in their
                // poll loops, so this is bounded by their own waits).
                match rx.recv_timeout(Duration::from_secs(3)) {
                    Ok(p) => {
                        if p.last {
                            left -= 1;
                            if p.hop > 0
                                && (low.hop == 0
                                    || p.hop < low.hop
                                    || (p.hop == low.hop && p.exact))
                            {
                                low = p;
                            }
                            open = open || p.open;
                            exact = exact || p.exact;
                            farther = farther || p.farther;
                        }
                        continue;
                    }
                    Err(_) => break,
                }
            }
            let p = match rx.recv_timeout(wait_until - now) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if !p.last {
                // The TTLs of the probes are one apart, so on ways of one
                // length they tell the hop together. Else the shortest is
                // up to HOP_PATHS-1 shorter: the margin covers it.
                told += 1;
                if p.hop > 0 && (reach == 0 || p.hop < reach) {
                    reach = p.hop;
                }
                short = short.max(p.short);
                if told == HOP_PATHS
                    && reach == short + 1
                    && margin_for(reach, true) >= HOP_PATHS as i32
                {
                    agreed = true;
                    cancel.store(true, Ordering::Relaxed);
                }
                continue;
            }
            left -= 1;
            if p.hop > 0 && (low.hop == 0 || p.hop < low.hop || (p.hop == low.hop && p.exact)) {
                low = p;
            }
            open = open || p.open;
            exact = exact || p.exact;
            farther = farther || p.farther;
            if p.exact || p.farther {
                // The others get half as long again.
                let grace = (start.elapsed() / 2).max(HOP_SETTLE);
                let at = Instant::now() + grace;
                cancel_at = Some(cancel_at.map_or(at, |c| c.min(at)));
            }
        }
        cancel.store(true, Ordering::Relaxed);
        if low.exact {
            return (low.hop, true);
        }
        if agreed {
            return (reach, true);
        }
        if exact && low.short > 0 {
            // One way is shorter than the one measured, by how much is
            // not known.
            return (low.short + 1, true);
        }
        if low.hop > 0 || !farther {
            // Where not even a connection gets through, single SYNs would
            // only mislead.
            return (low.hop, !open);
        }
    }
    (0, false)
}

/// What the system knows of the bytes a probe wrote.
#[derive(Clone, Copy, Default)]
struct SentState {
    sent: i32,
    acked: i32,
    late: i32,
    resent: i32,
}

fn probe_state(fd: RawFd, n: i32) -> Option<SentState> {
    let info = sys::tcp_info(fd)?;
    if info.state != sys::TCP_ESTABLISHED {
        return None;
    }
    // The SYN counts as one byte acked.
    Some(SentState {
        sent: n - info.notsent_bytes as i32,
        acked: info.bytes_acked as i32 - 1,
        late: info.sacked as i32,
        resent: info.total_retrans as i32,
    })
}

/// Sends the beginning of a ClientHello, then its next bytes one by one,
/// from the TTL `top` down. The server confirms them in order, so the
/// first one missing tells between which two TTLs its distance is, and
/// `first` gets that. Then come a byte that surely arrives and those
/// between, `HOP_COPIES` times each, and now the number of answers tells.
/// The TTLs only go down. The ClientHello never ends, the server just
/// waits. See Go `probePath`.
fn probe_path(
    dialer: &ProbeDial,
    hello: Option<Vec<u8>>,
    top: i32,
    first: std::sync::mpsc::Sender<HopPath>,
    rtt: Duration,
    cancel: std::sync::Arc<AtomicBool>,
) -> HopPath {
    let mut p = HopPath::default();
    let Some(hello) = hello else {
        return p;
    };
    let start = Instant::now();
    let mut conn = match dialer.dial(FULL_TTL, HOP_WAIT_MOST + Duration::from_secs(1)) {
        Ok(conn) => conn,
        Err(_) => return p,
    };
    p.open = true;
    #[cfg(unix)]
    let fd = {
        use std::os::unix::io::AsRawFd;
        conn.as_raw_fd()
    };
    #[cfg(not(unix))]
    let fd: RawFd = -1;
    let _ = conn.set_write_timeout(Some(HOP_WAIT_MOST));
    let rtt = if rtt.is_zero() { start.elapsed() } else { rtt };
    let wait = hop_time(rtt);
    let mut at = 0usize;

    // send returns once the bytes left this system: those after them have
    // another TTL. What the system sends again must not reach the server,
    // so the TTL is left at 1.
    let send =
        |conn: &mut TcpStream, at: &mut usize, n: usize, ttls: &[i32]| -> Option<SentState> {
            let mut state = SentState::default();
            for &ttl in ttls {
                if sys::set_ttl(fd, dialer.ipv6, ttl).is_err() {
                    let _ = sys::set_ttl(fd, dialer.ipv6, 1);
                    return None;
                }
                if conn.write_all(&hello[*at..*at + n]).is_err() {
                    let _ = sys::set_ttl(fd, dialer.ipv6, 1);
                    return None;
                }
                *at += n;
                let deadline = Instant::now() + wait;
                loop {
                    match probe_state(fd, *at as i32) {
                        Some(s) => state = s,
                        None => {
                            let _ = sys::set_ttl(fd, dialer.ipv6, 1);
                            return None;
                        }
                    }
                    if cancel.load(Ordering::Relaxed) || Instant::now() > deadline {
                        let _ = sys::set_ttl(fd, dialer.ipv6, 1);
                        return None;
                    }
                    if state.sent == *at as i32 {
                        break;
                    }
                    std::thread::sleep(sys::DECOY_POLL);
                }
            }
            let _ = sys::set_ttl(fd, dialer.ipv6, 1);
            Some(state)
        };

    // answers returns the state once no more of them come, and when the
    // first one did.
    let answers = |at: usize, mut s: SentState, least: Duration| -> (SentState, Duration) {
        let settle = (rtt / 2).clamp(HOP_SETTLE, HOP_WAIT);
        let begin = Instant::now();
        let mut took = Duration::ZERO;
        let old = s;
        let mut since = begin;
        loop {
            std::thread::sleep(sys::DECOY_POLL);
            let Some(now) = probe_state(fd, at as i32) else {
                return (s, took);
            };
            if cancel.load(Ordering::Relaxed) {
                return (s, took);
            }
            if now.acked != s.acked || now.late != s.late {
                since = Instant::now();
            }
            s = now;
            let after = begin.elapsed();
            if took.is_zero() && after >= least && (s.acked > old.acked || s.late > old.late) {
                took = after;
            }
            let idle = since.elapsed();
            if idle >= wait || (idle >= settle && !took.is_zero()) {
                return (s, took);
            }
        }
    };

    let whole = hello.len() - plan::PROBE_BYTES;
    if send(&mut conn, &mut at, whole, &[FULL_TTL]).is_none() {
        reset(&conn);
        return p;
    }
    let ttls: Vec<i32> = (0..PATH_TTLS)
        .map(|i| top - i as i32 * HOP_PATHS as i32)
        .collect();
    if send(&mut conn, &mut at, 1, &ttls).is_none() {
        reset(&conn);
        return p;
    }
    let (before, took) = answers(at, SentState::default(), Duration::ZERO);
    let n = before.acked - whole as i32;
    if n < 0 || (n == 0 && before.late > 0) {
        reset(&conn);
        return p;
    }
    let between = |n: i32| -> HopPath {
        let mut p = HopPath {
            open: true,
            ..Default::default()
        };
        if n > 0 {
            p.hop = ttls[(n - 1) as usize];
        }
        if (n as usize) < PATH_TTLS {
            p.short = ttls[n as usize];
        }
        p
    };
    p = between(n);
    if before.late > 0 {
        // A byte after the missing one arrived, with a lower TTL: that
        // one was lost by chance. (Windows also counts those that only
        // overtook another; we are not Windows.)
        p.short = 0;
        reset(&conn);
        return p;
    }
    p.farther = n == 0;
    let _ = first.send(p);
    if p.farther {
        reset(&conn);
        return p;
    }
    // Linux sends two packets for each one confirmed.
    let below = p.hop - p.short.max(TTL_NEAREST - 1);
    let most = (2 * n + 1) as usize;
    let mut copies = 1i32;
    if most >= PATH_AGAIN {
        copies = HOP_COPIES;
    }
    if n == 1 || below * copies > most as i32 {
        reset(&conn);
        return p;
    }
    let mut fine = vec![FULL_TTL];
    for i in 0..below * copies {
        fine.push(p.hop - 1 - i / copies);
    }
    // Was the missing one lost only by chance? Then more answers come
    // than those above it can give.
    while p.short > 0 && fine.len() <= most.min(PATH_AGAIN) {
        fine.push(p.short);
    }
    let sent = send(&mut conn, &mut at, 1, &fine);
    match sent {
        Some(s) if s.resent == before.resent => {}
        _ => {
            // A byte sent again meanwhile had a TTL that was not its own.
            reset(&conn);
            return p;
        }
    }
    let (after, _) = answers(at, before, took);
    let in_order = after.acked - before.acked;
    let late = after.late - before.late;
    let (mut got, mut sure) = (in_order, late == 0);
    if p.short > 0 {
        if in_order > 0 {
            // A late answer to the first ones.
            let p = between((n + in_order).min(PATH_TTLS as i32));
            reset(&conn);
            return p;
        }
        got = late;
        sure = true;
    }
    // One is the byte that surely arrives.
    got -= 1;
    if got >= 0 && !cancel.load(Ordering::Relaxed) {
        let reached = ((got + copies - 1) / copies).min(below);
        p.hop -= reached;
        if reached < below || p.hop < TTL_NEAREST {
            p.exact = sure;
        } else {
            p.short = 0;
        }
    }
    let _ = sys::set_ttl(fd, dialer.ipv6, FULL_TTL);
    reset(&conn);
    p
}

/// Finds the lowest TTL that completes, with single SYNs. `hop` is one
/// that does, 0 when none is known. `round` gives the lowest TTL of its
/// list that connected, 0 when none did. One probe lost never gives a
/// decoy that reaches the server.
fn search_hop(mut hop: i32, mut round: impl FnMut(&[i32]) -> i32) -> i32 {
    for ttls in [HOP_COARSE, HOP_FAR] {
        if hop == 0 {
            hop = round(&ttls);
        }
    }
    while hop >= TTL_NEAREST {
        // The coarse ones go out again: they connect if hop is too high
        // or a probe was lost.
        let below = (hop - 5).max(TTL_NEAREST - 1);
        let mut ttls: Vec<i32> = HOP_COARSE
            .iter()
            .chain(HOP_FAR.iter())
            .copied()
            .filter(|ttl| *ttl < below)
            .collect();
        ttls.extend(below..=hop);
        match round(&ttls) {
            0 => {
                // Not even hop came back, so this round is lost: the
                // decoy takes below.
                return below + TTL_MARGIN;
            }
            found if found > below + 1 || below < TTL_NEAREST => {
                // Two below it did not come back.
                return found;
            }
            found => hop = found,
        }
    }
    hop
}

/// Dials once with each TTL, all at the same time, and returns the lowest
/// that connected. A round takes all of `hop_time`: a late answer looks
/// the same until it comes. `rtt` is 0 when it was not measured: the
/// first answer tells it then.
fn hop_round(
    rtt: Duration,
    ttls: &[i32],
    dial: impl Fn(i32, Duration) -> bool + Send + Sync + 'static,
) -> i32 {
    let dial = std::sync::Arc::new(dial);
    let start = Instant::now();
    let mut wait = HOP_WAIT_MOST;
    if !rtt.is_zero() {
        wait = hop_time(rtt);
    }
    let (tx, rx) = std::sync::mpsc::channel::<i32>();
    for &ttl in ttls {
        let dial = dial.clone();
        let tx = tx.clone();
        std::thread::spawn(move || {
            let ok = dial(ttl, wait);
            let _ = tx.send(if ok { ttl } else { 0 });
        });
    }
    drop(tx);
    let mut rtt = rtt;
    let mut hop = 0;
    let mut deadline = start + wait;
    for _ in ttls {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let ttl = match rx.recv_timeout(deadline - now) {
            Ok(ttl) => ttl,
            Err(_) => break,
        };
        if ttl == 0 {
            continue;
        }
        if rtt.is_zero() {
            rtt = start.elapsed();
            deadline = start + hop_time(rtt);
        }
        if hop == 0 || ttl < hop {
            hop = ttl;
        }
    }
    hop
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn margin_and_ttl() {
        assert_eq!(margin_for(8, false), 2);
        assert_eq!(margin_for(20, false), 10); // capped at TTL_FAR
        assert_eq!(margin_for(20, true), 5);
        let entry = TtlEntry {
            hop: 20,
            margin: margin_for(20, false),
            ..Default::default()
        };
        assert_eq!(entry.ttl(), 10);
        let near = TtlEntry {
            hop: 3,
            margin: 2,
            ..Default::default()
        };
        assert_eq!(near.ttl(), 0);
    }

    #[test]
    fn search_hop_finds_distance() {
        // Server 14 hops away: a TTL connects iff it is >= 14.
        let hop = search_hop(0, |ttls| {
            ttls.iter().copied().filter(|t| *t >= 14).min().unwrap_or(0)
        });
        assert_eq!(hop, 14);
        // Nothing connects.
        assert_eq!(search_hop(0, |_| 0), 0);
        // Known hop from probes, refined down.
        let hop = search_hop(18, |ttls| {
            ttls.iter().copied().filter(|t| *t >= 14).min().unwrap_or(0)
        });
        assert_eq!(hop, 14);
    }

    #[test]
    fn key_roundtrip() {
        let local: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let peer: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let key = ttl_key(local, peer);
        assert_eq!(key, "192.0.2.1>198.51.100.2:443");
        assert_eq!(hop_key_of(&key), Some((local.ip(), peer.ip())));
    }
}
