//! The decoy connection engine and the oob/ttl steps writer: ports of
//! Patterniha's `decoy/conn.go` + `decoy/conn_linux.go` (spoof, watchers),
//! `decoy/limit.go` (watchLimit) and `dialmode_conn.go` (steps).
//!
//! Go blocks the write; here each special write runs as a spawned task
//! owning the inner stream, and the blocking pieces (hop probing,
//! decoySend's waits, waitAcked) run on blocking threads. Watchers are
//! tokio tasks polling TCP_INFO on a dup of the socket fd; closing the
//! connection from a watcher is `shutdown(fd, SHUT_RDWR)` plus the shared
//! closed flag (the owner dropping the stream sets the same flag, which
//! ends the watchers and releases their dup).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;

use super::hops;
use super::plan;
use super::sys::{self, RawFd, TcpInfo};
use super::{DecoyDrop, DecoyOption, DropKind};
use crate::BoxedTransportStream;

const DECOY_VERDICT_WAIT: Duration = Duration::from_secs(3);
/// How long the rest of a ClientHello may take.
pub(crate) const HELLO_WAIT: Duration = Duration::from_secs(60);

/// State shared between the stream, its write tasks and its watchers.
pub(crate) struct Shared {
    pub(crate) local: SocketAddr,
    pub(crate) peer: SocketAddr,
    /// TTL-cache key; only meaningful when `auto`.
    pub(crate) key: String,
    pub(crate) auto: bool,
    /// The decoy's session ID, until the first read checks it.
    pub(crate) sid: Mutex<Option<Vec<u8>>>,
    pub(crate) reported: AtomicBool,
    /// The owner shut down or dropped the stream, or a watcher closed it.
    pub(crate) closed: AtomicBool,
    /// Bumped when embed replaces the carrier, so watchers of the old
    /// connection don't close the new one.
    pub(crate) gen: std::sync::atomic::AtomicU64,
    drop_used: Mutex<Option<DropKind>>,
    /// Bytes up to the end of the first real part (pre + plan.real).
    end: AtomicUsize,
    sent_at: Mutex<Option<Instant>>,
    before: Mutex<Option<TcpInfo>>,
    closing: Mutex<Option<TcpInfo>>,
}

impl Shared {
    pub(crate) fn new(local: SocketAddr, peer: SocketAddr, auto: bool) -> Self {
        Shared {
            local,
            peer,
            key: hops::ttl_key(local, peer),
            auto,
            sid: Mutex::new(None),
            reported: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            gen: std::sync::atomic::AtomicU64::new(0),
            drop_used: Mutex::new(None),
            end: AtomicUsize::new(0),
            sent_at: Mutex::new(None),
            before: Mutex::new(None),
            closing: Mutex::new(None),
        }
    }

    pub(crate) fn mark_closed(&self, fd: Option<RawFd>) {
        // A closed fd tells nothing, and a second close reads nothing:
        // keep what the first read.
        if let Some(fd) = fd {
            if let Some(info) = sys::tcp_info(fd) {
                *self.closing.lock().unwrap() = Some(info);
            }
        }
        self.closed.store(true, Ordering::Relaxed);
    }

    /// Current TCP_INFO and whether the owner is gone. With a dup fd the
    /// info stays readable after the owner drops the stream, so `gone`
    /// comes from the closed flag and the closing snapshot wins then.
    fn info(&self, fd: RawFd) -> (Option<TcpInfo>, bool) {
        let gone = self.closed.load(Ordering::Relaxed);
        if gone {
            if let Some(info) = *self.closing.lock().unwrap() {
                return (Some(info), true);
            }
        }
        (sys::tcp_info(fd), gone)
    }

    fn drop_used(&self) -> Option<DropKind> {
        *self.drop_used.lock().unwrap()
    }

    /// The first part went out a second time.
    fn sent_again(&self, fd: RawFd) -> bool {
        let (info, _) = self.info(fd);
        let before = *self.before.lock().unwrap();
        match (info, before) {
            (Some(info), Some(before)) => info.total_retrans > before.total_retrans,
            _ => false,
        }
    }

    pub(crate) fn report_reached(&self, fd: RawFd) {
        if self.reported.swap(true, Ordering::Relaxed) {
            return;
        }
        let Some(drop) = self.drop_used() else {
            return;
        };
        if self.sent_again(fd) {
            // A lower TTL would not change that.
            tracing::warn!(
                "Decoy222: {} got the decoy with the resend: packets were lost and a firewall put its copy in, or this system copies what xray sends",
                self.peer
            );
            return;
        }
        tracing::warn!("Decoy222: the decoy sent with {drop} reached {}", self.peer);
        if self.auto {
            hops::reached(&self.key, drop);
        }
    }

    /// Closes the connection after the silent wait: a new one is faster
    /// than waiting for it.
    fn give_up(&self, fd: RawFd) {
        self.reported.store(true, Ordering::Relaxed);
        if let Some(drop) = self.drop_used() {
            tracing::warn!(
                "Decoy222: closed the connection to {}, no answer after the decoy sent with {drop}",
                self.peer
            );
            if self.auto {
                hops::failed(&self.key, drop);
            }
        }
        sys::shutdown_fd(fd);
        self.closed.store(true, Ordering::Relaxed);
    }

    fn traffic(&self, fd: RawFd) -> sys::Traffic {
        let (info, gone) = self.info(fd);
        if !sys::counts_bytes(info.as_ref()) {
            return sys::Traffic::default();
        }
        let info = info.unwrap();
        sys::Traffic {
            confirmed: info.bytes_acked,
            received: info.bytes_received,
            arrived: info.data_segs_in as u64,
            answers: (info.segs_in - info.data_segs_in) as u64,
            resent: info.total_retrans as u64 * info.snd_mss as u64,
            // Not while the server has no room.
            waiting: info.retransmits > 0,
            open: !gone && info.state == sys::TCP_ESTABLISHED,
            ended: info.state == sys::TCP_CLOSE,
        }
    }
}

/// How long the server may stay silent before the decoy counts as lost.
fn silent_wait(rtt_us: u32) -> Duration {
    let most = Duration::from_millis(4500);
    if rtt_us == 0 {
        return most;
    }
    Duration::from_micros(rtt_us as u64 * 8).clamp(Duration::from_secs(1), most)
}

fn pick_drop(
    fd: RawFd,
    local: SocketAddr,
    peer: SocketAddr,
    opt: &DecoyOption,
    key: &str,
) -> Option<DropKind> {
    let ipv6 = peer.is_ipv6();
    if opt.drop != DecoyDrop::Auto {
        let drop = DropKind::from_config(opt.drop)?;
        return sys::drop_usable(drop, ipv6).then_some(drop);
    }
    // autoTTL measures how far the server is and stays below.
    let opt_measure = opt.clone();
    let ttl = hops::decoy_ttl(key, move || {
        let hop = hops::measure_hop(fd, local, peer, &opt_measure);
        tracing::debug!("Decoy222: hop {hop} for {peer}");
        hop
    });
    for _ in 0..2 {
        if ttl > 0 && hops::works(key, DropKind::Ttl(ttl as u8)) {
            return Some(DropKind::Ttl(ttl as u8));
        }
        // Many networks drop packets with IP options at once, so md5
        // comes before ipopt (Go's drop order).
        for kind in [DropKind::Md5, DropKind::IpOpt] {
            if sys::drop_usable(kind, ipv6) && hops::works(key, kind) {
                return Some(kind);
            }
        }
        hops::forgive(key);
    }
    None
}

async fn unchanged(
    inner: &mut BoxedTransportStream,
    shared: &Shared,
    fd: Option<RawFd>,
    data: &[u8],
    why: &str,
    strict: bool,
) -> io::Result<()> {
    if strict {
        if let Some(fd) = fd {
            sys::shutdown_fd(fd);
        }
        shared.closed.store(true, Ordering::Relaxed);
        // The caller often logs only the read side's error.
        tracing::warn!(
            "Decoy222 strict: closed the connection to {}, {why}",
            shared.peer
        );
        return Err(io::Error::other(format!(
            "Decoy222 strict: closed the connection to {}, {why}",
            shared.peer
        )));
    }
    match inner.write_all(data).await {
        Ok(()) => {
            tracing::warn!("Decoy222: sent unchanged to {}, {why}", shared.peer);
            Ok(())
        }
        Err(e) => {
            // Often the server closed the connection before the distance
            // to it was known.
            tracing::warn!("Decoy222: nothing sent to {}, {e}", shared.peer);
            Err(e)
        }
    }
}

/// Sends one ClientHello write with a decoy. `skip` is a ChangeCipherSpec
/// prefix already counted in `data`; `first` arms the watchers and the
/// session-ID check.
pub(crate) async fn spoof(
    mut inner: BoxedTransportStream,
    fd: Option<RawFd>,
    shared: Arc<Shared>,
    opt: DecoyOption,
    data: Vec<u8>,
    skip: usize,
    first: bool,
) -> (BoxedTransportStream, io::Result<()>) {
    let peer = shared.peer;
    let local = shared.local;
    let (plan, ok) = plan::build_decoy_plan(&data[skip..], &opt);
    if !ok {
        let result = unchanged(&mut inner, &shared, fd, &data, &plan.why, opt.strict).await;
        return (inner, result);
    }
    if !plan.why.is_empty() && opt.strict {
        let why = format!("the decoy would fall back to {}: {}", plan.how, plan.why);
        let result = unchanged(&mut inner, &shared, fd, &data, &why, opt.strict).await;
        return (inner, result);
    }
    let Some(fd) = fd else {
        let result = unchanged(
            &mut inner,
            &shared,
            None,
            &data,
            "Decoy222 needs the TCP connection itself",
            opt.strict,
        )
        .await;
        return (inner, result);
    };
    if let Some(blocker) = sys::decoy_socket_blocker(fd) {
        let result = unchanged(&mut inner, &shared, Some(fd), &data, blocker, opt.strict).await;
        return (inner, result);
    }
    // Hop probing may take seconds; Go blocks the write on it too, but a
    // tokio worker must not.
    let key = shared.key.clone();
    let opt_pick = opt.clone();
    let drop = tokio::task::spawn_blocking(move || pick_drop(fd, local, peer, &opt_pick, &key))
        .await
        .ok()
        .flatten();
    let Some(drop) = drop else {
        let result = unchanged(
            &mut inner,
            &shared,
            Some(fd),
            &data,
            "no way to drop the decoy is known",
            opt.strict,
        )
        .await;
        return (inner, result);
    };
    let pre = &data[..skip];
    let before = sys::tcp_info(fd);
    let mut sent = 0usize;
    if !pre.is_empty() {
        if let Err(e) = inner.write_all(pre).await {
            return (inner, Err(e));
        }
        sent += pre.len();
    }
    if first {
        // Set before the send: the answer can arrive before decoySend
        // returns.
        *shared.drop_used.lock().unwrap() = Some(drop);
        shared
            .end
            .store(pre.len() + plan.real.len(), Ordering::Relaxed);
        *shared.sent_at.lock().unwrap() = Some(Instant::now());
        *shared.before.lock().unwrap() = before;
        if matches!(drop, DropKind::Ttl(_)) {
            if let Some(sid) = plan::hello_session_id(&plan.decoy) {
                if plan::hello_session_id(&data) != Some(sid) {
                    *shared.sid.lock().unwrap() = Some(sid.to_vec());
                }
            }
        }
    }
    let real = plan.real.clone();
    let decoy = plan.decoy.clone();
    #[cfg(target_os = "linux")]
    let (queued, send_result) =
        tokio::task::spawn_blocking(move || sys::decoy_send(fd, peer, &real, &decoy, drop))
            .await
            .unwrap_or_else(|e| (true, Err(io::Error::other(format!("decoy send task: {e}")))));
    #[cfg(not(target_os = "linux"))]
    let (queued, send_result) = {
        let _ = (real, decoy);
        (
            false,
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Decoy222 works only on Linux, Android and Windows",
            )),
        )
    };
    if let Err(e) = send_result {
        if !queued {
            let why = format!("the decoy could not be sent: {e}");
            let result = unchanged(
                &mut inner,
                &shared,
                Some(fd),
                &data[sent..],
                &why,
                opt.strict,
            )
            .await;
            return (inner, result);
        }
        tracing::warn!("Decoy222: closed the connection to {peer}: {e}");
        sys::shutdown_fd(fd);
        shared.closed.store(true, Ordering::Relaxed);
        return (inner, Err(e));
    }
    if first {
        if let (Some(before), Some(dup)) = (before, sys::dup_fd(fd)) {
            let shared_watch = shared.clone();
            tokio::spawn(async move {
                watch_decoy(&shared_watch, dup, before).await;
                watch_limit(&shared_watch, dup, "Decoy222", None).await;
                sys::close_fd(dup);
            });
        }
    }
    if !plan.why.is_empty() {
        tracing::warn!(
            "Decoy222: {} decoy sent to {peer} with {drop}, {}",
            plan.how,
            plan.why
        );
    } else {
        tracing::info!("Decoy222: {} decoy sent to {peer} with {drop}", plan.how);
    }
    if !plan.tail.is_empty() {
        if let Err(e) = inner.write_all(&plan.tail).await {
            return (inner, Err(e));
        }
    }
    (inner, Ok(()))
}

/// No retransmit by the time the stream is acked up to the end of the
/// first part means the server acked the decoy itself.
async fn watch_decoy(shared: &Shared, fd: RawFd, before: TcpInfo) {
    if !sys::counts_bytes(Some(&before)) {
        return;
    }
    let mut last = before;
    let lost = Instant::now() + silent_wait(before.rtt);
    let deadline = Instant::now() + hops::DECOY_ACK_WAIT;
    let mut wait = Duration::from_millis(5);
    while Instant::now() < deadline {
        let (info, gone) = shared.info(fd);
        let Some(info) = info else {
            break;
        };
        last = info;
        if info.bytes_acked - before.bytes_acked >= shared.end.load(Ordering::Relaxed) as u64 {
            if info.bytes_retrans == before.bytes_retrans
                && info.total_retrans == before.total_retrans
            {
                shared.report_reached(fd);
            } else {
                tracing::debug!(
                    "Decoy222: the decoy sent with {} to {} was dropped before the server",
                    shared
                        .drop_used()
                        .map_or_else(|| "?".into(), |d| d.to_string()),
                    shared.peer
                );
            }
            break;
        }
        if gone || info.state == sys::TCP_CLOSE {
            break;
        }
        if Instant::now() > lost && sys::silent_since(&before, &info) {
            shared.give_up(fd);
            break;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_millis(100));
    }
    if shared.auto {
        verdict(shared, fd, &before, last).await;
    }
}

/// Judges the drop by TCP_INFO, not by Read: a splice may bypass Read. No
/// data within the verdict wait is a failure too, a middlebox may drop
/// and not reset.
async fn verdict(shared: &Shared, fd: RawFd, before: &TcpInfo, mut info: TcpInfo) {
    let mut wait = sys::DECOY_POLL;
    let deadline = Instant::now() + DECOY_VERDICT_WAIT;
    let mut gone = false;
    loop {
        let closed = gone || info.state == sys::TCP_CLOSE || info.state == sys::TCP_CLOSE_WAIT;
        let got = info.bytes_received - before.bytes_received;
        if got > 1 || (got == 1 && (!closed || (gone && info.state == sys::TCP_ESTABLISHED))) {
            // A FIN counts as one byte received, unless we closed first.
            hops::worked(&shared.key);
            return;
        }
        if closed || Instant::now() >= deadline {
            if shared.reported.load(Ordering::Relaxed) {
                return;
            }
            // Our own close says nothing, unless the ClientHello stayed
            // unacked for a second.
            let sent_recently = shared
                .sent_at
                .lock()
                .unwrap()
                .is_some_and(|sent| sent.elapsed() < Duration::from_secs(1));
            if gone
                && got == 0
                && info.state == sys::TCP_ESTABLISHED
                && (info.bytes_acked - before.bytes_acked
                    >= shared.end.load(Ordering::Relaxed) as u64
                    || sent_recently)
            {
                return;
            }
            tracing::warn!(
                "Decoy222: no answer from {} after the decoy sent with {}",
                shared.peer,
                shared
                    .drop_used()
                    .map_or_else(|| "?".into(), |d| d.to_string())
            );
            if let Some(drop) = shared.drop_used() {
                hops::failed(&shared.key, drop);
            }
            return;
        }
        // Short steps: an fd closed right after the server data reads as
        // a failure.
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_millis(5));
        let (next, next_gone) = shared.info(fd);
        gone = next_gone;
        match next {
            Some(next) => info = next,
            None => {
                // Info unreadable: treat as closed with what we have.
                gone = true;
                info.state = sys::TCP_CLOSE;
            }
        }
    }
}

/// The embed silent watch: returns the wait and whether the connection
/// stayed silent, or None when TCP_INFO can't tell.
pub(crate) fn watch_silent(fd: RawFd) -> Option<(Duration, TcpInfo)> {
    let before = sys::tcp_info(fd)?;
    if !sys::counts_bytes(Some(&before)) {
        return None;
    }
    Some((silent_wait(before.rtt), before))
}

pub(crate) fn still_silent(fd: RawFd, before: &TcpInfo) -> bool {
    sys::tcp_info(fd).is_some_and(|info| sys::silent_since(before, &info))
}

// ---------------------------------------------------------------------------
// watchLimit (limit.go)
// ---------------------------------------------------------------------------

const LIMIT_SENT: u64 = 128 << 10;
const LIMIT_RECEIVED: u64 = 8 << 20;
const LIMIT_WAIT: i32 = 15;
/// What a server sends again counts only as packets.
const NEW_DATA: u64 = 1;
const KEEP_LOST: i32 = 3;

/// Closes a connection that the firewall limits, because it did not see
/// the decoy or does not allow its name for this IP: the handshake works,
/// but some packets later nothing from this side gets through. With a
/// tcpUserTimeout the system decides.
pub(crate) async fn watch_limit(shared: &Shared, fd: RawFd, who: &str, gen: Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        if sys::getsockopt_int(fd, sys::IPPROTO_TCP, sys::TCP_USER_TIMEOUT).unwrap_or(0) != 0 {
            return;
        }
    }
    let (mut waited, mut resent, mut repeats) = (0i32, 0i32, 0i32);
    let mut last = shared.traffic(fd);
    while last.open
        && last.received < LIMIT_RECEIVED
        && (last.confirmed < LIMIT_SENT || 2 * last.resent > last.confirmed)
    {
        // All connections at the same time: the computer wakes up only
        // once. (Go aligns to the wall clock; a plain 1.5 s step keeps
        // the same cadence per connection.)
        tokio::time::sleep(Duration::from_millis(1500)).await;
        if gen.is_some_and(|gen| gen != shared.gen.load(Ordering::Relaxed)) {
            return;
        }
        let now = shared.traffic(fd);
        if !now.open {
            return;
        }
        waited += 1;
        let news =
            now.confirmed > last.confirmed || now.received.wrapping_sub(last.received) >= NEW_DATA;
        let mut limited = false;
        if news || now.answers > last.answers || !now.waiting {
            waited = 0;
            resent = 0;
        } else if now.resent > last.resent {
            resent += 1;
        } else if waited * resent > LIMIT_WAIT {
            limited = true;
        }
        if news {
            repeats = 0;
        } else if now.arrived > last.arrived && !now.waiting {
            repeats += 1;
            if repeats == 2 {
                limited = !heard(shared, fd).await;
            }
        }
        if limited {
            tracing::warn!(
                "{who}: closed the connection to {}, nothing arrives there any more. If this happens often, the firewall does not see the decoy or does not allow its name for this IP",
                shared.peer
            );
            sys::shutdown_fd(fd);
            shared.closed.store(true, Ordering::Relaxed);
            return;
        }
        last = now;
    }
}

/// Asks the server with keepalive packets, one a second, whether it still
/// hears this side. No system tells of an answer, but it closes a
/// connection that gives none to `KEEP_LOST` of them.
async fn heard(shared: &Shared, fd: RawFd) -> bool {
    #[cfg(target_os = "linux")]
    let mut restore: Vec<(i32, i32, i32)> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        for (level, name, value) in [
            (sys::IPPROTO_TCP, sys::TCP_KEEPCNT, KEEP_LOST),
            (sys::IPPROTO_TCP, sys::TCP_KEEPINTVL, 1),
            (sys::IPPROTO_TCP, sys::TCP_KEEPIDLE, 1),
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        ] {
            let Ok(old) = sys::getsockopt_int(fd, level, name) else {
                restore_options(fd, &restore);
                return true;
            };
            if sys::setsockopt_int(fd, level, name, value).is_err() {
                restore_options(fd, &restore);
                return true;
            }
            restore.push((level, name, old));
        }
    }
    let mut result = true;
    for second in 0..8 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        // On Linux what waits for a confirmation stops the keepalive
        // packets; watchLimit sees that.
        let now = shared.traffic(fd);
        if !now.open || now.waiting {
            result = !now.ended || second < KEEP_LOST - 1;
            break;
        }
    }
    #[cfg(target_os = "linux")]
    restore_options(fd, &restore);
    result
}

#[cfg(target_os = "linux")]
fn restore_options(fd: RawFd, restore: &[(i32, i32, i32)]) {
    for &(level, name, old) in restore {
        let _ = sys::setsockopt_int(fd, level, name, old);
    }
}

// ---------------------------------------------------------------------------
// oob/ttl steps (dialmode_conn.go)
// ---------------------------------------------------------------------------

pub(crate) struct StepsState {
    pub(crate) oob: Vec<Option<u8>>,
    pub(crate) ttl: Vec<Option<u8>>,
    pub(crate) idx: usize,
    pub(crate) n: usize,
    def_ttl: Option<i32>,
    sent: u64,
    urgent_sent: bool,
}

impl StepsState {
    pub(crate) fn new(oob: Vec<Option<u8>>, ttl: Vec<Option<u8>>) -> Self {
        let n = oob.len().max(ttl.len());
        StepsState {
            oob,
            ttl,
            idx: 0,
            n,
            def_ttl: None,
            sent: 0,
            urgent_sent: false,
        }
    }

    fn step_at(steps: &[Option<u8>], i: usize) -> Option<u8> {
        steps.get(i).copied().flatten()
    }
}

/// One leading write with its oob and/or ttl step. A ttl step sends the
/// write with that TTL and restores the default once the data has left
/// the socket; an oob step appends its byte and sends the write as TCP
/// urgent data. An urgent write after an earlier one first waits until
/// the peer has acknowledged everything sent so far.
pub(crate) async fn write_steps(
    mut inner: BoxedTransportStream,
    fd: Option<RawFd>,
    peer: SocketAddr,
    mut state: StepsState,
    data: Vec<u8>,
) -> (BoxedTransportStream, StepsState, io::Result<()>) {
    let i = state.idx;
    state.idx += 1;
    let urgent = StepsState::step_at(&state.oob, i);
    let ttl = StepsState::step_at(&state.ttl, i);
    if urgent.is_none() && ttl.is_none() {
        let result = inner.write_all(&data).await;
        if result.is_ok() {
            state.sent += data.len() as u64;
        }
        return (inner, state, result);
    }
    let Some(fd) = fd else {
        if ttl.is_some() {
            return (
                inner,
                state,
                Err(io::Error::other(
                    "dialMode ttl: the connection has no socket",
                )),
            );
        }
        let result = inner.write_all(&data).await;
        if result.is_ok() {
            state.sent += data.len() as u64;
        }
        return (inner, state, result);
    };
    let ipv6 = peer.is_ipv6();
    if urgent.is_some() && state.urgent_sent {
        // Nothing was sent on failure, so a retry gets this write's steps.
        let waited = tokio::task::spawn_blocking(move || wait_acked(fd)).await;
        match waited {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                state.idx = i;
                return (inner, state, Err(e));
            }
            Err(e) => {
                state.idx = i;
                return (
                    inner,
                    state,
                    Err(io::Error::other(format!("waitAcked task: {e}"))),
                );
            }
        }
    }
    if let Some(ttl) = ttl {
        if state.def_ttl.is_none() {
            match sys::get_ttl(fd, ipv6) {
                Ok(def) => state.def_ttl = Some(def),
                Err(e) => {
                    return (
                        inner,
                        state,
                        Err(io::Error::new(
                            e.kind(),
                            format!("dialMode ttl: failed to read the TTL: {e}"),
                        )),
                    )
                }
            }
        }
        if let Err(e) = sys::set_ttl(fd, ipv6, ttl as i32) {
            return (
                inner,
                state,
                Err(io::Error::new(
                    e.kind(),
                    format!("dialMode ttl: failed to set the TTL: {e}"),
                )),
            );
        }
    }
    let mut result = if let Some(oob_byte) = urgent {
        write_oob(fd, &data, oob_byte, &mut state).await
    } else {
        let result = inner.write_all(&data).await;
        if result.is_ok() {
            state.sent += data.len() as u64;
        }
        result
    };
    if ttl.is_some() {
        // Keep this write's TTL for 1 ms, so its data leaves the socket
        // with it, then go back to the default.
        let sent = tokio::task::spawn_blocking(move || sys::wait_sent_1ms(fd))
            .await
            .unwrap_or(true);
        if !sent {
            tracing::warn!(
                "dialMode ttl: data not sent yet 1ms after the write, restoring the default TTL anyway"
            );
        }
        if let Err(e) = sys::set_ttl(fd, ipv6, state.def_ttl.unwrap_or(64)) {
            if result.is_ok() {
                result = Err(io::Error::new(
                    e.kind(),
                    format!("dialMode ttl: failed to restore the TTL: {e}"),
                ));
            }
        }
    }
    (inner, state, result)
}

async fn write_oob(fd: RawFd, data: &[u8], oob_byte: u8, state: &mut StepsState) -> io::Result<()> {
    let mut buf = Vec::with_capacity(data.len() + 1);
    buf.extend_from_slice(data);
    buf.push(oob_byte);
    // The socket is non-blocking; Go waits on its poller. Retry on
    // WouldBlock (bounded: a write deadline would bound Go's wait too).
    let deadline = Instant::now() + Duration::from_secs(30);
    let sent = loop {
        match sys::send_oob(fd, &buf) {
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "dialMode oob: socket not writable",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    };
    state.sent += sent as u64;
    state.urgent_sent = true;
    if sent < buf.len() {
        // The kernel marks the last byte it took as urgent, so after a
        // short send that is a payload byte, which the peer drops from
        // the stream. Sending the rest can't repair that, so fail.
        return Err(io::Error::other(format!(
            "dialMode oob: short urgent send, {sent} of {} bytes",
            buf.len()
        )));
    }
    Ok(())
}

/// Waits until the peer has acknowledged everything sent so far: the peer
/// keeps one urgent mark, and a newer urgent byte arriving before the
/// program there read up to the older one leaves the older byte in the
/// stream. Checks every 30 ms, for at most 5 s. Blocking.
fn wait_acked(fd: RawFd) -> io::Result<()> {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if sys::all_acked(fd) {
            return Ok(());
        }
        let now = Instant::now();
        if now >= end {
            return Err(io::Error::other(
                "dialMode oob: no acknowledgment from the peer in 5s",
            ));
        }
        std::thread::sleep(Duration::from_millis(30).min(end - now));
    }
}
