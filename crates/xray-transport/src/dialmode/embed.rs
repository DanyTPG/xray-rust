//! Embed mode: a port of Patterniha's `dialmode_embed.go`.
//!
//! The decoy ClientHello rides inside the real one (the parent/TLS layer
//! embeds it and hands us its bytes). The first write goes out in two
//! parts: up to the decoy with a low TTL, so it dies on the way and the
//! decoy leads until the kernel retransmits that part; then the rest at
//! the normal TTL. With `auto`, a connection that gets no answer searches
//! TTLs 1..=8 on fresh connections and sends the ClientHello again on a
//! new one.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::conn::{self, Shared};
use super::plan;
use super::sys::{self, RawFd};
use super::RedialFn;
use crate::BoxedTransportStream;

/// The highest TTL that embed tries, how long a search may take, and the
/// pause after one that found nothing.
const EMBED_MOST: u8 = 8;
const EMBED_SEARCH: Duration = Duration::from_secs(10);
const EMBED_PAUSE: Duration = Duration::from_secs(30);

/// The TTL that embed uses for one server from one local IP. It is 1, or
/// what the last search found from there, until a connection gets no
/// answer: then that one searches. The mutex is held during a search, so
/// `in_use` waits for it (Go's `access` mutex; here a tokio mutex because
/// the search redials asynchronously).
pub(crate) struct EmbedTtl {
    key: (IpAddr, IpAddr),
    state: tokio::sync::Mutex<EmbedTtlState>,
}

struct EmbedTtlState {
    ttl: u8,
    /// When the last search found `ttl`.
    found: Option<Instant>,
    /// No search before this.
    next: Option<Instant>,
}

fn embed_ttls() -> &'static Mutex<HashMap<(IpAddr, IpAddr), Arc<EmbedTtl>>> {
    static MAP: OnceLock<Mutex<HashMap<(IpAddr, IpAddr), Arc<EmbedTtl>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The TTL of the last search, by local IP.
fn embed_found() -> &'static Mutex<HashMap<IpAddr, u8>> {
    static MAP: OnceLock<Mutex<HashMap<IpAddr, u8>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

impl EmbedTtl {
    pub(crate) fn for_addrs(local: SocketAddr, peer: SocketAddr) -> Arc<Self> {
        let key = (local.ip(), peer.ip());
        if let Some(known) = embed_ttls().lock().unwrap().get(&key) {
            return known.clone();
        }
        let ttl = embed_found()
            .lock()
            .unwrap()
            .get(&key.0)
            .copied()
            .unwrap_or(1);
        Arc::new(EmbedTtl {
            key,
            state: tokio::sync::Mutex::new(EmbedTtlState {
                ttl,
                found: None,
                next: None,
            }),
        })
    }

    /// Waits for a search that is running.
    async fn in_use(&self) -> u8 {
        self.state.lock().await.ttl
    }

    /// The TTL for a new try when the ClientHello sent at `sent` got no
    /// answer: what another connection found since then, or what `search`
    /// finds now, or 0.
    async fn after<F, Fut>(&self, sent: Instant, search: F) -> u8
    where
        F: FnOnce(u8) -> Fut,
        Fut: std::future::Future<Output = u8>,
    {
        // Only servers that once gave no answer are stored.
        let entry = {
            let mut map = embed_ttls().lock().unwrap();
            map.entry(self.key)
                .or_insert_with(|| {
                    Arc::new(EmbedTtl {
                        key: self.key,
                        state: tokio::sync::Mutex::new(EmbedTtlState {
                            ttl: 1,
                            found: None,
                            next: None,
                        }),
                    })
                })
                .clone()
        };
        let mut state = entry.state.lock().await;
        if state.found.is_some_and(|found| found > sent) {
            return state.ttl;
        }
        if state.next.is_some_and(|next| Instant::now() < next) {
            return 0;
        }
        let ttl = search(state.ttl).await;
        if ttl > 0 {
            state.ttl = ttl;
            state.found = Some(Instant::now());
            embed_found().lock().unwrap().insert(self.key.0, ttl);
        } else {
            state.next = Some(Instant::now() + EMBED_PAUSE);
        }
        ttl
    }
}

pub(crate) struct EmbedState {
    pub(crate) name: String,
    /// The embedded decoy hello bytes, if the TLS layer put one in.
    pub(crate) decoy: Option<Vec<u8>>,
    pub(crate) ttl: u8,
    /// None when the dialMode has a fixed TTL.
    pub(crate) auto: Option<Arc<EmbedTtl>>,
    pub(crate) strict: bool,
    pub(crate) hello_sent: bool,
    pub(crate) handshake_done: bool,
    /// The ClientHello while the server has not answered, only with auto,
    /// and when it was sent.
    pub(crate) hello: Option<(Vec<u8>, Instant)>,
}

/// One embed write. `data` is the caller's write; the split-name reframing
/// may make the wire bytes longer, which is fine: the caller is told its
/// own length.
pub(crate) async fn write_embed(
    mut inner: BoxedTransportStream,
    fd: Option<RawFd>,
    peer: SocketAddr,
    shared: Arc<Shared>,
    mut state: EmbedState,
    redial: Option<RedialFn>,
    data: Vec<u8>,
) -> (BoxedTransportStream, EmbedState, io::Result<()>) {
    let wire = match plan::split_name(&data) {
        Some(split) => split,
        None => {
            state.handshake_done = !data.is_empty() && data[0] == 0x17;
            data
        }
    };
    if state.hello_sent {
        let result = inner.write_all(&wire).await;
        return (inner, state, result);
    }
    state.hello_sent = true;
    let at = state
        .decoy
        .as_ref()
        .and_then(|decoy| find_subslice(&wire, decoy));
    let Some(at) = at.filter(|&at| at > 0) else {
        let (inner, state, result) =
            without_decoy(inner, peer, state, &wire, "no decoy in the first write").await;
        return (inner, state, result);
    };
    let Some(fd) = fd else {
        let (inner, state, result) = without_decoy(inner, peer, state, &wire, "no socket").await;
        return (inner, state, result);
    };
    if let Some(auto) = &state.auto {
        state.ttl = auto.in_use().await;
    }
    let ipv6 = peer.is_ipv6();
    let default_ttl = match sys::get_ttl(fd, ipv6) {
        Ok(default_ttl) => match sys::set_ttl(fd, ipv6, state.ttl as i32) {
            Ok(()) => default_ttl,
            Err(e) => {
                let why = format!("can't set the TTL: {e}");
                let (inner, state, result) = without_decoy(inner, peer, state, &wire, &why).await;
                return (inner, state, result);
            }
        },
        Err(e) => {
            let why = format!("can't set the TTL: {e}");
            let (inner, state, result) = without_decoy(inner, peer, state, &wire, &why).await;
            return (inner, state, result);
        }
    };
    if state.auto.is_some() {
        state.hello = Some((wire.clone(), Instant::now()));
    }
    if redial.is_some() {
        // Else this is a search try. Watch for silence, then for a
        // firewall limit, as Go's decoy.Watch.
        spawn_watch(shared.clone(), fd);
    }
    let mut result = inner.write_all(&wire[..at]).await;
    if result.is_ok() {
        let sent = tokio::task::spawn_blocking(move || sys::wait_sent_1ms(fd))
            .await
            .unwrap_or(true);
        if !sent {
            tracing::warn!("Decoy222 embed: low TTL part not sent within 1ms");
        }
    }
    if let Err(e) = sys::set_ttl(fd, ipv6, default_ttl) {
        if result.is_ok() {
            result = Err(io::Error::new(
                e.kind(),
                format!("Decoy222 embed: can't restore the TTL: {e}"),
            ));
        }
    }
    if let Err(e) = result {
        return (inner, state, Err(e));
    }
    if let Err(e) = inner.write_all(&wire[at..]).await {
        return (inner, state, Err(e));
    }
    tracing::info!("Decoy222 embed: sent with ttl {}", state.ttl);
    (inner, state, Ok(()))
}

async fn without_decoy(
    mut inner: BoxedTransportStream,
    peer: SocketAddr,
    mut state: EmbedState,
    wire: &[u8],
    why: &str,
) -> (BoxedTransportStream, EmbedState, io::Result<()>) {
    state.handshake_done = true;
    if state.strict {
        return (
            inner,
            state,
            Err(io::Error::other(format!("Decoy222 embed: {why}"))),
        );
    }
    tracing::warn!("Decoy222 embed: {why}, sent without a decoy to {peer}");
    let result = inner.write_all(wire).await;
    (inner, state, result)
}

/// The silent/limit watch for an embed connection (Go `decoy.Watch`).
fn spawn_watch(shared: Arc<Shared>, fd: RawFd) {
    let Some((wait, before)) = conn::watch_silent(fd) else {
        return;
    };
    let Some(dup) = sys::dup_fd(fd) else {
        return;
    };
    let gen = shared.gen.load(std::sync::atomic::Ordering::Relaxed);
    tokio::spawn(async move {
        tokio::time::sleep(wait).await;
        if shared.gen.load(std::sync::atomic::Ordering::Relaxed) != gen {
            sys::close_fd(dup);
            return;
        }
        if shared.closed.load(std::sync::atomic::Ordering::Relaxed) {
            sys::close_fd(dup);
            return;
        }
        if conn::still_silent(dup, &before) {
            tracing::warn!(
                "Decoy222 embed: closed the connection to {}, no answer after the decoy",
                shared.peer
            );
            sys::shutdown_fd(dup);
            if shared.gen.load(std::sync::atomic::Ordering::Relaxed) == gen {
                shared
                    .closed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        } else {
            conn::watch_limit(&shared, dup, "Decoy222 embed", Some(gen)).await;
        }
        sys::close_fd(dup);
    });
}

/// Whether `b` starts with a TLS handshake or alert record; a block page
/// does not.
pub(crate) fn from_server(b: &[u8]) -> bool {
    !b.is_empty() && (b[0] == 0x16 || b[0] == 0x15)
}

/// Sends the ClientHello on a new connection, which takes the place of
/// the one that got no answer. Returns the new carrier on success.
pub(crate) async fn again(
    shared: Arc<Shared>,
    state: &EmbedState,
    redial: RedialFn,
    hello: Vec<u8>,
    sent: Instant,
) -> Option<(BoxedTransportStream, Option<RawFd>, SocketAddr, u8)> {
    if shared.closed.load(std::sync::atomic::Ordering::Relaxed)
        && sent.elapsed() < Duration::from_secs(1)
    {
        // This side closed it at once; that tells nothing.
        return None;
    }
    let auto = state.auto.clone()?;
    let decoy = state.decoy.clone();
    let strict = state.strict;
    let name = state.name.clone();
    let peer = shared.peer;
    let redial_search = redial.clone();
    let hello_search = hello.clone();
    let ttl = auto
        .after(sent, |in_use| async move {
            search(
                peer,
                decoy,
                strict,
                name,
                redial_search,
                &hello_search,
                in_use,
            )
            .await
        })
        .await;
    if ttl == 0 {
        return None;
    }
    let (inner, fd, local) = redial().await.ok()?;
    // The replacement is a new connection: watchers of the old one must
    // not close it, and the silent-close that triggered this again does
    // not carry over. (An owner close racing this is the one case Go's
    // context handles better; the read side will surface it.)
    shared
        .gen
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    shared
        .closed
        .store(false, std::sync::atomic::Ordering::Relaxed);
    // Write the hello on the new connection with the found TTL, without
    // auto (no second again) and without a watch (redial: None marks a
    // try in Go; here the caller re-arms state but Go does not re-watch
    // the replacement either — its Write has redial set, so it does
    // Watch again. Keep that: pass the redial through.)
    let try_state = EmbedState {
        name: state.name.clone(),
        decoy: state.decoy.clone(),
        ttl,
        auto: None,
        strict: state.strict,
        hello_sent: false,
        handshake_done: false,
        hello: None,
    };
    let (inner, _state, result) =
        write_embed(inner, fd, peer, shared, try_state, Some(redial), hello).await;
    match result {
        Ok(()) => Some((inner, fd, local, ttl)),
        Err(_) => None,
    }
}

/// Sends the ClientHello on new connections with one TTL after another,
/// the one in use first, and returns the first that gets an answer, or 0.
/// Tries are staggered as in Go: each next TTL starts after a pause scaled
/// by how long its redial took, while earlier tries keep waiting.
async fn search(
    peer: SocketAddr,
    decoy: Option<Vec<u8>>,
    strict: bool,
    name: String,
    redial: RedialFn,
    hello: &[u8],
    in_use: u8,
) -> u8 {
    let deadline = Instant::now() + EMBED_SEARCH;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(EMBED_MOST as usize);
    let mut order: Vec<u8> = vec![in_use];
    order.extend((1..=EMBED_MOST).filter(|&ttl| ttl != in_use));
    for ttl in order {
        let start = Instant::now();
        let conn =
            tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), redial())
                .await;
        let Ok(Ok((inner, fd, _local))) = conn else {
            break;
        };
        let tx = tx.clone();
        let hello = hello.to_vec();
        let decoy = decoy.clone();
        let name = name.clone();
        tokio::spawn(async move {
            if try_one(peer, decoy, strict, name, inner, fd, &hello, ttl, deadline).await {
                let _ = tx.send(ttl).await;
            }
        });
        let pause = (4 * start.elapsed()).clamp(Duration::from_millis(300), Duration::from_secs(1));
        match tokio::time::timeout(pause, rx.recv()).await {
            Ok(Some(found)) => {
                tracing::info!("Decoy222 embed: {peer} answers with ttl {found}");
                return found;
            }
            Ok(None) => break,
            Err(_) => {}
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    tracing::info!("Decoy222 embed: {peer} does not answer with any ttl up to {EMBED_MOST}");
    0
}

/// Whether the server answers the ClientHello on this connection.
async fn try_one(
    peer: SocketAddr,
    decoy: Option<Vec<u8>>,
    _strict: bool,
    name: String,
    inner: BoxedTransportStream,
    fd: Option<RawFd>,
    hello: &[u8],
    ttl: u8,
    deadline: Instant,
) -> bool {
    if let Some(fd) = fd {
        // Reset on close, nothing is sent again.
        sys::set_linger_zero(fd);
    }
    let state = EmbedState {
        name,
        decoy,
        ttl,
        auto: None,
        strict: true,
        hello_sent: false,
        handshake_done: false,
        hello: None,
    };
    // A throwaway shared: tries get no watch (redial None) and no again.
    let shared = Arc::new(Shared::new(peer, peer, false));
    let (mut inner, _state, result) =
        write_embed(inner, fd, peer, shared, state, None, hello.to_vec()).await;
    if result.is_err() {
        return false;
    }
    let mut answer = [0u8; 1];
    let read = tokio::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        inner.read(&mut answer),
    )
    .await;
    match read {
        Ok(Ok(n)) => from_server(&answer[..n]),
        _ => false,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
