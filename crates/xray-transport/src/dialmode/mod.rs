//! Patterniha `dialMode` transport engine: oob/ttl steps, Decoy222 kernel
//! decoys (hello/swap/hex/get/post) and embed decoys, ported from the Go
//! reference (`transport/internet/dialmode*.go`,
//! `transport/internet/decoy/*.go`).
//!
//! The config types below duplicate xray-config's (house style:
//! xray-transport does not depend on xray-config; core-rs converts).
//!
//! Async design: Go blocks the first write on hop probing / decoySend /
//! waitAcked. Here a special write is moved into a spawned tokio task
//! that owns the inner stream; `poll_write` returns `Pending` (with the
//! task's waker registered) until it finishes, then reports the whole
//! write consumed. Blocking pieces run on blocking threads inside that
//! task. Partial ClientHello writes are held and reported consumed at
//! once, as in Go, with a 60 s late-close timer. Embed's again-on-no-
//! answer similarly runs as a task behind `poll_read`.

mod conn;
mod embed;
mod hops;
mod plan;
mod sys;

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{BoxedTransportStream, TlsClientConfig, TransportStream};

pub(crate) use sys::RawFd;

// ---------------------------------------------------------------------------
// Config types (duplicated from xray-config by design)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialMode {
    pub oob: Vec<DialModeOption>,
    pub ttl: Vec<DialModeOption>,
    pub decoy: Option<DecoyOption>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialModeOption {
    pub only_ipv4: bool,
    pub only_ipv6: bool,
    /// One entry per leading write; `None` is the `_` passthrough.
    pub steps: Vec<Option<u8>>,
}

impl DialModeOption {
    pub fn applies_to(&self, ipv6: bool) -> bool {
        match (self.only_ipv4, self.only_ipv6) {
            (true, _) => !ipv6,
            (_, true) => ipv6,
            _ => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyOption {
    pub method: DecoyMethod,
    pub drop: DecoyDrop,
    pub strict: bool,
    /// The decoy server name (lowercase), empty for hex.
    pub decoy: String,
    /// The hex decoy bytes, empty otherwise.
    pub raw: Vec<u8>,
    /// Spans of `raw` refreshed with random bytes on each use.
    pub fresh: Vec<(usize, usize)>,
}

impl Default for DecoyOption {
    fn default() -> Self {
        DecoyOption {
            method: DecoyMethod::Hello,
            drop: DecoyDrop::Auto,
            strict: false,
            decoy: String::new(),
            raw: Vec::new(),
            fresh: Vec::new(),
        }
    }
}

impl DecoyOption {
    pub fn embedded(&self) -> bool {
        self.method == DecoyMethod::Embed
    }

    /// The fixed embed TTL; 1 when the drop is auto (the auto search
    /// state then decides per connection).
    pub fn embed_ttl(&self) -> u8 {
        match self.drop {
            DecoyDrop::Ttl(ttl) => ttl,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DecoyMethod {
    #[default]
    Hello,
    Swap,
    Hex,
    Get,
    Post,
    Embed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DecoyDrop {
    #[default]
    Auto,
    Ttl(u8),
    Md5,
    IpOpt,
}

/// A resolved drop (auto already picked one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropKind {
    Ttl(u8),
    Md5,
    IpOpt,
}

impl DropKind {
    fn from_config(drop: DecoyDrop) -> Option<Self> {
        match drop {
            DecoyDrop::Auto => None,
            DecoyDrop::Ttl(ttl) => Some(DropKind::Ttl(ttl)),
            DecoyDrop::Md5 => Some(DropKind::Md5),
            DecoyDrop::IpOpt => Some(DropKind::IpOpt),
        }
    }
}

impl fmt::Display for DropKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DropKind::Ttl(ttl) => write!(f, "ttl {ttl}"),
            DropKind::Md5 => write!(f, "md5"),
            DropKind::IpOpt => write!(f, "ipopt"),
        }
    }
}

/// Opens a fresh raw TCP carrier to the same peer: (stream, fd, local).
pub(crate) type RedialFn = Arc<
    dyn Fn() -> Pin<
            Box<
                dyn Future<Output = io::Result<(BoxedTransportStream, Option<RawFd>, SocketAddr)>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

/// Decoy ClientHello record bytes for `name` in Chrome 120 shape
/// (hello/swap/embed decoys, probe hello).
pub(crate) fn decoy_client_hello(name: &str, least: usize) -> Option<Vec<u8>> {
    decoy_client_hello_fp(name, "hellochrome_120", least)
}

/// Same but caller-chosen fingerprint name (embed uses the real hello's
/// fingerprint). Of 24 tries the first one that has `least` bytes or
/// more and the name in the first packet, or else the last one.
pub(crate) fn decoy_client_hello_fp(
    name: &str,
    fingerprint: &str,
    least: usize,
) -> Option<Vec<u8>> {
    let mut hello = None;
    for _ in 0..24 {
        let config = TlsClientConfig {
            server_name: name.to_string(),
            allow_insecure: true,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            fingerprint: Some(fingerprint.to_string()),
            cipher_suites: Vec::new(),
        };
        match crate::plain_tls_client_hello_bytes(&config) {
            Ok(bytes) => {
                let name_at = find_subslice(&bytes, name.as_bytes()).map_or(-1, |at| at as isize);
                let good = bytes.len() >= least && name_at < plan::FIRST_PACKET as isize;
                hello = Some(bytes);
                if good {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    hello
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// ---------------------------------------------------------------------------
// The stream
// ---------------------------------------------------------------------------

enum Kind {
    Passthrough,
    Steps(conn::StepsState),
    Decoy(Box<DecoyState>),
    Embed(Box<embed::EmbedState>),
}

struct DecoyState {
    opt: DecoyOption,
    phase: u8,
    held: Vec<u8>,
    /// Bumped when the held hello completes or the stream drops, to
    /// cancel the late-close timer.
    late_gen: Arc<AtomicU64>,
}

struct WriteOutcome {
    inner: BoxedTransportStream,
    fd: Option<RawFd>,
    local: SocketAddr,
    kind: Kind,
    result: io::Result<()>,
}

enum ReadResult {
    Bytes(Vec<u8>),
    Eof,
    Err(io::Error),
    /// Embed replaced the carrier; read again.
    Retry,
}

struct ReadOutcome {
    inner: BoxedTransportStream,
    fd: Option<RawFd>,
    local: SocketAddr,
    kind: Kind,
    result: ReadResult,
}

pub(crate) struct DialModeStream {
    inner: Option<BoxedTransportStream>,
    kind: Option<Kind>,
    fd: Option<RawFd>,
    local: SocketAddr,
    peer: SocketAddr,
    shared: Arc<conn::Shared>,
    redial: Option<RedialFn>,
    write_task: Option<tokio::task::JoinHandle<WriteOutcome>>,
    write_report_len: usize,
    completed_write: Option<io::Result<usize>>,
    read_task: Option<tokio::task::JoinHandle<ReadOutcome>>,
    completed_read: Option<ReadResult>,
    read_leftover: Vec<u8>,
}

impl DialModeStream {
    /// Wrap a direct TCP carrier. `fd` is the socket's raw fd (unix) or
    /// None. `local`/`peer` are the socket addresses. `redial` opens a
    /// fresh raw TCP carrier to the same peer (embed search/again and
    /// nothing else); may be None. `embed_decoy` is the decoy hello the
    /// TLS layer embedded in the real ClientHello, if it did.
    pub(crate) fn new(
        inner: BoxedTransportStream,
        fd: Option<RawFd>,
        local: SocketAddr,
        peer: SocketAddr,
        mode: Arc<DialMode>,
        embed_decoy: Option<Vec<u8>>,
        redial: Option<RedialFn>,
    ) -> Self {
        let ipv6 = peer.is_ipv6();
        let mut auto = false;
        let kind = if let Some(decoy) = &mode.decoy {
            if decoy.embedded() {
                let auto_ttl = if decoy.drop == DecoyDrop::Auto {
                    Some(embed::EmbedTtl::for_addrs(local, peer))
                } else {
                    None
                };
                Kind::Embed(Box::new(embed::EmbedState {
                    name: decoy.decoy.clone(),
                    decoy: embed_decoy.clone(),
                    ttl: decoy.embed_ttl(),
                    auto: auto_ttl,
                    strict: decoy.strict,
                    hello_sent: false,
                    handshake_done: false,
                    hello: None,
                }))
            } else {
                auto = decoy.drop == DecoyDrop::Auto;
                Kind::Decoy(Box::new(DecoyState {
                    opt: decoy.clone(),
                    phase: 0,
                    held: Vec::new(),
                    late_gen: Arc::new(AtomicU64::new(0)),
                }))
            }
        } else {
            let steps_for = |options: &[DialModeOption]| -> Vec<Option<u8>> {
                options
                    .iter()
                    .find(|option| option.applies_to(ipv6))
                    .map(|option| option.steps.clone())
                    .unwrap_or_default()
            };
            let state = conn::StepsState::new(steps_for(&mode.oob), steps_for(&mode.ttl));
            if state.n == 0 {
                Kind::Passthrough
            } else {
                Kind::Steps(state)
            }
        };
        DialModeStream {
            inner: Some(inner),
            kind: Some(kind),
            fd,
            local,
            peer,
            shared: Arc::new(conn::Shared::new(local, peer, auto)),
            redial,
            write_task: None,
            write_report_len: 0,
            completed_write: None,
            read_task: None,
            completed_read: None,
            read_leftover: Vec::new(),
        }
    }

    /// Polls the write task; true when no write task is running. A
    /// finished task's result lands in `completed_write`.
    fn poll_write_task(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(task) = &mut self.write_task else {
            return true;
        };
        match Pin::new(task).poll(cx) {
            Poll::Pending => false,
            Poll::Ready(outcome) => {
                self.write_task = None;
                match outcome {
                    Ok(outcome) => {
                        self.inner = Some(outcome.inner);
                        self.fd = outcome.fd;
                        self.local = outcome.local;
                        self.kind = Some(outcome.kind);
                        self.completed_write = Some(outcome.result.map(|()| self.write_report_len));
                    }
                    Err(e) => {
                        self.completed_write =
                            Some(Err(io::Error::other(format!("dialMode write task: {e}"))));
                    }
                }
                true
            }
        }
    }

    fn poll_read_task(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(task) = &mut self.read_task else {
            return true;
        };
        match Pin::new(task).poll(cx) {
            Poll::Pending => false,
            Poll::Ready(outcome) => {
                self.read_task = None;
                match outcome {
                    Ok(outcome) => {
                        self.inner = Some(outcome.inner);
                        self.fd = outcome.fd;
                        self.local = outcome.local;
                        self.kind = Some(outcome.kind);
                        self.completed_read = Some(outcome.result);
                    }
                    Err(e) => {
                        self.completed_read = Some(ReadResult::Err(io::Error::other(format!(
                            "dialMode read task: {e}"
                        ))));
                    }
                }
                true
            }
        }
    }

    fn spawn_write<F>(
        &mut self,
        cx: &mut Context<'_>,
        report_len: usize,
        fut: F,
    ) -> Poll<io::Result<usize>>
    where
        F: Future<Output = WriteOutcome> + Send + 'static,
    {
        self.write_report_len = report_len;
        self.write_task = Some(tokio::spawn(fut));
        // Poll once so the caller's waker is registered on the task.
        if self.poll_write_task(cx) {
            if let Some(result) = self.completed_write.take() {
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }
}

impl AsyncWrite for DialModeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(result) = self.completed_write.take() {
            return Poll::Ready(result);
        }
        if !self.poll_write_task(cx) || !self.poll_read_task(cx) {
            if let Some(result) = self.completed_write.take() {
                return Poll::Ready(result);
            }
            return Poll::Pending;
        }
        if let Some(result) = self.completed_write.take() {
            return Poll::Ready(result);
        }
        let this = &mut *self;
        match this.kind.as_mut() {
            Some(Kind::Passthrough) => {
                let inner = this.inner.as_mut().expect("inner present");
                Pin::new(inner.as_mut()).poll_write(cx, buf)
            }
            Some(Kind::Steps(state)) if state.idx >= state.n => {
                let inner = this.inner.as_mut().expect("inner present");
                Pin::new(inner.as_mut()).poll_write(cx, buf)
            }
            Some(Kind::Embed(state)) if state.handshake_done => {
                let inner = this.inner.as_mut().expect("inner present");
                Pin::new(inner.as_mut()).poll_write(cx, buf)
            }
            Some(Kind::Decoy(state))
                if state.phase == 2
                    || buf.is_empty()
                    || (state.phase == 1
                        && state.held.is_empty()
                        && plan::is_change_cipher_spec(buf)) =>
            {
                let inner = this.inner.as_mut().expect("inner present");
                Pin::new(inner.as_mut()).poll_write(cx, buf)
            }
            Some(Kind::Decoy(state)) => {
                let before = state.held.len();
                state.held.extend_from_slice(buf);
                let mut at = 0;
                if state.phase == 1
                    && state.held.len() >= 6
                    && plan::is_change_cipher_spec(&state.held[..6])
                {
                    at = 6;
                }
                // Freedom writes what it reads from the app's connection,
                // often one packet of a ClientHello at a time.
                if plan::partial_hello(&state.held[at..]) {
                    if before == 0 {
                        spawn_late_close(
                            state.late_gen.clone(),
                            this.shared.clone(),
                            this.fd,
                            this.peer,
                        );
                    }
                    return Poll::Ready(Ok(buf.len()));
                }
                if before > 0 {
                    state.late_gen.fetch_add(1, Ordering::Relaxed);
                }
                let data = std::mem::take(&mut state.held);
                let phase = state.phase;
                state.phase += 1;
                let opt = state.opt.clone();
                let inner = this.inner.take().expect("inner present");
                let kind = this.kind.take().expect("kind present");
                let fd = this.fd;
                let local = this.local;
                let shared = this.shared.clone();
                let report_len = buf.len();
                // The second ClientHello comes after a HelloRetryRequest.
                if phase == 0 || plan::second_hello_at(&data).is_some() {
                    this.spawn_write(cx, report_len, async move {
                        let (inner, result) =
                            conn::spoof(inner, fd, shared, opt, data, at, phase == 0).await;
                        WriteOutcome {
                            inner,
                            fd,
                            local,
                            kind,
                            result,
                        }
                    })
                } else {
                    this.spawn_write(cx, report_len, async move {
                        let mut inner = inner;
                        let result = inner.write_all(&data).await;
                        WriteOutcome {
                            inner,
                            fd,
                            local,
                            kind,
                            result,
                        }
                    })
                }
            }
            Some(Kind::Steps(_)) => {
                let inner = this.inner.take().expect("inner present");
                let kind = this.kind.take().expect("kind present");
                let Kind::Steps(state) = kind else {
                    unreachable!()
                };
                let fd = this.fd;
                let local = this.local;
                let peer = this.peer;
                let data = buf.to_vec();
                let report_len = buf.len();
                this.spawn_write(cx, report_len, async move {
                    let (inner, state, result) =
                        conn::write_steps(inner, fd, peer, state, data).await;
                    WriteOutcome {
                        inner,
                        fd,
                        local,
                        kind: Kind::Steps(state),
                        result,
                    }
                })
            }
            Some(Kind::Embed(_)) => {
                let inner = this.inner.take().expect("inner present");
                let kind = this.kind.take().expect("kind present");
                let Kind::Embed(state) = kind else {
                    unreachable!()
                };
                let fd = this.fd;
                let local = this.local;
                let peer = this.peer;
                let shared = this.shared.clone();
                let redial = this.redial.clone();
                let data = buf.to_vec();
                let report_len = buf.len();
                this.spawn_write(cx, report_len, async move {
                    let (inner, state, result) =
                        embed::write_embed(inner, fd, peer, shared, *state, redial, data).await;
                    WriteOutcome {
                        inner,
                        fd,
                        local,
                        kind: Kind::Embed(Box::new(state)),
                        result,
                    }
                })
            }
            None => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.poll_write_task(cx) || !self.poll_read_task(cx) {
            return Poll::Pending;
        }
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner.as_mut()).poll_flush(cx),
            None => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.poll_write_task(cx) || !self.poll_read_task(cx) {
            return Poll::Pending;
        }
        self.shared.mark_closed(self.fd);
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner.as_mut()).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncRead for DialModeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_leftover.is_empty() {
                let n = self.read_leftover.len().min(buf.remaining());
                let chunk: Vec<u8> = self.read_leftover.drain(..n).collect();
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if let Some(result) = self.completed_read.take() {
                match result {
                    ReadResult::Bytes(bytes) => {
                        self.read_leftover = bytes;
                        continue;
                    }
                    ReadResult::Eof => return Poll::Ready(Ok(())),
                    ReadResult::Err(e) => return Poll::Ready(Err(e)),
                    ReadResult::Retry => continue,
                }
            }
            if !self.poll_write_task(cx) || !self.poll_read_task(cx) {
                if self.completed_read.is_some() {
                    continue;
                }
                return Poll::Pending;
            }
            if self.completed_read.is_some() {
                continue;
            }
            let this = &mut *self;
            // While embed's again is armed, read into a temp buffer:
            // returning Pending for the again task must not leave bytes
            // in the caller's buffer.
            let armed = matches!(
                this.kind.as_ref(),
                Some(Kind::Embed(state))
                    if state.hello.is_some() && state.auto.is_some() && this.redial.is_some()
            );
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Pending;
            };
            let filled_before = buf.filled().len();
            let mut armed_bytes: Option<Vec<u8>> = None;
            let (result, n, head) = if armed {
                let mut temp = vec![0u8; 16384];
                let mut temp_buf = ReadBuf::new(&mut temp);
                let result = Pin::new(inner.as_mut()).poll_read(cx, &mut temp_buf);
                let n = temp_buf.filled().len();
                let head = temp_buf.filled()[..n.min(128)].to_vec();
                armed_bytes = Some(temp_buf.filled().to_vec());
                (result, n, head)
            } else {
                let result = Pin::new(inner.as_mut()).poll_read(cx, buf);
                let filled = &buf.filled()[filled_before..];
                let n = filled.len();
                let head = filled[..n.min(128)].to_vec();
                (result, n, head)
            };
            match result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    if n > 0 {
                        // A TLS 1.3 ServerHello echoes the session ID of
                        // the ClientHello it answers; the decoy's ID
                        // proves it reached the server.
                        let sid = this.shared.sid.lock().unwrap().take();
                        if let Some(sid) = sid {
                            if plan::hello_session_id(&head) == Some(sid.as_slice()) {
                                if let Some(fd) = this.fd {
                                    this.shared.report_reached(fd);
                                    sys::shutdown_fd(fd);
                                }
                                this.shared.closed.store(true, Ordering::Relaxed);
                                return Poll::Ready(Err(io::Error::other(
                                    "Decoy222: the server answered the decoy",
                                )));
                            }
                        }
                    }
                    // Embed again-on-no-answer.
                    let embed_hello = match this.kind.as_mut() {
                        Some(Kind::Embed(state))
                            if state.hello.is_some()
                                && state.auto.is_some()
                                && this.redial.is_some() =>
                        {
                            if n > 0 && embed::from_server(&head) {
                                state.hello = None;
                                None
                            } else {
                                state.hello.take()
                            }
                        }
                        _ => None,
                    };
                    if let Some((hello, sent)) = embed_hello {
                        let original = if n > 0 {
                            ReadResult::Bytes(armed_bytes.take().unwrap_or_default())
                        } else {
                            ReadResult::Eof
                        };
                        return this.spawn_again(cx, hello, sent, original);
                    }
                    if let Some(bytes) = armed_bytes.take() {
                        let take = bytes.len().min(buf.remaining());
                        buf.put_slice(&bytes[..take]);
                        if take < bytes.len() {
                            this.read_leftover = bytes[take..].to_vec();
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    let embed_hello = match this.kind.as_mut() {
                        Some(Kind::Embed(state))
                            if state.hello.is_some()
                                && state.auto.is_some()
                                && this.redial.is_some() =>
                        {
                            state.hello.take()
                        }
                        _ => None,
                    };
                    if let Some((hello, sent)) = embed_hello {
                        return this.spawn_again(cx, hello, sent, ReadResult::Err(e));
                    }
                    return Poll::Ready(Err(e));
                }
            }
        }
    }
}

impl DialModeStream {
    fn spawn_again(
        &mut self,
        cx: &mut Context<'_>,
        hello: Vec<u8>,
        sent: std::time::Instant,
        original: ReadResult,
    ) -> Poll<io::Result<()>> {
        let inner = self.inner.take().expect("inner present");
        let kind = self.kind.take().expect("kind present");
        let Kind::Embed(mut state) = kind else {
            unreachable!()
        };
        let fd = self.fd;
        let local = self.local;
        let shared = self.shared.clone();
        let redial = self.redial.clone().expect("redial present");
        self.read_task = Some(tokio::spawn(async move {
            let replaced = embed::again(shared, &state, redial, hello, sent).await;
            match replaced {
                Some((inner, fd, local, ttl)) => {
                    state.auto = None;
                    state.ttl = ttl;
                    state.hello_sent = true;
                    state.handshake_done = false;
                    state.hello = None;
                    ReadOutcome {
                        inner,
                        fd,
                        local,
                        kind: Kind::Embed(state),
                        result: ReadResult::Retry,
                    }
                }
                None => ReadOutcome {
                    inner,
                    fd,
                    local,
                    kind: Kind::Embed(state),
                    result: original,
                },
            }
        }));
        // Register the waker; if it already finished, the next poll_read
        // delivers (loop in poll_read handles completed_read, but we are
        // returning Pending now — the waker was registered by the poll,
        // and a ready task wakes it immediately).
        let _ = self.poll_read_task(cx);
        if self.completed_read.is_some() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl TransportStream for DialModeStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

impl Drop for DialModeStream {
    fn drop(&mut self) {
        if let Some(Kind::Decoy(state)) = &self.kind {
            state.late_gen.fetch_add(1, Ordering::Relaxed);
        }
        self.shared.mark_closed(self.fd);
        if let Some(task) = &self.write_task {
            task.abort();
        }
        if let Some(task) = &self.read_task {
            task.abort();
        }
        // The inner stream may live in an aborted task; make sure the
        // peer sees the close and watcher dups don't hold it open.
        if let Some(fd) = self.fd {
            sys::shutdown_fd(fd);
        }
    }
}

/// Closes the connection when the rest of a partial ClientHello does not
/// come within `HELLO_WAIT`.
fn spawn_late_close(
    late_gen: Arc<AtomicU64>,
    shared: Arc<conn::Shared>,
    fd: Option<RawFd>,
    peer: SocketAddr,
) {
    let gen = late_gen.load(Ordering::Relaxed);
    tokio::spawn(async move {
        tokio::time::sleep(conn::HELLO_WAIT).await;
        if late_gen.load(Ordering::Relaxed) != gen || shared.closed.load(Ordering::Relaxed) {
            return;
        }
        tracing::warn!(
            "Decoy222: closed the connection to {peer}, the rest of the ClientHello did not come"
        );
        if let Some(fd) = fd {
            sys::shutdown_fd(fd);
        }
        shared.closed.store(true, Ordering::Relaxed);
    });
}
