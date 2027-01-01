//! Socket-level helpers. Linux gets the full decoy machinery (TCP_INFO,
//! memfd+sendfile page swap, TCP_MD5SIG, IP_OPTIONS); other Unixes get TTL
//! and urgent-data best effort, mirroring Go's `conn_other.go` (kernel
//! decoys are Linux/Android/Windows only there, embed works anywhere the
//! TTL can be set).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[cfg(unix)]
pub(crate) type RawFd = std::os::unix::io::RawFd;
#[cfg(not(unix))]
pub(crate) type RawFd = i64;

/// The subset of Linux `struct tcp_info` the decoy logic reads. The kernel
/// struct is append-only; fields are in kernel order up to
/// `tcpi_total_rto_time`, and `getsockopt` fills only what fits.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)] // full kernel layout; only some fields are read
pub(crate) struct TcpInfo {
    pub(crate) state: u8,
    ca_state: u8,
    pub(crate) retransmits: u8,
    probes: u8,
    backoff: u8,
    options: u8,
    wscale: u8,
    delivery_rate_app_limited: u8,
    pub(crate) rto: u32,
    ato: u32,
    pub(crate) snd_mss: u32,
    rcv_mss: u32,
    pub(crate) unacked: u32,
    pub(crate) sacked: u32,
    lost: u32,
    retrans: u32,
    fackets: u32,
    last_data_sent: u32,
    last_ack_sent: u32,
    last_data_recv: u32,
    last_ack_recv: u32,
    pmtu: u32,
    rcv_ssthresh: u32,
    pub(crate) rtt: u32,
    pub(crate) rttvar: u32,
    snd_ssthresh: u32,
    snd_cwnd: u32,
    advmss: u32,
    reordering: u32,
    rcv_rtt: u32,
    rcv_space: u32,
    pub(crate) total_retrans: u32,
    pacing_rate: u64,
    max_pacing_rate: u64,
    pub(crate) bytes_acked: u64,
    pub(crate) bytes_received: u64,
    segs_out: u32,
    pub(crate) segs_in: u32,
    pub(crate) notsent_bytes: u32,
    min_rtt: u32,
    pub(crate) data_segs_in: u32,
    data_segs_out: u32,
    delivery_rate: u64,
    busy_time: u64,
    rwnd_limited: u64,
    sndbuf_limited: u64,
    pub(crate) delivered: u32,
    delivered_ce: u32,
    bytes_sent: u64,
    pub(crate) bytes_retrans: u64,
    dsack_dups: u32,
    reord_seen: u32,
    rcv_ooopack: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    rehash: u32,
    total_rto: u16,
    total_rto_recoveries: u16,
    total_rto_time: u32,
}

#[cfg(not(target_os = "linux"))]
#[derive(Clone, Copy, Default)]
pub(crate) struct TcpInfo {
    pub(crate) state: u8,
    pub(crate) retransmits: u8,
    pub(crate) snd_mss: u32,
    pub(crate) unacked: u32,
    pub(crate) sacked: u32,
    pub(crate) rtt: u32,
    pub(crate) rttvar: u32,
    pub(crate) total_retrans: u32,
    pub(crate) bytes_acked: u64,
    pub(crate) bytes_received: u64,
    pub(crate) segs_in: u32,
    pub(crate) notsent_bytes: u32,
    pub(crate) data_segs_in: u32,
    pub(crate) delivered: u32,
    pub(crate) bytes_retrans: u64,
}

pub(crate) const TCP_ESTABLISHED: u8 = 1;
pub(crate) const TCP_CLOSE: u8 = 7;
pub(crate) const TCP_CLOSE_WAIT: u8 = 8;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::c_void;

    pub(crate) const IPPROTO_TCP: i32 = 6;
    pub(crate) const TCP_INFO: i32 = 11;
    pub(crate) const TCP_MD5SIG: i32 = 14;
    pub(crate) const TCP_KEEPIDLE: i32 = 4;
    pub(crate) const TCP_KEEPINTVL: i32 = 5;
    pub(crate) const TCP_KEEPCNT: i32 = 6;
    pub(crate) const TCP_USER_TIMEOUT: i32 = 18;
    pub(crate) const TCP_FASTOPEN_CONNECT: i32 = 30;
    pub(crate) const SO_PROTOCOL: i32 = 38;
    pub(crate) const SO_MARK: i32 = 36;
    pub(crate) const SO_BINDTODEVICE: i32 = 25;
    pub(crate) const SO_MEMINFO: i32 = 55;
    pub(crate) const SK_MEMINFO_WMEM_ALLOC: usize = 2; // enum sk_meminfo_vars
    #[cfg(target_env = "musl")]
    pub(crate) const SIOCOUTQNSD: libc::c_int = 0x894B;
    #[cfg(not(target_env = "musl"))]
    pub(crate) const SIOCOUTQNSD: libc::c_ulong = 0x894B;
    pub(crate) const IPPROTO_MPTCP: i32 = 262;

    pub(crate) fn getsockopt_int(fd: RawFd, level: i32, opt: i32) -> io::Result<i32> {
        let mut value: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                opt,
                &mut value as *mut i32 as *mut c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    pub(crate) fn setsockopt_int(fd: RawFd, level: i32, opt: i32, value: i32) -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &value as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn setsockopt_bytes(
        fd: RawFd,
        level: i32,
        opt: i32,
        value: &[u8],
    ) -> io::Result<()> {
        let ptr = if value.is_empty() {
            std::ptr::null()
        } else {
            value.as_ptr() as *const c_void
        };
        let rc = unsafe { libc::setsockopt(fd, level, opt, ptr, value.len() as libc::socklen_t) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn tcp_info(fd: RawFd) -> Option<TcpInfo> {
        let mut info = TcpInfo::default();
        let mut len = std::mem::size_of::<TcpInfo>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                IPPROTO_TCP,
                TCP_INFO,
                &mut info as *mut TcpInfo as *mut c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(info)
    }

    fn wmem_alloc(fd: RawFd) -> i64 {
        // SK_MEMINFO_VARS is 9 in current kernels; older fill fewer.
        let mut m = [0u32; 16];
        let mut len = std::mem::size_of_val(&m) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_MEMINFO,
                m.as_mut_ptr() as *mut c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return -1;
        }
        m[SK_MEMINFO_WMEM_ALLOC] as i64
    }

    /// Waits until nothing is unsent (SIOCOUTQNSD), up to the decoy queue
    /// wait. True when it can't tell.
    pub(crate) fn wait_unsent(fd: RawFd) -> bool {
        let deadline = std::time::Instant::now() + super::DECOY_QUEUE_WAIT;
        while std::time::Instant::now() < deadline {
            let mut unsent: i32 = 0;
            let rc = unsafe { libc::ioctl(fd, SIOCOUTQNSD, &mut unsent) };
            if rc != 0 || unsent == 0 {
                return true;
            }
            std::thread::sleep(super::DECOY_POLL);
        }
        false
    }

    /// `waitSent` of the decoy conn: unsent drained, socket write memory
    /// freed, then a settle pause (veth frees the socket memory before the
    /// peer reads the pages).
    pub(crate) fn wait_sent_settle(fd: RawFd, settle: Duration) -> bool {
        let sent = wait_unsent(fd);
        let deadline = std::time::Instant::now() + super::DECOY_QUEUE_WAIT;
        while wmem_alloc(fd) > 0 {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(super::DECOY_POLL);
        }
        std::thread::sleep(settle);
        sent
    }

    #[repr(C)]
    struct TcpMd5Sig {
        addr: [u8; 128], // sockaddr_storage
        flags: u8,
        prefixlen: u8,
        keylen: u16,
        pad: u32,
        key: [u8; 80],
    }

    pub(crate) fn set_md5(fd: RawFd, ip: IpAddr, key: &[u8]) -> io::Result<()> {
        let mut sig = TcpMd5Sig {
            addr: [0; 128],
            flags: 0,
            prefixlen: 0,
            keylen: key.len() as u16,
            pad: 0,
            key: [0; 80],
        };
        sig.key[..key.len()].copy_from_slice(key);
        match ip {
            IpAddr::V4(v4) => {
                sig.addr[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
                sig.addr[4..8].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                sig.addr[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
                sig.addr[8..24].copy_from_slice(&v6.octets());
            }
        }
        let rc = unsafe {
            libc::setsockopt(
                fd,
                IPPROTO_TCP,
                TCP_MD5SIG,
                &sig as *const TcpMd5Sig as *const c_void,
                std::mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn md5_supported() -> bool {
        use std::sync::OnceLock;
        static SUPPORTED: OnceLock<bool> = OnceLock::new();
        *SUPPORTED.get_or_init(|| unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return false;
            }
            let ok = set_md5(fd, IpAddr::from([127, 0, 0, 1]), super::MD5_KEY).is_ok();
            libc::close(fd);
            ok
        })
    }

    /// The decoy buffer: pages the queued skb keeps referencing, so writing
    /// to them changes what a retransmission sends. memfd+sendfile, with a
    /// vmsplice fallback when memfd_create fails.
    struct DecoyBuffer {
        mem: *mut u8,
        len: usize,
        memfd: RawFd,
        pipe: [RawFd; 2],
    }

    // The buffer is used from one blocking thread at a time.
    unsafe impl Send for DecoyBuffer {}

    static NO_MEMFD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    impl DecoyBuffer {
        fn new(decoy: &[u8]) -> io::Result<Self> {
            use std::sync::atomic::Ordering;
            let mut buf = DecoyBuffer {
                mem: std::ptr::null_mut(),
                len: decoy.len(),
                memfd: -1,
                pipe: [-1, -1],
            };
            if !NO_MEMFD.load(Ordering::Relaxed) {
                let name = b"xray-decoy\0";
                let fd = unsafe {
                    libc::syscall(
                        libc::SYS_memfd_create,
                        name.as_ptr() as *const libc::c_char,
                        libc::MFD_CLOEXEC,
                    ) as RawFd
                };
                if fd >= 0 {
                    buf.memfd = fd;
                } else {
                    NO_MEMFD.store(true, Ordering::Relaxed);
                    tracing::info!("Decoy222: memfd_create failed, using vmsplice");
                }
            }
            let rw = libc::PROT_READ | libc::PROT_WRITE;
            let result = unsafe {
                if buf.memfd >= 0 {
                    if libc::ftruncate(buf.memfd, decoy.len() as libc::off_t) != 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        let p = libc::mmap(
                            std::ptr::null_mut(),
                            decoy.len(),
                            rw,
                            libc::MAP_SHARED,
                            buf.memfd,
                            0,
                        );
                        if p == libc::MAP_FAILED {
                            Err(io::Error::last_os_error())
                        } else {
                            buf.mem = p as *mut u8;
                            Ok(())
                        }
                    }
                } else {
                    let p = libc::mmap(
                        std::ptr::null_mut(),
                        decoy.len(),
                        rw,
                        libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    );
                    if p == libc::MAP_FAILED {
                        Err(io::Error::last_os_error())
                    } else {
                        buf.mem = p as *mut u8;
                        if libc::pipe2(buf.pipe.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(())
                        }
                    }
                }
            };
            if let Err(e) = result {
                buf.close();
                return Err(io::Error::new(e.kind(), format!("decoy buffer: {e}")));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(decoy.as_ptr(), buf.mem, decoy.len());
            }
            Ok(buf)
        }

        fn overwrite(&mut self, real: &[u8]) {
            unsafe {
                std::ptr::copy_nonoverlapping(real.as_ptr(), self.mem, real.len());
            }
        }

        fn send(&self, fd: RawFd) -> io::Result<()> {
            if self.memfd >= 0 {
                send_file(fd, self.memfd, self.len)
            } else {
                splice_decoy(fd, self.pipe, self.mem, self.len)
            }
        }

        fn close(&mut self) {
            unsafe {
                if !self.mem.is_null() {
                    libc::munmap(self.mem as *mut c_void, self.len);
                    self.mem = std::ptr::null_mut();
                }
                for fd in [self.memfd, self.pipe[0], self.pipe[1]] {
                    if fd >= 0 {
                        libc::close(fd);
                    }
                }
            }
            self.memfd = -1;
            self.pipe = [-1, -1];
        }
    }

    impl Drop for DecoyBuffer {
        fn drop(&mut self) {
            self.close();
        }
    }

    fn wait_writable(fd: RawFd) -> io::Result<()> {
        // The socket is non-blocking (tokio); Go waits on its poller here.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
            if rc > 0 {
                if pfd.revents & (libc::POLLERR | libc::POLLHUP) != 0
                    && pfd.revents & libc::POLLOUT == 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "socket error while sending decoy",
                    ));
                }
                return Ok(());
            }
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "socket not writable for decoy",
                ));
            }
        }
    }

    fn send_file(fd: RawFd, input: RawFd, n: usize) -> io::Result<()> {
        let mut off: libc::off64_t = 0;
        while (off as usize) < n {
            let rc = unsafe { libc::sendfile64(fd, input, &mut off, n - off as usize) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    wait_writable(fd)?;
                    continue;
                }
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(io::Error::new(e.kind(), format!("sendfile failed: {e}")));
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sendfile wrote nothing",
                ));
            }
        }
        Ok(())
    }

    fn splice_decoy(fd: RawFd, pipe: [RawFd; 2], mem: *mut u8, len: usize) -> io::Result<()> {
        let iov = libc::iovec {
            iov_base: mem as *mut c_void,
            iov_len: len,
        };
        let queued = unsafe { libc::vmsplice(pipe[1], &iov, 1, 0) };
        if queued < 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(e.kind(), format!("vmsplice failed: {e}")));
        }
        if queued as usize != len {
            return Err(io::Error::other(format!(
                "vmsplice queued {queued} of {len} bytes"
            )));
        }
        let mut left = len;
        while left > 0 {
            let n = unsafe {
                libc::splice(
                    pipe[0],
                    std::ptr::null_mut(),
                    fd,
                    std::ptr::null_mut(),
                    left,
                    libc::SPLICE_F_NONBLOCK,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    wait_writable(fd)?;
                    continue;
                }
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(io::Error::new(e.kind(), format!("splice failed: {e}")));
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "splice wrote nothing",
                ));
            }
            left -= n as usize;
        }
        Ok(())
    }

    /// Sends `decoy` with `drop` applied, then overwrites the queued pages
    /// with `real`: the kernel's retransmission carries the real bytes.
    /// `queued == false` means nothing was sent. Blocking; call from a
    /// blocking thread.
    pub(crate) fn decoy_send(
        fd: RawFd,
        peer: SocketAddr,
        real: &[u8],
        decoy: &[u8],
        drop: super::super::DropKind,
    ) -> (bool, io::Result<()>) {
        if real.len() != decoy.len() || real.is_empty() {
            return (
                false,
                Err(io::Error::other(
                    "internal error, the decoy and the real bytes differ in length",
                )),
            );
        }
        let mut buf = match DecoyBuffer::new(decoy) {
            Ok(buf) => buf,
            Err(e) => return (false, Err(e)),
        };
        // The decoy may still sit in a queue (a shaper) after the socket
        // memory is freed.
        let mut settle = super::DECOY_SETTLE;
        if let Some(info) = tcp_info(fd) {
            settle = Duration::from_micros((info.rtt + info.rttvar) as u64)
                .clamp(super::DECOY_SETTLE, super::DECOY_SETTLE_MOST);
        }
        wait_unsent(fd);
        let undo = match super::set_drop(fd, peer, drop) {
            Ok(undo) => undo,
            Err(e) => {
                return (
                    false,
                    Err(io::Error::new(
                        e.kind(),
                        format!("failed to set {drop}: {e}"),
                    )),
                )
            }
        };
        let mut result = buf.send(fd);
        if result.is_ok() && !wait_sent_settle(fd, settle) {
            // Still queued: overwriting now would send the real bytes with
            // the decoy's drop.
            result = Err(io::Error::other(format!(
                "the decoy was not sent within {:?}",
                super::DECOY_QUEUE_WAIT
            )));
        }
        if result.is_ok() {
            buf.overwrite(real);
        }
        // Restore at once: a retransmit must carry the swapped-in real
        // bytes without the drop.
        let restored = undo(fd);
        if result.is_ok() {
            if let Err(e) = restored {
                result = Err(io::Error::new(
                    e.kind(),
                    format!("failed to restore the socket after {drop}: {e}"),
                ));
            }
        }
        (true, result)
    }

    pub(crate) fn get_mark_device(fd: RawFd) -> io::Result<(i32, String)> {
        let mark = getsockopt_int(fd, libc::SOL_SOCKET, SO_MARK)?;
        let mut buf = [0u8; 64];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_BINDTODEVICE,
                buf.as_mut_ptr() as *mut c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(len as usize);
        Ok((mark, String::from_utf8_lossy(&buf[..end]).into_owned()))
    }

    pub(crate) fn set_mark_device(fd: RawFd, mark: i32, dev: &str) -> io::Result<()> {
        // A controller may have marked it already, and setting a mark
        // needs CAP_NET_ADMIN.
        if getsockopt_int(fd, libc::SOL_SOCKET, SO_MARK).unwrap_or(mark) != mark {
            setsockopt_int(fd, libc::SOL_SOCKET, SO_MARK, mark)?;
        }
        if !dev.is_empty() {
            setsockopt_bytes(fd, libc::SOL_SOCKET, SO_BINDTODEVICE, dev.as_bytes())?;
        }
        Ok(())
    }

    /// Why this socket can't carry a kernel decoy, if it can't (Go checks
    /// at conn construction; we check on the first write).
    pub(crate) fn decoy_socket_blocker(fd: RawFd) -> Option<&'static str> {
        if getsockopt_int(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT).unwrap_or(0) != 0 {
            return Some("Decoy222 can't be combined with tcpFastOpen");
        }
        // An MPTCP socket takes no IP_TTL, IP_OPTIONS or TCP_MD5SIG.
        if getsockopt_int(fd, libc::SOL_SOCKET, SO_PROTOCOL).unwrap_or(0) == IPPROTO_MPTCP {
            return Some("Decoy222 can't be combined with tcpMptcp");
        }
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::{
    decoy_send, decoy_socket_blocker, get_mark_device, getsockopt_int, md5_supported,
    set_mark_device, set_md5, setsockopt_bytes, setsockopt_int, tcp_info, IPPROTO_TCP, TCP_KEEPCNT,
    TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_USER_TIMEOUT,
};

pub(crate) const DECOY_QUEUE_WAIT: Duration = Duration::from_secs(1);
pub(crate) const DECOY_POLL: Duration = Duration::from_millis(1);
pub(crate) const DECOY_SETTLE: Duration = Duration::from_millis(30);
pub(crate) const DECOY_SETTLE_MOST: Duration = Duration::from_millis(500);
pub(crate) const MD5_KEY: &[u8] = b"xray";
pub(crate) const IP_OPTION_NOPS: &[u8] = &[1, 1, 1, 1];

#[cfg(not(target_os = "linux"))]
pub(crate) fn tcp_info(_fd: RawFd) -> Option<TcpInfo> {
    None
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn decoy_socket_blocker(_fd: RawFd) -> Option<&'static str> {
    Some("Decoy222 works only on Linux, Android and Windows")
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn md5_supported() -> bool {
    false
}

/// (level, opt) holding the TTL for the remote IP family.
#[cfg(unix)]
fn ttl_sockopt(ipv6: bool) -> (i32, i32) {
    if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    }
}

#[cfg(unix)]
pub(crate) fn get_ttl(fd: RawFd, ipv6: bool) -> io::Result<i32> {
    let (level, opt) = ttl_sockopt(ipv6);
    let mut value: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            &mut value as *mut i32 as *mut std::ffi::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

#[cfg(not(unix))]
pub(crate) fn get_ttl(_fd: RawFd, _ipv6: bool) -> io::Result<i32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "dialMode ttl: not supported on this OS",
    ))
}

#[cfg(unix)]
pub(crate) fn set_ttl(fd: RawFd, ipv6: bool, ttl: i32) -> io::Result<()> {
    let (level, opt) = ttl_sockopt(ipv6);
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &ttl as *const i32 as *const std::ffi::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn set_ttl(_fd: RawFd, _ipv6: bool, _ttl: i32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "dialMode ttl: not supported on this OS",
    ))
}

/// Applies a decoy drop, returning the undo closure. Linux only in
/// practice; other Unixes only reach the TTL arm.
pub(crate) fn set_drop(
    fd: RawFd,
    peer: SocketAddr,
    drop: super::DropKind,
) -> io::Result<Box<dyn FnOnce(RawFd) -> io::Result<()> + Send>> {
    use super::DropKind;
    let ipv6 = peer.is_ipv6();
    match drop {
        DropKind::Ttl(ttl) => {
            let old = get_ttl(fd, ipv6)?;
            set_ttl(fd, ipv6, ttl as i32)?;
            Ok(Box::new(move |fd| set_ttl(fd, ipv6, old)))
        }
        DropKind::IpOpt => {
            #[cfg(target_os = "linux")]
            {
                setsockopt_bytes(fd, libc::IPPROTO_IP, libc::IP_OPTIONS, IP_OPTION_NOPS)?;
                Ok(Box::new(|fd| {
                    setsockopt_bytes(fd, libc::IPPROTO_IP, libc::IP_OPTIONS, &[])
                }))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "ipopt drop is Linux-only",
                ))
            }
        }
        DropKind::Md5 => {
            #[cfg(target_os = "linux")]
            {
                let ip = peer.ip();
                set_md5(fd, ip, MD5_KEY)?;
                Ok(Box::new(move |fd| set_md5(fd, ip, &[])))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "md5 drop is Linux-only",
                ))
            }
        }
    }
}

pub(crate) fn drop_usable(drop: super::DropKind, ipv6: bool) -> bool {
    use super::DropKind;
    match drop {
        DropKind::Ttl(_) => cfg!(unix),
        DropKind::IpOpt => cfg!(target_os = "linux") && !ipv6,
        DropKind::Md5 => md5_supported(),
    }
}

/// Sends `data` as TCP urgent (out-of-band) data. The socket is
/// non-blocking, so the kernel may take only part; the count says how much.
#[cfg(unix)]
pub(crate) fn send_oob(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    let rc = unsafe {
        libc::send(
            fd,
            data.as_ptr() as *const std::ffi::c_void,
            data.len(),
            libc::MSG_OOB,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc as usize)
}

#[cfg(not(unix))]
pub(crate) fn send_oob(_fd: RawFd, _data: &[u8]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "dialMode oob: not supported on this OS",
    ))
}

/// Whether the peer has acknowledged everything sent so far. True where it
/// can't tell and once the connection is no longer established (the send
/// then reports the error). Linux TCP_INFO; elsewhere can't tell.
pub(crate) fn all_acked(fd: RawFd) -> bool {
    match tcp_info(fd) {
        None => true,
        Some(info) => {
            if info.state != TCP_ESTABLISHED && info.state != TCP_CLOSE_WAIT {
                return true;
            }
            info.unacked == 0 && info.notsent_bytes == 0
        }
    }
}

/// Gives the write's data 1 ms to leave the socket, then reports whether
/// the send queue is empty of unsent data. True if the check fails.
/// Blocking (sleeps 1 ms).
pub(crate) fn wait_sent_1ms(fd: RawFd) -> bool {
    std::thread::sleep(Duration::from_millis(1));
    match tcp_info(fd) {
        None => true,
        Some(info) => info.notsent_bytes == 0,
    }
}

pub(crate) fn shutdown_fd(fd: RawFd) {
    #[cfg(unix)]
    unsafe {
        libc::shutdown(fd, libc::SHUT_RDWR);
    }
    #[cfg(not(unix))]
    let _ = fd;
}

/// A dup of the socket fd for watcher tasks, so they can read TCP_INFO and
/// shut the connection down without racing fd reuse. Watchers must also
/// watch the owner's closed flag: the dup keeps the socket alive.
#[cfg(unix)]
pub(crate) fn dup_fd(fd: RawFd) -> Option<RawFd> {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        None
    } else {
        Some(dup)
    }
}

#[cfg(not(unix))]
pub(crate) fn dup_fd(_fd: RawFd) -> Option<RawFd> {
    None
}

pub(crate) fn close_fd(fd: RawFd) {
    #[cfg(unix)]
    unsafe {
        libc::close(fd);
    }
    #[cfg(not(unix))]
    let _ = fd;
}

/// What the system counts for a connection (watchLimit's input).
#[derive(Clone, Copy, Default)]
pub(crate) struct Traffic {
    pub(crate) confirmed: u64,
    pub(crate) received: u64,
    pub(crate) arrived: u64,
    pub(crate) answers: u64,
    pub(crate) resent: u64,
    pub(crate) waiting: bool,
    pub(crate) open: bool,
    pub(crate) ended: bool,
}

/// Kernels before 4.1 do not count bytes; every connection would look
/// silent.
pub(crate) fn counts_bytes(info: Option<&TcpInfo>) -> bool {
    info.is_some_and(|info| info.bytes_acked != 0)
}

/// Nothing came back since `before`, not even a SACK.
pub(crate) fn silent_since(before: &TcpInfo, info: &TcpInfo) -> bool {
    info.bytes_acked == before.bytes_acked
        && info.bytes_received == before.bytes_received
        && info.delivered == before.delivered
        && info.sacked == 0
}

/// SO_LINGER with a zero timeout: close sends RST, nothing is resent.
pub(crate) fn set_linger_zero(fd: RawFd) {
    #[cfg(unix)]
    unsafe {
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const std::ffi::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    #[cfg(not(unix))]
    let _ = fd;
}
