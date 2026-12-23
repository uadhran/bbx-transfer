//! Networking: address policy, binding, dialing/accepting streams, advertise-IP discovery, IO timeouts.

use crate::link::{handshake_accept, handshake_dial, random32, Conn, Fail, Hello};
use crate::{CONNECT_TIMEOUT, IO_TIMEOUT_SECS};
use std::collections::VecDeque;
use std::env;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Cleartext (-E) is loopback-only unless `BBX_ALLOW_CLEAR=1`.
pub(crate) fn cleartext_allowed(hostish: &str) -> Result<(), String> {
    if env::var("BBX_ALLOW_CLEAR").ok().as_deref() == Some("1") {
        return Ok(());
    }
    if host_is_loopback(hostish) {
        return Ok(());
    }
    Err(
        "cleartext (-E) refused on non-loopback; use -e encrypt, or BBX_ALLOW_CLEAR=1 for trusted nets"
            .into(),
    )
}

pub fn host_is_loopback(s: &str) -> bool {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    let h = s.trim_matches(|c| c == '[' || c == ']');
    matches!(h, "127.0.0.1" | "::1" | "localhost") || h.starts_with("127.")
}

/// Bind `host:port`. Port 0 + range → first free in range; port 0 alone → OS ephemeral.
pub(crate) fn bind_listener(spec: &str, range: Option<(u16, u16)>) -> Result<TcpListener, String> {
    let (host, port) = split_listen_spec(spec)?;
    if port != 0 {
        return TcpListener::bind((host.as_str(), port))
            .map_err(|e| format!("bind {host}:{port}: {e}"));
    }
    if let Some((lo, hi)) = range {
        let mut last = None;
        for p in lo..=hi {
            match TcpListener::bind((host.as_str(), p)) {
                Ok(l) => return Ok(l),
                Err(e) => last = Some(e),
            }
        }
        return Err(format!(
            "no free listen port in {lo}-{hi} on {host}: {}",
            last.map(|e| e.to_string()).unwrap_or_default()
        ));
    }
    TcpListener::bind((host.as_str(), 0u16)).map_err(|e| format!("bind {host}:0: {e}"))
}

pub(crate) fn bind_ephemeral(range: Option<(u16, u16)>) -> Result<TcpListener, String> {
    // BBX_BIND overrides default all-interfaces listen (e.g. 127.0.0.1 or LAN IP).
    let host = env::var("BBX_BIND")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0.0.0.0".into());
    if host.contains([' ', '"', '\'', ';', '&', '|', '$', '`', '\n', '\r']) {
        return Err(format!("BBX_BIND has illegal characters: {host:?}"));
    }
    bind_listener(&format!("{host}:0"), range)
}

pub(crate) fn split_listen_spec(spec: &str) -> Result<(String, u16), String> {
    let spec = spec.trim();
    if let Some(rest) = spec.strip_prefix('[') {
        // [v6]:port
        let end = rest
            .find(']')
            .ok_or_else(|| format!("bad listen addr {spec:?}"))?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| format!("bad listen addr {spec:?}"))?
            .parse()
            .map_err(|_| format!("bad listen port in {spec:?}"))?;
        return Ok((host, port));
    }
    let idx = spec
        .rfind(':')
        .ok_or_else(|| format!("bad listen addr {spec:?}, want host:port"))?;
    let host = spec[..idx].to_string();
    let port: u16 = spec[idx + 1..]
        .parse()
        .map_err(|_| format!("bad listen port in {spec:?}"))?;
    if host.is_empty() {
        return Err(format!("bad listen host in {spec:?}"));
    }
    Ok((host, port))
}

pub(crate) fn host_only(remote: &str) -> &str {
    remote.rsplit('@').next().unwrap_or(remote)
}

/// IP the peer should dial for reverse/pull listen modes.
/// Order: `BBX_ADVERTISE` → route toward remote host → default route UDP → non-loopback iface.
pub(crate) fn advertise_ip(remote: Option<&str>) -> String {
    if let Ok(v) = env::var("BBX_ADVERTISE") {
        let v = v.trim();
        if !v.is_empty() {
            match validate_advertise(v) {
                Ok(()) => return v.to_string(),
                Err(e) => eprintln!("bbx: {e}; ignoring BBX_ADVERTISE"),
            }
        }
    }
    let ip = if let Some(r) = remote {
        guess_ip_toward(host_only(r))
            .or_else(guess_local_ip)
            .or_else(guess_ip_from_proc_route)
            .unwrap_or_else(|| "127.0.0.1".into())
    } else {
        guess_local_ip()
            .or_else(guess_ip_from_proc_route)
            .unwrap_or_else(|| "127.0.0.1".into())
    };
    if remote.is_some() && (ip == "127.0.0.1" || ip == "::1") {
        eprintln!(
            "bbx: warning: advertise IP is loopback ({ip}); remote peer cannot dial this — set BBX_ADVERTISE"
        );
    }
    ip
}

/// Reject shell/control metacharacters and empty advertise values.
pub(crate) fn validate_advertise(v: &str) -> Result<(), String> {
    if v.is_empty() {
        return Err("BBX_ADVERTISE is empty".into());
    }
    if v.chars().any(|c| {
        c.is_control()
            || matches!(c, ' ' | '"' | '\'' | ';' | '&' | '|' | '$' | '`' | '(' | ')' | '<' | '>')
    }) {
        return Err(format!("BBX_ADVERTISE has illegal characters: {v:?}"));
    }
    // Hostname or IP-ish: alnum, dots, colons, hyphens, percent (zone id)
    if !v
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '%'))
    {
        return Err(format!("BBX_ADVERTISE is not a host/IP: {v:?}"));
    }
    Ok(())
}

pub(crate) fn guess_ip_toward(host: &str) -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // Prefer SSH port; fall back to HTTPS if filtered.
    if s.connect(format!("{host}:22")).is_err() {
        s.connect(format!("{host}:443")).ok()?;
    }
    let ip = s.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip.to_string())
}

pub(crate) fn guess_local_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    let ip = s.local_addr().ok()?.ip();
    if ip.is_loopback() {
        return None;
    }
    Some(ip.to_string())
}

/// First non-loopback IPv4 with a default route from `/proc/net/route` (Linux).
pub(crate) fn guess_ip_from_proc_route() -> Option<String> {
    let data = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut iface = None;
    for line in data.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let ifname = cols.next()?;
        let dest = cols.next()?;
        if dest == "00000000" {
            iface = Some(ifname.to_string());
            break;
        }
    }
    let iface = iface?;
    // /proc/net/fib_trie is heavy; use `ip -4 -o addr` if present, else hostname -I.
    if let Ok(out) = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", &iface])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            for part in s.split_whitespace() {
                if let Some(cidr) = part.split('/').next() {
                    if cidr.contains('.') && !cidr.starts_with("127.") {
                        return Some(cidr.to_string());
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn io_timeout() -> Duration {
    let secs = env::var("BBX_IO_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(IO_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// For the whole handshake. They run in parallel, so a silent connection holds nobody up.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// Often, because the other end may have a much shorter timeout.
pub(crate) const PING_EVERY: Duration = Duration::from_secs(2);
/// Rejections printed one by one. Later ones, such as from a port scan, are only counted.
const REJECTS_SHOWN: u32 = 10;
/// How often the accept loop looks at finished handshakes and the SSH child.
const ACCEPT_POLL: Duration = Duration::from_millis(20);
/// Handshakes running at once, so idle connections cannot pile up threads.
const MAX_PENDING: usize = 128;

/// Bound `accept()` so a listening side with no dialer doesn't block forever.
/// SO_RCVTIMEO makes accept() return WouldBlock after the timeout on Unix.
/// A zero timeval means "block forever" on Linux, so callers must pass a non-zero timeout.
pub(crate) fn set_accept_timeout(l: &TcpListener, timeout: Duration) {
    use std::os::unix::io::AsRawFd;
    // musl libc deprecates time_t alias; field is still the socket API type.
    #[allow(deprecated)]
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    unsafe {
        libc::setsockopt(
            l.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const _,
            std::mem::size_of_val(&tv) as libc::socklen_t,
        );
    }
}

fn resolve(addr: &str) -> Result<Vec<SocketAddr>, Fail> {
    match addr.to_socket_addrs() {
        Ok(it) => {
            let v: Vec<_> = it.collect();
            if v.is_empty() {
                Err(Fail::local(format!("{addr}: no address")))
            } else {
                Ok(v)
            }
        }
        // Not permanent during a retry: name lookups fail while the network is down.
        Err(e) => Err(Fail::local(format!("{addr}: {e}"))),
    }
}

/// Open and authenticate all streams at once, so many streams cost no extra round trips.
pub(crate) fn dial_streams(
    addr: &str,
    wnd: usize,
    h: Hello,
    psk: &[u8; 32],
) -> Result<Vec<Conn>, Fail> {
    let dests = resolve(addr)?;
    let session = random32();
    let one = |id: usize| -> Result<(Conn, [u8; 32]), Fail> {
        let mut last = Fail::net("no address");
        for d in &dests {
            match TcpStream::connect_timeout(d, CONNECT_TIMEOUT) {
                Ok(s) => {
                    tune(&s, wnd);
                    return handshake_dial(s, id as u32, h, psk, &session);
                }
                Err(e) => last = Fail::net(format!("connect {d}: {e}")),
            }
        }
        Err(last)
    };
    let results: Vec<_> = thread::scope(|sc| {
        let one = &one;
        let t: Vec<_> = (0..h.streams).map(|i| sc.spawn(move || one(i))).collect();
        t.into_iter().map(|t| t.join().expect("dial thread")).collect()
    });
    let mut conns = Vec::with_capacity(h.streams);
    let mut peer = None;
    for r in results {
        let (c, p) = r?;
        if *peer.get_or_insert(p) != p {
            return Err(Fail::local("streams reached different sessions"));
        }
        conns.push(c);
    }
    Ok(conns)
}

fn env_nonempty(name: &str) -> Option<String> {
    let v = env::var(name).ok()?;
    let v = v.trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

fn parse_ip_list(name: &str, v: &str) -> Result<Vec<IpAddr>, String> {
    let mut out = Vec::new();
    for part in v.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let ip: IpAddr = p.parse().map_err(|_| format!("{name} bad IP {p:?}"))?;
        out.push(ip);
    }
    if out.is_empty() {
        Err(format!("{name} has no IP addresses"))
    } else {
        Ok(out)
    }
}

fn ssh_client_ip() -> Result<IpAddr, String> {
    let v = env::var("SSH_CONNECTION").map_err(|_| {
        "BBX_PEER_DEFAULT=ssh but SSH_CONNECTION is not set".to_string()
    })?;
    let ip = v.split_whitespace().next().unwrap_or("");
    ip.parse::<IpAddr>().map_err(|_| {
        format!("BBX_PEER_DEFAULT=ssh but SSH_CONNECTION client address is not an IP: {ip:?}")
    })
}

fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    fn canon(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            other => other,
        }
    }
    canon(a) == canon(b)
}

/// `None` allows any peer. Only the literal `BBX_PEER_ALLOW=any` opens the listener;
/// an empty value is unset. Otherwise `BBX_PEER_DEFAULT=ssh` or a comma-separated IP list.
pub(crate) fn peer_allowlist() -> Result<Option<Vec<IpAddr>>, String> {
    if let Some(v) = env_nonempty("BBX_PEER_ALLOW") {
        if v == "any" {
            return Ok(None);
        }
        return Ok(Some(parse_ip_list("BBX_PEER_ALLOW", &v)?));
    }
    if let Some(v) = env_nonempty("BBX_PEER_DEFAULT") {
        if v == "ssh" {
            return Ok(Some(vec![ssh_client_ip()?]));
        }
        return Ok(Some(parse_ip_list("BBX_PEER_DEFAULT", &v)?));
    }
    Ok(None)
}

fn resolve_peer_ips(host: &str) -> Result<Vec<IpAddr>, String> {
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return Err("empty host".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let spec = if host.contains(':') {
        format!("[{host}]:0")
    } else {
        format!("{host}:0")
    };
    let mut ips = Vec::new();
    for sa in spec.to_socket_addrs().map_err(|e| e.to_string())? {
        let ip = sa.ip();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        Err("no addresses".into())
    } else {
        Ok(ips)
    }
}

/// Advertised dial address when it is an IP literal.
/// A set `BBX_ADVERTISE` that does not parse as an IP is not added, and is not
/// replaced by a route guess.
fn extra_loopback_peer(remote: &str) -> Option<IpAddr> {
    if let Some(v) = env_nonempty("BBX_ADVERTISE") {
        return v.parse().ok();
    }
    advertise_ip(Some(remote)).parse().ok()
}

/// When `cp` listens locally, default the allowlist to the remote host's addresses.
/// A loopback host also allows an advertised IP literal.
/// DNS failure: encrypted sessions warn and allow any peer; cleartext fails closed.
pub(crate) fn ensure_local_peer_default(remote: &str, crypt: bool) -> Result<(), String> {
    if env_nonempty("BBX_PEER_ALLOW").is_some() || env_nonempty("BBX_PEER_DEFAULT").is_some() {
        return Ok(());
    }
    let host = host_only(remote);
    match resolve_peer_ips(host) {
        Ok(mut ips) => {
            if ips.iter().all(|ip| ip.is_loopback()) {
                if let Some(extra) = extra_loopback_peer(remote) {
                    if !ips.iter().any(|ip| same_ip(*ip, extra)) {
                        ips.push(extra);
                    }
                }
            }
            let joined = ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(",");
            // SAFETY: called on the cp main thread before transfer threads exist.
            unsafe { env::set_var("BBX_PEER_DEFAULT", joined) };
            Ok(())
        }
        Err(e) => {
            if crypt {
                eprintln!(
                    "bbx: warning: could not resolve {host} for peer allowlist ({e}); allowing any peer"
                );
                Ok(())
            } else {
                Err(format!(
                    "could not resolve {host} for peer allowlist ({e}); refusing cleartext listen"
                ))
            }
        }
    }
}

fn note_reject(
    role: &str,
    ip: IpAddr,
    reason: &str,
    rejected: &mut u32,
    last: &mut String,
) {
    *rejected += 1;
    if *rejected <= REJECTS_SHOWN {
        eprintln!("bbx: {role} rejected {ip}: {reason}");
    }
    if *rejected == REJECTS_SHOWN {
        eprintln!("bbx: {role}: further rejections are not shown");
    }
    *last = format!("{ip}: {reason}");
}

fn deadline_err(role: &str, filled: usize, streams: usize, rejected: u32) -> String {
    format!(
        "{role} accept timed out after {}s ({filled}/{streams} streams, {rejected} rejected)",
        io_timeout().as_secs()
    )
}

fn would_block(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// A finished handshake: the connection, its stream id and the dialer's session.
type Handshake = (u64, IpAddr, Result<(Conn, usize, [u8; 32]), Fail>);

/// Collect one authenticated connection per stream. Bad connections are dropped, not fatal.
pub(crate) fn accept_streams(
    listener: &TcpListener,
    wnd: usize,
    role: &str,
    h: Hello,
    psk: &[u8; 32],
    mut agent_gone: Option<&mut dyn FnMut() -> Option<Fail>>,
) -> Result<Vec<Conn>, Fail> {
    let mut deadline = Instant::now() + io_timeout();
    let allow = peer_allowlist()?;
    let session = random32();
    let mut slots: Vec<Option<Conn>> = (0..h.streams).map(|_| None).collect();
    let mut filled = 0usize;
    let mut rejected = 0u32;
    let mut last = String::new();
    let mut dialer: Option<[u8; 32]> = None;
    // Oldest first. When full, the oldest makes room, so idle connections cannot block real ones.
    let mut pending: VecDeque<(u64, TcpStream)> = VecDeque::new();
    let mut next = 0u64;
    let (tx, rx) = mpsc::channel::<Handshake>();
    set_accept_timeout(listener, ACCEPT_POLL);
    while filled < h.streams {
        while let Ok((n, ip, r)) = rx.try_recv() {
            pending.retain(|p| p.0 != n);
            let reason = match r {
                Err(f) => f.msg,
                Ok((conn, id, from)) => {
                    if *dialer.get_or_insert(from) != from {
                        "belongs to a different session".to_string()
                    } else if slots[id].is_some() {
                        format!("duplicate stream id {id}")
                    } else {
                        slots[id] = Some(conn);
                        filled += 1;
                        continue;
                    }
                }
            };
            note_reject(role, ip, &reason, &mut rejected, &mut last);
        }
        if filled == h.streams {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Fail::net(deadline_err(role, filled, h.streams, rejected)));
        }
        let (s, peer) = match listener.accept() {
            Ok(v) => v,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if would_block(&e) => {
                // Only when idle: a queued connection or handshake must be taken first.
                if pending.is_empty() {
                    if let Some(mut f) = agent_gone.as_mut().and_then(|gone| gone()) {
                        if !last.is_empty() {
                            f.msg = format!("{}; last {last}", f.msg);
                        }
                        return Err(f);
                    }
                    // The remote end may still be listing a large folder. While it runs, only
                    // it can say that nothing will come.
                    if agent_gone.is_some() && filled == 0 {
                        deadline = Instant::now() + io_timeout();
                    }
                    if slots.iter().flatten().any(|c| hung_up(&c.sock)) {
                        let mut m = format!("peer left with {filled}/{} streams open", h.streams);
                        if !last.is_empty() {
                            m = format!("{m}; last {last}");
                        }
                        return Err(Fail::net(m));
                    }
                }
                continue;
            }
            Err(e) => return Err(Fail::local(format!("{role} accept: {e}"))),
        };
        let ip = peer.ip();
        if allow.as_ref().is_some_and(|a| !a.iter().any(|a| same_ip(*a, ip))) {
            let reason = format!(
                "not in peer allowlist (set BBX_PEER_ALLOW=any, or add {ip} to BBX_PEER_ALLOW)"
            );
            note_reject(role, ip, &reason, &mut rejected, &mut last);
            continue;
        }
        let Ok(handle) = s.try_clone() else { continue };
        if pending.len() >= MAX_PENDING {
            if let Some((_, old)) = pending.pop_front() {
                let _ = old.shutdown(std::net::Shutdown::Both);
            }
        }
        next += 1;
        let n = next;
        pending.push_back((n, handle));
        tune(&s, wnd);
        let (tx, psk) = (tx.clone(), *psk);
        thread::spawn(move || {
            let _ = tx.send((n, ip, handshake_accept(s, h, &psk, &session)));
        });
    }
    Ok(slots.into_iter().map(|s| s.expect("filled")).collect())
}

/// Whether the peer closed its side, even if unread data is still queued.
fn hung_up(s: &TcpStream) -> bool {
    use std::os::unix::io::AsRawFd;
    #[cfg(target_os = "linux")]
    const GONE: libc::c_short = libc::POLLRDHUP;
    #[cfg(not(target_os = "linux"))]
    const GONE: libc::c_short = 0;
    let mut p = libc::pollfd { fd: s.as_raw_fd(), events: GONE, revents: 0 };
    // SAFETY: one valid pollfd, and a zero timeout returns at once.
    let n = unsafe { libc::poll(&mut p, 1, 0) };
    n > 0 && p.revents & (GONE | libc::POLLHUP | libc::POLLERR) != 0
}

/// Bytes written to `s` that the peer has not confirmed yet.
pub(crate) fn unconfirmed(s: &TcpStream) -> u64 {
    use std::os::unix::io::AsRawFd;
    let mut n: libc::c_int = 0;
    // SAFETY: a valid fd, and TIOCOUTQ writes one c_int.
    let r = unsafe { libc::ioctl(s.as_raw_fd(), libc::TIOCOUTQ, &mut n) };
    if r == 0 { n.max(0) as u64 } else { 0 }
}

/// Buffers, and limits so the kernel reports a dead connection even when we only wait.
pub(crate) fn tune(s: &TcpStream, wnd: usize) {
    use std::os::unix::io::AsRawFd;
    let _ = s.set_nodelay(true);
    let set = |level: libc::c_int, name: libc::c_int, v: libc::c_int| {
        // SAFETY: valid fd and a c_int option value.
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                level,
                name,
                &v as *const _ as *const libc::c_void,
                std::mem::size_of_val(&v) as libc::socklen_t,
            );
        }
    };
    let wnd = wnd.min(libc::c_int::MAX as usize) as libc::c_int;
    set(libc::SOL_SOCKET, libc::SO_RCVBUF, wnd);
    set(libc::SOL_SOCKET, libc::SO_SNDBUF, wnd);
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    #[cfg(target_os = "linux")]
    {
        let ms = io_timeout().as_millis().min(libc::c_int::MAX as u128) as libc::c_int;
        set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
        set(libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, ms);
    }
}
