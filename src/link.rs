//! One authenticated connection: BBX3 handshake, sealed records, and shared failure state.
//! See SPEC.md sections 2 to 4.

use crate::net::{io_timeout, HANDSHAKE_TIMEOUT};
use crate::util::ct_eq;
use crate::{MAGIC, MAX_BODY};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Blocking socket calls return this often so a thread notices that the session failed.
pub(crate) const TICK: Duration = Duration::from_millis(250);
/// After a failure, keep reading control this long: the peer's own reason may still be in flight.
const LAST_WORDS: Duration = Duration::from_millis(1500);
const TAG_LEN: usize = 16;
const HELLO_LEN: usize = 4 + 4 + 4 + 4 + 32 + 32;
const REPLY_LEN: usize = 4 + 32 + 32;

const HELLO_CRYPT: u32 = 1;
const HELLO_DIALER_IS_SOURCE: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Our own error, or one a new connection will not fix.
    Local,
    /// The connection broke. A retry can resume.
    Net,
    /// The peer reported it. `true` when the peer called it a connection problem.
    Peer(bool),
    /// The session worked but some files did not copy. Already reported one by one.
    Files,
}

#[derive(Clone, Debug)]
pub(crate) struct Fail {
    pub(crate) msg: String,
    pub(crate) kind: Kind,
}

impl Fail {
    pub(crate) fn local(msg: impl Into<String>) -> Self {
        Fail { msg: msg.into(), kind: Kind::Local }
    }
    pub(crate) fn net(msg: impl Into<String>) -> Self {
        Fail { msg: msg.into(), kind: Kind::Net }
    }
    pub(crate) fn retryable(&self) -> bool {
        matches!(self.kind, Kind::Net | Kind::Peer(true))
    }
}

impl From<String> for Fail {
    fn from(msg: String) -> Self {
        Fail::local(msg)
    }
}

impl From<&str> for Fail {
    fn from(msg: &str) -> Self {
        Fail::local(msg)
    }
}

/// A connection that finished the handshake.
#[derive(Debug)]
pub(crate) struct Conn {
    pub(crate) sock: TcpStream,
    send_key: [u8; 32],
    recv_key: [u8; 32],
}

/// What both ends must agree on before any record is sent.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Hello {
    pub(crate) streams: usize,
    pub(crate) crypt: bool,
    pub(crate) dialer_is_source: bool,
}

impl Hello {
    fn flags(&self) -> u32 {
        (if self.crypt { HELLO_CRYPT } else { 0 })
            | (if self.dialer_is_source { HELLO_DIALER_IS_SOURCE } else { 0 })
    }
}

pub(crate) fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("getrandom");
    b
}

fn mac(purpose: &str, psk: &[u8; 32], transcript: &[u8]) -> [u8; 32] {
    let k = blake3::derive_key(purpose, psk);
    *blake3::keyed_hash(&k, transcript).as_bytes()
}

const CTX_ACCEPT: &str = "bbx 3 handshake accepter proof";
const CTX_DIAL: &str = "bbx 3 handshake dialer proof";
const CTX_TO_ACCEPTER: &str = "bbx 3 traffic dialer to accepter";
const CTX_TO_DIALER: &str = "bbx 3 traffic accepter to dialer";

/// `until` bounds the whole handshake, so sending one byte at a time does not stretch it.
fn hs_read(s: &mut TcpStream, buf: &mut [u8], what: &str, until: Instant) -> Result<(), Fail> {
    let mut n = 0;
    while n < buf.len() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Fail::net("handshake timed out"));
        }
        // Also replaces the short accept timeout that a new socket inherits.
        let _ = s.set_read_timeout(Some(left));
        match s.read(&mut buf[n..]) {
            Ok(0) => return Err(Fail::net(format!("{what}: connection closed"))),
            Ok(k) => n += k,
            Err(e) => match e.kind() {
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted => {}
                _ => return Err(Fail::net(format!("{what}: {e}"))),
            },
        }
    }
    Ok(())
}

/// Dialer side. `session` is the same for every stream of one session.
/// Returns the connection and the accepter's session value.
pub(crate) fn handshake_dial(
    mut s: TcpStream,
    id: u32,
    h: Hello,
    psk: &[u8; 32],
    session: &[u8; 32],
) -> Result<(Conn, [u8; 32]), Fail> {
    let until = Instant::now() + HANDSHAKE_TIMEOUT;
    let _ = s.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let mut t = Vec::with_capacity(HELLO_LEN + REPLY_LEN);
    t.extend_from_slice(MAGIC);
    t.extend_from_slice(&h.flags().to_le_bytes());
    t.extend_from_slice(&(h.streams as u32).to_le_bytes());
    t.extend_from_slice(&id.to_le_bytes());
    t.extend_from_slice(session);
    t.extend_from_slice(&random32());
    s.write_all(&t).map_err(|e| Fail::net(format!("handshake send: {e}")))?;

    let mut reply = [0u8; REPLY_LEN + 32];
    if let Err(f) = hs_read(&mut s, &mut reply, "handshake read", until) {
        // A refusal closes the connection without a reason, so name the likely ones.
        return Err(if f.msg.contains("timed out") {
            f
        } else {
            Fail::local(
                "peer refused the handshake: different -s, -e/-E or role, it runs bbx 1.x, \
                 or the connection dropped",
            )
        });
    }
    if &reply[..4] != MAGIC {
        return Err(Fail::local("peer does not speak BBX3; install bbx 2.0 on both ends"));
    }
    t.extend_from_slice(&reply[..REPLY_LEN]);
    if !ct_eq(&reply[REPLY_LEN..], &mac(CTX_ACCEPT, psk, &t)) {
        return Err(Fail::local("wrong session key"));
    }
    s.write_all(&mac(CTX_DIAL, psk, &t))
        .map_err(|e| Fail::net(format!("handshake send: {e}")))?;
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&reply[4..36]);
    Ok((
        Conn {
            sock: s,
            send_key: mac(CTX_TO_ACCEPTER, psk, &t),
            recv_key: mac(CTX_TO_DIALER, psk, &t),
        },
        peer,
    ))
}

/// Accepter side. Returns the connection, its stream id, and the dialer's session value.
pub(crate) fn handshake_accept(
    mut s: TcpStream,
    h: Hello,
    psk: &[u8; 32],
    session: &[u8; 32],
) -> Result<(Conn, usize, [u8; 32]), Fail> {
    let until = Instant::now() + HANDSHAKE_TIMEOUT;
    let _ = s.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let mut t = vec![0u8; HELLO_LEN];
    hs_read(&mut s, &mut t[..4], "handshake read", until)?;
    if &t[..4] != MAGIC {
        let first = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
        return Err(Fail::local(if first < 64 {
            "peer runs bbx 1.x; install bbx 2.0 on both ends".to_string()
        } else {
            "peer does not speak BBX3".to_string()
        }));
    }
    hs_read(&mut s, &mut t[4..], "handshake read", until)?;
    let word = |i: usize| u32::from_le_bytes([t[i], t[i + 1], t[i + 2], t[i + 3]]);
    let (flags, streams, id) = (word(4), word(8) as usize, word(12) as usize);
    if flags != h.flags() {
        return Err(Fail::local(if (flags ^ h.flags()) & HELLO_CRYPT != 0 {
            "encryption mismatch: one end has -e and the other -E"
        } else {
            "both ends have the same role; one must be sink and the other source"
        }));
    }
    if streams != h.streams {
        return Err(Fail::local(format!("stream count mismatch: here {}, peer {streams}", h.streams)));
    }
    if id >= streams {
        return Err(Fail::local(format!("bad stream id {id}")));
    }
    let mut dial_session = [0u8; 32];
    dial_session.copy_from_slice(&t[16..48]);

    t.extend_from_slice(MAGIC);
    t.extend_from_slice(session);
    t.extend_from_slice(&random32());
    let mut reply = t[HELLO_LEN..].to_vec();
    reply.extend_from_slice(&mac(CTX_ACCEPT, psk, &t));
    s.write_all(&reply).map_err(|e| Fail::net(format!("handshake send: {e}")))?;

    let mut proof = [0u8; 32];
    hs_read(&mut s, &mut proof, "peer left the handshake (wrong key?)", until)?;
    if !ct_eq(&proof, &mac(CTX_DIAL, psk, &t)) {
        return Err(Fail::local("wrong session key"));
    }
    Ok((
        Conn {
            sock: s,
            send_key: mac(CTX_TO_DIALER, psk, &t),
            recv_key: mac(CTX_TO_ACCEPTER, psk, &t),
        },
        id,
        dial_session,
    ))
}

/// Failure state shared by every thread of a session.
pub(crate) struct Link {
    socks: Vec<TcpStream>,
    failed: AtomicBool,
    err: Mutex<Option<(Fail, Instant)>>,
}

impl Link {
    /// Bytes this side wrote that are still on their way.
    pub(crate) fn unconfirmed(&self) -> u64 {
        self.socks.iter().map(crate::net::unconfirmed).sum()
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Record the first failure and stop the data streams. Control stays open so both
    /// ends can still exchange the reason. The peer's reason replaces a plain broken
    /// connection, which is usually only its symptom.
    pub(crate) fn fail(&self, f: Fail) {
        let mut e = self.err.lock().unwrap_or_else(|p| p.into_inner());
        match &*e {
            None => *e = Some((f, Instant::now())),
            Some((old, at)) if old.kind == Kind::Net && matches!(f.kind, Kind::Peer(_)) => {
                *e = Some((f, *at));
            }
            Some(_) => return,
        }
        self.failed.store(true, Ordering::Release);
        for s in self.socks.iter().skip(1) {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    pub(crate) fn error(&self) -> Option<Fail> {
        self.err.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|e| e.0.clone())
    }

    fn grace_over(&self) -> bool {
        self.err
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|e| e.1.elapsed() > LAST_WORDS)
    }

    pub(crate) fn close_control_write(&self) {
        let _ = self.socks[0].shutdown(Shutdown::Write);
    }

    /// A stream that is only written to does not report that it died, so ask.
    pub(crate) fn check_sockets(&self) {
        for (i, s) in self.socks.iter().enumerate() {
            if let Ok(Some(e)) = s.take_error() {
                self.fail(Fail::net(format!("stream {i}: {e}")));
            }
        }
    }

    /// Fails the session if the calling thread panics, so the others do not wait forever.
    pub(crate) fn guard(&self) -> PanicGuard<'_> {
        PanicGuard(self)
    }
}

pub(crate) struct PanicGuard<'a>(&'a Link);

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.fail(Fail::local("internal error (thread panicked)"));
        }
    }
}

pub(crate) struct SendHalf {
    sock: TcpStream,
    id: usize,
    cipher: Option<ChaCha20Poly1305>,
    counter: u64,
    buf: Vec<u8>,
    link: Arc<Link>,
}

pub(crate) struct RecvHalf {
    sock: TcpStream,
    id: usize,
    cipher: Option<ChaCha20Poly1305>,
    counter: u64,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    link: Arc<Link>,
}

type Opened = (Arc<Link>, Vec<SendHalf>, Vec<RecvHalf>);

/// Split connections into sending and receiving halves that share one failure state.
pub(crate) fn open_link(
    conns: Vec<Conn>,
    crypt: bool,
) -> Result<Opened, Fail> {
    let dup = |s: &TcpStream| s.try_clone().map_err(|e| Fail::local(format!("socket: {e}")));
    let mut socks = Vec::new();
    for c in &conns {
        let _ = c.sock.set_read_timeout(Some(TICK));
        let _ = c.sock.set_write_timeout(Some(TICK));
        socks.push(dup(&c.sock)?);
    }
    let link = Arc::new(Link { socks, failed: AtomicBool::new(false), err: Mutex::new(None) });
    let cipher = |k: &[u8; 32]| crypt.then(|| ChaCha20Poly1305::new(k.into()));
    let mut tx = Vec::new();
    let mut rx = Vec::new();
    for (id, c) in conns.into_iter().enumerate() {
        tx.push(SendHalf {
            sock: dup(&c.sock)?,
            id,
            cipher: cipher(&c.send_key),
            counter: 0,
            buf: Vec::with_capacity(4 + 1 + MAX_BODY + TAG_LEN),
            link: Arc::clone(&link),
        });
        rx.push(RecvHalf {
            sock: c.sock,
            id,
            cipher: cipher(&c.recv_key),
            counter: 0,
            buf: vec![0u8; 2 * (4 + 1 + MAX_BODY + TAG_LEN)],
            start: 0,
            end: 0,
            link: Arc::clone(&link),
        });
    }
    Ok((link, tx, rx))
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&n)
}

fn aborted() -> Fail {
    Fail::net("session stopped")
}

impl SendHalf {
    /// Send one record. `body` may come in parts, so file data needs no extra copy step.
    pub(crate) fn send(&mut self, ty: u8, parts: &[&[u8]]) -> Result<(), Fail> {
        self.send_until(ty, parts, None)
    }

    /// Last message of a failing session: ignores the failed flag, but gives up quickly.
    pub(crate) fn send_last(&mut self, ty: u8, parts: &[&[u8]]) -> Result<(), Fail> {
        self.send_until(ty, parts, Some(Instant::now() + Duration::from_secs(1)))
    }

    fn send_until(&mut self, ty: u8, parts: &[&[u8]], last: Option<Instant>) -> Result<(), Fail> {
        let body: usize = parts.iter().map(|p| p.len()).sum();
        if body > MAX_BODY {
            return Err(Fail::local(format!("record too large: {body}")));
        }
        let tag = if self.cipher.is_some() { TAG_LEN } else { 0 };
        let len = ((1 + body + tag) as u32).to_le_bytes();
        self.buf.clear();
        self.buf.extend_from_slice(&len);
        self.buf.push(ty);
        for p in parts {
            self.buf.extend_from_slice(p);
        }
        if let Some(c) = &self.cipher {
            let t = c
                .encrypt_in_place_detached(&nonce(self.counter), &len, &mut self.buf[4..])
                .map_err(|_| Fail::local("encrypt failed"))?;
            self.buf.extend_from_slice(&t);
        }
        self.counter += 1;

        let limit = io_timeout();
        let mut put = 0;
        let mut moved = Instant::now();
        while put < self.buf.len() {
            if last.is_none() && self.link.failed() {
                return Err(aborted());
            }
            match self.sock.write(&self.buf[put..]) {
                Ok(0) => return Err(Fail::net(format!("stream {} closed", self.id))),
                Ok(n) => {
                    put += n;
                    moved = Instant::now();
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if last.is_some_and(|d| Instant::now() >= d) {
                        return Err(aborted());
                    }
                    if moved.elapsed() >= limit {
                        return Err(Fail::net(format!(
                            "stream {} write timed out after {}s (peer stalled or dead)",
                            self.id,
                            limit.as_secs()
                        )));
                    }
                }
                Err(e) => return Err(Fail::net(format!("stream {} write: {e}", self.id))),
            }
        }
        Ok(())
    }
}

impl RecvHalf {
    /// Read more bytes. Waiting between records is normal on a data stream; control
    /// must stay active because the peer sends keep-alives on it.
    fn fill(&mut self) -> Result<(), Fail> {
        let limit = io_timeout();
        let mid_record = self.end > self.start;
        let since = Instant::now();
        if self.start > 0 && self.buf.len() - self.end < self.buf.len() / 2 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        loop {
            if self.link.failed() && (self.id != 0 || self.link.grace_over()) {
                return Err(aborted());
            }
            match self.sock.read(&mut self.buf[self.end..]) {
                Ok(0) => return Err(Fail::net("connection closed by peer")),
                Ok(n) => {
                    self.end += n;
                    return Ok(());
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if (mid_record || self.id == 0) && since.elapsed() >= limit {
                        return Err(Fail::net(format!(
                            "stream {} read timed out after {}s (peer stalled or dead)",
                            self.id,
                            limit.as_secs()
                        )));
                    }
                }
                Err(e) => return Err(Fail::net(format!("stream {} read: {e}", self.id))),
            }
        }
    }

    /// Next record: its type and body.
    pub(crate) fn recv(&mut self) -> Result<(u8, &[u8]), Fail> {
        while self.end - self.start < 4 {
            self.fill()?;
        }
        let mut len4 = [0u8; 4];
        len4.copy_from_slice(&self.buf[self.start..self.start + 4]);
        let len = u32::from_le_bytes(len4) as usize;
        let tag = if self.cipher.is_some() { TAG_LEN } else { 0 };
        if len < 1 + tag || len > 1 + MAX_BODY + tag {
            return Err(Fail::local(format!("stream {}: bad record length {len}", self.id)));
        }
        while self.end - self.start < 4 + len {
            self.fill()?;
        }
        let from = self.start + 4;
        self.start = from + len;
        let (msg, t) = self.buf[from..from + len].split_at_mut(len - tag);
        if let Some(c) = &self.cipher {
            c.decrypt_in_place_detached(&nonce(self.counter), &len4, msg, Tag::from_slice(t))
                .map_err(|_| Fail::local("record failed authentication (corrupt or tampered)"))?;
        }
        self.counter += 1;
        Ok((msg[0], &msg[1..]))
    }
}
