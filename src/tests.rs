//! In-crate tests: handshake, records, hostile peers, and internal helpers.
use crate::cli::{parse_flags, parse_key, parse_port_range};
use crate::commands::{is_remote_spec, split_host_path};
use crate::dest::{components, is_partial_name, partial_name, Dest};
use crate::link::*;
use crate::msg::{self, printable, Enc};
use crate::net::*;
use crate::progress::{json_str, Report};
use crate::sink::{run_sink, SinkOpts};
use crate::source::{list, run_source, SourceOpts};
use crate::ssh::*;
use crate::{CHUNK, DATA_LEN, MAGIC, MAX_BODY};
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const KEY: [u8; 32] = [7; 32];
const HELLO: Hello = Hello { streams: 2, crypt: true, dialer_is_source: true };

fn socks() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    (a, l.accept().unwrap().0)
}

type Dialed = Result<(Conn, [u8; 32]), Fail>;
type Accepted = Result<(Conn, usize, [u8; 32]), Fail>;

fn shake(
    dial: (Hello, u32, [u8; 32]),
    accept: (Hello, [u8; 32]),
) -> (Dialed, Accepted) {
    let (a, b) = socks();
    let t = thread::spawn(move || handshake_accept(b, accept.0, &accept.1, &[2; 32]));
    let d = handshake_dial(a, dial.1, dial.0, &dial.2, &[1; 32]);
    (d, t.join().unwrap())
}

/// `n` connected streams: (dialer side, accepter side).
fn conns(n: usize, crypt: bool) -> (Vec<Conn>, Vec<Conn>) {
    let h = Hello { streams: n, crypt, dialer_is_source: true };
    (0..n)
        .map(|i| {
            let (d, a) = shake((h, i as u32, KEY), (h, KEY));
            (d.unwrap().0, a.unwrap().0)
        })
        .unzip()
}

#[test]
fn handshake_agrees_on_session_and_id() {
    let (d, a) = shake((HELLO, 1, KEY), (HELLO, KEY));
    assert_eq!(d.unwrap().1, [2; 32]);
    let (_, id, dialer) = a.unwrap();
    assert_eq!((id, dialer), (1, [1; 32]));
}

#[test]
fn handshake_refuses_mismatches() {
    let cases = [
        (HELLO, 0, [8; 32], "", "wrong key"),
        (Hello { crypt: false, ..HELLO }, 0, KEY, "refused the handshake", "encryption mismatch"),
        (Hello { dialer_is_source: false, ..HELLO }, 0, KEY, "refused", "same role"),
        (Hello { streams: 3, ..HELLO }, 0, KEY, "refused", "stream count mismatch"),
        (HELLO, 2, KEY, "refused", "bad stream id"),
    ];
    for (h, id, key, dial_says, accept_says) in cases {
        let (d, a) = shake((h, id, key), (HELLO, KEY));
        let (d, a) = (d.unwrap_err(), a.unwrap_err());
        assert!(d.msg.contains(dial_says), "{}", d.msg);
        assert!(a.msg.contains(accept_says), "{}", a.msg);
        if key != KEY {
            assert_eq!(d.msg, "wrong session key");
        }
        assert!(!d.retryable(), "{}", d.msg);
    }
}

#[test]
fn a_recorded_handshake_cannot_be_replayed() {
    // Record everything an honest dialer sends.
    let (a, b) = socks();
    let (mut to_accepter, accepter) = socks();
    let t = thread::spawn(move || handshake_accept(accepter, HELLO, &KEY, &[2; 32]));
    let d = thread::spawn(move || handshake_dial(a, 0, HELLO, &KEY, &[1; 32]));
    let mut b = b;
    let mut sent = vec![0u8; 80];
    b.read_exact(&mut sent).unwrap();
    to_accepter.write_all(&sent).unwrap();
    let mut reply = [0u8; 100];
    to_accepter.read_exact(&mut reply).unwrap();
    b.write_all(&reply).unwrap();
    let mut proof = [0u8; 32];
    b.read_exact(&mut proof).unwrap();
    to_accepter.write_all(&proof).unwrap();
    assert!(d.join().unwrap().is_ok() && t.join().unwrap().is_ok(), "the relayed original works");

    let (mut again, accepter) = socks();
    let t = thread::spawn(move || handshake_accept(accepter, HELLO, &KEY, &[2; 32]));
    again.write_all(&sent).unwrap();
    again.write_all(&proof).unwrap();
    assert_eq!(t.join().unwrap().unwrap_err().msg, "wrong session key");
}

#[test]
fn a_1x_peer_is_named() {
    let (mut old, b) = socks();
    old.write_all(&3u32.to_le_bytes()).unwrap();
    let e = handshake_accept(b, HELLO, &KEY, &[2; 32]).unwrap_err();
    assert!(e.msg.contains("1.x"), "{}", e.msg);

    // A 1.x listener reads four bytes, finds a bad stream id, and hangs up.
    let (a, mut old) = socks();
    let t = thread::spawn(move || {
        let mut b = [0u8; 4];
        old.read_exact(&mut b).unwrap();
        assert_eq!(&b, MAGIC);
    });
    let e = handshake_dial(a, 0, HELLO, &KEY, &[1; 32]).unwrap_err();
    assert!(e.msg.contains("1.x"), "{}", e.msg);
    t.join().unwrap();
}

#[test]
fn streams_of_two_sessions_do_not_mix() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = thread::spawn(move || accept_streams(&l, 65536, "sink", HELLO, &KEY, None));
    let dial = |id, session: [u8; 32]| {
        handshake_dial(TcpStream::connect(addr).unwrap(), id, HELLO, &KEY, &session)
    };
    let _first = dial(0, [1; 32]).unwrap();
    thread::sleep(Duration::from_millis(200));
    let _other = dial(1, [9; 32]).unwrap();
    let _dup = dial(0, [1; 32]).unwrap();
    thread::sleep(Duration::from_millis(200));
    let _second = dial(1, [1; 32]).unwrap();
    assert_eq!(t.join().unwrap().unwrap().len(), 2);
}

/// Accepted sockets inherit the listener's short poll timeout; it must not apply to peers.
#[test]
fn a_slow_link_can_finish_the_handshake() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = Hello { streams: 1, ..HELLO };
    let t = thread::spawn(move || accept_streams(&l, 65536, "sink", h, &KEY, None));
    // The timeout is inherited when the connection is made, so let the accept loop set it first.
    thread::sleep(Duration::from_millis(200));
    let s = TcpStream::connect(addr).unwrap();
    thread::sleep(Duration::from_millis(600));
    let (_c, _) = handshake_dial(s, 0, h, &KEY, &[1; 32]).unwrap();
    assert_eq!(t.join().unwrap().unwrap().len(), 1);
}

#[test]
fn accept_stops_when_the_dialer_leaves() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(accept_streams(&l, 65536, "sink", HELLO, &KEY, None)));
    let s = TcpStream::connect(addr).unwrap();
    drop(handshake_dial(s, 0, HELLO, &KEY, &[1; 32]).unwrap());
    let f = rx.recv_timeout(Duration::from_secs(5)).expect("still waiting").unwrap_err();
    assert!(f.retryable() && f.msg.contains("peer left"), "{}", f.msg);
}

#[test]
fn records_round_trip_both_ways() {
    for crypt in [true, false] {
        let (d, a) = conns(1, crypt);
        let (_l1, mut dtx, mut drx) = open_link(d, crypt).unwrap();
        let (_l2, mut atx, mut arx) = open_link(a, crypt).unwrap();
        let big = vec![5u8; MAX_BODY];
        let t = thread::spawn(move || {
            for i in 0..50u8 {
                dtx[0].send(i, &[&[i], &big[1..]]).unwrap();
            }
            dtx[0].send(99, &[]).unwrap();
            assert!(dtx[0].send(1, &[&[0; MAX_BODY], b"x"]).is_err(), "too large");
            let (ty, body) = drx[0].recv().unwrap();
            assert_eq!((ty, body), (1, &b"back"[..]));
        });
        for i in 0..50u8 {
            let (ty, body) = arx[0].recv().unwrap();
            assert_eq!((ty, body.len(), body[0]), (i, MAX_BODY, i));
        }
        assert_eq!(arx[0].recv().unwrap(), (99, &[][..]));
        atx[0].send(1, &[b"back"]).unwrap();
        t.join().unwrap();
    }
}

/// Send two records, let `change` edit the raw bytes, and return what the receiver says.
fn tampered(change: impl Fn(&mut Vec<u8>, usize)) -> Fail {
    let (d, a) = conns(1, true);
    let (mitm_in, mitm_out) = socks();
    let mut a = a;
    // The accepter reads from a relay instead of the dialer.
    let real = std::mem::replace(&mut a[0].sock, mitm_out);
    let (_l1, mut tx, _rx) = open_link(d, true).unwrap();
    let (_l2, _tx, mut rx) = open_link(a, true).unwrap();
    tx[0].send(1, &[b"first record"]).unwrap();
    tx[0].send(2, &[b"other record"]).unwrap();
    let mut raw = vec![0u8; 2 * (4 + 1 + 12 + 16)];
    let mut real = real;
    real.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    real.read_exact(&mut raw).unwrap();
    let one = raw.len() / 2;
    change(&mut raw, one);
    let mut w = mitm_in;
    w.write_all(&raw).unwrap();
    drop(w);
    loop {
        match rx[0].recv() {
            Ok(_) => {}
            Err(f) => return f,
        }
    }
}

#[test]
fn tampered_records_are_rejected() {
    let bad = "failed authentication";
    assert!(tampered(|r, _| r[8] ^= 1).msg.contains(bad), "content or type");
    assert!(tampered(|r, _| r[4] ^= 1).msg.contains(bad), "type");
    assert!(tampered(|r, one| r.rotate_left(one)).msg.contains(bad), "reordered");
    assert!(tampered(|r, one| r.copy_within(..one, one)).msg.contains(bad), "repeated");
    assert!(tampered(|r, _| r[..4].fill(0xff)).msg.contains("bad record length"), "oversized");
    assert!(tampered(|r, _| r[..4].fill(0)).msg.contains("bad record length"), "empty");
    let f = tampered(|r, _| r.truncate(40));
    assert!(f.retryable() && f.msg.contains("closed"), "{}", f.msg);
}

// --- a hand-driven source against the real sink ---

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("bbx-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sink_opts(tree: bool) -> SinkOpts {
    SinkOpts {
        check: true,
        compare: false,
        fresh: false,
        preserve: false,
        verify: false,
        lock_wait: Duration::ZERO,
        name: "out".into(),
        report: Report { agent: true, tree, crypt: true, ..Default::default() },
    }
}

fn file_msg(id: u64, size: u64, rel: &[u8]) -> Vec<u8> {
    Enc::default().u64(id).u64(size).u32(0o644).i64(0).u32(0).bytes(rel).0
}

fn list_msg(tree: bool) -> Vec<u8> {
    let f = msg::LIST_HASHED | if tree { msg::LIST_TREE } else { 0 };
    Enc::default().u8(f).u64(0).u64(0).0
}

/// Run the sink against `script` and return the sink's result.
fn against_sink(
    dir: &std::path::Path,
    tree: bool,
    script: impl FnOnce(&mut SendHalf, &mut RecvHalf),
) -> Result<(), Fail> {
    let (d, a) = conns(1, true);
    for c in d.iter().chain(&a) {
        tune(&c.sock, 64 * 1024);
    }
    let dest = if tree { Dest::tree(dir) } else { Dest::one(&dir.join("out")) }.unwrap();
    let t = thread::spawn(move || run_sink(a, dest, sink_opts(tree)));
    let (_l, mut tx, mut rx) = open_link(d, true).unwrap();
    script(&mut tx[0], &mut rx[0]);
    drop((tx, rx, _l));
    t.join().unwrap()
}

fn next(rx: &mut RecvHalf) -> (u8, Vec<u8>) {
    loop {
        let (ty, b) = rx.recv().unwrap();
        if ty != msg::PING {
            return (ty, b.to_vec());
        }
    }
}

#[test]
fn hostile_paths_never_leave_the_folder() {
    let t = Tmp::new("hostile");
    let root = t.0.join("in/dst");
    std::fs::create_dir_all(&root).unwrap();
    std::os::unix::fs::symlink(&t.0, root.join("link")).unwrap();
    let bad: [&[u8]; 9] = [
        b"../escape", b"/tmp/bbx-escape", b"a/../../escape", b"a//b", b"./x", b"..", b"link/escape",
        b"nul\0", b"a/.x.bbx.partial",
    ];
    let r = against_sink(&root, true, |tx, rx| {
        tx.send(msg::LIST, &[&list_msg(true)]).unwrap();
        for (i, p) in bad.iter().enumerate() {
            // Alternate files and folders: both create things.
            for (id, dir) in [(2 * i as u64, false), (2 * i as u64 + 1, true)] {
                if dir {
                    let b = Enc::default().u64(id).u32(0o755).bytes(p).0;
                    tx.send(msg::DIR, &[&b]).unwrap();
                } else {
                    tx.send(msg::FILE, &[&file_msg(id, 0, p)]).unwrap();
                    let end = Enc::default().u64(id).u8(0).0;
                    tx.send(msg::FILE_END, &[&end]).unwrap();
                }
                let (ty, b) = next(rx);
                assert_eq!(ty, msg::FILE_DONE);
                // A folder may legally be called like a partial file.
                if !(dir && p.ends_with(b".partial")) {
                    assert_eq!(b[8], msg::DONE_FAILED, "{:?} dir={dir}", printable(p));
                }
            }
        }
        tx.send(msg::FILES_END, &[&(2 * bad.len() as u64).to_le_bytes()]).unwrap();
        tx.send(msg::BYE, &[]).unwrap();
        while next(rx).0 != msg::BYE {}
    });
    assert_eq!(r.unwrap_err().kind, Kind::Files);
    let names: Vec<_> = std::fs::read_dir(&t.0).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, ["in"], "nothing next to the destination");
    assert_eq!(std::fs::read_dir(t.0.join("in")).unwrap().count(), 1);
}

#[test]
fn a_folder_swapped_for_a_link_mid_run_is_not_followed() {
    let t = Tmp::new("swap");
    let (root, outside) = (t.0.join("dst"), t.0.join("outside"));
    std::fs::create_dir_all(root.join("a")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let r = against_sink(&root, true, |tx, rx| {
        tx.send(msg::LIST, &[&list_msg(true)]).unwrap();
        tx.send(msg::FILE, &[&file_msg(0, 3, b"a/f")]).unwrap();
        assert_eq!(next(rx).0, msg::WANT);
        std::fs::rename(root.join("a"), root.join("b")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a")).unwrap();
        let (id, off) = (0u64.to_le_bytes(), 0u64.to_le_bytes());
        tx.send(msg::DATA, &[&id, &off, b"abc"]).unwrap();
        tx.send(msg::CHUNK_END, &[&id, &off, blake3::hash(b"abc").as_bytes()]).unwrap();
        assert_eq!(next(rx).1[8], msg::DONE_FAILED);
        tx.send(msg::FILES_END, &[&1u64.to_le_bytes()]).unwrap();
        tx.send(msg::BYE, &[]).unwrap();
    });
    assert!(r.is_err());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn protocol_violations_end_the_session() {
    type Script = fn(&mut SendHalf);
    fn data(tx: &mut SendHalf, off: u64, b: &[u8]) {
        let _ = tx.send(msg::DATA, &[&[0; 8], &off.to_le_bytes(), b]);
    }
    fn end(tx: &mut SendHalf, idx: u64, h: &[u8]) {
        let _ = tx.send(msg::CHUNK_END, &[&[0; 8], &idx.to_le_bytes(), h]);
    }
    let cases: [(&str, Script); 8] = [
        ("not aligned", |tx| data(tx, 5, b"x")),
        ("not asked for", |tx| data(tx, 9 * CHUNK as u64, b"x")),
        ("out of order", |tx| {
            data(tx, 0, b"xx");
            data(tx, 1, b"x")
        }),
        ("cut short", |tx| {
            data(tx, 0, b"xx");
            end(tx, 0, &[0; 32])
        }),
        ("without data", |tx| end(tx, 0, &[0; 32])),
        ("not offered", |tx| {
            let _ = tx.send(msg::HASH, &[&[0; 8], &[0; 8], &[0; 32]]);
        }),
        ("before every file", |tx| {
            let _ = tx.send(msg::BYE, &[]);
        }),
        ("bad file id", |tx| {
            let _ = tx.send(msg::FILE, &[&file_msg(7, 1, b"")]);
        }),
    ];
    for (want, script) in cases {
        let t = Tmp::new("violate");
        std::fs::write(t.0.join("out"), b"previous").unwrap();
        let r = against_sink(&t.0, false, |tx, rx| {
            tx.send(msg::LIST, &[&list_msg(false)]).unwrap();
            tx.send(msg::FILE, &[&file_msg(0, 2 * CHUNK as u64, b"")]).unwrap();
            assert_eq!(next(rx).0, msg::WANT);
            script(tx);
            // The reason reaches the peer before the connection closes.
            let (ty, b) = next(rx);
            assert_eq!(ty, msg::ERROR);
            assert!(printable(&b[1..]).contains(want), "{want}: {}", printable(&b));
        });
        assert!(r.unwrap_err().msg.contains(want));
        assert_eq!(std::fs::read(t.0.join("out")).unwrap(), b"previous");
    }
}

#[test]
fn a_damaged_chunk_fails_the_file() {
    let t = Tmp::new("damaged");
    let r = against_sink(&t.0, false, |tx, rx| {
        tx.send(msg::LIST, &[&list_msg(false)]).unwrap();
        tx.send(msg::FILE, &[&file_msg(0, 1, b"")]).unwrap();
        assert_eq!(next(rx).0, msg::WANT);
        tx.send(msg::DATA, &[&[0; 8], &[0; 8], b"x"]).unwrap();
        tx.send(msg::CHUNK_END, &[&[0; 8], &[0; 8], &[1; 32]]).unwrap();
        let (ty, b) = next(rx);
        assert_eq!((ty, b[8]), (msg::FILE_DONE, msg::DONE_FAILED));
        tx.send(msg::FILES_END, &[&1u64.to_le_bytes()]).unwrap();
        tx.send(msg::BYE, &[]).unwrap();
    });
    assert!(r.unwrap_err().msg.contains("checksum mismatch"));
    assert!(!t.0.join("out").exists());
}

/// The sink must not reveal hashes of existing files, nor confirm guesses byte by byte.
#[test]
fn a_source_cannot_probe_existing_files() {
    let t = Tmp::new("probe");
    std::fs::write(t.0.join("out"), b"top secret").unwrap();
    let (d, a) = conns(1, true);
    let dest = Dest::one(&t.0.join("out")).unwrap();
    let o = SinkOpts { compare: true, ..sink_opts(false) };
    let k = thread::spawn(move || run_sink(a, dest, o));
    let (l, mut tx, mut rx) = open_link(d, true).unwrap();
    tx[0].send(msg::LIST, &[&list_msg(false)]).unwrap();
    for (id, size) in [(0u64, 1), (1, 9), (2, 11), (3, 10)] {
        tx[0].send(msg::FILE, &[&file_msg(id, size, b"")]).unwrap();
        let (ty, b) = next(&mut rx[0]);
        // Only the exact size is compared, and then only a range is named, never a hash.
        assert_eq!((ty, b.len()), (if size == 10 { msg::HAVE } else { msg::WANT }, 24), "{size}");
    }
    let id = 3u64.to_le_bytes();
    tx[0].send(msg::HASH, &[&id, &[0; 8], blake3::hash(b"wrong guess").as_bytes()]).unwrap();
    assert_eq!(next(&mut rx[0]).0, msg::WANT, "a wrong hash only makes it ask for the data");
    drop((tx, rx, l));
    assert!(k.join().unwrap().is_err());
    assert_eq!(std::fs::read(t.0.join("out")).unwrap(), b"top secret");
}

#[test]
fn a_source_cannot_choose_modes() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    for preserve in [false, true] {
        let t = Tmp::new("modes");
        let root = t.0.join("dst");
        std::fs::create_dir_all(root.join("mine")).unwrap();
        std::fs::set_permissions(root.join("mine"), PermissionsExt::from_mode(0o700)).unwrap();
        let (d, a) = conns(1, true);
        let dest = Dest::tree(&root).unwrap();
        let k = thread::spawn(move || run_sink(a, dest, SinkOpts { preserve, ..sink_opts(true) }));
        let (_l, mut tx, mut rx) = open_link(d, true).unwrap();
        let all = 0o7777u32;
        tx[0].send(msg::LIST, &[&list_msg(true)]).unwrap();
        let b = Enc::default().u64(0).u32(all).bytes(b"mine").0;
        tx[0].send(msg::DIR, &[&b]).unwrap();
        let b = Enc::default().u64(1).u64(0).u32(all).i64(0).u32(0).bytes(b"f").0;
        tx[0].send(msg::FILE, &[&b]).unwrap();
        tx[0].send(msg::FILE_END, &[&Enc::default().u64(1).u8(0).0]).unwrap();
        for _ in 0..2 {
            assert_eq!(next(&mut rx[0]).1[8], msg::DONE_OK);
        }
        tx[0].send(msg::FILES_END, &[&2u64.to_le_bytes()]).unwrap();
        tx[0].send(msg::BYE, &[]).unwrap();
        assert_eq!(next(&mut rx[0]).0, msg::BYE);
        k.join().unwrap().unwrap();
        assert_eq!(mode(root.join("mine")), if preserve { 0o777 } else { 0o700 });
        assert_eq!(mode(root.join("f")) & 0o7000, 0, "set-id bits are never copied");
    }
}

#[test]
fn unread_replies_do_not_pile_up() {
    let t = Tmp::new("pile");
    let (d, a) = conns(1, true);
    for c in d.iter().chain(&a) {
        tune(&c.sock, 64 * 1024);
    }
    let dest = Dest::tree(&t.0).unwrap();
    let sink = thread::spawn(move || run_sink(a, dest, sink_opts(true)));
    let mut raw = d[0].sock.try_clone().unwrap();
    let (_l, mut tx, _rx) = open_link(d, true).unwrap();
    let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let n = Arc::clone(&sent);
    let peer = thread::spawn(move || {
        tx[0].send(msg::LIST, &[&list_msg(true)]).unwrap();
        // 4 KiB names that are refused, so each reply is about 2 KiB. Nobody reads them.
        loop {
            let b = Enc::default().u64(n.load(Ordering::Relaxed)).u32(0).bytes(&[b'n'; 4000]).0;
            if tx[0].send(msg::DIR, &[&b]).is_err() {
                return;
            }
            n.fetch_add(1, Ordering::Relaxed);
        }
    });
    // Either the sink refuses more, or the kernel stops taking data. It must not go on.
    let (mut last, mut since) = (0, Instant::now());
    while !peer.is_finished() && since.elapsed() < Duration::from_secs(2) {
        let now = sent.load(Ordering::Relaxed);
        assert!(now < 20_000, "the sink keeps taking entries while nobody reads its replies");
        if now != last {
            (last, since) = (now, Instant::now());
        }
        thread::sleep(Duration::from_millis(20));
    }
    // Read now, because a full buffer here would also hold back the hang-up.
    let _ = raw.shutdown(std::net::Shutdown::Write);
    let _ = std::io::copy(&mut raw, &mut std::io::sink());
    peer.join().unwrap();
    assert!(sink.join().unwrap().is_err());
}

/// A folder reaches the disk after its last file was confirmed, so only the goodbye counts.
#[test]
fn a_folder_without_a_goodbye_is_not_a_success() {
    let t = Tmp::new("nobye");
    std::fs::write(t.0.join("f"), b"").unwrap();
    let (d, a) = conns(1, true);
    let l = list(&t.0, true).unwrap();
    let o = SourceOpts {
        check: true,
        rate: 0,
        report: Report { agent: true, tree: true, crypt: true, ..Default::default() },
    };
    let k = thread::spawn(move || run_source(d, l, o));
    let (_l, mut tx, mut rx) = open_link(a, true).unwrap();
    for id in 0..2u64 {
        let b = Enc::default().u64(id).u8(msg::DONE_OK).u64(0).0;
        while !matches!(next(&mut rx[0]).0, msg::DIR | msg::FILE_END) {}
        tx[0].send(msg::FILE_DONE, &[&b]).unwrap();
    }
    while next(&mut rx[0]).0 != msg::BYE {}
    drop((tx, rx, _l));
    assert!(k.join().unwrap().unwrap_err().retryable());
}

#[test]
fn a_source_folder_swapped_for_a_link_is_not_read() {
    let t = Tmp::new("srcswap");
    let (src, dst, secret) = (t.0.join("src"), t.0.join("dst"), t.0.join("secret"));
    std::fs::create_dir_all(src.join("a")).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(src.join("a/f"), b"public").unwrap();
    let l = list(&src, true).unwrap();
    std::fs::rename(src.join("a"), secret.join("a")).unwrap();
    std::os::unix::fs::symlink(secret.join("a"), src.join("a")).unwrap();
    let (d, a) = conns(1, true);
    let dest = Dest::tree(&dst).unwrap();
    let k = thread::spawn(move || run_sink(a, dest, sink_opts(true)));
    let o = SourceOpts {
        check: true,
        rate: 0,
        report: Report { agent: true, tree: true, crypt: true, ..Default::default() },
    };
    assert_eq!(run_source(d, l, o).unwrap_err().kind, Kind::Files);
    assert!(k.join().unwrap().is_err());
    assert!(!dst.join("a/f").exists());
}

#[test]
fn a_huge_claimed_size_is_refused() {
    let t = Tmp::new("huge");
    let r = against_sink(&t.0, false, |tx, rx| {
        tx.send(msg::LIST, &[&list_msg(false)]).unwrap();
        tx.send(msg::FILE, &[&file_msg(0, u64::MAX, b"")]).unwrap();
        assert_eq!(next(rx).0, msg::ERROR);
    });
    assert!(r.unwrap_err().msg.contains("not supported"));
}

/// Thousands of control messages each way, with buffers that hold only a few of them.
#[test]
fn heavy_control_traffic_with_tiny_buffers_does_not_deadlock() {
    let t = Tmp::new("tiny");
    let (src, dst) = (t.0.join("in"), t.0.join("out"));
    std::fs::create_dir(&src).unwrap();
    for i in 0..3000 {
        std::fs::write(src.join(format!("{i:0>60}")), if i % 9 == 0 { "x" } else { "" }).unwrap();
    }
    let (d, a) = conns(2, true);
    for c in d.iter().chain(&a) {
        tune(&c.sock, 4096);
    }
    let dest = Dest::tree(&dst).unwrap();
    let k = thread::spawn(move || run_sink(a, dest, sink_opts(true)));
    let o = SourceOpts {
        check: true,
        rate: 0,
        report: Report { agent: true, tree: true, crypt: true, ..Default::default() },
    };
    run_source(d, list(&src, true).unwrap(), o).unwrap();
    k.join().unwrap().unwrap();
    assert_eq!(std::fs::read_dir(&dst).unwrap().count(), 3000);
}

#[test]
fn path_components_and_partial_names() {
    assert_eq!(components(b"a/b c/d").unwrap().len(), 3);
    for bad in [&b""[..], b"/a", b"a/", b"a//b", b".", b"a/../b", b"x\0y", &[b'a'; 5000]] {
        assert!(components(bad).is_err(), "{bad:?}");
    }
    let p = partial_name(&CString::new("file").unwrap());
    assert_eq!(p.to_bytes(), b".file.bbx.partial");
    let long = CString::new(vec![b'n'; 255]).unwrap();
    let p = partial_name(&long);
    assert!(p.to_bytes().len() <= 255 && is_partial_name(p.to_bytes()));
    assert!(!is_partial_name(b"file.bbx.partial") && !is_partial_name(b".file"));
}

#[test]
fn peer_text_cannot_control_the_terminal() {
    assert_eq!(printable(b"a\x1b[2Jb\n"), "a\\u{1b}[2Jb\\n");
    assert_eq!(json_str("q\"\\\n\u{1b}"), "\"q\\\"\\\\\\u000a\\u001b\"");
    const { assert!(DATA_LEN + 16 <= MAX_BODY) };
}

#[test]
fn flags_keys_and_ports() {
    let f = |a: &[&str]| parse_flags(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let d = f(&["a", "b"]).unwrap();
    assert!(d.check && d.crypt && d.retry == 0 && d.streams == 8 && !d.agent);
    let d = f(&["-C", "-E", "-A", "--fresh", "--verify", "--retry", "3", "--", "-x"]).unwrap();
    assert!(!d.check && !d.crypt && d.compare && d.fresh && d.verify && d.retry == 3);
    assert_eq!(d.rest, ["-x"]);
    assert!(f(&["-s", "65"]).is_err() && f(&["-s", "0"]).is_err() && f(&["-q"]).is_err());
    assert!(parse_key(&"ab".repeat(32)).is_ok());
    assert!(parse_key("xyz").is_err());
    assert!(parse_key(&"é".repeat(32)).is_err());
    assert_eq!(parse_port_range("50000-50010").unwrap(), (50000, 50010));
    assert_eq!(parse_port_range("1000:1001").unwrap(), (1000, 1001));
    assert!(parse_port_range("0-10").is_err() && parse_port_range("20-10").is_err());
    let l = bind_listener("127.0.0.1:0", Some((45000, 45050))).unwrap();
    assert!((45000..=45050).contains(&l.local_addr().unwrap().port()));
}

#[test]
fn remote_specs() {
    for yes in ["user@host:/tmp/x", "[::1]:/tmp/x", "user@[2001:db8::1]:/data", "host:rel"] {
        assert!(is_remote_spec(yes), "{yes}");
    }
    for no in ["/tmp/x", "./a:b", "C:/windows/path", "plain"] {
        assert!(!is_remote_spec(no), "{no}");
    }
    assert_eq!(split_host_path("user@[::1]:/tmp/x").unwrap(), ("user@[::1]", "/tmp/x"));
}

#[test]
fn addresses_and_quoting() {
    assert!(cleartext_allowed("127.0.0.1:9").is_ok() && cleartext_allowed("[::1]").is_ok());
    assert!(cleartext_allowed("0.0.0.0:0").is_err() && cleartext_allowed("10.0.0.1:5").is_err());
    assert!(validate_advertise("10.0.0.1").is_ok() && validate_advertise("host.example").is_ok());
    for bad in ["evil;rm -rf", "a b", ""] {
        assert!(validate_advertise(bad).is_err());
    }
    assert_eq!(split_listen_spec("127.0.0.1:9").unwrap(), ("127.0.0.1".into(), 9));
    assert_eq!(split_listen_spec("[::1]:9").unwrap(), ("::1".into(), 9));
    assert_eq!(shell_quote("a'b"), r#"'a'"'"'b'"#);
    assert_eq!(shell_quote("~/a$b"), r#""$HOME/a\$b""#);
}

/// One test, because these variables belong to the whole process.
#[test]
fn local_allowlist_follows_the_remote() {
    let names = ["BBX_PEER_ALLOW", "BBX_PEER_DEFAULT", "BBX_ADVERTISE"];
    let prev: Vec<_> = names.iter().map(std::env::var).collect();
    let set = |k: &str, v: Option<&str>| unsafe {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    };
    set("BBX_PEER_ALLOW", None);
    let mut got = Vec::new();
    // Loopback stays in each list, because other tests accept connections meanwhile.
    for (remote, adv, want) in [
        ("user@127.0.0.1", "203.0.113.9", vec!["127.0.0.1", "203.0.113.9"]),
        ("user@127.0.0.1", "files.example", vec!["127.0.0.1"]),
    ] {
        set("BBX_PEER_DEFAULT", None);
        set("BBX_ADVERTISE", Some(adv));
        ensure_local_peer_default(remote, true).unwrap();
        got.push((peer_allowlist().unwrap().unwrap(), want));
    }
    for (k, v) in names.iter().zip(&prev) {
        set(k, v.as_deref().ok());
    }
    for (list, want) in got {
        let want: Vec<std::net::IpAddr> = want.iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(list, want);
    }
}

#[test]
fn accept_stops_when_the_agent_is_gone() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let t = Instant::now();
    let mut gone = || Some(Fail::local("remote source exited"));
    let e = accept_streams(&l, 65536, "sink", HELLO, &KEY, Some(&mut gone)).unwrap_err();
    assert!(e.msg.contains("remote source exited") && t.elapsed() < Duration::from_secs(2));
}

#[test]
fn old_agent_mark_survives_split_reads() {
    let saw = AtomicBool::new(false);
    let mut carry = Vec::new();
    for b in b"bbx: unknown flag --proto\n" {
        feed_stderr_scan(&mut carry, &[*b], &saw);
    }
    assert!(saw.load(Ordering::Relaxed));
    let saw = AtomicBool::new(false);
    feed_stderr_scan(&mut Vec::new(), b"bbx: rejected something else\n", &saw);
    assert!(!saw.load(Ordering::Relaxed));
}

#[test]
fn stderr_relay_stops_when_the_pipe_stays_open() {
    let (read, _write) = std::io::pipe().unwrap();
    let t = Instant::now();
    relay_stderr(read, Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(true)));
    let e = t.elapsed();
    assert!(e >= Duration::from_millis(100) && e < STDERR_RELAY_DRAIN + Duration::from_secs(1));
}

#[test]
fn shutdown_relay_detaches_when_the_thread_blocks() {
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let mut relay = Some(thread::spawn(move || {
        while !s.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
        }
    }));
    let t = Instant::now();
    release_relay(&mut relay, &AtomicBool::new(false));
    stop.store(true, Ordering::Relaxed);
    assert!(relay.is_none() && t.elapsed() < Duration::from_secs(1));
}

/// Data that waits in the send buffer has not arrived, so progress must not count it.
#[test]
fn unconfirmed_counts_what_the_peer_has_not_taken() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut a = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut b, _) = l.accept().unwrap();
    a.set_nonblocking(true).unwrap();
    let block = [7u8; 64 * 1024];
    let mut n = 0u64;
    while let Ok(k) = a.write(&block) {
        n += k as u64;
    }
    let q = crate::net::unconfirmed(&a);
    assert!(q > 0 && q <= n, "{q} of {n}");
    let mut left = n as usize;
    let mut buf = vec![0u8; 64 * 1024];
    while left > 0 {
        left -= b.read(&mut buf).unwrap();
    }
    let t = Instant::now();
    while crate::net::unconfirmed(&a) > 0 {
        assert!(t.elapsed() < Duration::from_secs(5), "the queue never emptied");
        thread::sleep(Duration::from_millis(5));
    }
}

/// After a resume the bar must show the network's speed, not how fast old data was checked.
#[test]
fn progress_speed_ignores_reused_data() {
    use crate::progress::{status, Speed};
    const M: u64 = 1024 * 1024;
    let (t0, mut s) = (Instant::now(), Speed::default());
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    // Three seconds of checking: nothing crosses the network.
    for i in 0..12 {
        assert_eq!(s.update(at(i * 250), 0), 0.0);
    }
    let line = status(900 * M, 1000 * M, 0.0, 900 * M, None);
    assert!(line.contains("checking") && !line.contains("ETA"), "{line}");
    // Then a steady 4 MiB/s, shown from the first second on.
    let mut v = 0.0;
    for i in 0..60 {
        v = s.update(at(3000 + i * 250), i * M);
        assert!(i < 4 || (v / M as f64 - 4.0).abs() < 0.01, "{i}: {v}");
    }
    assert!((v / M as f64 - 4.0).abs() < 0.01, "{v}");
    let line = status(920 * M, 1000 * M, v, 900 * M, Some(7));
    for want in ["920.00 MiB of 1000.00 MiB", "4.00 MiB/s", "ETA 20s", "7 files", "reused 900.00 MiB"] {
        assert!(line.contains(want), "{want}: {line}");
    }
    // A stalled network shows no made-up time left.
    assert!(!status(M, 9 * M, 0.0, 0, None).contains("ETA"));
    assert!(status(0, 7200 * M, M as f64, 0, None).contains("ETA 2h00m"));
}
