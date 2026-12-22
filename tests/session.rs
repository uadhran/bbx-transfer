//! Session behaviour across processes: keys, stray connections, timeouts.
mod common;
use common::*;
use std::io::Write;
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn version_flags() {
    for f in ["-V", "--version"] {
        let o = run(bbx().arg(f).stdout(Stdio::piped()));
        assert_eq!(
            String::from_utf8_lossy(&o.stdout),
            format!("bbx {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn a_wrong_key_copies_nothing() {
    for enc in ["-e", "-E"] {
        let d = Scratch::new("key");
        let (src, dst) = (d.path("in"), d.path("out"));
        std::fs::write(&src, b"secret").unwrap();
        let mut c = bbx();
        c.args(["sink", "-l", "127.0.0.1:0", enc, "-o"]).arg(&dst).env("BBX_IO_TIMEOUT_SECS", "1");
        let l = listen(c);
        let addr = format!("127.0.0.1:{}", l.port);
        let o = run(bbx()
            .args(["source", "-a", &addr, enc, "-k", &"00".repeat(32), "-i"])
            .arg(&src)
            .stderr(Stdio::piped()));
        assert!(!o.status.success() && err(&o).contains("wrong session key"), "{}", err(&o));
        let o = wait(l.child, 20);
        assert!(!o.status.success() && err(&o).contains("rejected"), "{}", err(&o));
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 1, "only the source is there");
    }
}

#[test]
fn a_key_is_required_and_cleartext_needs_loopback() {
    let d = Scratch::new("nokey");
    std::fs::write(d.path("in"), b"x").unwrap();
    let go = |args: &[&str]| {
        let o = run(bbx()
            .arg("source")
            .args(args)
            .arg("-i")
            .arg(d.path("in"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped()));
        assert!(!o.status.success());
        err(&o)
    };
    assert!(go(&["-a", "127.0.0.1:1"]).contains("session key is needed"));
    assert!(go(&["-l", "0.0.0.0:0", "-E"]).contains("cleartext"));
}

#[test]
fn stray_connections_do_not_disturb_a_copy() {
    let d = Scratch::new("stray");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, noise(100_000, 1)).unwrap();
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"]).arg(&dst);
    let l = listen(c);
    let addr = format!("127.0.0.1:{}", l.port);
    TcpStream::connect(&addr).unwrap().write_all(&[0xff; 64]).unwrap();
    let _silent = TcpStream::connect(&addr).unwrap();
    let t = Instant::now();
    let o = run(bbx()
        .args(["source", "-a", &addr, "-k", &l.key, "-i"])
        .arg(&src)
        .stderr(Stdio::piped()));
    assert!(o.status.success(), "{}", err(&o));
    let k = wait(l.child, 20);
    assert!(k.status.success() && err(&k).contains("rejected"), "{}", err(&k));
    assert!(t.elapsed() < Duration::from_secs(10), "a silent connection must not hold others up");
    assert!(std::fs::read(&src).unwrap() == std::fs::read(&dst).unwrap());
}

#[test]
fn a_flood_of_bad_connections_does_not_stop_a_copy() {
    let d = Scratch::new("flood");
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"]).arg(d.path("out"));
    let l = listen(c);
    std::fs::write(d.path("in"), b"x").unwrap();
    for _ in 0..40 {
        TcpStream::connect(("127.0.0.1", l.port)).unwrap().write_all(&[0xff; 64]).unwrap();
    }
    // More idle connections than may wait at once.
    let _idle: Vec<_> =
        (0..200).map(|_| TcpStream::connect(("127.0.0.1", l.port)).unwrap()).collect();
    let o = run(bbx()
        .args(["source", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-i"])
        .arg(d.path("in"))
        .stderr(Stdio::piped()));
    assert!(o.status.success(), "{}", err(&o));
    let o = wait(l.child, 20);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(err(&o).matches("sink rejected").count(), 10, "the rest is only counted");
}

#[test]
fn peers_outside_the_allowlist_are_refused() {
    let d = Scratch::new("allow");
    std::fs::write(d.path("in"), b"x").unwrap();
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"])
        .arg(d.path("out"))
        .env("BBX_PEER_ALLOW", "192.0.2.1")
        .env("BBX_IO_TIMEOUT_SECS", "2");
    let l = listen(c);
    let o = run(bbx()
        .args(["source", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-i"])
        .arg(d.path("in"))
        .stderr(Stdio::piped()));
    assert!(!o.status.success());
    let o = wait(l.child, 20);
    assert!(err(&o).contains("add 127.0.0.1 to BBX_PEER_ALLOW"), "{}", err(&o));
}

#[test]
fn waits_are_bounded() {
    let d = Scratch::new("bounded");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, noise(32 * MIB, 1)).unwrap();
    // Nobody connects.
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"]).arg(&dst).env("BBX_IO_TIMEOUT_SECS", "1");
    let o = wait(listen(c).child, 10);
    assert!(err(&o).contains("accept timed out"), "{}", err(&o));

    // The peer freezes in the middle. SIGSTOP keeps its sockets open and silent.
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"]).arg(&dst);
    let l = listen(c);
    let s = bbx()
        .args(["source", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-x", "8M", "-i"])
        .arg(&src)
        .env("BBX_IO_TIMEOUT_SECS", "2")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    while !partial_of(&dst).exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    let pid = l.child.id().to_string();
    assert!(Command::new("kill").args(["-STOP", &pid]).status().unwrap().success());
    let o = wait(s, 20);
    let mut child = l.child;
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!o.status.success() && err(&o).contains("timed out"), "{}", err(&o));
}

#[test]
fn a_long_quiet_scan_keeps_the_session_alive() {
    // The rate limit makes data streams idle for longer than the timeout.
    let d = Scratch::new("quiet");
    let (src, dst) = (d.path("in"), d.path("out"));
    std::fs::write(&src, noise(200_000, 1)).unwrap();
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"]).arg(&dst).env("BBX_IO_TIMEOUT_SECS", "1");
    let l = listen(c);
    let o = run(bbx()
        .args(["source", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-x", "40K", "-i"])
        .arg(&src)
        .env("BBX_IO_TIMEOUT_SECS", "1")
        .stderr(Stdio::piped()));
    assert!(o.status.success(), "{}", err(&o));
    assert!(wait(l.child, 20).status.success());
}

#[test]
fn a_slow_remote_start_is_not_a_timeout() {
    // Longer than the timeout, like a remote that lists a very large folder first.
    let d = Scratch::new("slowstart");
    let bin = fake_ssh(&d.0, "unset BBX_IO_TIMEOUT_SECS; sleep 3");
    std::fs::write(d.path("in"), b"x").unwrap();
    let mut c = cp(&bin);
    let o = run(c
        .env("BBX_IO_TIMEOUT_SECS", "1")
        .arg(remote(&d.path("in")))
        .arg(d.path("out")));
    assert!(o.status.success(), "{}", err(&o));
}

#[test]
fn local_settings_reach_the_remote_end() {
    let d = Scratch::new("settings");
    let bin = fake_ssh(&d.0, "unset BBX_ALLOW_CLEAR BBX_IO_TIMEOUT_SECS");
    std::fs::write(d.path("in"), noise(200_000, 1)).unwrap();
    let go = |clear: bool| {
        let mut c = cp(&bin);
        if clear {
            c.env("BBX_ALLOW_CLEAR", "1");
        }
        // Slow enough that one side is quiet for longer than the timeout.
        c.env("BBX_IO_TIMEOUT_SECS", "1").args(["-E", "-x", "60K"]);
        run(c.arg(d.path("in")).arg(remote(&d.path("out"))))
    };
    let o = go(false);
    assert!(!o.status.success() && err(&o).contains("cleartext"), "{}", err(&o));
    let o = go(true);
    assert!(o.status.success(), "{}", err(&o));
}

#[test]
fn the_key_is_not_on_any_command_line() {
    let d = Scratch::new("cmdline");
    let bin = fake_ssh(&d.0, &format!("printf '%s\\n' \"$1\" >> '{}/cmds'", d.0.display()));
    std::fs::write(d.path("in"), b"x").unwrap();
    let key = "5a".repeat(32);
    for (i, z) in [(0, false), (1, true)] {
        let mut c = cp(&bin);
        c.args(["-k", &key]);
        if z {
            c.arg("-z");
        }
        let o = run(c.arg(d.path("in")).arg(remote(&d.path(&format!("out{i}")))));
        assert!(o.status.success(), "{}", err(&o));
    }
    let cmds = std::fs::read_to_string(d.path("cmds")).unwrap();
    assert_eq!(cmds.matches("--proto 3 --key-stdin").count(), 2, "{cmds}");
    assert!(!cmds.contains(&key) && !cmds.contains("BBX_KEY"), "{cmds}");
}
