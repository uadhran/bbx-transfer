//! Shared helpers: scratch folders, loopback sink/source pairs, and `bbx cp` over a fake ssh.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub const MIB: usize = 1024 * 1024;

pub fn bbx() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bbx"));
    for v in ["BBX_KEY", "BBX_PORT_RANGE", "BBX_PEER_ALLOW", "BBX_PEER_DEFAULT", "BBX_BIND"] {
        c.env_remove(v);
    }
    c
}

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        // The target folder is on a real disk; /tmp may be small or memory-backed.
        let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }
    pub fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Repeatable data without runs of equal chunks.
pub fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(len + 8);
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(len);
    v
}

pub fn partial_of(dst: &Path) -> PathBuf {
    let name = dst.file_name().unwrap().to_str().unwrap();
    dst.with_file_name(format!(".{name}.bbx.partial"))
}

/// A listening sink or source and what it printed.
pub struct Listener {
    pub child: Child,
    pub port: u16,
    pub key: String,
}

pub fn listen(mut c: Command) -> Listener {
    let mut child = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut port = 0;
    let mut key = String::new();
    for l in lines.by_ref() {
        let l = l.unwrap();
        if let Some(p) = l.strip_prefix("PORT ") {
            port = p.parse().unwrap();
        } else if let Some(k) = l.strip_prefix("KEY ") {
            key = k.to_string();
            break;
        }
    }
    assert!(port != 0 && key.len() == 64, "no banner");
    Listener { child, port, key }
}

pub fn wait(mut c: Child, secs: u64) -> Output {
    let end = Instant::now() + Duration::from_secs(secs);
    // Drain the pipes meanwhile, so the child cannot block on them.
    let mut err = c.stderr.take();
    let mut out = c.stdout.take();
    let e = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(e) = &mut err {
            let _ = e.read_to_end(&mut b);
        }
        b
    });
    let o = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(o) = &mut out {
            let _ = o.read_to_end(&mut b);
        }
        b
    });
    loop {
        if let Some(status) = c.try_wait().unwrap() {
            return Output { status, stdout: o.join().unwrap(), stderr: e.join().unwrap() };
        }
        if Instant::now() > end {
            let _ = c.kill();
            let _ = c.wait();
            panic!("timed out; stderr: {}", String::from_utf8_lossy(&e.join().unwrap()));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Run a listening sink and a dialing source. Returns (sink, source).
pub fn pair(src: &Path, dst: &Path, sink_args: &[&str], source_args: &[&str]) -> (Output, Output) {
    let mut c = bbx();
    c.args(["sink", "-l", "127.0.0.1:0", "-o"]).arg(dst).args(sink_args);
    let l = listen(c);
    let source = bbx()
        .args(["source", "-a", &format!("127.0.0.1:{}", l.port), "-k", &l.key, "-i"])
        .arg(src)
        .args(source_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let so = wait(source, 60);
    // Shown if the wait below fails: a sink that hangs is explained by its source.
    eprintln!("source {}: {}", so.status, err(&so));
    (wait(l.child, 60), so)
}

pub fn pair_ok(src: &Path, dst: &Path, sink_args: &[&str], source_args: &[&str]) -> (String, String) {
    let (k, s) = pair(src, dst, sink_args, source_args);
    assert!(k.status.success() && s.status.success(), "sink: {}\nsource: {}", err(&k), err(&s));
    (err(&k), err(&s))
}

/// Bytes a run reused instead of sending, from its summary line.
pub fn reused(stderr: &str) -> u64 {
    stderr
        .split("[reused ")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .map_or(0, |n| n.parse().unwrap())
}

/// A folder with an `ssh` that runs the command here, as sshd would.
pub fn fake_ssh(dir: &Path, prelude: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let ssh = bin.join("ssh");
    let script = format!(
        "#!/bin/sh\nwhile [ \"$1\" = -o ]; do shift 2; done\nshift\nexport SSH_CONNECTION='127.0.0.1 1 127.0.0.1 22'\n{prelude}\nexec sh -c \"$1\"\n"
    );
    std::fs::write(&ssh, script).unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

/// `bbx cp` with the fake ssh first in PATH.
pub fn cp(bin: &Path) -> Command {
    let mut c = bbx();
    let path = std::env::var("PATH").unwrap();
    c.arg("cp")
        .env("PATH", format!("{}:{path}", bin.display()))
        .env("BBX_REMOTE", env!("CARGO_BIN_EXE_bbx"))
        .env("BBX_ADVERTISE", "127.0.0.1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

pub fn remote(p: &Path) -> String {
    format!("127.0.0.1:{}", p.display())
}

pub fn run(c: &mut Command) -> Output {
    wait(c.spawn().unwrap(), 60)
}

/// Every file and folder under `root`, with file contents.
pub fn tree(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(root).unwrap().to_path_buf();
            let m = p.symlink_metadata().unwrap();
            if m.is_dir() {
                todo.push(p);
                out.push((rel, None));
            } else if m.is_file() {
                out.push((rel, Some(std::fs::read(&p).unwrap())));
            }
        }
    }
    out.sort();
    out
}
