//! Subcommand entry points (sink/source/cp) and remote-spec parsing.

use crate::cli::{parse_flags, parse_key, Flags};
use crate::cp::cp;
use crate::dest::Dest;
use crate::link::{Conn, Fail, Hello};
use crate::net::{accept_streams, bind_listener, cleartext_allowed, dial_streams};
use crate::progress::Report;
use crate::sink::{run_sink, SinkOpts};
use crate::source::{list, run_source, SourceOpts};
use crate::util::hex;
use crate::{Error, PROTO};
use std::io::Write;
use std::path::Path;
use std::time::Duration;

impl From<Fail> for Error {
    fn from(f: Fail) -> Self {
        Error(f.msg)
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error(s)
    }
}

pub(crate) fn report(f: &Flags) -> Report {
    Report {
        agent: f.agent,
        json: f.json,
        every: f.progress,
        tree: f.recurse,
        crypt: f.crypt,
    }
}

pub(crate) fn sink_opts(f: &Flags, name: &str) -> SinkOpts {
    SinkOpts {
        check: f.check,
        compare: f.compare,
        fresh: f.fresh,
        preserve: f.preserve,
        verify: f.verify,
        lock_wait: Duration::from_secs(f.lock_wait),
        name: name.to_string(),
        report: report(f),
    }
}

pub(crate) fn source_opts(f: &Flags) -> SourceOpts {
    SourceOpts { check: f.check, rate: f.rate, report: report(f) }
}

pub(crate) fn open_dest(path: &str, tree: bool) -> Result<Dest, String> {
    if tree {
        Dest::tree(Path::new(path))
    } else {
        Dest::one(Path::new(path))
    }
}

/// Settings from `bbx cp`, and as many open files as the system allows.
fn prepare(f: &Flags) {
    // SAFETY: no other thread exists yet.
    unsafe {
        if f.io_timeout > 0 {
            std::env::set_var("BBX_IO_TIMEOUT_SECS", f.io_timeout.to_string());
        }
        if f.allow_clear {
            std::env::set_var("BBX_ALLOW_CLEAR", "1");
        }
    }
    // SAFETY: plain out and in parameters. Failure leaves the old limit, which is enough.
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 {
            let want = r.rlim_max.min(8192);
            if r.rlim_cur < want {
                r.rlim_cur = want;
                libc::setrlimit(libc::RLIMIT_NOFILE, &r);
            }
        }
    }
}

/// Listen or dial as the flags say, and authenticate every stream.
fn connect(f: &Flags, source: bool) -> Result<Vec<Conn>, Fail> {
    let role = if source { "source" } else { "sink" };
    let key = resolve_agent_key(f)?;
    let hello =
        |dialer_is_source| Hello { streams: f.streams, crypt: f.crypt, dialer_is_source };
    match (&f.listen, &f.addr) {
        (Some(l), None) => {
            if !f.crypt {
                cleartext_allowed(l)?;
            }
            let listener = bind_listener(l, f.port_range)?;
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            println!("PORT {port}\nPROTO {PROTO}");
            let psk = key.unwrap_or_else(|| {
                let k = crate::link::random32();
                println!("KEY {}", hex(&k));
                k
            });
            let _ = std::io::stdout().flush();
            accept_streams(&listener, f.wnd, role, hello(!source), &psk, None)
        }
        (None, Some(a)) => {
            if !f.crypt {
                cleartext_allowed(a)?;
            }
            let psk = key.ok_or("a session key is needed: set BBX_KEY to the KEY line of the other end")?;
            dial_streams(a, f.wnd, hello(source), &psk)
        }
        _ => Err(Fail::local(format!("{role} needs exactly one of -l ADDR or -a ADDR"))),
    }
}

/// Once connected, the end that started this agent reports errors for both.
fn quiet(f: &Flags, r: Result<(), Fail>) -> Result<(), Error> {
    r.map_err(|e| if f.agent { Error(String::new()) } else { e.into() })
}

pub fn cmd_sink(args: &[String]) -> Result<(), Error> {
    let f = parse_flags(args)?;
    prepare(&f);
    let out = f.output.clone().ok_or_else(|| "sink needs -o FILE".to_string())?;
    let dest = open_dest(&out, f.recurse)?;
    let conns = connect(&f, false)?;
    quiet(&f, run_sink(conns, dest, sink_opts(&f, &out)))
}

pub fn cmd_source(args: &[String]) -> Result<(), Error> {
    let f = parse_flags(args)?;
    prepare(&f);
    if f.preserve {
        return Err("--preserve belongs to the sink, which decides about modes".to_string().into());
    }
    let input = f.input.clone().ok_or_else(|| "source needs -i FILE".to_string())?;
    let listing = list(Path::new(&input), f.recurse)?;
    let conns = connect(&f, true)?;
    quiet(&f, run_source(conns, listing, source_opts(&f)))
}

pub fn cmd_cp(args: &[String]) -> Result<(), Error> {
    let mut f = parse_flags(args)?;
    prepare(&f);
    if f.key_stdin || f.agent {
        return Err("--key-stdin and --proto are only for sink and source".to_string().into());
    }
    let [src, dest] = f.rest.as_slice() else {
        return Err("cp needs SRC DEST".to_string().into());
    };
    let (src, dest) = (src.clone(), dest.clone());
    f.key = f.key.or_else(env_key);
    match (is_remote_spec(&src), is_remote_spec(&dest)) {
        (false, true) => {
            let (remote, path) = split_host_path(&dest)?;
            Ok(cp(&f, true, remote, path, &src)?)
        }
        (true, false) => {
            let (remote, path) = split_host_path(&src)?;
            Ok(cp(&f, false, remote, path, &dest)?)
        }
        (false, false) => Err("cp needs one remote host:path side".to_string().into()),
        (true, true) => Err("remote to remote is not supported".to_string().into()),
    }
}

/// Session key from the `BBX_KEY` environment variable, if present and valid.
fn env_key() -> Option<[u8; 32]> {
    parse_key(&std::env::var("BBX_KEY").ok()?).ok()
}

pub fn is_remote_spec(s: &str) -> bool {
    if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") {
        return false;
    }
    // Bracketed IPv6: [addr]:path or user@[addr]:path
    if let Some(br) = s.find("]:") {
        if s[..br].contains('[') {
            return !s[br + 2..].is_empty();
        }
    }
    match s.rfind(':') {
        None => false,
        Some(i) => {
            let host = &s[..i];
            // Avoid treating Windows drive letters as remote (C:/path).
            if host.len() == 1 && host.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                return false;
            }
            !host.is_empty() && !host.contains('/')
        }
    }
}

pub fn split_host_path(spec: &str) -> Result<(&str, &str), String> {
    // [v6]:path or user@[v6]:path — split on first "]:", not last colon inside address.
    if let Some(br) = spec.find("]:") {
        if spec[..br].contains('[') {
            let host = &spec[..br + 1];
            let path = &spec[br + 2..];
            if host.is_empty() || path.is_empty() {
                return Err("bad host:path".into());
            }
            return Ok((host, path));
        }
    }
    let idx = spec.rfind(':').ok_or("need host:path")?;
    let (host, path) = spec.split_at(idx);
    let path = &path[1..];
    if host.is_empty() || path.is_empty() {
        return Err("bad host:path".into());
    }
    Ok((host, path))
}

fn resolve_agent_key(f: &Flags) -> Result<Option<[u8; 32]>, String> {
    if f.key_stdin {
        if f.key.is_some() {
            return Err("--key-stdin cannot be combined with -k".into());
        }
        return Ok(Some(read_key_stdin()?));
    }
    Ok(f.key.or_else(env_key))
}

/// One 64-hex line, then the agent does not read stdin again. The local side closes the pipe.
fn read_key_stdin() -> Result<[u8; 32], String> {
    use std::io::ErrorKind;
    let fd = libc::STDIN_FILENO;
    let mut buf = [0u8; 65];
    let mut n = 0usize;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while n < buf.len() && !buf[..n].contains(&b'\n') {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err("key-stdin: timed out waiting for the key line".into());
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = left.as_millis().min(i32::MAX as u128) as libc::c_int;
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc == 0 {
            return Err("key-stdin: timed out waiting for the key line".into());
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("key-stdin: {err}"));
        }
        let rc = unsafe {
            libc::read(
                fd,
                buf[n..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - n,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted || err.kind() == ErrorKind::WouldBlock {
                continue;
            }
            return Err(format!("key-stdin: {err}"));
        }
        if rc == 0 {
            return Err("key-stdin: expected one hex line".into());
        }
        n += rc as usize;
    }
    let end = buf[..n]
        .iter()
        .position(|&b| b == b'\n')
        .ok_or("key-stdin: expected one hex line")?;
    let line = std::str::from_utf8(&buf[..end]).map_err(|_| "key-stdin: expected one hex line")?;
    parse_key(line.trim_end_matches('\r')).map_err(|e| format!("key-stdin: {e}"))
}
