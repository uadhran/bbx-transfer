//! `bbx cp`: start the remote agent over ssh, run one session, and retry a broken one.

use crate::cli::{z_flag, Flags};
use crate::commands::{open_dest, sink_opts, source_opts};
use crate::link::{random32, Conn, Fail, Hello};
use crate::net::{
    accept_streams, advertise_ip, bind_ephemeral, cleartext_allowed, dial_streams,
    ensure_local_peer_default, host_only, io_timeout,
};
use crate::sink::run_sink;
use crate::source::{list, run_source};
use crate::ssh::{agent_exit, finish_agent, remote_bin, shell_quote, ssh_spawn, ssh_start_banner};
use crate::PROTO;
use std::path::Path;
use std::time::Duration;

/// How far a session came.
#[derive(PartialEq, Clone, Copy)]
enum Stage {
    Local,
    Setup,
    Up,
}

const MAX_RETRY_WAIT: u64 = 60;

/// Copy between `local` and `remote:rpath`. `push` sends the local side.
pub(crate) fn cp(f: &Flags, push: bool, remote: &str, rpath: &str, local: &str) -> Result<(), Fail> {
    if remote.starts_with('-') {
        return Err(Fail::local(format!("bad host {remote:?}")));
    }
    let mut f = f.clone();
    let mut wait = first_wait();
    let mut attempt = 0;
    let mut worked = false;
    loop {
        let mut stage = Stage::Local;
        let e = match session(&f, push, remote, rpath, local, &mut stage) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        // A connection that never worked is a setup problem that waiting will not fix.
        // Once it has worked, the settings are right and any setup failure is the network.
        let again = match stage {
            Stage::Local => false,
            Stage::Setup => worked,
            Stage::Up => e.retryable(),
        };
        worked |= stage == Stage::Up;
        if !again {
            return Err(e);
        }
        if attempt >= f.retry {
            let again = if f.recurse { "the same command with -A" } else { "the same command" };
            return Err(Fail { msg: format!("{}; run {again} to resume", e.msg), kind: e.kind });
        }
        attempt += 1;
        eprintln!("bbx: {}; retry {attempt} of {} in {wait}s", e.msg, f.retry);
        std::thread::sleep(Duration::from_secs(wait));
        wait = (wait * 2).min(MAX_RETRY_WAIT);
        f.fresh = false;
        // What finished before the break is compared, not sent again.
        f.compare = true;
        // The other end may not have noticed the break yet and still hold the lock.
        f.lock_wait = io_timeout().as_secs() + 10;
    }
}

/// Seconds before the first retry; doubles each time.
fn first_wait() -> u64 {
    std::env::var("BBX_RETRY_WAIT_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(5)
}

/// Flags for the remote end. The key goes over ssh's stdin, never on a command line.
fn agent_command(f: &Flags, push: bool, rpath: &str, addr: &str, listen: bool) -> String {
    let (role, path_flag) = if push { ("sink", "-o") } else { ("source", "-i") };
    // `--proto` comes first, so a 1.x agent names it in its error.
    let mut c = format!("{} {role} --proto {PROTO} --key-stdin", shell_quote(&remote_bin()));
    if listen {
        c = format!("{}{c} -l {addr}{}", peer_prefix(), z_flag(f.port_range));
    } else {
        c += &format!(" -a {}", shell_quote(addr));
    }
    c += &format!(" {path_flag} {} -s {} -w {}", shell_quote(rpath), f.streams, f.wnd);
    c += &format!(" --io-timeout {}", io_timeout().as_secs());
    let mut flag = |on: bool, s: &str| {
        if on {
            c.push(' ');
            c.push_str(s);
        }
    };
    flag(!f.check, "-C");
    flag(!f.crypt, "-E");
    flag(f.recurse, "-r");
    flag(f.preserve && push, "--preserve");
    flag(!f.crypt && cleartext_allowed("0.0.0.0").is_ok(), "--allow-clear");
    flag(f.compare && push, "-A");
    flag(f.fresh && push, "--fresh");
    flag(f.verify && push, "--verify");
    flag(f.lock_wait > 0 && push, &format!("--lock-wait {}", f.lock_wait));
    flag(f.rate > 0 && !push, &format!("-x {}", f.rate));
    c
}

fn peer_prefix() -> &'static str {
    match std::env::var("BBX_PEER_ALLOW") {
        Ok(v) if v.trim() == "any" => "BBX_PEER_ALLOW=any ",
        _ => "BBX_PEER_DEFAULT=ssh ",
    }
}

/// One connection's worth of work.
fn session(
    f: &Flags,
    push: bool,
    remote: &str,
    rpath: &str,
    local: &str,
    stage: &mut Stage,
) -> Result<(), Fail> {
    // Local problems first: no point in starting ssh for a missing file.
    let run: Box<dyn FnOnce(Vec<Conn>) -> Result<(), Fail>> = if push {
        let listing = list(Path::new(local), f.recurse)?;
        let o = source_opts(f);
        Box::new(move |c| run_source(c, listing, o))
    } else {
        let dest = open_dest(local, f.recurse)?;
        let o = sink_opts(f, local);
        Box::new(move |c| run_sink(c, dest, o))
    };
    *stage = Stage::Setup;
    let key = f.key.unwrap_or_else(random32);
    // Push dials the remote and pull listens here, unless -z swaps that.
    let we_dial = push != f.reverse;
    let hello =
        Hello { streams: f.streams, crypt: f.crypt, dialer_is_source: push == we_dial };
    let role = if push { "remote sink" } else { "remote source" };
    let say = |via: &str| {
        if !f.json {
            let (a, b) = (local.to_string(), format!("{remote}:{rpath}"));
            let (verb, from, to) = if push { ("push", a, b) } else { ("pull", b, a) };
            eprintln!("bbx: {verb} {from} → {to} {via} streams={}", f.streams);
        }
    };

    if we_dial {
        let host = host_only(remote);
        if !f.crypt {
            cleartext_allowed(host)?;
        }
        let cmd = agent_command(f, push, rpath, "0.0.0.0:0", true);
        let (mut agent, port) = ssh_start_banner(remote, &cmd, &key)?;
        let addr = format!("{host}:{port}");
        say(&format!("via {addr}"));
        let r = dial_streams(&addr, f.wnd, hello, &key).and_then(|c| {
            *stage = Stage::Up;
            run(c)
        });
        finish_agent(&mut agent, r, role)
    } else {
        ensure_local_peer_default(remote, f.crypt)?;
        let listener = bind_ephemeral(f.port_range)?;
        let at = listener.local_addr().map_err(|e| e.to_string())?;
        if !f.crypt {
            cleartext_allowed(&at.ip().to_string())?;
        }
        let ip = advertise_ip(Some(remote));
        let addr = if ip.contains(':') {
            format!("[{ip}]:{}", at.port())
        } else {
            format!("{ip}:{}", at.port())
        };
        say(&format!("listen={addr}"));
        let mut agent = ssh_spawn(remote, &agent_command(f, push, rpath, &addr, false), Some(&key))?;
        let r = {
            let mut gone = || agent_exit(&mut agent, role);
            accept_streams(&listener, f.wnd, role_here(push), hello, &key, Some(&mut gone))
        };
        drop(listener);
        let r = r.and_then(|c| {
            *stage = Stage::Up;
            run(c)
        });
        finish_agent(&mut agent, r, role)
    }
}

fn role_here(push: bool) -> &'static str {
    if push {
        "source"
    } else {
        "sink"
    }
}
