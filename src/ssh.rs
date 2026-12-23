//! SSH bootstrap: remote command quoting, agent spawn, banner parsing, agent lifecycle.

use crate::link::{Fail, Kind};
use crate::util::hex;
use crate::PROTO;
use crate::net::io_timeout;
use std::env;
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Substring a 1.x agent prints when it rejects `--proto`.
pub(crate) const OLD_AGENT_MARK: &[u8] = b"unknown flag --proto";
pub(crate) const OLD_AGENT_MSG: &str =
    "remote bbx is 1.x; install 2.0 on it (scripts/install-remote.sh)";
/// After the ssh child has exited, stop relaying stderr even if the pipe stays open
/// (ControlMaster / ControlPersist can keep the write end alive).
pub(crate) const STDERR_RELAY_DRAIN: Duration = Duration::from_millis(200);
const RELAY_POLL_MS: libc::c_int = 50;

/// Quote a path/arg for remote `sh` via ssh.
/// Leading `~/` becomes `"$HOME/..."` so tilde expands (single-quoted `~` does not).
pub(crate) fn shell_quote(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("~/") {
        format!("\"$HOME/{}\"", shell_escape_dq(rest))
    } else if s == "~" {
        "\"$HOME\"".into()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

pub(crate) fn shell_escape_dq(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`")
}

pub(crate) fn remote_bin() -> String {
    env::var("BBX_REMOTE").unwrap_or_else(|_| "bbx".into())
}

/// ssh uses 255 for its own failures, such as a lost connection.
fn exit_fail(role: &str, st: std::process::ExitStatus) -> Fail {
    // The remote shell uses these when it cannot run the program.
    if matches!(st.code(), Some(126 | 127)) {
        let bin = remote_bin();
        return Fail::local(format!(
            "cannot run '{bin}' on the remote host; set BBX_REMOTE to the full path of bbx there"
        ));
    }
    let msg = format!("{role} exited: {st}");
    if st.code() == Some(255) {
        Fail::net(msg)
    } else {
        Fail::local(msg)
    }
}

/// Prefer the transfer error; kill the agent when the session broke. The wait is bounded,
/// so a stuck remote agent cannot hang this process.
pub(crate) fn finish_agent(
    agent: &mut SshAgent,
    transfer: Result<(), Fail>,
    role: &str,
) -> Result<(), Fail> {
    if transfer.as_ref().is_err_and(|f| f.kind != Kind::Files) {
        let _ = agent.child.kill();
    }
    let limit = agent_wait_timeout();
    let deadline = Instant::now() + limit;
    let st = loop {
        match agent.child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) if Instant::now() >= deadline => {
                let _ = agent.child.kill();
                let _ = agent.child.wait();
                break Err(Fail::local(format!("{role} wait timed out after {}s", limit.as_secs())));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(e) => break Err(Fail::local(format!("{role} wait: {e}"))),
        }
    };
    agent.shutdown_relay();
    if agent.saw_old_agent() {
        return Err(Fail::local(OLD_AGENT_MSG));
    }
    transfer?;
    match st? {
        s if s.success() => Ok(()),
        // The other end said goodbye after its last work, so only the ssh connection itself was lost.
        s if s.code() == Some(255) => Ok(()),
        s => Err(exit_fail(role, s)),
    }
}

pub(crate) fn agent_wait_timeout() -> Duration {
    env::var("BBX_AGENT_WAIT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(io_timeout)
}

/// Remember `OLD_AGENT_MARK` across reads. A match may be split on any byte boundary.
pub(crate) fn feed_stderr_scan(carry: &mut Vec<u8>, chunk: &[u8], saw: &AtomicBool) {
    if saw.load(Ordering::Relaxed) || chunk.is_empty() {
        return;
    }
    carry.extend_from_slice(chunk);
    if carry.windows(OLD_AGENT_MARK.len()).any(|w| w == OLD_AGENT_MARK) {
        saw.store(true, Ordering::Relaxed);
        carry.clear();
        return;
    }
    let keep = OLD_AGENT_MARK.len() - 1;
    if carry.len() > keep {
        let drop_n = carry.len() - keep;
        carry.drain(..drop_n);
    }
}

/// Copy ssh stderr to this process as raw bytes, flushing each read.
/// `child_done` makes the loop stop after `STDERR_RELAY_DRAIN` even if the pipe stays open.
pub(crate) fn relay_stderr<R: Read + AsRawFd>(
    mut stderr: R,
    saw: Arc<AtomicBool>,
    child_done: Arc<AtomicBool>,
) {
    let fd = stderr.as_raw_fd();
    let mut carry = Vec::new();
    let mut buf = [0u8; 1024];
    let mut drain_at: Option<Instant> = None;
    loop {
        if child_done.load(Ordering::Relaxed) && drain_at.is_none() {
            drain_at = Some(Instant::now() + STDERR_RELAY_DRAIN);
        }
        let wait_ms = if let Some(deadline) = drain_at {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            left.as_millis().min(RELAY_POLL_MS as u128) as libc::c_int
        } else {
            RELAY_POLL_MS
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        if pfd.revents & libc::POLLIN == 0 {
            break;
        }
        match stderr.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                let mut out = io::stderr();
                let _ = out.write_all(chunk);
                let _ = out.flush();
                feed_stderr_scan(&mut carry, chunk, &saw);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

pub(crate) struct SshAgent {
    pub child: Child,
    relay: Option<thread::JoinHandle<()>>,
    child_done: Arc<AtomicBool>,
    relay_done: Arc<AtomicBool>,
    saw_old: Arc<AtomicBool>,
}

/// Sets `relay_done` when the relay thread returns, including on panic.
struct RelayFinished(Arc<AtomicBool>);

impl Drop for RelayFinished {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Wait until the relay finishes or `STDERR_RELAY_DRAIN` elapses, then join.
/// A thread still blocked (for example on our own stderr) is detached so process
/// exit does not sit in the join.
pub(crate) fn release_relay(relay: &mut Option<thread::JoinHandle<()>>, done: &AtomicBool) {
    let deadline = Instant::now() + STDERR_RELAY_DRAIN;
    while !done.load(Ordering::Relaxed) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        thread::sleep(Duration::from_millis(10).min(left));
    }
    if let Some(thr) = relay.take() {
        if done.load(Ordering::Relaxed) {
            let _ = thr.join();
        }
    }
}

impl SshAgent {
    pub(crate) fn start(mut child: Child, stderr: impl Read + AsRawFd + Send + 'static) -> Self {
        let child_done = Arc::new(AtomicBool::new(false));
        let relay_done = Arc::new(AtomicBool::new(false));
        let saw_old = Arc::new(AtomicBool::new(false));
        let relay = thread::spawn({
            let child_done = Arc::clone(&child_done);
            let relay_done = Arc::clone(&relay_done);
            let saw_old = Arc::clone(&saw_old);
            move || {
                let _finished = RelayFinished(relay_done);
                relay_stderr(stderr, saw_old, child_done);
            }
        });
        // stderr was moved into the thread; the Child must not also own it.
        let _ = child.stderr.take();
        Self {
            child,
            relay: Some(relay),
            child_done,
            relay_done,
            saw_old,
        }
    }

    pub(crate) fn saw_old_agent(&self) -> bool {
        self.saw_old.load(Ordering::Relaxed)
    }

    /// Unblock the relay. Join it if it finishes within `STDERR_RELAY_DRAIN`.
    /// Otherwise detach so a blocked write to our stderr cannot hold exit.
    pub(crate) fn shutdown_relay(&mut self) {
        self.child_done.store(true, Ordering::Relaxed);
        release_relay(&mut self.relay, &self.relay_done);
    }

    /// Write one hex line and close ssh stdin. A closed pipe is reported with the
    /// ssh status and the stderr already printed, never as a bare broken-pipe error.
    pub(crate) fn write_key(&mut self, key: &[u8; 32]) -> Result<(), Fail> {
        let mut stdin = self.child.stdin.take().ok_or("ssh stdin")?;
        let line = format!("{}\n", hex(key));
        if stdin.write_all(line.as_bytes()).is_err() {
            drop(stdin);
            self.shutdown_relay();
            if self.saw_old_agent() {
                return Err(Fail::local(OLD_AGENT_MSG));
            }
            if !matches!(self.child.try_wait(), Ok(Some(_))) {
                let _ = self.child.kill();
            }
            let st = self.child.wait().map_err(|e| Fail::local(format!("ssh wait: {e}")))?;
            // Its own message was relayed to stderr already.
            return Err(exit_fail("ssh (before the session key was sent)", st));
        }
        drop(stdin);
        Ok(())
    }
}

impl Drop for SshAgent {
    fn drop(&mut self) {
        self.shutdown_relay();
    }
}

fn ssh_agent(
    remote: &str,
    remote_cmd: &str,
    key: Option<&[u8; 32]>,
    pipe_stdout: bool,
) -> Result<SshAgent, Fail> {
    let mut cmd = Command::new("ssh");
    // ssh has no such limits by default, so a dead link could block a retry for hours.
    cmd.args(["-o", "ConnectTimeout=30", "-o", "ServerAliveInterval=15"])
        .args(["-o", "ServerAliveCountMax=4"])
        .arg(remote)
        .arg(remote_cmd);
    cmd.stdin(if key.is_some() {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
    cmd.stdout(if pipe_stdout {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("ssh: {e}"))?;
    let stderr = child.stderr.take().ok_or("ssh stderr")?;
    let mut agent = SshAgent::start(child, stderr);
    if let Some(k) = key {
        agent.write_key(k)?;
    }
    Ok(agent)
}

pub(crate) fn ssh_spawn(
    remote: &str,
    remote_cmd: &str,
    key: Option<&[u8; 32]>,
) -> Result<SshAgent, Fail> {
    ssh_agent(remote, remote_cmd, key, false)
}

/// Start a listening agent and read its `PORT` and `PROTO` lines.
pub(crate) fn ssh_start_banner(
    remote: &str,
    remote_cmd: &str,
    key: &[u8; 32],
) -> Result<(SshAgent, u16), Fail> {
    let mut agent = ssh_agent(remote, remote_cmd, Some(key), true)?;
    let mut stdout = agent.child.stdout.take().ok_or("ssh stdout")?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    let field = |buf: &[u8], name: &str| -> Option<String> {
        String::from_utf8_lossy(buf)
            .split_inclusive('\n')
            .filter(|l| l.ends_with('\n'))
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ').map(|v| v.trim().to_string()))
    };
    // A login script may print before the banner, so look for the lines instead of counting.
    while field(&buf, "PROTO").is_none() && buf.len() < 64 * 1024 {
        match stdout.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Fail::net(format!("ssh stdout: {e}"))),
        }
    }
    thread::spawn(move || {
        let _ = io::copy(&mut stdout, &mut io::sink());
    });
    let port = field(&buf, "PORT").and_then(|p| p.parse::<u16>().ok());
    let proto = field(&buf, "PROTO");
    match (port, proto) {
        (Some(port), Some(p)) if p == PROTO.to_string() => Ok((agent, port)),
        (Some(_), _) => Err(banner_fail(&mut agent, OLD_AGENT_MSG.into())),
        (None, _) => {
            // The agent's own message was relayed already; wait for its exit status.
            Err(banner_fail(&mut agent, "the remote bbx did not start".into()))
        }
    }
}

fn banner_fail(agent: &mut SshAgent, msg: String) -> Fail {
    agent.shutdown_relay();
    let old = agent.saw_old_agent();
    // Its output can end a moment before the process does.
    let until = Instant::now() + Duration::from_secs(2);
    let gone = loop {
        match agent.child.try_wait() {
            Ok(None) if !old && Instant::now() < until => thread::sleep(Duration::from_millis(10)),
            r => break r.ok().flatten(),
        }
    };
    let _ = agent.child.kill();
    let _ = agent.child.wait();
    match gone {
        _ if old => Fail::local(OLD_AGENT_MSG),
        Some(st) => exit_fail("remote bbx", st),
        None => Fail::local(msg),
    }
}

/// Why a dialing agent will never connect, once it has exited.
pub(crate) fn agent_exit(agent: &mut SshAgent, role: &str) -> Option<Fail> {
    if agent.saw_old_agent() {
        return Some(Fail::local(OLD_AGENT_MSG));
    }
    match agent.child.try_wait() {
        Ok(Some(st)) => Some(exit_fail(role, st)),
        Ok(None) => None,
        Err(e) => Some(Fail::local(format!("{role} wait: {e}"))),
    }
}
