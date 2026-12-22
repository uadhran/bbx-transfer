//! CLI parsing: flags, sizes, ports and keys.

use crate::{DEFAULT_STREAMS, DEFAULT_WND, PROTO};
use std::env;

pub fn usage(code: i32) {
    eprintln!(
        "bbx {} — multi-stream bulk copy (BBX3)\n\n\
         bbx cp [opts] SRC user@host:DEST      push\n\
         bbx cp [opts] user@host:SRC DEST      pull\n\n\
         An interrupted copy resumes when you run the same command again.\n\n\
         -r            copy a folder\n\
         -A            also compare an existing destination; send only what differs\n\
         --fresh       ignore a partial copy and start again\n\
         --retry N     after a dropped connection, reconnect and resume up to N times\n\
         --verify      read the finished file back from disk before the rename\n\
         --preserve    keep mode and modification time\n\
         -s N          streams, 1 to 64 (default {DEFAULT_STREAMS})\n\
         -P SEC        show progress\n\
         -J            JSON events\n\
         -x RATE       limit bytes per second (K, M, G)\n\
         -Z LO-HI      listen port range, for firewalls\n\
         -z            connect in the other direction\n\
         -w SIZE       socket buffer size\n\
         -c | -C       chunk hashes on (default) | off\n\
         -e | -E       encryption on (default) | off\n\
         -k HEX        fixed session key; other users can see it, so prefer BBX_KEY\n\n\
         By hand: bbx sink -l ADDR -o FILE   and   BBX_KEY=KEY bbx source -a ADDR -i FILE\n\
         (either end can listen with -l; --preserve belongs to the sink)\n\n\
         Environment: BBX_REMOTE BBX_ADVERTISE BBX_KEY BBX_PORT_RANGE BBX_IO_TIMEOUT_SECS\n\
         BBX_BIND BBX_PEER_ALLOW BBX_PEER_DEFAULT BBX_AGENT_WAIT_SECS BBX_ALLOW_CLEAR=1",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(code);
}

#[derive(Clone, Debug)]
pub(crate) struct Flags {
    pub(crate) listen: Option<String>,
    pub(crate) addr: Option<String>,
    pub(crate) input: Option<String>,
    pub(crate) output: Option<String>,
    pub(crate) streams: usize,
    pub(crate) wnd: usize,
    pub(crate) progress: u64,
    pub(crate) check: bool,
    pub(crate) crypt: bool,
    pub(crate) key: Option<[u8; 32]>,
    pub(crate) key_stdin: bool,
    pub(crate) reverse: bool,
    /// `-A`: compare an existing destination as well as a partial copy.
    pub(crate) compare: bool,
    pub(crate) fresh: bool,
    pub(crate) verify: bool,
    pub(crate) retry: u32,
    pub(crate) json: bool,
    pub(crate) recurse: bool,
    /// Inclusive listen port range for firewall-friendly binds (`-Z` / `BBX_PORT_RANGE`).
    pub(crate) port_range: Option<(u16, u16)>,
    pub(crate) preserve: bool,
    /// Max payload bytes/sec (0 = unlimited).
    pub(crate) rate: u64,
    /// Set by `bbx cp` on the agent it starts: stay quiet, the other end reports.
    pub(crate) agent: bool,
    /// Seconds to wait for another session's lock. Set by `bbx cp` on a retry.
    pub(crate) lock_wait: u64,
    /// `bbx cp` hands these two settings to its agent, which has its own environment.
    pub(crate) io_timeout: u64,
    pub(crate) allow_clear: bool,
    pub(crate) rest: Vec<String>,
}

pub(crate) fn parse_flags(args: &[String]) -> Result<Flags, String> {
    let mut f = Flags {
        listen: None,
        addr: None,
        input: None,
        output: None,
        streams: DEFAULT_STREAMS,
        wnd: DEFAULT_WND,
        progress: 0,
        check: true,
        crypt: true,
        key: None,
        key_stdin: false,
        reverse: false,
        compare: false,
        fresh: false,
        verify: false,
        retry: 0,
        json: false,
        recurse: false,
        port_range: None,
        preserve: false,
        rate: 0,
        agent: false,
        lock_wait: 0,
        io_timeout: 0,
        allow_clear: false,
        rest: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-l" => {
                i += 1;
                f.listen = Some(need(args, i, "-l")?.to_string());
            }
            "-a" => {
                i += 1;
                f.addr = Some(need(args, i, "-a")?.to_string());
            }
            "-i" => {
                i += 1;
                f.input = Some(need(args, i, "-i")?.to_string());
            }
            "-o" => {
                i += 1;
                f.output = Some(need(args, i, "-o")?.to_string());
            }
            "-s" => {
                i += 1;
                f.streams = need(args, i, "-s")?
                    .parse()
                    .map_err(|_| "bad -s".to_string())?;
                if f.streams == 0 || f.streams > 64 {
                    return Err("-s must be 1..64".into());
                }
            }
            "-w" => {
                i += 1;
                f.wnd = parse_size(need(args, i, "-w")?)?;
            }
            "-P" => {
                i += 1;
                f.progress = need(args, i, "-P")?
                    .parse()
                    .map_err(|_| "bad -P".to_string())?;
            }
            "-c" => f.check = true,
            "-C" => f.check = false,
            "-e" => f.crypt = true,
            "-E" => f.crypt = false,
            "-k" => {
                i += 1;
                f.key = Some(parse_key(need(args, i, "-k")?)?);
            }
            "--key-stdin" => f.key_stdin = true,
            "-z" => f.reverse = true,
            "-A" => f.compare = true,
            "--fresh" => f.fresh = true,
            "--verify" => f.verify = true,
            "--retry" => {
                i += 1;
                f.retry =
                    need(args, i, "--retry")?.parse().map_err(|_| "bad --retry".to_string())?;
            }
            "--lock-wait" => {
                i += 1;
                f.lock_wait = need(args, i, "--lock-wait")?
                    .parse()
                    .map_err(|_| "bad --lock-wait".to_string())?;
            }
            "--io-timeout" => {
                i += 1;
                f.io_timeout = need(args, i, "--io-timeout")?
                    .parse()
                    .map_err(|_| "bad --io-timeout".to_string())?;
            }
            "--allow-clear" => f.allow_clear = true,
            "--proto" => {
                i += 1;
                let v = need(args, i, "--proto")?;
                if v != PROTO.to_string() {
                    return Err(format!(
                        "this bbx speaks protocol {PROTO}, the other end asked for {v}; \
                         install the same version on both ends"
                    ));
                }
                f.agent = true;
            }
            "-J" => f.json = true,
            "-r" => f.recurse = true,
            "-R" => return Err("-R was removed in 2.0: resuming is automatic now".into()),
            "-Z" => {
                i += 1;
                f.port_range = Some(parse_port_range(need(args, i, "-Z")?)?);
            }
            "--preserve" | "-p" => f.preserve = true,
            "-x" => {
                i += 1;
                f.rate = parse_size(need(args, i, "-x")?)? as u64;
                if f.rate == 0 {
                    return Err("-x rate must be > 0".into());
                }
            }
            "--" => {
                f.rest.extend_from_slice(&args[i + 1..]);
                break;
            }
            s if s.starts_with('-') => return Err(format!("unknown flag {s}")),
            s => f.rest.push(s.to_string()),
        }
        i += 1;
    }
    if f.port_range.is_none() {
        if let Ok(s) = env::var("BBX_PORT_RANGE") {
            if !s.trim().is_empty() {
                f.port_range = Some(parse_port_range(&s)?);
            }
        }
    }
    Ok(f)
}

/// `LO-HI` or `LO:HI` inclusive. LO must be ≥1.
pub fn parse_port_range(s: &str) -> Result<(u16, u16), String> {
    let s = s.trim();
    let (a, b) = s
        .split_once('-')
        .or_else(|| s.split_once(':'))
        .ok_or_else(|| format!("bad port range {s:?}, want LO-HI"))?;
    let lo: u16 = a
        .trim()
        .parse()
        .map_err(|_| format!("bad port range low in {s:?}"))?;
    let hi: u16 = b
        .trim()
        .parse()
        .map_err(|_| format!("bad port range high in {s:?}"))?;
    if lo == 0 {
        return Err("port range LO must be ≥ 1".into());
    }
    if hi < lo {
        return Err(format!("port range HI {hi} < LO {lo}"));
    }
    Ok((lo, hi))
}

pub(crate) fn z_flag(range: Option<(u16, u16)>) -> String {
    match range {
        Some((lo, hi)) => format!(" -Z {lo}-{hi}"),
        None => String::new(),
    }
}

pub(crate) fn need<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str, String> {
    args.get(i)
        .map(|s| s.as_str())
        .ok_or_else(|| format!("{flag} needs a value"))
}

pub(crate) fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size".into());
    }
    let (num, mul) = match s.as_bytes().last().map(|c| c.to_ascii_uppercase()) {
        Some(b'K') => (&s[..s.len() - 1], 1024usize),
        Some(b'M') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'G') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    let n: usize = num.parse().map_err(|_| format!("bad size {s}"))?;
    Ok(n.saturating_mul(mul))
}

pub fn parse_key(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return Err("key must be 64 hex chars (32 bytes)".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| "bad key hex".to_string())?;
    }
    Ok(out)
}
