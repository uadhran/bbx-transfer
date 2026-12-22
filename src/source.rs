//! Sending side of a session: walks the source, answers what the sink asks for,
//! and sends missing chunks from one queue shared by all streams.

use crate::link::{open_link, Conn, Fail, Kind, Link, RecvHalf, SendHalf};
use crate::msg::{self, printable, Dec, Enc};
use crate::net::io_timeout;
use crate::progress::{Progress, Report};
use crate::util::{read_at_full, Rate};
use crate::{CHUNK, DATA_LEN};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Files announced but not yet confirmed. Bounds memory on both ends.
const MAX_OPEN_LIST: usize = 2048;
/// Symlinks named in the warning; the rest are only counted.
const LINKS_NAMED: usize = 10;
const POLL: Duration = Duration::from_millis(250);

#[derive(Clone, Debug)]
pub(crate) struct SourceOpts {
    pub(crate) check: bool,
    pub(crate) preserve: bool,
    pub(crate) rate: u64,
    pub(crate) report: Report,
}

/// Identifies a file's content closely enough to notice a change while copying.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Stamp {
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    dev: u64,
    ino: u64,
}

impl Stamp {
    fn of(m: &Metadata) -> Self {
        Stamp {
            size: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            dev: m.dev(),
            ino: m.ino(),
        }
    }
}

struct Entry {
    rel: Vec<u8>,
    path: PathBuf,
    meta: Metadata,
}

/// The source tree, listed before the session starts so totals are known.
#[derive(Default)]
pub(crate) struct Listing {
    dirs: Vec<Entry>,
    files: Vec<Entry>,
    links: Vec<Vec<u8>>,
    errors: Vec<(Vec<u8>, String)>,
}

pub(crate) fn list(input: &Path, tree: bool) -> Result<Listing, Fail> {
    let show = |e: std::io::Error| Fail::local(format!("{}: {e}", input.display()));
    let meta = std::fs::metadata(input).map_err(show)?;
    let mut l = Listing::default();
    if tree {
        if !meta.is_dir() {
            return Err(Fail::local(format!("{}: -r needs a source folder", input.display())));
        }
        std::fs::read_dir(input).map_err(show)?;
        walk(input, &mut l);
        l.dirs.sort_by(|a, b| a.rel.cmp(&b.rel));
        l.files.sort_by(|a, b| a.rel.cmp(&b.rel));
        l.links.sort();
    } else if meta.is_dir() {
        return Err(Fail::local(format!("{} is a folder; use -r", input.display())));
    } else if !meta.is_file() {
        return Err(Fail::local(format!("{}: not a regular file", input.display())));
    } else {
        l.files.push(Entry { rel: Vec::new(), path: input.to_path_buf(), meta });
    }
    Ok(l)
}

fn walk(root: &Path, l: &mut Listing) {
    let mut todo = vec![Vec::<u8>::new()];
    while let Some(dir) = todo.pop() {
        let at = root.join(OsStr::from_bytes(&dir));
        let entries = match std::fs::read_dir(&at) {
            Ok(e) => e,
            Err(e) => {
                l.errors.push((dir, format!("read folder: {e}")));
                continue;
            }
        };
        for ent in entries {
            let ent = match ent {
                Ok(e) => e,
                Err(e) => {
                    l.errors.push((dir.clone(), format!("read folder: {e}")));
                    break;
                }
            };
            let name = ent.file_name();
            let mut rel = dir.clone();
            if !rel.is_empty() {
                rel.push(b'/');
            }
            rel.extend_from_slice(name.as_bytes());
            let path = ent.path();
            // Never follows a symlink.
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    l.errors.push((rel, e.to_string()));
                    continue;
                }
            };
            if rel.len() > msg::MAX_PATH {
                l.errors.push((rel, "path too long".into()));
            } else if meta.is_dir() {
                todo.push(rel.clone());
                l.dirs.push(Entry { rel, path, meta });
            } else if !meta.is_file() {
                l.links.push(rel);
            } else if crate::dest::is_partial_name(name.as_bytes()) {
                l.errors.push((rel, "unfinished bbx copy, not sent".into()));
            } else {
                l.files.push(Entry { rel, path, meta });
            }
        }
    }
}

struct SrcFile {
    id: u64,
    dir: bool,
    shown: String,
    path: PathBuf,
    stamp: Stamp,
    /// Symlinks inside a tree were not listed, so one appearing now is a swap.
    nofollow: bool,
    file: Mutex<Option<Arc<File>>>,
    st: Mutex<FileState>,
}

struct FileState {
    /// Chunks the sink has asked about, always in order.
    asked: u64,
    /// Chunks still to be sent or matched.
    left: u64,
    /// `FILE_END` was sent, or the sink gave up on the file.
    ended: bool,
}

impl SrcFile {
    fn chunks(&self) -> u64 {
        self.stamp.size.div_ceil(CHUNK as u64)
    }

    fn open(&self) -> Result<Arc<File>, String> {
        let mut g = self.file.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(f) = &*g {
            return Ok(Arc::clone(f));
        }
        let flags = libc::O_NONBLOCK | if self.nofollow { libc::O_NOFOLLOW } else { 0 };
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        self.unchanged(&f)?;
        let f = Arc::new(f);
        *g = Some(Arc::clone(&f));
        Ok(f)
    }

    fn unchanged(&self, f: &File) -> Result<(), String> {
        if Stamp::of(&f.metadata().map_err(|e| e.to_string())?) == self.stamp {
            Ok(())
        } else {
            Err("source changed during the transfer; run the command again".into())
        }
    }

    fn ended(&self) -> bool {
        self.st.lock().unwrap_or_else(|p| p.into_inner()).ended
    }
}

/// Chunks the sink holds a copy of: compare these before sending.
struct Check {
    file: Arc<SrcFile>,
    first: u64,
    hashes: Vec<[u8; 32]>,
    next: usize,
}

#[derive(Default)]
struct Shared {
    /// Chunk ranges known to be missing at the sink.
    send: VecDeque<(Arc<SrcFile>, u64, u64)>,
    check: VecDeque<Check>,
    open: HashMap<u64, Arc<SrcFile>>,
    /// Ids below this were announced; a late message about one that is gone is harmless.
    next_id: u64,
    listed: bool,
    closing: bool,
}

enum Job {
    Send(Arc<SrcFile>, u64),
    Check(Arc<SrcFile>, u64, [u8; 32]),
}

struct Source {
    o: SourceOpts,
    link: Arc<Link>,
    tx: Vec<Mutex<SendHalf>>,
    sh: Mutex<Shared>,
    cv: Condvar,
    p: Progress,
    rate: Rate,
    /// Why the only file failed, when not copying a folder.
    one_err: Mutex<String>,
}

pub(crate) fn run_source(conns: Vec<Conn>, l: Listing, o: SourceOpts) -> Result<(), Fail> {
    let (link, tx, rx) = open_link(conns, o.report.crypt)?;
    let s = Source {
        link,
        tx: tx.into_iter().map(Mutex::new).collect(),
        sh: Mutex::new(Shared::default()),
        cv: Condvar::new(),
        p: Progress::new(o.report),
        rate: Rate::new(o.rate),
        one_err: Mutex::new(String::new()),
        o,
    };
    // The sink writes only on stream 0.
    let control = rx.into_iter().next().ok_or("no streams")?;
    thread::scope(|sc| {
        let watch = sc.spawn(|| s.watch());
        let ctl = sc.spawn(|| s.run(|| s.read_control(control)));
        sc.spawn(|| s.run(|| s.compare()));
        for i in 0..s.tx.len() {
            let s = &s;
            sc.spawn(move || s.run(|| s.work(i)));
        }
        s.run(|| s.announce(l));
        let _ = ctl.join();
        s.lock().closing = true;
        s.cv.notify_all();
        let _ = watch.join();
    });
    if let Some(f) = s.link.error() {
        s.p.stop();
        return Err(f);
    }
    let failed = s.p.files_failed.load(Ordering::Relaxed);
    if failed > 0 && !s.o.report.tree {
        s.p.stop();
        let msg = s.one_err.into_inner().unwrap_or_else(|p| p.into_inner());
        return Err(Fail { msg, kind: Kind::Files });
    }
    s.p.finish();
    if failed > 0 {
        return Err(Fail { msg: format!("{failed} file(s) were not copied"), kind: Kind::Files });
    }
    Ok(())
}

impl Source {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.sh.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn run(&self, f: impl FnOnce() -> Result<(), Fail>) {
        let _g = self.link.guard();
        if let Err(e) = f() {
            self.link.fail(e);
            self.cv.notify_all();
        }
    }

    fn send(&self, stream: usize, ty: u8, parts: &[&[u8]]) -> Result<(), Fail> {
        self.tx[stream].lock().unwrap_or_else(|p| p.into_inner()).send(ty, parts)
    }

    /// Keep-alives, dead-socket checks, progress, and the last words of a failed session.
    fn watch(&self) {
        let every = (io_timeout() / 3).min(Duration::from_secs(10));
        let mut pinged = Instant::now();
        loop {
            {
                let g = self.lock();
                if g.closing && !self.link.failed() {
                    return;
                }
                let _ = self.cv.wait_timeout(g, POLL);
            }
            self.p.tick();
            if !self.lock().closing {
                self.link.check_sockets();
            }
            if self.link.failed() {
                self.last_words();
                return;
            }
            if pinged.elapsed() >= every {
                pinged = Instant::now();
                // Busy means data is moving on control, which keeps it alive too.
                if let Ok(mut t) = self.tx[0].try_lock() {
                    if let Err(e) = t.send(msg::PING, &[]) {
                        self.link.fail(e);
                    }
                }
            }
        }
    }

    fn last_words(&self) {
        if let Some(f) = self.link.error() {
            if !matches!(f.kind, Kind::Peer(_)) {
                let body = Enc::default().u8(f.retryable() as u8).text(&f.msg).0;
                let _ = self.tx[0]
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .send_last(msg::ERROR, &[&body]);
            }
        }
        self.link.close_control_write();
    }

    /// Send the list of folders and files.
    fn announce(&self, l: Listing) -> Result<(), Fail> {
        let r = self.o.report;
        let total: u64 = l.files.iter().map(|f| f.meta.len()).sum();
        let mut flags = 0;
        if r.tree {
            flags |= msg::LIST_TREE;
        }
        if self.o.preserve {
            flags |= msg::LIST_PRESERVE;
        }
        if self.o.check {
            flags |= msg::LIST_HASHED;
        }
        self.p.begin(total);
        let head = Enc::default().u8(flags).u64(total).u64(l.links.len() as u64);
        self.send(0, msg::LIST, &[&head.0])?;

        if !l.links.is_empty() {
            self.p.say(&links_warning(l.links.len() as u64));
        }
        for rel in l.links.iter().take(LINKS_NAMED) {
            self.p.say(&format!("  {}", printable(rel)));
            self.skip(msg::SKIP_LINK, rel, "")?;
        }
        for (rel, why) in &l.errors {
            self.p.file(&printable(rel), Some(why));
            self.skip(msg::SKIP_FAILED, rel, why)?;
        }
        let mut id = 0u64;
        for d in l.dirs {
            // Tracked like a file with no chunks, and nothing to verify at the end.
            let (rel, meta) = self.track(id, d, true)?;
            let body = Enc::default().u64(id).u32(mode_of(&meta)).bytes(&rel);
            self.send(0, msg::DIR, &[&body.0])?;
            id += 1;
        }
        for e in l.files {
            let size = e.meta.len();
            let (rel, meta) = self.track(id, e, false)?;
            let body = Enc::default()
                .u64(id)
                .u64(size)
                .u32(mode_of(&meta))
                .i64(meta.mtime())
                .u32(meta.mtime_nsec() as u32)
                .bytes(&rel);
            self.send(0, msg::FILE, &[&body.0])?;
            if size == 0 {
                let f = self.lock().open.get(&id).cloned();
                if let Some(f) = f {
                    self.end_file(0, &f, Ok(()))?;
                }
            }
            id += 1;
        }
        let end = Enc::default().u64(id);
        self.send(0, msg::FILES_END, &[&end.0])?;
        let mut g = self.lock();
        g.listed = true;
        g.closing |= g.open.is_empty();
        drop(g);
        self.cv.notify_all();
        Ok(())
    }

    fn skip(&self, kind: u8, rel: &[u8], why: &str) -> Result<(), Fail> {
        let rel = &rel[..rel.len().min(msg::MAX_PATH)];
        let b = Enc::default().u8(kind).u32(rel.len() as u32).bytes(rel).text(why);
        self.send(0, msg::SKIP, &[&b.0])
    }

    /// Register an entry before announcing it, waiting while too many are unconfirmed.
    fn track(&self, id: u64, e: Entry, dir: bool) -> Result<(Vec<u8>, Metadata), Fail> {
        let stamp = Stamp::of(&e.meta);
        let left = if dir { 0 } else { stamp.size.div_ceil(CHUNK as u64) };
        let f = Arc::new(SrcFile {
            id,
            dir,
            shown: if e.rel.is_empty() { e.path.display().to_string() } else { printable(&e.rel) },
            path: e.path,
            stamp,
            nofollow: !e.rel.is_empty(),
            file: Mutex::new(None),
            st: Mutex::new(FileState { asked: 0, left, ended: dir }),
        });
        let mut g = self.lock();
        while g.open.len() >= MAX_OPEN_LIST {
            if self.link.failed() {
                return Err(Fail::net("session stopped"));
            }
            g = self.cv.wait_timeout(g, POLL).unwrap_or_else(|p| p.into_inner()).0;
        }
        g.open.insert(id, f);
        g.next_id = id + 1;
        Ok((e.rel, e.meta))
    }

    /// Everything the sink says. Never writes to a socket, so the two ends cannot
    /// block each other.
    fn read_control(&self, mut rx: RecvHalf) -> Result<(), Fail> {
        loop {
            let (ty, body) = match rx.recv() {
                Ok(m) => m,
                // Every file is confirmed, so a lost goodbye changes nothing.
                Err(e) if self.lock().closing && !self.link.failed() => {
                    let _ = e;
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let mut d = Dec(body);
            match ty {
                msg::PING => {}
                msg::WANT => {
                    let (id, first, count) = (d.u64()?, d.u64()?, d.u64()?);
                    if let Some(f) = self.asked(id, first, count)? {
                        self.lock().send.push_back((f, first, first + count));
                        self.cv.notify_all();
                    }
                }
                msg::HAVE => {
                    let (id, first) = (d.u64()?, d.u64()?);
                    let raw = d.rest();
                    let (hashes, odd) = raw.as_chunks::<32>();
                    if hashes.is_empty() || !odd.is_empty() {
                        return Err(Fail::local("protocol error: bad HAVE"));
                    }
                    let hashes = hashes.to_vec();
                    if let Some(file) = self.asked(id, first, hashes.len() as u64)? {
                        self.lock().check.push_back(Check { file, first, hashes, next: 0 });
                        self.cv.notify_all();
                    }
                }
                msg::FILE_DONE => {
                    let (id, status) = (d.u64()?, d.u8()?);
                    let _reused = d.u64()?;
                    let why = d.text();
                    self.file_done(id, status, &why)?;
                }
                msg::BYE if self.lock().closing => return Ok(()),
                msg::ERROR => {
                    let net = d.u8()? != 0;
                    return Err(Fail { msg: format!("peer: {}", d.text()), kind: Kind::Peer(net) });
                }
                _ => return Err(Fail::local(format!("protocol error: unexpected message {ty}"))),
            }
        }
    }

    /// The sink must cover each file once, in order. Returns `None` for a file already dropped.
    fn asked(&self, id: u64, first: u64, count: u64) -> Result<Option<Arc<SrcFile>>, Fail> {
        let (f, known) = {
            let g = self.lock();
            (g.open.get(&id).cloned(), id < g.next_id)
        };
        let Some(f) = f else {
            return if known { Ok(None) } else { Err(Fail::local("protocol error: unknown file")) };
        };
        let mut st = f.st.lock().unwrap_or_else(|p| p.into_inner());
        let end = first.checked_add(count).filter(|e| *e <= f.chunks());
        let (true, Some(end)) = (first == st.asked && count > 0, end) else {
            return Err(Fail::local("protocol error: bad chunk range"));
        };
        st.asked = end;
        let ended = st.ended;
        drop(st);
        Ok((!ended).then_some(f))
    }

    fn file_done(&self, id: u64, status: u8, why: &str) -> Result<(), Fail> {
        let Some(f) = self.lock().open.get(&id).cloned() else {
            return Err(Fail::local("protocol error: unknown file"));
        };
        let was_ended = {
            let mut st = f.st.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut st.ended, true)
        };
        if status != msg::DONE_FAILED && !was_ended {
            return Err(Fail::local("protocol error: file confirmed too early"));
        }
        if status == msg::DONE_FAILED {
            self.p.file(&f.shown, Some(why));
            if !self.o.report.tree {
                let msg = format!("{}: {why}", f.shown);
                *self.one_err.lock().unwrap_or_else(|p| p.into_inner()) = msg;
            }
        } else if !f.dir {
            self.p.file(&f.shown, None);
        }
        let mut g = self.lock();
        g.open.remove(&id);
        g.closing |= g.listed && g.open.is_empty();
        drop(g);
        self.cv.notify_all();
        Ok(())
    }

    fn next_job(&self, compare_only: bool) -> Option<Job> {
        let mut g = self.lock();
        loop {
            if self.link.failed() || g.closing {
                return None;
            }
            if !compare_only {
                if let Some((f, at, end)) = g.send.pop_front() {
                    if at + 1 < end {
                        g.send.push_front((Arc::clone(&f), at + 1, end));
                    }
                    return Some(Job::Send(f, at));
                }
            }
            if let Some(c) = g.check.front_mut() {
                let job =
                    Job::Check(Arc::clone(&c.file), c.first + c.next as u64, c.hashes[c.next]);
                c.next += 1;
                if c.next == c.hashes.len() {
                    g.check.pop_front();
                }
                return Some(job);
            }
            g = self.cv.wait_timeout(g, POLL).unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    /// Compares only, so finding what is missing never waits for the network.
    /// Control messages from here go out on stream 0.
    fn compare(&self) -> Result<(), Fail> {
        let mut buf = vec![0u8; CHUNK];
        while let Some(job) = self.next_job(true) {
            let Job::Check(f, idx, want) = job else { continue };
            let Some(data) = self.read(0, &f, idx, &mut buf)? else { continue };
            if *blake3::hash(data).as_bytes() == want {
                self.matched(0, &f, idx, data.len())?;
            } else {
                self.lock().send.push_front((f, idx, idx + 1));
                self.cv.notify_all();
            }
        }
        Ok(())
    }

    fn work(&self, stream: usize) -> Result<(), Fail> {
        let mut buf = vec![0u8; CHUNK];
        while let Some(job) = self.next_job(false) {
            let (f, idx, want) = match job {
                Job::Send(f, i) => (f, i, None),
                Job::Check(f, i, h) => (f, i, Some(h)),
            };
            let Some(data) = self.read(stream, &f, idx, &mut buf)? else { continue };
            let hash = (self.o.check || want.is_some()).then(|| *blake3::hash(data).as_bytes());
            if want.is_some() && want == hash {
                self.matched(stream, &f, idx, data.len())?;
                continue;
            }
            let id = f.id.to_le_bytes();
            let mut off = idx * CHUNK as u64;
            for part in data.chunks(DATA_LEN) {
                self.rate.wait(part.len(), || self.link.failed());
                self.send(stream, msg::DATA, &[&id, &off.to_le_bytes(), part])?;
                off += part.len() as u64;
                self.p.sent.fetch_add(part.len() as u64, Ordering::Relaxed);
            }
            let hash = hash.filter(|_| self.o.check);
            let sum: &[u8] = hash.as_ref().map_or(&[], |h| h);
            self.send(stream, msg::CHUNK_END, &[&id, &idx.to_le_bytes(), sum])?;
            self.chunk_over(stream, &f)?;
        }
        if self.link.failed() {
            return Ok(());
        }
        // Everything is confirmed by now, so a connection lost here does not matter.
        let _ = self.send(stream, msg::BYE, &[]);
        Ok(())
    }

    /// Read one chunk. A problem with the file ends that file only.
    fn read<'b>(
        &self,
        stream: usize,
        f: &Arc<SrcFile>,
        idx: u64,
        buf: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, Fail> {
        if f.ended() {
            return Ok(None);
        }
        let off = idx * CHUNK as u64;
        let n = (f.stamp.size - off).min(CHUNK as u64) as usize;
        let r = f.open().and_then(|file| {
            read_at_full(&file, &mut buf[..n], off).map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    "source changed during the transfer; run the command again".to_string()
                } else {
                    format!("read: {e}")
                }
            })
        });
        match r {
            Ok(()) => Ok(Some(&buf[..n])),
            Err(why) => {
                self.end_file(stream, f, Err(why))?;
                Ok(None)
            }
        }
    }

    fn matched(&self, stream: usize, f: &Arc<SrcFile>, idx: u64, n: usize) -> Result<(), Fail> {
        self.send(stream, msg::MATCH, &[&f.id.to_le_bytes(), &idx.to_le_bytes()])?;
        self.p.reused.fetch_add(n as u64, Ordering::Relaxed);
        self.chunk_over(stream, f)
    }

    fn chunk_over(&self, stream: usize, f: &Arc<SrcFile>) -> Result<(), Fail> {
        let last = {
            let mut st = f.st.lock().unwrap_or_else(|p| p.into_inner());
            st.left -= 1;
            st.left == 0
        };
        if last {
            self.end_file(stream, f, Ok(()))?;
        }
        Ok(())
    }

    /// Tell the sink that a file is complete, or that it cannot be.
    fn end_file(&self, stream: usize, f: &Arc<SrcFile>, r: Result<(), String>) -> Result<(), Fail> {
        let r = r.and_then(|_| f.open()).and_then(|file| f.unchanged(&file));
        {
            let mut st = f.st.lock().unwrap_or_else(|p| p.into_inner());
            if std::mem::replace(&mut st.ended, true) {
                return Ok(());
            }
        }
        *f.file.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let b = Enc::default().u64(f.id).u8(r.is_err() as u8);
        let b = b.text(r.as_ref().err().map_or("", |s| s));
        self.send(stream, msg::FILE_END, &[&b.0])
    }
}

fn mode_of(m: &Metadata) -> u32 {
    m.mode() & 0o7777
}

pub(crate) fn links_warning(n: u64) -> String {
    format!("warning: skipped {n} symlink(s) or special file(s) under source (not followed by -r):")
}
