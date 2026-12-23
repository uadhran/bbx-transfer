//! Sending side of a session: walks the source, answers what the sink asks for,
//! and sends missing chunks from one queue shared by all streams.

use crate::dest::{components, is_partial_name, is_type, names, open_dir, openat, stat_at, walk, Dir};
use crate::link::{open_link, Conn, Fail, Kind, Link, RecvHalf, SendHalf};
use crate::msg::{self, printable, Dec, Enc};
use crate::net::{io_timeout, PING_EVERY};
use crate::progress::{Progress, Report};
use crate::util::{read_at_full, Rate};
use crate::{CHUNK, DATA_LEN};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs::{File, Metadata, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Files announced but not yet confirmed. Bounds memory on both ends.
/// Both ends keep files open for these, so it must stay well below the usual limit of 1024.
const MAX_OPEN_LIST: usize = 256;
/// Symlinks named in the warning; the rest are only counted.
const LINKS_NAMED: usize = 10;
/// Chunks one HAVE may name.
const MAX_HAVE: u64 = 1024;
const POLL: Duration = Duration::from_millis(250);

#[derive(Clone, Debug)]
pub(crate) struct SourceOpts {
    pub(crate) check: bool,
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
    #[allow(clippy::unnecessary_cast)] // field types differ between systems
    fn at(m: &libc::stat) -> Self {
        Stamp {
            size: m.st_size as u64,
            mtime: (m.st_mtime as i64, m.st_mtime_nsec as i64),
            ctime: (m.st_ctime as i64, m.st_ctime_nsec as i64),
            dev: m.st_dev as u64,
            ino: m.st_ino as u64,
        }
    }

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

/// How to open a file again later.
enum Place {
    Path(PathBuf),
    /// Below this folder, never through a link.
    In(Dir),
}

struct Entry {
    rel: Vec<u8>,
    at: Place,
    stamp: Stamp,
    mode: u32,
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
        let root = open_dir(input, 0).map_err(show)?;
        names(&root).map_err(show)?;
        l.dirs.push(Entry {
            rel: Vec::new(),
            at: Place::In(Arc::clone(&root)),
            stamp: Stamp::of(&meta),
            mode: mode_of(meta.mode()),
        });
        scan(&root, &mut l);
        l.dirs.sort_by(|a, b| a.rel.cmp(&b.rel));
        l.files.sort_by(|a, b| a.rel.cmp(&b.rel));
        l.links.sort();
    } else if meta.is_dir() {
        return Err(Fail::local(format!("{} is a folder; use -r", input.display())));
    } else if !meta.is_file() {
        return Err(Fail::local(format!("{}: not a regular file", input.display())));
    } else {
        l.files.push(Entry {
            rel: Vec::new(),
            at: Place::Path(input.to_path_buf()),
            stamp: Stamp::of(&meta),
            mode: mode_of(meta.mode()),
        });
    }
    Ok(l)
}

/// Walk with open folders, so another user cannot swap one for a link to elsewhere.
fn scan(root: &Dir, l: &mut Listing) {
    // A folder's parent stays open only until the folder itself was read.
    let mut todo: Vec<(Dir, Option<CString>, Vec<u8>)> = vec![(Arc::clone(root), None, Vec::new())];
    while let Some((parent, name, rel_dir)) = todo.pop() {
        let opened = match name {
            None => Ok(Some(parent)),
            Some(n) => walk(&parent, &[n], false),
        };
        let read = opened.and_then(|d| {
            let d = d.ok_or("it is gone")?;
            let n = names(&d).map_err(|e| e.to_string())?;
            Ok((d, n))
        });
        let (dir, list) = match read {
            Ok(v) => v,
            Err(e) => {
                l.errors.push((rel_dir, format!("read folder: {e}")));
                continue;
            }
        };
        for name in list {
            let mut rel = rel_dir.clone();
            if !rel.is_empty() {
                rel.push(b'/');
            }
            rel.extend_from_slice(name.to_bytes());
            let st = match stat_at(&dir, &name) {
                Ok(Some(st)) => st,
                Ok(None) => continue, // deleted meanwhile
                Err(e) => {
                    l.errors.push((rel, e.to_string()));
                    continue;
                }
            };
            #[allow(clippy::unnecessary_cast)] // mode_t differs between systems
            let mode = mode_of(st.st_mode as u32);
            let entry =
                |rel| Entry { rel, at: Place::In(Arc::clone(root)), stamp: Stamp::at(&st), mode };
            if rel.len() > msg::MAX_PATH {
                l.errors.push((rel, "path too long".into()));
            } else if is_type(&st, libc::S_IFDIR) {
                todo.push((Arc::clone(&dir), Some(name), rel.clone()));
                l.dirs.push(entry(rel));
            } else if !is_type(&st, libc::S_IFREG) {
                l.links.push(rel);
            } else if is_partial_name(name.to_bytes()) {
                l.errors.push((rel, "unfinished bbx copy, not sent".into()));
            } else {
                l.files.push(entry(rel));
            }
        }
    }
}

struct SrcFile {
    id: u64,
    dir: bool,
    shown: String,
    rel: Vec<u8>,
    at: Place,
    stamp: Stamp,
    file: Mutex<Option<Arc<File>>>,
    st: Mutex<FileState>,
}

struct FileState {
    /// Chunks the sink has asked about, always in order.
    asked: u64,
    /// Chunks still to be sent or matched.
    left: u64,
    /// Chunks whose hash the sink asked for and has not judged yet.
    hashed: HashSet<u64>,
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
        let f = match &self.at {
            Place::Path(p) => OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(p)
                .map_err(|e| e.to_string())?,
            Place::In(root) => {
                let mut parts = components(&self.rel)?;
                let name = parts.pop().ok_or("not a file")?;
                let dir = walk(root, &parts, false)?.ok_or("its folder is gone")?;
                let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW;
                openat(&dir, &name, flags, 0).map_err(|e| e.to_string())?.into()
            }
        };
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


#[derive(Default)]
struct Shared {
    /// Chunk ranges known to be missing at the sink.
    send: VecDeque<(Arc<SrcFile>, u64, u64)>,
    /// Chunk ranges the sink has data for: it wants our hash first.
    check: VecDeque<(Arc<SrcFile>, u64, u64)>,
    /// Files whose last chunk was settled by the sink.
    ends: VecDeque<Arc<SrcFile>>,
    open: HashMap<u64, Arc<SrcFile>>,
    /// Ids below this were announced; a late message about one that is gone is harmless.
    next_id: u64,
    listed: bool,
    closing: bool,
}

enum Job {
    Send(Arc<SrcFile>, u64),
    Check(Arc<SrcFile>, u64),
    End(Arc<SrcFile>),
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
        sc.spawn(|| s.run(|| s.hash_only()));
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
        let every = (io_timeout() / 3).min(PING_EVERY);
        let mut pinged = Instant::now();
        loop {
            {
                let g = self.lock();
                if g.closing && !self.link.failed() {
                    return;
                }
                let _ = self.cv.wait_timeout(g, POLL);
            }
            self.p.tick(self.link.unconfirmed());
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
        let total: u64 = l.files.iter().map(|f| f.stamp.size).sum();
        let mut flags = 0;
        if r.tree {
            flags |= msg::LIST_TREE;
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
            let body = Enc::default().u64(id).u32(d.mode).bytes(&d.rel);
            self.track(id, d, true)?;
            self.send(0, msg::DIR, &[&body.0])?;
            id += 1;
        }
        for e in l.files {
            let size = e.stamp.size;
            let body = Enc::default()
                .u64(id)
                .u64(size)
                .u32(e.mode)
                .i64(e.stamp.mtime.0)
                .u32(e.stamp.mtime.1 as u32)
                .bytes(&e.rel);
            self.track(id, e, false)?;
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
    fn track(&self, id: u64, e: Entry, dir: bool) -> Result<(), Fail> {
        let left = if dir { 0 } else { e.stamp.size.div_ceil(CHUNK as u64) };
        let f = Arc::new(SrcFile {
            id,
            dir,
            shown: match &e.at {
                Place::Path(p) => p.display().to_string(),
                Place::In(_) if e.rel.is_empty() => ".".into(),
                Place::In(_) => printable(&e.rel),
            },
            rel: e.rel,
            at: e.at,
            stamp: e.stamp,
            file: Mutex::new(None),
            st: Mutex::new(FileState { asked: 0, left, hashed: HashSet::new(), ended: dir }),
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
        Ok(())
    }

    /// Everything the sink says. Never writes to a socket, so the two ends cannot
    /// block each other.
    fn read_control(&self, mut rx: RecvHalf) -> Result<(), Fail> {
        loop {
            let (ty, body) = match rx.recv() {
                Ok(m) => m,
                // One file is on disk and in place once confirmed, so a lost goodbye changes
                // nothing. A folder is written to disk after that, just before the goodbye.
                Err(_)
                    if !self.o.report.tree && self.lock().closing && !self.link.failed() =>
                {
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let mut d = Dec(body);
            match ty {
                msg::PING => {}
                msg::WANT => {
                    let (id, first, count) = (d.u64()?, d.u64()?, d.u64()?);
                    if let Some(f) = self.asked(id, first, count, false)? {
                        self.lock().send.push_back((f, first, first + count));
                        self.cv.notify_all();
                    }
                }
                msg::HAVE => {
                    let (id, first, count) = (d.u64()?, d.u64()?, d.u64()?);
                    if let Some(f) = self.asked(id, first, count, true)? {
                        self.lock().check.push_back((f, first, first + count));
                        self.cv.notify_all();
                    }
                }
                msg::MATCH => {
                    let (id, idx) = (d.u64()?, d.u64()?);
                    self.matched(id, idx)?;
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
    /// A chunk whose hash did not match is then asked for once more, alone.
    fn asked(
        &self,
        id: u64,
        first: u64,
        count: u64,
        hash: bool,
    ) -> Result<Option<Arc<SrcFile>>, Fail> {
        let Some(f) = self.file(id)? else { return Ok(None) };
        let mut st = f.st.lock().unwrap_or_else(|p| p.into_inner());
        if !hash && count == 1 && st.hashed.remove(&first) {
            let ended = st.ended;
            drop(st);
            return Ok((!ended).then_some(f));
        }
        let end = first.checked_add(count).filter(|e| *e <= f.chunks());
        let (true, Some(end)) = (first == st.asked && count > 0, end) else {
            return Err(Fail::local("protocol error: bad chunk range"));
        };
        if hash && count > MAX_HAVE {
            return Err(Fail::local("protocol error: bad HAVE"));
        }
        st.asked = end;
        if hash {
            st.hashed.extend(first..end);
        }
        let ended = st.ended;
        drop(st);
        Ok((!ended).then_some(f))
    }

    /// `None` for a file that was already dropped: the sink may still talk about it.
    fn file(&self, id: u64) -> Result<Option<Arc<SrcFile>>, Fail> {
        let g = self.lock();
        match g.open.get(&id) {
            Some(f) => Ok(Some(Arc::clone(f))),
            None if id < g.next_id => Ok(None),
            None => Err(Fail::local("protocol error: unknown file")),
        }
    }

    /// The sink's copy of a chunk equals ours. Ending the file means writing to a socket,
    /// which this thread must not do, so that is queued.
    fn matched(&self, id: u64, idx: u64) -> Result<(), Fail> {
        let Some(f) = self.file(id)? else { return Ok(()) };
        let mut st = f.st.lock().unwrap_or_else(|p| p.into_inner());
        if !st.hashed.remove(&idx) {
            return Err(Fail::local("protocol error: match for a chunk without a hash"));
        }
        st.left -= 1;
        let last = st.left == 0;
        drop(st);
        let n = (f.stamp.size - idx * CHUNK as u64).min(CHUNK as u64);
        self.p.reused.fetch_add(n, Ordering::Relaxed);
        if last {
            self.lock().ends.push_back(f);
            self.cv.notify_all();
        }
        Ok(())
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

    fn next_job(&self, small_only: bool) -> Option<Job> {
        let mut g = self.lock();
        loop {
            if self.link.failed() || g.closing {
                return None;
            }
            if let Some(f) = g.ends.pop_front() {
                return Some(Job::End(f));
            }
            if !small_only {
                if let Some((f, at, end)) = g.send.pop_front() {
                    if at + 1 < end {
                        g.send.push_front((Arc::clone(&f), at + 1, end));
                    }
                    return Some(Job::Send(f, at));
                }
            }
            if let Some((f, at, end)) = g.check.pop_front() {
                if at + 1 < end {
                    g.check.push_front((Arc::clone(&f), at + 1, end));
                }
                return Some(Job::Check(f, at));
            }
            g = self.cv.wait_timeout(g, POLL).unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    /// Hashes only, so finding out what is missing never waits for file data.
    fn hash_only(&self) -> Result<(), Fail> {
        let mut buf = vec![0u8; CHUNK];
        while let Some(job) = self.next_job(true) {
            self.small_job(0, job, &mut buf)?;
        }
        Ok(())
    }

    fn small_job(&self, stream: usize, job: Job, buf: &mut [u8]) -> Result<(), Fail> {
        match job {
            Job::End(f) => self.end_file(stream, &f, Ok(())),
            Job::Check(f, idx) => {
                let Some(data) = self.read(stream, &f, idx, buf)? else { return Ok(()) };
                let hash = blake3::hash(data);
                let (id, idx) = (f.id.to_le_bytes(), idx.to_le_bytes());
                self.send(stream, msg::HASH, &[&id, &idx, hash.as_bytes()])
            }
            Job::Send(..) => unreachable!("handled by the caller"),
        }
    }

    fn work(&self, stream: usize) -> Result<(), Fail> {
        let mut buf = vec![0u8; CHUNK];
        while let Some(job) = self.next_job(false) {
            let Job::Send(f, idx) = job else {
                self.small_job(stream, job, &mut buf)?;
                continue;
            };
            let Some(data) = self.read(stream, &f, idx, &mut buf)? else { continue };
            let hash = self.o.check.then(|| *blake3::hash(data).as_bytes());
            let id = f.id.to_le_bytes();
            let mut off = idx * CHUNK as u64;
            for part in data.chunks(DATA_LEN) {
                self.rate.wait(part.len(), || self.link.failed());
                self.send(stream, msg::DATA, &[&id, &off.to_le_bytes(), part])?;
                off += part.len() as u64;
                self.p.sent.fetch_add(part.len() as u64, Ordering::Relaxed);
            }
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

/// Permission bits only: set-id and sticky bits stay behind.
fn mode_of(m: u32) -> u32 {
    m & 0o777
}

pub(crate) fn links_warning(n: u64) -> String {
    format!("warning: skipped {n} symlink(s) or special file(s) under source (not followed by -r):")
}
