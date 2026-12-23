//! Receiving side of a session: says which chunks it already has, writes the rest to a
//! kept partial file, and renames it into place once every chunk is accounted for.

use crate::dest::{set_meta, umask, Dest, OpenMode, Partial, LOCKED, MAX_FILE};
use crate::link::{open_link, Conn, Fail, Kind, Link, RecvHalf, SendHalf};
use crate::msg::{self, printable, Dec, Enc};
use crate::net::{io_timeout, PING_EVERY};
use crate::progress::{Progress, Report};
use crate::source::links_warning;
use crate::util::{read_at_full, write_at_full, Pop, Queue};
use crate::CHUNK;
use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Threads that hash existing data and finish files.
const POOL: usize = 8;
/// More than the source ever leaves unconfirmed.
const MAX_SLOTS: usize = 512;
/// Chunks per HAVE message. Small enough that sending starts early.
const HAVE_BATCH: usize = 64;
const POLL: Duration = Duration::from_millis(100);
/// New files up to this size in a folder are synced together at the end.
const LAZY_SYNC_MAX: u64 = 4 * CHUNK as u64;

#[derive(Clone, Debug)]
pub(crate) struct SinkOpts {
    /// Fail if the source does not send chunk hashes.
    pub(crate) check: bool,
    /// Compare an existing destination too (`-A`).
    pub(crate) compare: bool,
    pub(crate) fresh: bool,
    /// Apply the source's modes and times. Decided here, never by the source.
    pub(crate) preserve: bool,
    /// Read the finished file back from disk before the rename.
    pub(crate) verify: bool,
    /// How long to wait for another session's lock on the partial file.
    pub(crate) lock_wait: Duration,
    /// Destination as the user wrote it, for messages.
    pub(crate) name: String,
    pub(crate) report: Report,
}

/// Where a chunk we offered came from.
#[derive(Clone, Copy)]
struct Offer {
    hash: [u8; 32],
    /// From the existing destination, not from the partial file.
    old: bool,
}

struct Slot {
    id: u64,
    rel: Vec<u8>,
    shown: String,
    size: u64,
    mode: u32,
    mtime: (i64, u32),
    /// The sink told the source what it needs, so data may arrive.
    ready: AtomicBool,
    dead: AtomicBool,
    st: Mutex<SlotState>,
}

#[derive(Default)]
struct SlotState {
    work: Option<Arc<Partial>>,
    old: Option<Arc<File>>,
    offers: HashMap<u64, Offer>,
    /// One bit per chunk that is settled.
    have: Vec<u64>,
    left: u64,
    ended: bool,
    /// The scan is over, so nothing else touches the partial.
    scanned: bool,
    queued: bool,
    reused: u64,
    /// Chunks to copy from the existing destination.
    from_old: Vec<u64>,
    /// Chunk hashes as received, kept only for `--verify`.
    sums: HashMap<u64, [u8; 32]>,
}

impl Slot {
    fn chunks(&self) -> u64 {
        self.size.div_ceil(CHUNK as u64)
    }

    fn chunk_len(&self, idx: u64) -> usize {
        (self.size - idx * CHUNK as u64).min(CHUNK as u64) as usize
    }

    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }
}

impl SlotState {
    fn has(&self, idx: u64) -> bool {
        self.have[(idx / 64) as usize] >> (idx % 64) & 1 == 1
    }

    fn settle(&mut self, idx: u64) {
        self.have[(idx / 64) as usize] |= 1 << (idx % 64);
        self.left -= 1;
    }
}

enum Job {
    Scan(Arc<Slot>),
    Finish(Arc<Slot>),
}

struct Sink {
    o: SinkOpts,
    dest: Dest,
    link: Arc<Link>,
    /// Records for the source. Only one thread writes them, and no reader waits for it.
    out: Queue<(u8, Vec<u8>)>,
    jobs: Queue<Job>,
    slots: Mutex<HashMap<u64, Arc<Slot>>>,
    next_id: AtomicU64,
    listed: AtomicBool,
    hashed: AtomicBool,
    dir_modes: Mutex<HashMap<Vec<u8>, u32>>,
    one_err: Mutex<String>,
    p: Progress,
}

pub(crate) fn run_sink(conns: Vec<Conn>, dest: Dest, o: SinkOpts) -> Result<(), Fail> {
    umask(); // read before any thread creates files
    let (link, tx, rx) = open_link(conns, o.report.crypt)?;
    let s = Sink {
        dest,
        link,
        out: Queue::new(),
        jobs: Queue::new(),
        slots: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(0),
        listed: AtomicBool::new(false),
        hashed: AtomicBool::new(false),
        dir_modes: Mutex::new(HashMap::new()),
        one_err: Mutex::new(String::new()),
        p: Progress::new(o.report),
        o,
    };
    let control = tx.into_iter().next().ok_or("no streams")?;
    thread::scope(|sc| {
        let writer = sc.spawn(|| s.write_control(control));
        for _ in 0..POOL {
            sc.spawn(|| s.run(|| s.pool()));
        }
        let readers: Vec<_> = rx
            .into_iter()
            .map(|r| {
                let s = &s;
                sc.spawn(move || s.run(|| s.read(r)))
            })
            .collect();
        for r in readers {
            let _ = r.join();
        }
        if !s.link.failed() && !s.complete() {
            s.link.fail(Fail::local("protocol error: source stopped before every file was done"));
        }
        if !s.link.failed() {
            // Before the goodbye, so the source hears about a failure and keep-alives go on.
            s.run(|| s.settle_folder());
        }
        s.jobs.close();
        if !s.link.failed() {
            s.out.push((msg::BYE, Vec::new()));
        }
        s.out.close();
        let _ = writer.join();
    });
    if let Some(f) = s.link.error() {
        s.p.stop();
        s.tell_kept();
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

impl Sink {
    fn run(&self, f: impl FnOnce() -> Result<(), Fail>) {
        let _g = self.link.guard();
        if let Err(e) = f() {
            self.link.fail(e);
        }
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<u64, Arc<Slot>>> {
        self.slots.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Everything arrived: apply folder modes and write the whole folder to disk. Also when
    /// nothing was new, because an earlier session may have broken off before this point.
    fn settle_folder(&self) -> Result<(), Fail> {
        if !self.o.report.tree {
            return Ok(());
        }
        let modes = std::mem::take(&mut *self.dir_modes.lock().unwrap_or_else(|p| p.into_inner()));
        let mut modes: Vec<_> = modes.into_iter().collect();
        // Deepest first, so a folder without write permission does not block its children.
        modes.sort_by(|a, b| b.0.cmp(&a.0));
        for (rel, mode) in modes {
            self.dest
                .set_dir_mode(&rel, mode)
                .map_err(|e| Fail::local(format!("{}: {e}", printable(&rel))))?;
        }
        Ok(self.dest.sync_all()?)
    }

    fn complete(&self) -> bool {
        self.listed.load(Ordering::Acquire) && self.slots().is_empty()
    }

    /// The only thread that writes to the source. Also keep-alives and progress.
    fn write_control(&self, mut tx: SendHalf) {
        let _g = self.link.guard();
        let every = (io_timeout() / 3).min(PING_EVERY);
        let mut sent = Instant::now();
        let mut ticked = Instant::now();
        loop {
            if self.link.failed() {
                break;
            }
            if ticked.elapsed() >= Duration::from_millis(250) {
                ticked = Instant::now();
                self.p.tick(0);
                self.link.check_sockets();
            }
            let r = match self.out.pop(POLL) {
                Pop::Item((ty, body)) => {
                    if ty == msg::FILE_DONE {
                        // Only now, so a peer that does not read cannot make the queue grow.
                        if let Ok(id) = Dec(&body).u64() {
                            self.slots().remove(&id);
                        }
                    }
                    let r = tx.send(ty, &[&body]);
                    if ty == msg::BYE {
                        return; // every file is done, so the result no longer matters
                    }
                    sent = Instant::now();
                    r
                }
                Pop::Timeout if sent.elapsed() >= every => {
                    sent = Instant::now();
                    tx.send(msg::PING, &[])
                }
                Pop::Timeout => Ok(()),
                Pop::Closed if self.link.failed() => continue,
                Pop::Closed => return,
            };
            if let Err(e) = r {
                self.link.fail(e);
            }
        }
        if let Some(f) = self.link.error() {
            if !matches!(f.kind, Kind::Peer(_)) {
                let body = Enc::default().u8(f.retryable() as u8).text(&f.msg).0;
                let _ = tx.send_last(msg::ERROR, &[&body]);
            }
        }
        self.link.close_control_write();
    }

    // --- receiving ---

    fn read(&self, mut rx: RecvHalf) -> Result<(), Fail> {
        let mut cur: Option<Incoming> = None;
        loop {
            let (ty, body) = rx.recv()?;
            let mut d = Dec(body);
            match ty {
                msg::DATA => {
                    let (id, off) = (d.u64()?, d.u64()?);
                    self.data(&mut cur, id, off, d.rest())?;
                }
                msg::CHUNK_END => {
                    let (id, idx) = (d.u64()?, d.u64()?);
                    self.chunk_end(cur.take(), id, idx, d.rest())?;
                }
                msg::HASH => {
                    let (id, idx) = (d.u64()?, d.u64()?);
                    self.compare(id, idx, d.take(32)?)?;
                }
                msg::FILE_END => {
                    let (id, status) = (d.u64()?, d.u8()?);
                    if let Some(slot) = self.slot(id)? {
                        if status != 0 {
                            self.fail_slot(&slot, &d.text());
                        } else {
                            let mut st = slot.lock();
                            st.ended = true;
                            self.maybe_finish(&slot, &mut st);
                        }
                    }
                }
                msg::PING => {}
                msg::LIST => self.list(d)?,
                msg::FILE => self.file(d)?,
                msg::DIR => {
                    let (id, mode) = (d.u64()?, d.u32()?);
                    let rel = d.rest().to_vec();
                    let shown = printable(&rel);
                    self.add_slot(id, rel.clone(), shown, 0, 0, (0, 0))?;
                    // Here and not in the pool, so parents are created before their children.
                    self.dir(id, rel, mode);
                }
                msg::SKIP => {
                    let (kind, n) = (d.u8()?, d.u32()? as usize);
                    let rel = printable(d.take(n)?);
                    if kind == msg::SKIP_LINK {
                        self.p.say(&format!("  {rel}"));
                    } else {
                        self.p.file(&rel, Some(&d.text()));
                    }
                }
                msg::FILES_END => {
                    let items = d.u64()?;
                    if items != self.next_id.load(Ordering::Acquire) {
                        return Err(Fail::local("protocol error: wrong file count"));
                    }
                    self.listed.store(true, Ordering::Release);
                }
                msg::BYE if cur.is_none() => return Ok(()),
                msg::ERROR => {
                    let net = d.u8()? != 0;
                    return Err(Fail { msg: format!("peer: {}", d.text()), kind: Kind::Peer(net) });
                }
                _ => return Err(Fail::local(format!("protocol error: unexpected message {ty}"))),
            }
        }
    }

    fn list(&self, mut d: Dec) -> Result<(), Fail> {
        let (flags, bytes, links) = (d.u8()?, d.u64()?, d.u64()?);
        let tree = flags & msg::LIST_TREE != 0;
        if tree != self.o.report.tree {
            return Err(Fail::local(if tree {
                "source sends a folder; use -r on both ends"
            } else {
                "source sends one file; remove -r"
            }));
        }
        let hashed = flags & msg::LIST_HASHED != 0;
        if self.o.check && !hashed {
            return Err(Fail::local("source did not enable BLAKE3 (use -c there, or -C here)"));
        }
        self.hashed.store(hashed, Ordering::Release);
        self.p.begin(bytes);
        if links > 0 {
            self.p.say(&links_warning(links));
        }
        Ok(())
    }

    fn file(&self, mut d: Dec) -> Result<(), Fail> {
        let (id, size, mode) = (d.u64()?, d.u64()?, d.u32()?);
        let mtime = (d.i64()?, d.u32()?);
        let rel = d.rest().to_vec();
        if rel.is_empty() == self.o.report.tree {
            return Err(Fail::local("protocol error: bad file path"));
        }
        if size > MAX_FILE {
            return Err(Fail::local(format!("file size {size} is not supported")));
        }
        let shown = if rel.is_empty() { self.o.name.clone() } else { printable(&rel) };
        let slot = self.add_slot(id, rel, shown, size, mode, mtime)?;
        self.jobs.push(Job::Scan(slot));
        Ok(())
    }

    fn add_slot(
        &self,
        id: u64,
        rel: Vec<u8>,
        shown: String,
        size: u64,
        mode: u32,
        mtime: (i64, u32),
    ) -> Result<Arc<Slot>, Fail> {
        let mut slots = self.slots();
        if id != self.next_id.load(Ordering::Acquire) || slots.len() >= MAX_SLOTS {
            return Err(Fail::local("protocol error: bad file id"));
        }
        self.next_id.store(id + 1, Ordering::Release);
        let slot = Arc::new(Slot {
            id,
            rel,
            shown,
            size,
            mode,
            mtime,
            ready: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            st: Mutex::new(SlotState::default()),
        });
        slot.lock().left = slot.chunks();
        slots.insert(id, Arc::clone(&slot));
        Ok(slot)
    }

    /// `None` for a file that already failed: its data may still be on the way.
    fn slot(&self, id: u64) -> Result<Option<Arc<Slot>>, Fail> {
        match self.slots().get(&id) {
            Some(s) => Ok(Some(Arc::clone(s))),
            None if id < self.next_id.load(Ordering::Acquire) => Ok(None),
            None => Err(Fail::local("protocol error: unknown file")),
        }
    }

    fn data(&self, cur: &mut Option<Incoming>, id: u64, off: u64, b: &[u8]) -> Result<(), Fail> {
        if cur.is_none() {
            *cur = Some(self.start_chunk(id, off)?);
        }
        let c = cur.as_mut().expect("set above");
        if c.id != id || c.off != off || b.is_empty() || b.len() as u64 > c.end - off {
            return Err(Fail::local("protocol error: data out of order"));
        }
        c.off += b.len() as u64;
        self.p.sent.fetch_add(b.len() as u64, Ordering::Relaxed);
        let Some((slot, work)) = &c.to else { return Ok(()) };
        if slot.dead() {
            c.to = None;
            return Ok(());
        }
        if let Some(h) = &mut c.hasher {
            h.update(b);
        }
        if let Err(e) = write_at_full(&work.file, b, off) {
            self.fail_slot(&Arc::clone(slot), &format!("write: {e}"));
            c.to = None;
        }
        Ok(())
    }

    fn start_chunk(&self, id: u64, off: u64) -> Result<Incoming, Fail> {
        if !off.is_multiple_of(CHUNK as u64) {
            return Err(Fail::local("protocol error: chunk not aligned"));
        }
        let idx = off / CHUNK as u64;
        let dropped = Incoming { id, idx, off, end: off.saturating_add(CHUNK as u64), to: None, hasher: None };
        let Some(slot) = self.slot(id)? else { return Ok(dropped) };
        if !slot.ready.load(Ordering::Acquire) || idx >= slot.chunks() {
            return Err(Fail::local("protocol error: data was not asked for"));
        }
        let end = off + slot.chunk_len(idx) as u64;
        let mut st = slot.lock();
        if slot.dead() {
            return Ok(dropped);
        }
        if st.has(idx) {
            return Err(Fail::local("protocol error: chunk sent twice"));
        }
        let work = match self.work(&slot, &mut st) {
            Ok(w) => w,
            Err(e) => {
                drop(st);
                self.fail_slot(&slot, &e);
                return Ok(Incoming { end, ..dropped });
            }
        };
        drop(st);
        let hash = self.hashed.load(Ordering::Acquire) || self.o.verify;
        Ok(Incoming {
            id,
            idx,
            off,
            end,
            to: Some((slot, work)),
            hasher: hash.then(blake3::Hasher::new),
        })
    }

    /// The partial file, created on first use so a folder of small files needs few open files.
    fn work(&self, slot: &Slot, st: &mut SlotState) -> Result<Arc<Partial>, String> {
        if let Some(w) = &st.work {
            return Ok(Arc::clone(w));
        }
        let spot = self.dest.spot(&slot.rel, true)?.ok_or("destination folder is missing")?;
        spot.check_replaceable()?;
        let w = Partial::open(spot, OpenMode::Create, self.o.fresh, self.o.lock_wait, || {
            self.link.failed()
        })?
        .ok_or("partial file is missing")?;
        w.reserve(slot.size)?;
        let w = Arc::new(w);
        st.work = Some(Arc::clone(&w));
        Ok(w)
    }

    fn chunk_end(&self, c: Option<Incoming>, id: u64, idx: u64, sum: &[u8]) -> Result<(), Fail> {
        let c = c.ok_or_else(|| Fail::local("protocol error: chunk end without data"))?;
        let dropped = c.to.is_none();
        if c.id != id || c.idx != idx || (c.off != c.end && !dropped) {
            return Err(Fail::local("protocol error: chunk was cut short"));
        }
        let Some((slot, _)) = c.to else { return Ok(()) };
        let got = c.hasher.map(|h| *h.finalize().as_bytes());
        if self.hashed.load(Ordering::Acquire) && got.as_ref().map(|h| &h[..]) != Some(sum) {
            self.fail_slot(&slot, "checksum mismatch: data was damaged on the way");
            return Ok(());
        }
        let mut st = slot.lock();
        if slot.dead() {
            return Ok(());
        }
        if st.has(idx) {
            return Err(Fail::local("protocol error: chunk sent twice"));
        }
        st.settle(idx);
        if let (true, Some(h)) = (self.o.verify, got) {
            st.sums.insert(idx, h);
        }
        self.maybe_finish(&slot, &mut st);
        Ok(())
    }

    /// The source's hash of a chunk we have. The comparison happens here, so our own hashes,
    /// and with them the content of existing files, are never sent.
    fn compare(&self, id: u64, idx: u64, hash: &[u8]) -> Result<(), Fail> {
        let Some(slot) = self.slot(id)? else { return Ok(()) };
        let mut st = slot.lock();
        if slot.dead() {
            return Ok(());
        }
        let Some(offer) = st.offers.get(&idx).copied().filter(|_| !st.has(idx)) else {
            return Err(Fail::local("protocol error: hash for a chunk that was not offered"));
        };
        if offer.hash != hash {
            st.offers.remove(&idx);
            self.want(&slot, idx, idx + 1);
            return Ok(());
        }
        self.out.push((msg::MATCH, Enc::default().u64(id).u64(idx).0));
        st.settle(idx);
        let n = slot.chunk_len(idx) as u64;
        st.reused += n;
        self.p.reused.fetch_add(n, Ordering::Relaxed);
        if offer.old {
            st.from_old.push(idx);
        }
        if self.o.verify {
            st.sums.insert(idx, offer.hash);
        }
        self.maybe_finish(&slot, &mut st);
        Ok(())
    }

    fn maybe_finish(&self, slot: &Arc<Slot>, st: &mut SlotState) {
        if st.ended && st.scanned && st.left == 0 && !st.queued && !slot.dead() {
            st.queued = true;
            self.jobs.push(Job::Finish(Arc::clone(slot)));
        }
    }

    fn done(&self, id: u64, status: u8, reused: u64, why: &str) {
        self.out
            .push((msg::FILE_DONE, Enc::default().u64(id).u8(status).u64(reused).text(why).0));
    }

    /// Give up on one file. Its partial stays for the next run.
    fn fail_slot(&self, slot: &Arc<Slot>, why: &str) {
        // During a retry the previous session may still hold the lock, so try again later.
        if !self.o.lock_wait.is_zero() && why.starts_with(LOCKED) {
            return self.link.fail(Fail::net(why));
        }
        if slot.dead.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut st = slot.lock();
            st.work = None;
            st.old = None;
        }
        self.p.file(&slot.shown, Some(why));
        *self.one_err.lock().unwrap_or_else(|p| p.into_inner()) = format!("{}: {why}", slot.shown);
        self.done(slot.id, msg::DONE_FAILED, 0, why);
    }

    // --- pool: existing data and finishing ---

    fn pool(&self) -> Result<(), Fail> {
        loop {
            if self.link.failed() {
                return Ok(());
            }
            match self.jobs.pop(POLL) {
                Pop::Item(Job::Scan(s)) => {
                    if let Err(e) = self.scan(&s) {
                        self.pool_failed(&s, &e);
                    }
                }
                Pop::Item(Job::Finish(s)) => match self.finish(&s) {
                    Ok(status) => {
                        let reused = s.lock().reused;
                        self.p.file(&s.shown, None);
                        self.done(s.id, status, reused, "");
                    }
                    Err(e) => self.pool_failed(&s, &e),
                },
                Pop::Timeout => {}
                Pop::Closed => return Ok(()),
            }
        }
    }

    /// Once the session is over, a file that stopped early is not itself at fault.
    fn pool_failed(&self, s: &Arc<Slot>, why: &str) {
        if !self.link.failed() {
            self.fail_slot(s, why);
        }
    }

    fn dir(&self, id: u64, rel: Vec<u8>, mode: u32) {
        match self.dest.make_dir(&rel, mode, self.o.preserve) {
            Ok(()) => {
                if self.o.preserve {
                    self.dir_modes.lock().unwrap_or_else(|p| p.into_inner()).insert(rel, mode);
                }
                self.done(id, msg::DONE_OK, 0, "");
            }
            Err(e) => {
                self.p.file(&printable(&rel), Some(&e));
                self.done(id, msg::DONE_FAILED, 0, &e);
            }
        }
    }

    /// Tell the source which chunks are missing, and which it should send a hash for.
    fn scan(&self, slot: &Arc<Slot>) -> Result<(), String> {
        let n = slot.chunks();
        let mut work = None;
        let mut old = None;
        if let Some(spot) = self.dest.spot(&slot.rel, false)? {
            spot.check_replaceable()?;
            if self.o.compare {
                old = spot.open_existing()?;
            }
            let p = Partial::open(spot, OpenMode::Existing, self.o.fresh, self.o.lock_wait, || {
                self.link.failed()
            })?;
            if let Some(p) = p {
                p.reserve(slot.size)?;
                work = Some(Arc::new(p));
            }
        }
        let old = old.map(Arc::new);
        let old_len = match &old {
            Some(f) => f.metadata().map_err(|e| e.to_string())?.len(),
            None => 0,
        };
        {
            let mut st = slot.lock();
            st.have = vec![0; n.div_ceil(64) as usize];
            st.work = work.clone();
            st.old = old.clone();
        }
        slot.ready.store(true, Ordering::Release);

        let mut buf = vec![0u8; if work.is_some() || old.is_some() { CHUNK } else { 0 }];
        let mut missing: Option<u64> = None;
        let mut batch = (0u64, 0usize); // first chunk and count
        // First chunk of the partial that holds written data, looked up again once passed.
        let mut data_at = work.as_ref().map(|w| chunk_of(w.next_data(0)));
        let mut idx = 0;
        while idx < n {
            if self.link.failed() || slot.dead() {
                return Ok(());
            }
            if let (Some(w), Some(Some(at))) = (&work, data_at) {
                if at < idx {
                    data_at = Some(chunk_of(w.next_data(idx * CHUNK as u64)));
                }
            }
            let next_data = data_at.flatten().unwrap_or(n).min(n);
            let len = slot.chunk_len(idx);
            let end = idx * CHUNK as u64 + len as u64;
            let from = if next_data == idx {
                work.as_ref().map(|w| (&w.file, false))
            } else {
                // Whole chunks only, or the exact end. Otherwise a source could announce one
                // byte more each time and guess an existing file byte by byte.
                let usable = end <= old_len && (len == CHUNK || end == old_len);
                old.as_ref().filter(|_| usable).map(|f| (&**f, true))
            };
            let Some((file, is_old)) = from else {
                self.flush_have(slot, &mut batch);
                missing.get_or_insert(idx);
                // Skip a whole hole at once when there is nothing else to compare.
                idx = if old.is_some() { idx + 1 } else { next_data };
                continue;
            };
            if let Some(first) = missing.take() {
                self.want(slot, first, idx);
            }
            read_at_full(file, &mut buf[..len], idx * CHUNK as u64)
                .map_err(|e| format!("read existing data: {e}"))?;
            let hash = *blake3::hash(&buf[..len]).as_bytes();
            slot.lock().offers.insert(idx, Offer { hash, old: is_old });
            if batch.1 == 0 {
                batch.0 = idx;
            }
            batch.1 += 1;
            if batch.1 == HAVE_BATCH {
                self.flush_have(slot, &mut batch);
            }
            idx += 1;
        }
        self.flush_have(slot, &mut batch);
        if let Some(first) = missing {
            self.want(slot, first, n);
        }
        let mut st = slot.lock();
        st.scanned = true;
        self.maybe_finish(slot, &mut st);
        Ok(())
    }

    fn want(&self, slot: &Slot, first: u64, end: u64) {
        self.out.push((msg::WANT, Enc::default().u64(slot.id).u64(first).u64(end - first).0));
    }

    fn flush_have(&self, slot: &Slot, batch: &mut (u64, usize)) {
        if batch.1 > 0 {
            let body = Enc::default().u64(slot.id).u64(batch.0).u64(batch.1 as u64).0;
            self.out.push((msg::HAVE, body));
            batch.1 = 0;
        }
    }

    /// Every chunk is settled: complete the partial and move it into place.
    fn finish(&self, slot: &Arc<Slot>) -> Result<u8, String> {
        let mtime = self.o.preserve.then_some(slot.mtime);
        let mut st = slot.lock();
        let old = st.old.take();
        if let Some(f) = &old {
            let same = f.metadata().map_err(|e| e.to_string())?.len() == slot.size;
            if same && st.from_old.len() as u64 == slot.chunks() {
                if mtime.is_some() {
                    set_meta(f, slot.mode, mtime)?;
                }
                if let Some(w) = st.work.take() {
                    w.remove();
                }
                return Ok(msg::DONE_SAME);
            }
        }
        let work = self.work(slot, &mut st)?;
        let from_old = std::mem::take(&mut st.from_old);
        let sums = std::mem::take(&mut st.sums);
        let mut buf = vec![0u8; if from_old.is_empty() && !self.o.verify { 0 } else { CHUNK }];
        if let Some(f) = &old {
            for idx in from_old {
                if self.link.failed() {
                    return Err("stopped".into());
                }
                let (off, n) = (idx * CHUNK as u64, slot.chunk_len(idx));
                read_at_full(f, &mut buf[..n], off).map_err(|e| format!("read destination: {e}"))?;
                if st.offers.get(&idx).map(|o| o.hash) != Some(*blake3::hash(&buf[..n]).as_bytes()) {
                    return Err("destination changed during the transfer; run it again".into());
                }
                write_at_full(&work.file, &buf[..n], off).map_err(|e| format!("write: {e}"))?;
            }
        }
        if self.o.verify {
            work.drop_cache()?;
            for idx in 0..slot.chunks() {
                if self.link.failed() {
                    return Err("stopped".into());
                }
                let n = slot.chunk_len(idx);
                read_at_full(&work.file, &mut buf[..n], idx * CHUNK as u64)
                    .map_err(|e| format!("verify: {e}"))?;
                if sums.get(&idx) != Some(blake3::hash(&buf[..n]).as_bytes()) {
                    return Err("verify failed: the disk returned different data".into());
                }
            }
        }
        // A sync per small file would dominate a folder of them.
        let covered = self.o.report.tree && self.dest.same_fs(&work.file);
        work.finish(slot.mode, mtime, covered && slot.size <= LAZY_SYNC_MAX)?;
        if !covered {
            work.sync_dir();
        }
        st.work = None;
        Ok(msg::DONE_OK)
    }

    /// After a broken session, say what is left to resume from.
    fn tell_kept(&self) {
        let kept = self.slots().values().filter(|s| s.lock().work.is_some()).count();
        if kept > 0 {
            self.p.say(&format!("{kept} partial file(s) kept; run the same command to resume"));
        }
    }
}

fn chunk_of(off: Option<u64>) -> Option<u64> {
    off.map(|o| o / CHUNK as u64)
}

/// The chunk a stream is currently receiving.
struct Incoming {
    id: u64,
    idx: u64,
    off: u64,
    end: u64,
    /// `None` when the file failed and the rest of the chunk is ignored.
    to: Option<(Arc<Slot>, Arc<Partial>)>,
    hasher: Option<blake3::Hasher>,
}
