//! Destination files: safe path lookup, the kept partial file, locking, and the final rename.
//!
//! Paths may come from an untrusted peer. Every component is opened with `openat` and
//! `O_NOFOLLOW`, so neither `..` nor a symlink can lead outside the destination folder.

use crate::msg::MAX_PATH;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const SUFFIX: &[u8] = b".bbx.partial";
const NAME_MAX: usize = 255;
/// Bounds the per-chunk bookkeeping a hostile peer can ask for.
pub(crate) const MAX_FILE: u64 = 1 << 50;

/// Start of the error for a partial file that another run holds.
pub(crate) const LOCKED: &str = "another bbx is writing this destination";

pub(crate) type Dir = Arc<OwnedFd>;

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub(crate) fn openat(dir: &OwnedFd, name: &CStr, flags: libc::c_int, mode: libc::c_uint) -> io::Result<OwnedFd> {
    loop {
        // SAFETY: valid fd and NUL-terminated name; the returned fd is owned by nobody else.
        let r = cvt(unsafe {
            libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, mode)
        });
        match r {
            Ok(fd) => return Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn open_dir(path: &Path, extra: libc::c_int) -> io::Result<Dir> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | extra)
        .open(path)?;
    Ok(Arc::new(f.into()))
}

pub(crate) fn stat_fd(f: &File) -> io::Result<libc::stat> {
    // SAFETY: zeroed stat is a valid out-buffer for fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::fstat(f.as_raw_fd(), &mut st) })?;
    Ok(st)
}

/// `lstat` relative to a folder. `None` when it does not exist.
pub(crate) fn stat_at(dir: &OwnedFd, name: &CStr) -> io::Result<Option<libc::stat>> {
    // SAFETY: as above.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = cvt(unsafe {
        libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
    });
    match r {
        Ok(_) => Ok(Some(st)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn is_type(st: &libc::stat, t: libc::mode_t) -> bool {
    st.st_mode & libc::S_IFMT == t
}

/// Names in an open folder, without `.` and `..`.
pub(crate) fn names(dir: &OwnedFd) -> io::Result<Vec<CString>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let errno = unsafe { libc::__errno_location() };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let errno = unsafe { libc::__error() };
    // A second descriptor, because closedir closes the one it is given.
    let fd = std::os::fd::IntoRawFd::into_raw_fd(openat(
        dir,
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )?);
    // SAFETY: fdopendir takes over fd on success; readdir's entry is copied before the next
    // call, and errno belongs to this thread.
    unsafe {
        let d = libc::fdopendir(fd);
        if d.is_null() {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        let mut out = Vec::new();
        let r = loop {
            *errno = 0;
            let ent = libc::readdir(d);
            if ent.is_null() {
                break match *errno {
                    0 => Ok(()),
                    e => Err(io::Error::from_raw_os_error(e)),
                };
            }
            let name = CStr::from_ptr((*ent).d_name.as_ptr());
            if name != c"." && name != c".." {
                out.push(name.to_owned());
            }
        };
        libc::closedir(d);
        r.map(|_| out)
    }
}

/// Read once, before other threads create files: it can only be read by setting it.
pub(crate) fn umask() -> u32 {
    static MODE: OnceLock<u32> = OnceLock::new();
    *MODE.get_or_init(|| {
        // SAFETY: always succeeds; restored at once.
        let m = unsafe {
            let m = libc::umask(0o077);
            libc::umask(m);
            m
        };
        m as u32
    })
}

/// Split a relative path from the peer into components, refusing anything that could
/// leave the destination folder.
pub(crate) fn components(rel: &[u8]) -> Result<Vec<CString>, String> {
    if rel.is_empty() || rel.len() > MAX_PATH {
        return Err("unsafe path refused: empty or too long".into());
    }
    rel.split(|&b| b == b'/')
        .map(|c| {
            if c.is_empty() || c == b"." || c == b".." {
                return Err("unsafe path refused".to_string());
            }
            CString::new(c).map_err(|_| "unsafe path refused: NUL byte".to_string())
        })
        .collect()
}

pub(crate) fn is_partial_name(name: &[u8]) -> bool {
    name.starts_with(b".") && name.ends_with(SUFFIX)
}

/// `.<name>.bbx.partial`, or a hash of the name when that would be too long.
pub(crate) fn partial_name(name: &CStr) -> CString {
    let n = name.to_bytes();
    let mut p = vec![b'.'];
    if 1 + n.len() + SUFFIX.len() <= NAME_MAX {
        p.extend_from_slice(n);
    } else {
        p.extend_from_slice(blake3::hash(n).to_hex()[..32].as_bytes());
    }
    p.extend_from_slice(SUFFIX);
    CString::new(p).expect("no NUL in a file name")
}

/// Where files go: one named file, or a folder.
pub(crate) enum Dest {
    One { dir: Dir, name: CString },
    Tree { root: Dir, new: Option<NewRoot> },
}

/// A destination folder this run created. It stays private until the source says which mode
/// it has, and is removed again if the session never got that far.
pub(crate) struct NewRoot {
    path: PathBuf,
    used: AtomicBool,
}

impl Drop for NewRoot {
    fn drop(&mut self) {
        if !self.used.load(Ordering::Acquire) {
            let _ = std::fs::remove_dir(&self.path); // fails unless it is empty
        }
    }
}

/// What is at the destination now.
pub(crate) enum Existing {
    Nothing,
    Link,
    /// A regular file, with its permission bits.
    File(u32),
}

/// A resolved destination: its folder and its name in it.
pub(crate) struct Spot {
    dir: Dir,
    name: CString,
}

impl Dest {
    pub(crate) fn one(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let name = path.file_name().ok_or_else(|| format!("{shown}: not a file path"))?;
        if path.as_os_str().as_bytes().ends_with(b"/") || path.is_dir() {
            return Err(format!("{shown} is a folder; give the full file path"));
        }
        if is_partial_name(name.as_bytes()) {
            return Err(format!("{shown}: names ending in .bbx.partial are reserved"));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = open_dir(parent, 0).map_err(|e| format!("{}: {e}", parent.display()))?;
        let name = CString::new(name.as_bytes()).map_err(|_| "NUL in path".to_string())?;
        Ok(Dest::One { dir, name })
    }

    pub(crate) fn tree(path: &Path) -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        let show = |e: io::Error| format!("{}: {e}", path.display());
        // With a trailing slash the system would follow a link.
        let b = path.as_os_str().as_bytes();
        let n = b.iter().rposition(|c| *c != b'/').map_or(b.len().min(1), |i| i + 1);
        let path = Path::new(OsStr::from_bytes(&b[..n]));
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(p).map_err(show)?;
        }
        let new = match std::fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => Some(NewRoot { path: path.to_path_buf(), used: AtomicBool::new(false) }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => None,
            Err(e) => return Err(show(e)),
        };
        let root = open_dir(path, libc::O_NOFOLLOW).map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) if path.is_symlink() => format!(
                "destination is a symlink (refused): {0}; give the real folder, or {0}/. to follow it",
                path.display()
            ),
            _ => show(e),
        })?;
        Ok(Dest::Tree { root, new })
    }

    /// Find the folder that holds `rel`. Without `create`, a missing folder gives `None`.
    pub(crate) fn spot(&self, rel: &[u8], create: bool) -> Result<Option<Spot>, String> {
        match self {
            Dest::One { dir, name } => {
                Ok(Some(Spot { dir: Arc::clone(dir), name: name.clone() }))
            }
            Dest::Tree { root, .. } => {
                let mut parts = components(rel)?;
                let name = parts.pop().expect("at least one component");
                if is_partial_name(name.to_bytes()) {
                    return Err("names ending in .bbx.partial are reserved".into());
                }
                Ok(walk(root, &parts, create)?.map(|dir| Spot { dir, name }))
            }
        }
    }

    /// Create a folder, or accept an existing one. Its parents come first in the list.
    /// `later` means the real mode is set at the end, so until then only we may enter.
    pub(crate) fn make_dir(&self, rel: &[u8], mode: u32, later: bool) -> Result<(), String> {
        let Dest::Tree { root, new } = self else { return Err("unexpected folder".into()) };
        // The owner must be able to write into it while copying.
        let mode = if later { 0o700 } else { mode & 0o777 | 0o700 };
        if rel.is_empty() {
            if let Some(n) = new {
                chmod_dir(root, mode & !umask())?;
                n.used.store(true, Ordering::Release);
            }
            return Ok(());
        }
        let mut parts = components(rel)?;
        let name = parts.pop().expect("at least one component");
        let parent = walk(root, &parts, true)?.ok_or("parent folder is missing")?;
        // SAFETY: valid fd and name.
        let r = cvt(unsafe {
            libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode as libc::mode_t)
        });
        match r {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                walk(&parent, &[name], false).map(|_| ())
            }
            Err(e) => Err(format!("create folder: {e}")),
            Ok(_) => Ok(()),
        }
    }

    /// Whether a file is on the filesystem that `sync_all` flushes.
    pub(crate) fn same_fs(&self, f: &File) -> bool {
        let (Dest::One { dir, .. } | Dest::Tree { root: dir, .. }) = self;
        // SAFETY: zeroed stat is a valid out-buffer for fstat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let ok = cvt(unsafe { libc::fstat(dir.as_raw_fd(), &mut st) }).is_ok();
        ok && stat_fd(f).is_ok_and(|s| s.st_dev == st.st_dev)
    }

    pub(crate) fn set_dir_mode(&self, rel: &[u8], mode: u32) -> Result<(), String> {
        let Dest::Tree { root, .. } = self else { return Ok(()) };
        let parts = if rel.is_empty() { Vec::new() } else { components(rel)? };
        match walk(root, &parts, false)? {
            Some(d) => chmod_dir(&d, mode),
            None => Ok(()),
        }
    }

    /// Flush everything written to the destination's filesystem.
    pub(crate) fn sync_all(&self) -> Result<(), String> {
        let (Dest::One { dir, .. } | Dest::Tree { root: dir, .. }) = self;
        #[cfg(target_os = "linux")]
        // SAFETY: valid fd.
        cvt(unsafe { libc::syncfs(dir.as_raw_fd()) }).map_err(|e| format!("write to disk: {e}"))?;
        #[cfg(not(target_os = "linux"))]
        // SAFETY: no arguments.
        unsafe {
            let _ = dir;
            libc::sync()
        };
        Ok(())
    }
}

/// Set-id and sticky bits are never copied.
fn chmod_dir(d: &OwnedFd, mode: u32) -> Result<(), String> {
    // SAFETY: valid fd.
    cvt(unsafe { libc::fchmod(d.as_raw_fd(), (mode & 0o777) as libc::mode_t) })
        .map(|_| ())
        .map_err(|e| format!("set folder mode: {e}"))
}

/// Open a folder below `root` one component at a time, never through a link.
pub(crate) fn walk(root: &Dir, parts: &[CString], create: bool) -> Result<Option<Dir>, String> {
    let mut cur = Arc::clone(root);
    for p in parts {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let next = match openat(&cur, p, flags, 0) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                // SAFETY: valid fd and name. Another thread may create it first.
                let r = cvt(unsafe { libc::mkdirat(cur.as_raw_fd(), p.as_ptr(), 0o777) });
                match r {
                    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
                    _ => openat(&cur, p, flags, 0),
                }
            }
            r => r,
        };
        cur = Arc::new(next.map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => format!(
                "folder {:?} is a symlink or not a folder (refused)",
                p.to_string_lossy()
            ),
            _ => format!("folder {:?}: {e}", p.to_string_lossy()),
        })?);
    }
    Ok(Some(cur))
}

impl Spot {
    /// The existing destination, for `-A`. Only a regular file counts.
    pub(crate) fn open_existing(&self) -> Result<Option<File>, String> {
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let f: File = match openat(&self.dir, &self.name, flags, 0) {
            Ok(fd) => fd.into(),
            Err(e) => {
                return match e.raw_os_error() {
                    // Nothing to compare with, so the file is sent in full.
                    Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::EACCES)
                    | Some(libc::ENXIO) => Ok(None),
                    _ => Err(format!("open destination: {e}")),
                }
            }
        };
        let st = stat_fd(&f).map_err(|e| e.to_string())?;
        Ok(is_type(&st, libc::S_IFREG).then_some(f))
    }

    /// Refuse to replace a folder or a device. A symlink itself is replaced, as in 1.x.
    pub(crate) fn check_replaceable(&self) -> Result<Existing, String> {
        Ok(match stat_at(&self.dir, &self.name).map_err(|e| e.to_string())? {
            None => Existing::Nothing,
            Some(st) if is_type(&st, libc::S_IFLNK) => Existing::Link,
            #[allow(clippy::unnecessary_cast)] // mode_t differs between systems
            Some(st) if is_type(&st, libc::S_IFREG) => Existing::File(st.st_mode as u32 & 0o777),
            Some(_) => return Err("destination exists and is not a regular file".into()),
        })
    }
}

/// An open, locked partial file. Dropping it releases the lock and keeps the file.
pub(crate) struct Partial {
    pub(crate) file: File,
    spot: Spot,
    pname: CString,
    /// This run created it, so nothing in it is worth keeping yet.
    created: bool,
}

pub(crate) enum OpenMode {
    /// Only if one was left by an earlier run.
    Existing,
    Create,
}

impl Partial {
    /// Open and lock the partial. `lock_wait` lets a retry outlast the previous session,
    /// which may still hold the lock on the other machine.
    pub(crate) fn open(
        spot: Spot,
        mode: OpenMode,
        fresh: bool,
        lock_wait: Duration,
        stop: impl Fn() -> bool,
    ) -> Result<Option<Self>, String> {
        let pname = partial_name(&spot.name);
        let base = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let until = Instant::now() + lock_wait;
        for _ in 0..16 {
            let (fd, created) = match openat(&spot.dir, &pname, base, 0) {
                Ok(fd) => (Ok(fd), false),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if matches!(mode, OpenMode::Existing) {
                        return Ok(None);
                    }
                    match openat(&spot.dir, &pname, base | libc::O_CREAT | libc::O_EXCL, 0o600) {
                        Ok(fd) => (Ok(fd), true),
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                        Err(e) => return Err(format!("create partial file: {e}")),
                    }
                }
                Err(e) => (Err(e), false),
            };
            let checked = fd.map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP) => "it is a symlink".to_string(),
                _ => e.to_string(),
            });
            let checked = checked.and_then(|fd| {
                let file: File = fd.into();
                let st = stat_fd(&file).map_err(|e| e.to_string())?;
                if !created {
                    trusted(&st)?;
                }
                Ok((file, st))
            });
            let (file, st) = match checked {
                Ok(v) => v,
                Err(_) if fresh => {
                    // Removes the name itself, never what a link points to.
                    unlink(&spot.dir, &pname).map_err(|e| format!("remove partial file: {e}"))?;
                    continue;
                }
                Err(why) => {
                    return Err(format!(
                        "refusing partial file {:?}: {why}; remove it or use --fresh",
                        pname.to_string_lossy()
                    ))
                }
            };
            lock(&file, until, &stop)?;
            // The previous holder may have renamed or removed it while we waited.
            match stat_at(&spot.dir, &pname).map_err(|e| e.to_string())? {
                Some(now) if now.st_ino == st.st_ino && now.st_dev == st.st_dev => {}
                _ => continue,
            }
            if fresh && !created {
                file.set_len(0).map_err(|e| format!("clear partial file: {e}"))?;
            }
            return Ok(Some(Partial { file, spot, pname, created }));
        }
        Err("partial file keeps changing; is another bbx running?".into())
    }

    /// Set the final length and reserve the space, so a full disk fails now.
    pub(crate) fn reserve(&self, size: u64) -> Result<(), String> {
        let r = self
            .file
            .set_len(size)
            .map_err(|e| format!("set file size: {e}"))
            .and_then(|_| fallocate(&self.file, size));
        if r.is_err() && self.created {
            let _ = unlink(&self.spot.dir, &self.pname);
        }
        r
    }

    /// `mode` is the source's. With `mtime` (`--preserve`) both are applied as they are.
    /// Otherwise a replaced file keeps its mode and a new one also follows the umask,
    /// so a private file does not become readable by others.
    ///
    /// Move the finished file over the destination. Its data reaches the disk first, except
    /// for a new file when `lazy`: then the caller syncs the whole folder once at the end.
    /// Replacing an existing file is never lazy, or a power cut could lose both versions.
    pub(crate) fn finish(
        &self,
        mode: u32,
        mtime: Option<(i64, u32)>,
        lazy: bool,
    ) -> Result<(), String> {
        let now = self.spot.check_replaceable()?;
        let mode = match now {
            _ if mtime.is_some() => mode,
            Existing::File(m) => m,
            _ => mode & !umask(),
        };
        if !matches!(now, Existing::Nothing) || !lazy {
            self.file.sync_data().map_err(|e| format!("write to disk: {e}"))?;
        }
        set_meta(&self.file, mode, mtime)?;
        // SAFETY: valid fds and names.
        cvt(unsafe {
            libc::renameat(
                self.spot.dir.as_raw_fd(),
                self.pname.as_ptr(),
                self.spot.dir.as_raw_fd(),
                self.spot.name.as_ptr(),
            )
        })
        .map(|_| ())
        .map_err(|e| {
            // A read-only partial could not be opened again to resume.
            // SAFETY: valid fd.
            unsafe { libc::fchmod(self.file.as_raw_fd(), 0o600) };
            format!("rename into place: {e}")
        })
    }

    /// Flush the folder entry too. Worth it for one file, too slow for thousands.
    pub(crate) fn sync_dir(&self) {
        // SAFETY: valid fd. Some filesystems refuse this, which is harmless.
        unsafe { libc::fsync(self.spot.dir.as_raw_fd()) };
    }

    pub(crate) fn remove(&self) {
        let _ = unlink(&self.spot.dir, &self.pname);
    }

    /// Drop cached pages so the next read comes from the disk.
    pub(crate) fn drop_cache(&self) -> Result<(), String> {
        self.file.sync_data().map_err(|e| format!("write to disk: {e}"))?;
        #[cfg(target_os = "linux")]
        // SAFETY: valid fd; advisory only.
        unsafe {
            libc::posix_fadvise(self.file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED)
        };
        Ok(())
    }

    /// Start of the first data at or after `off`, or `None` when only a hole is left.
    /// Reserved space that was never written counts as a hole.
    pub(crate) fn next_data(&self, off: u64) -> Option<u64> {
        // SAFETY: valid fd. The file offset is not used elsewhere.
        let r = unsafe { libc::lseek(self.file.as_raw_fd(), off as libc::off_t, libc::SEEK_DATA) };
        if r >= 0 {
            return Some(r as u64);
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENXIO) => None,
            _ => Some(off), // not supported here: treat it all as data
        }
    }
}

/// Mode and time go on through the open file, so a swapped name cannot redirect them.
pub(crate) fn set_meta(f: &File, mode: u32, mtime: Option<(i64, u32)>) -> Result<(), String> {
    // SAFETY: valid fd.
    cvt(unsafe { libc::fchmod(f.as_raw_fd(), (mode & 0o777) as libc::mode_t) })
        .map_err(|e| format!("set mode: {e}"))?;
    if let Some((sec, nsec)) = mtime {
        // SAFETY: zeroed timespec is valid; fields are set below.
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        t.tv_sec = sec as _;
        t.tv_nsec = nsec.min(999_999_999) as _;
        let times = [t, t];
        cvt(unsafe { libc::futimens(f.as_raw_fd(), times.as_ptr()) })
            .map_err(|e| format!("set time: {e}"))?;
    }
    Ok(())
}

fn unlink(dir: &OwnedFd, name: &CStr) -> io::Result<()> {
    // SAFETY: valid fd and name.
    cvt(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) }).map(|_| ())
}

/// The partial's name is predictable, so in a shared folder someone else could plant one.
fn trusted(st: &libc::stat) -> Result<(), String> {
    if !is_type(st, libc::S_IFREG) {
        Err("it is not a regular file".into())
    } else if st.st_uid != unsafe { libc::geteuid() } {
        Err("another user owns it".into())
    } else if st.st_nlink != 1 {
        Err("it has another hard link".into())
    } else {
        Ok(())
    }
}

fn lock(f: &File, until: Instant, stop: &impl Fn() -> bool) -> Result<(), String> {
    loop {
        // SAFETY: valid fd.
        let r = cvt(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) });
        let e = match r {
            Ok(_) => return Ok(()),
            Err(e) => e,
        };
        match e.raw_os_error() {
            Some(libc::EINTR) => continue,
            // Some network filesystems have no locks. Going on without one matches 1.x.
            Some(libc::EOPNOTSUPP) | Some(libc::ENOLCK) | Some(libc::ENOSYS) => return Ok(()),
            Some(libc::EWOULDBLOCK) => {}
            _ => return Err(format!("lock partial file: {e}")),
        }
        if stop() || Instant::now() >= until {
            return Err(format!(
                "{LOCKED} (after a dropped connection it can take 2 minutes to let go)"
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn fallocate(f: &File, size: u64) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if size > 0 {
        // SAFETY: valid fd; size was accepted by set_len.
        if unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, size as libc::off_t) } != 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS) | Some(libc::EINVAL)
                | Some(libc::EINTR) => Ok(()),
                Some(libc::ENOSPC) => Err(format!("not enough disk space for {size} bytes")),
                _ => Err(format!("reserve disk space: {e}")),
            };
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (f, size);
    Ok(())
}
