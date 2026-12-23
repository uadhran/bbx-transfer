//! Progress bar, JSON events, and the summary line.

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What to print. Agents started by `bbx cp` stay silent; the local end reports for both.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Report {
    pub(crate) agent: bool,
    pub(crate) json: bool,
    pub(crate) every: u64,
    pub(crate) tree: bool,
    pub(crate) crypt: bool,
}

/// Counters for one session. `sent` crossed the network; `reused` was already there.
pub(crate) struct Progress {
    r: Report,
    t0: Instant,
    total: AtomicU64,
    pub(crate) sent: AtomicU64,
    pub(crate) reused: AtomicU64,
    shown: AtomicU64,
    pub(crate) files_ok: AtomicU64,
    pub(crate) files_failed: AtomicU64,
    bar: Mutex<(Option<ProgressBar>, Instant)>,
}

pub(crate) fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Progress {
    pub(crate) fn new(r: Report) -> Self {
        Progress {
            r,
            t0: Instant::now(),
            total: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            reused: AtomicU64::new(0),
            shown: AtomicU64::new(0),
            files_ok: AtomicU64::new(0),
            files_failed: AtomicU64::new(0),
            bar: Mutex::new((None, Instant::now())),
        }
    }

    pub(crate) fn begin(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
        if self.r.agent || self.r.json || self.r.every == 0 {
            return;
        }
        let pb = ProgressBar::new(total);
        // The style must be in place before the first draw.
        pb.set_style(
            ProgressStyle::with_template(
                "bbx: [{bar:24.cyan/blue}] {percent:>3}%  {bytes_per_sec}  ETA {eta}",
            )
            .expect("progress template")
            .progress_chars("##-"),
        );
        self.bar.lock().unwrap_or_else(|p| p.into_inner()).0 = Some(pb);
    }

    fn done_bytes(&self) -> u64 {
        self.sent.load(Ordering::Relaxed) + self.reused.load(Ordering::Relaxed)
    }

    /// Called every few hundred milliseconds by one session thread. `queued` bytes were
    /// counted as sent but have not arrived yet.
    pub(crate) fn tick(&self, queued: u64) {
        if self.r.agent || self.r.every == 0 {
            return;
        }
        let mut b = self.bar.lock().unwrap_or_else(|p| p.into_inner());
        let n = self.done_bytes().saturating_sub(queued);
        // The queue also holds headers, so never step back.
        let n = self.shown.fetch_max(n, Ordering::Relaxed).max(n);
        if let Some(pb) = &b.0 {
            pb.set_position(n);
        } else if self.r.json && b.1.elapsed() >= Duration::from_secs(self.r.every) {
            b.1 = Instant::now();
            self.json_progress(n);
        }
    }

    fn json_progress(&self, n: u64) {
        let total = self.total.load(Ordering::Relaxed);
        println!(
            r#"{{"event":"progress","bytes":{n},"total":{total},"rate_mbps":{:.3}}}"#,
            n.saturating_sub(self.reused.load(Ordering::Relaxed)) as f64
                / self.secs()
                / (1024.0 * 1024.0)
        );
    }

    fn secs(&self) -> f64 {
        self.t0.elapsed().as_secs_f64().max(0.001)
    }

    /// MiB/s over the network, without reused data.
    fn rate(&self) -> f64 {
        self.sent.load(Ordering::Relaxed) as f64 / self.secs() / (1024.0 * 1024.0)
    }

    /// A line for the user that does not break the bar.
    pub(crate) fn say(&self, line: &str) {
        if self.r.agent {
            return;
        }
        match &self.bar.lock().unwrap_or_else(|p| p.into_inner()).0 {
            Some(pb) => pb.suspend(|| eprintln!("bbx: {line}")),
            None => eprintln!("bbx: {line}"),
        }
    }

    /// One file finished. `err` is `None` when it copied.
    pub(crate) fn file(&self, path: &str, err: Option<&str>) {
        let n = if err.is_none() { &self.files_ok } else { &self.files_failed };
        n.fetch_add(1, Ordering::Relaxed);
        if self.r.agent || !self.r.tree {
            return;
        }
        if self.r.json {
            match err {
                None => println!(r#"{{"event":"file","path":{}}}"#, json_str(path)),
                Some(e) => println!(
                    r#"{{"event":"file_error","path":{},"error":{}}}"#,
                    json_str(path),
                    json_str(e)
                ),
            }
        }
        if let Some(e) = err {
            self.say(&format!("failed: {path}: {e}"));
        }
    }

    pub(crate) fn stop(&self) {
        if let Some(pb) = self.bar.lock().unwrap_or_else(|p| p.into_inner()).0.take() {
            pb.set_draw_target(ProgressDrawTarget::hidden());
            pb.abandon();
        }
    }

    pub(crate) fn finish(&self) {
        if self.r.agent {
            return;
        }
        let (n, secs) = (self.done_bytes(), self.secs());
        let reused = self.reused.load(Ordering::Relaxed);
        let files = self.files_ok.load(Ordering::Relaxed);
        if let Some(pb) = self.bar.lock().unwrap_or_else(|p| p.into_inner()).0.take() {
            pb.set_position(n);
            pb.finish();
        }
        if self.r.json {
            if self.r.every > 0 {
                self.json_progress(n);
            }
            println!(
                r#"{{"event":"done","bytes":{n},"total":{},"secs":{secs:.3},"reused_bytes":{reused},"files":{files},"encrypted":{}}}"#,
                self.total.load(Ordering::Relaxed),
                self.r.crypt
            );
            return;
        }
        let what = if self.r.tree { format!("{files} files, {n} bytes") } else { format!("{n} bytes") };
        let kept = if reused > 0 { format!(" [reused {reused} bytes]") } else { String::new() };
        eprintln!(
            "bbx: done {what} in {secs:.2}s ({:.1} MiB/s){}{kept}",
            self.rate(),
            if self.r.crypt { " [encrypted]" } else { "" }
        );
    }
}
