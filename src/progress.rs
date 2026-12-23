//! Progress bar, JSON events, and the summary line.

use indicatif::{HumanBytes, ProgressBar, ProgressDrawTarget, ProgressStyle};
use std::collections::VecDeque;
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

/// The bar's speed covers this much time, so it is steady but follows the network.
const SPEED_WINDOW: Duration = Duration::from_secs(8);

/// Recent network speed. Data that was already there is never part of it.
#[derive(Default)]
pub(crate) struct Speed(VecDeque<(Instant, u64)>);

impl Speed {
    /// Bytes per second, given that `net` bytes had crossed the network at `now`.
    /// Zero during the first second, which is too short to measure.
    pub(crate) fn update(&mut self, now: Instant, net: u64) -> f64 {
        if net == 0 {
            // Still checking: start measuring when the first data moves.
            self.0.clear();
        }
        self.0.push_back((now, net));
        while self.0.len() > 2 && now.duration_since(self.0[1].0) >= SPEED_WINDOW {
            self.0.pop_front();
        }
        let (t, n) = self.0[0];
        let secs = now.duration_since(t).as_secs_f64();
        if secs >= 1.0 { net.saturating_sub(n) as f64 / secs } else { 0.0 }
    }
}

/// The text after the bar: amount, network speed, time left, and what was kept.
pub(crate) fn status(done: u64, total: u64, speed: f64, reused: u64, files: Option<u64>) -> String {
    let mut m = format!("{} of {}", HumanBytes(done), HumanBytes(total));
    let left = total.saturating_sub(done);
    if speed >= 1024.0 {
        let s = (left as f64 / speed).ceil() as u64;
        let eta = match (s / 3600, s / 60 % 60, s % 60) {
            (0, 0, s) => format!("{s}s"),
            (0, m, s) => format!("{m}m{s:02}s"),
            (h, m, _) => format!("{h}h{m:02}m"),
        };
        m += &format!("  {}/s  ETA {eta}", HumanBytes(speed as u64));
    } else if reused > 0 && left > 0 {
        m += "  checking existing data";
    }
    if let Some(n) = files {
        m += &format!("  {n} files");
    }
    if reused > 0 {
        m += &format!("  reused {}", HumanBytes(reused));
    }
    m
}

struct Bar {
    pb: Option<ProgressBar>,
    /// When the last JSON event was printed.
    json: Instant,
    speed: Speed,
}

/// Counters for one session. `sent` crossed the network; `reused` was already there.
pub(crate) struct Progress {
    r: Report,
    t0: Instant,
    total: AtomicU64,
    pub(crate) sent: AtomicU64,
    pub(crate) reused: AtomicU64,
    /// The largest count of delivered bytes so far, so the display never steps back.
    net: AtomicU64,
    pub(crate) files_ok: AtomicU64,
    pub(crate) files_failed: AtomicU64,
    bar: Mutex<Bar>,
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
            net: AtomicU64::new(0),
            files_ok: AtomicU64::new(0),
            files_failed: AtomicU64::new(0),
            bar: Mutex::new(Bar { pb: None, json: Instant::now(), speed: Speed::default() }),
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
                "bbx: [{bar:20.cyan/blue}] {percent:>3}%  {msg}",
            )
            .expect("progress template")
            .progress_chars("##-"),
        );
        self.bar.lock().unwrap_or_else(|p| p.into_inner()).pb = Some(pb);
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
        // The queue also holds headers, so the difference can shrink for a moment.
        let net = self.sent.load(Ordering::Relaxed).saturating_sub(queued);
        let net = self.net.fetch_max(net, Ordering::Relaxed).max(net);
        let reused = self.reused.load(Ordering::Relaxed);
        let n = net + reused;
        let now = Instant::now();
        let speed = b.speed.update(now, net);
        if let Some(pb) = &b.pb {
            let files = self.r.tree.then(|| self.files_ok.load(Ordering::Relaxed));
            pb.set_position(n);
            pb.set_message(status(n, self.total.load(Ordering::Relaxed), speed, reused, files));
        } else if self.r.json && b.json.elapsed() >= Duration::from_secs(self.r.every) {
            b.json = now;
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
        match &self.bar.lock().unwrap_or_else(|p| p.into_inner()).pb {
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
        if let Some(pb) = self.bar.lock().unwrap_or_else(|p| p.into_inner()).pb.take() {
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
        if let Some(pb) = self.bar.lock().unwrap_or_else(|p| p.into_inner()).pb.take() {
            pb.set_position(n);
            pb.set_message(HumanBytes(n).to_string());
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
