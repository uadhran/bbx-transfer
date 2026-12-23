//! Small helpers: positional file IO, a closable queue, a rate limit.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Compare without an early exit, so timing does not reveal a prefix match.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn read_at_full(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    f.read_exact_at(buf, off)
}

pub(crate) fn write_at_full(f: &File, buf: &[u8], off: u64) -> io::Result<()> {
    f.write_all_at(buf, off)
}

/// Unbounded queue that several threads can pop from. Popping ends once it is closed and empty.
pub(crate) struct Queue<T> {
    q: Mutex<(VecDeque<T>, bool)>,
    cv: Condvar,
}

pub(crate) enum Pop<T> {
    Item(T),
    Timeout,
    Closed,
}

impl<T> Queue<T> {
    pub(crate) fn new() -> Self {
        Queue { q: Mutex::new((VecDeque::new(), false)), cv: Condvar::new() }
    }

    pub(crate) fn push(&self, v: T) {
        self.q.lock().unwrap_or_else(|p| p.into_inner()).0.push_back(v);
        self.cv.notify_one();
    }

    pub(crate) fn close(&self) {
        self.q.lock().unwrap_or_else(|p| p.into_inner()).1 = true;
        self.cv.notify_all();
    }

    pub(crate) fn pop(&self, wait: Duration) -> Pop<T> {
        let g = self.q.lock().unwrap_or_else(|p| p.into_inner());
        let (mut g, _) = self
            .cv
            .wait_timeout_while(g, wait, |s| s.0.is_empty() && !s.1)
            .unwrap_or_else(|p| p.into_inner());
        match g.0.pop_front() {
            Some(v) => Pop::Item(v),
            None if g.1 => Pop::Closed,
            None => Pop::Timeout,
        }
    }
}

/// Spreads sends of all streams over time. 0 means no limit.
pub(crate) struct Rate {
    per_sec: u64,
    next: Mutex<Instant>,
}

impl Rate {
    pub(crate) fn new(per_sec: u64) -> Self {
        Rate { per_sec, next: Mutex::new(Instant::now()) }
    }

    /// Wait for this send's turn. Stops early when `stop` says so.
    pub(crate) fn wait(&self, bytes: usize, stop: impl Fn() -> bool) {
        if self.per_sec == 0 {
            return;
        }
        let turn = {
            let mut next = self.next.lock().unwrap_or_else(|p| p.into_inner());
            let turn = (*next).max(Instant::now());
            *next = turn + Duration::from_secs_f64(bytes as f64 / self.per_sec as f64);
            turn
        };
        while !stop() {
            let left = turn.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            std::thread::sleep(left.min(Duration::from_millis(200)));
        }
    }
}
