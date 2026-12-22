//! BBX3 message types and body encoding. Integers are little-endian.

use crate::link::Fail;

pub(crate) const LIST: u8 = 1;
pub(crate) const FILE: u8 = 2;
pub(crate) const DIR: u8 = 3;
pub(crate) const SKIP: u8 = 4;
pub(crate) const FILES_END: u8 = 5;
pub(crate) const WANT: u8 = 6;
pub(crate) const HAVE: u8 = 7;
pub(crate) const MATCH: u8 = 8;
pub(crate) const DATA: u8 = 9;
pub(crate) const CHUNK_END: u8 = 10;
pub(crate) const FILE_END: u8 = 11;
pub(crate) const FILE_DONE: u8 = 12;
pub(crate) const BYE: u8 = 13;
pub(crate) const ERROR: u8 = 14;
pub(crate) const PING: u8 = 15;

pub(crate) const LIST_TREE: u8 = 1;
pub(crate) const LIST_PRESERVE: u8 = 2;
pub(crate) const LIST_HASHED: u8 = 4;

pub(crate) const SKIP_LINK: u8 = 0;
pub(crate) const SKIP_FAILED: u8 = 1;

pub(crate) const DONE_OK: u8 = 0;
/// The existing destination already matched, so nothing was written.
pub(crate) const DONE_SAME: u8 = 1;
pub(crate) const DONE_FAILED: u8 = 2;

pub(crate) const MAX_PATH: usize = 4096;
const MAX_TEXT: usize = 2048;

#[derive(Default)]
pub(crate) struct Enc(pub(crate) Vec<u8>);

impl Enc {
    pub(crate) fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    pub(crate) fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn i64(mut self, v: i64) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    pub(crate) fn text(self, s: &str) -> Self {
        let b = s.as_bytes();
        self.bytes(&b[..b.len().min(MAX_TEXT)])
    }
}

pub(crate) struct Dec<'a>(pub(crate) &'a [u8]);

impl<'a> Dec<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Fail> {
        if self.0.len() < n {
            return Err(Fail::local("protocol error: short message"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Fail> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u32(&mut self) -> Result<u32, Fail> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, Fail> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub(crate) fn i64(&mut self) -> Result<i64, Fail> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub(crate) fn rest(self) -> &'a [u8] {
        self.0
    }
    /// Peer text goes to the terminal, so control characters are escaped.
    pub(crate) fn text(self) -> String {
        printable(self.0)
    }
}

/// Bytes from the peer or the filesystem, made safe to print.
pub(crate) fn printable(b: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(b).chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}
