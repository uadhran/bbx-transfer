//! bbx library — multi-stream bulk copy (BBX3).
//! See SPEC.md for the wire protocol.

#[cfg(not(unix))]
compile_error!("bbx supports Unix-like systems only");

use std::time::Duration;

pub mod cli;
pub mod commands;
mod cp;
mod dest;
mod link;
mod msg;
pub mod net;
mod progress;
mod sink;
mod source;
mod ssh;
mod util;

pub use link_error::Error;

/// The error type of the public commands.
mod link_error {
    /// Text for the user. Empty when everything was already reported.
    #[derive(Debug)]
    pub struct Error(pub String);
}

pub const MAGIC: &[u8; 4] = b"BBX3";
/// Protocol number `bbx cp` asks the remote agent for.
pub const PROTO: u32 = 3;
pub const DEFAULT_STREAMS: usize = 8;
pub const DEFAULT_WND: usize = 4 * 1024 * 1024;
/// Unit of hashing, resuming, and queueing.
pub const CHUNK: usize = 1024 * 1024;
/// File data per record.
pub const DATA_LEN: usize = 64 * 1024;
/// Largest record body.
pub const MAX_BODY: usize = DATA_LEN + 64;
pub const IO_TIMEOUT_SECS: u64 = 120;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests;
