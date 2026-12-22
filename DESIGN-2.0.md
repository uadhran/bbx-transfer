# bbx 2.0 design: resume, folder sessions, new handshake

Status: **built**, not yet released. All four recommendations in section 10 were accepted on 2026-12-22. The text below is the
original plan, written against 1.1.3. [SPEC.md](SPEC.md) describes what bbx 2.0 really does.

## 0. What changed while building

| Plan | Built | Why |
|---|---|---|
| Stream 0 is control only | It also carries data | Keeps `-s 1` simple and uses every connection |
| The sink sends its hashes in `HAVE`, the source compares | The sink names the chunks, the source sends `HASH`, the sink compares | A hostile source could guess existing files from their hashes |
| No message for missing chunks | `WANT` | Sending starts sooner, and data is only sent when asked for |
| `MATCH` from the source, covering a range | From the sink, one chunk | Simpler, and the cost is a few bytes per MiB |
| `DATA` may arrive before `FILE` | Never happens | Data is sent only after the sink asked for it |
| `accept_session` and `dial_session` compared by both ends | Same, plus flags for encryption and role in the hello | A wrong `-e`/`-E` or two sinks fail with a clear message |
| 5 s handshake timeout | 20 s in total | Handshakes run in parallel, so a slow one delays nobody |
| At most 64 files open | At most 256 entries waiting for confirmation | Fits the usual limit of 1024 open files |
| 32 rejected connections stop the listener | They are only counted | A port scan could stop a copy |
| `fdatasync` for every file | New files up to 4 MiB in a folder are synced together at the end | One sync per file dominated folders of small files |
| Default 4 streams | Default 8 | Faster on the measured link |

## 1. Goals

| Goal | Today (1.1.3) | 2.0 |
|---|---|---|
| Survive an interruption | A failed fresh copy is deleted and restarts from zero | Rerun the same command; only missing data is sent |
| Copy folders faster | One SSH agent and one set of connections per file | One session for the whole folder |
| Resist replay | Stream tag is fixed for a given key | Fresh challenge on every connection |
| Start sending at once | Source reads the whole file to hash it first | Hash while sending |

This covers every open review item: F5, F7, F8, F10, F11, F12, and the rest of F14 and F16.

**Not in scope:** Windows (C8, dropped), QUIC, S3, delta sync between different files.
Resume compares data at the *same offset* only. It does not search for moved blocks as rsync does.

### Why these

November benchmark, bbx 1.1.2, median MiB/s with 8 connections:

| Test | scp | mscp | bbx encrypted |
|---|---:|---:|---:|
| 512 MiB file, push / pull | 3.34 / 3.38 | 4.46 / 4.54 | 4.38 / 4.54 |
| 10 × 100 MiB folder, push / pull | 2.34 / 1.93 | 3.44 / 4.27 | 3.21 / 3.39 |

bbx ties mscp on one file and trails it on folders. CPU stayed at 5% or less, so the link is
the limit. At 4.5 MiB/s a 50 GiB file takes about 3.2 hours, and a drop near the end loses all of it.

## 2. Resume

### 2.1 Main idea: compare content, do not keep a progress file

The review (F10) suggested a sidecar file recording progress. This design does not need one:

1. Data goes to a partial file with a **fixed name**, and that file is **kept** on failure.
2. On the next run, the sink hashes each 1 MiB chunk of the partial and sends the hashes.
3. The source hashes the same chunks of its own file and sends only those that differ.

The partial file is the only state, so nothing can disagree with it. A kill, a power cut or a
half-written chunk just produces a hash that does not match, and that chunk is sent again.
If the source file changed between runs, the changed chunks are sent again too.
No signal handler is needed, because Ctrl-C and `kill -9` leave the same usable state.

**Cost:** both ends read the existing data once, in parallel. On the development machine a 2 GiB
uncached read took about 10 s, so 50 GiB is roughly 4 minutes, against 3.2 hours to resend.
Reserved but unwritten space reads much faster (2 GiB in about 0.5 s).

**Most data lost:** the chunk in flight on each stream, so about 8 MiB with `-s 8`, plus anything
the OS had not yet written to disk if the machine itself lost power.

### 2.2 Partial file

- Name: `.<name>.bbx.partial`, beside the destination. A fixed name means at most one per destination.
  If that exceeds the file name limit, use `.<hash of name>.bbx.partial`.
- Open with `O_NOFOLLOW`. Refuse it unless it is a regular file, owned by the current user, with one link.
  A predictable name in a shared directory must not become a symlink attack.
- Take a non-blocking `flock`. If it is held, fail with "another bbx is writing this destination".
  After locking, check that the path still points to the same inode. The lock is released on any exit, including `kill -9`.
- Set the length to the source size and reserve space (as in 1.1.3).
- On success: `fdatasync`, apply mode and mtime, rename over the destination.
- On failure: keep it and print its path, its size, and "run the same command to resume".

The existing destination is never modified before the final rename. That fixes a 1.x hazard:
`-A` writes into the destination itself, so a wrong prefix damages the user's file.

### 2.3 Flags

| Command | Behaviour |
|---|---|
| `bbx cp SRC DST` | If a partial exists, resume from it. Otherwise copy in full. |
| `--fresh` (new) | Discard any partial and start again. |
| `-A` | Also compare an existing destination. If all of it matches, skip the file. Otherwise copy matching chunks into a new partial and fetch the rest. |
| `--retry N` (new, default 0) | After a connection failure, start a new session up to N times, waiting 5 s, 10 s, 20 s, up to 60 s. |
| `--verify` (new) | Before the rename, read the partial back from disk and check it. |
| `-R` | Removed, with an error that says resume is now automatic. |

`-A` needs free space for a second copy, because the destination stays untouched.
With `-r`, `-A` is how an interrupted folder copy skips files that already finished.

Resume always compares hashes, even with `-C`. `-C` only drops the hash sent with each chunk.

`--retry` applies to dropped connections and timeouts. It does not retry a bad key, a full disk,
a permission error or a protocol error.

## 3. Protocol: BBX3

Both ends must run 2.0. There is no BBX2 fallback: two protocols would double the test matrix,
and `install-remote.sh` already upgrades the remote.

### 3.1 Version mismatch must be clear

- The listener banner gains a `PROTO 3` line. If it is missing: "remote bbx is 1.x; install 2.0 on it".
- When the remote dials out, `cp` adds `--proto 3`. A 1.x agent rejects the unknown flag, and bbx already
  turns that kind of rejection into an upgrade message for `--key-stdin`.
- For manual `sink`/`source`, a 1.x dialer sends a small integer where 2.0 expects `BBX3`, so the listener can name the problem.

### 3.2 Handshake (F12)

Every session has a 32-byte PSK, **including cleartext ones**. It travels over SSH as it does today.

```
dialer   -> "BBX3" | streams u32 | stream_id u32 | dial_session[32] | dial_nonce[32]
accepter -> "BBX3" | accept_session[32] | accept_nonce[32] | tag_a[32]
dialer   -> tag_d[32]

T     = all fields above except the tags, in order
k_x   = BLAKE3 derive_key("bbx 3 <purpose x>", PSK)
tag_a = keyed_hash(k_accept, T)          tag_d = keyed_hash(k_dial, T)
```

- Nonces are new for each connection, so a recorded handshake is useless. Both sides prove they hold the PSK.
- `dial_session` and `accept_session` are fixed for one session. Each side checks that every stream reports the
  same pair, so streams cannot be mixed between two sessions that share a `-k` key.
- `streams` is authenticated here, so a `-s` mismatch fails early.
- Tags are compared in constant time. The 5 s timeout, the 32-rejection cap and the peer allowlist stay.

The accepter answers before the dialer has proved anything. That costs one hash and reveals only a tag over fresh random data.

### 3.3 Records and encryption (F8)

After the handshake, each connection carries records in both directions:

```
len u32 | type u8 | body            len <= 64 KiB + 64
```

Encrypted sessions seal `type | body` with ChaCha20-Poly1305 and use `len` as AAD:

- Key per stream **and per direction**: `keyed_hash(k_traffic, direction | T)`. The nonce is a counter from 0.
  Separate direction keys are required because 2.0 sends data both ways; sharing a key would reuse nonces.
- File size, names, mode, mtime and hashes are all inside sealed records. The clear salt and the special header AAD go away.
- Encrypt in place in one reused buffer and send it with one write. This replaces two writes and an allocation per frame.

Cleartext sessions use the same records without sealing. The handshake keeps out strangers, but someone on the
network path can still read or alter the data, so `BBX_ALLOW_CLEAR=1` stays required off loopback.

### 3.4 Messages

Stream 0 is control only. All N streams carry data as well, so `-s 1` still works.

| Message | Direction | Content |
|---|---|---|
| `FILE` | source → sink | id, relative path (raw bytes), size, mode, mtime |
| `DIR` | source → sink | relative path, mode |
| `HAVE` | sink → source | id, first chunk, up to 1024 hashes; a last-batch flag |
| `MATCH` | source → sink | id, first chunk, count: "your copy of these is right" |
| `DATA` | source → sink | id, offset, bytes |
| `CHUNK_END` | source → sink | id, chunk number, BLAKE3 of the chunk |
| `FILE_END` | source → sink | id: source unchanged while read |
| `FILE_DONE` | sink → source | id, ok or error text |
| `FILES_END`, `BYE`, `ERROR`, `PING` | either | end of list, clean close, fatal error, keep-alive every 10 s |

- A chunk is 1 MiB and is sent whole on one stream. Hashes cost 32 bytes per MiB: 1.6 MiB for a 50 GiB file.
- `DATA` for a file may arrive on another stream before `FILE`. The sink waits for the `FILE` record, within the I/O timeout.
- Each side reads control on a thread that never writes to a socket. Otherwise, both ends could block writing to each other.
- `PING` on control keeps the session alive while either end reads existing data. An idle data stream is
  normal as long as control is alive.

### 3.5 Sending: a shared queue instead of fixed ranges

Today each stream owns a fixed 1/N of the file, so one slow stream delays the end. In 2.0, idle streams
take the next missing chunk from one queue. Resume needs this anyway, since what is missing can be scattered.

Hashes are compared as they arrive, so missing chunks start moving before the comparison has finished.

## 4. Integrity (F11)

Today the source reads the file twice and the sink reads it back once. In 2.0 a new copy is read once and written once:

- The source hashes each chunk from the same buffer it sends. The sink hashes what it receives and fails on a mismatch.
- A file is complete only when every chunk was either received and checked, or confirmed by `MATCH`.
- The source checks size, mtime and ctime before and after reading. If they changed: "source changed during transfer",
  and the partial is kept.
- The source prints "done" only after `FILE_DONE`. Today it can print it before the sink has verified.

**What is given up:** the sink no longer reads the file back by default, so it will not notice a disk that stored
the data wrongly. `--verify` restores that check.

## 5. Folders

One session handles the whole folder. The remote agent lists or creates files itself.

- **Many files at once.** All streams share one queue across files, with at most 64 files open.
  Small files are one chunk each, so eight can move in parallel.
- **No remote `find`.** The source agent walks its own tree. This removes the GNU `find` requirement, and
  file names that are not valid UTF-8 work.
- **Empty folders are created** at the destination, for push and pull, instead of being skipped.
- **Symlinks** are still skipped, with the current warning.
- **One bad file does not stop the rest.** Failures are listed at the end and the exit code is non-zero.

**Path safety.** On a pull, the paths come from the remote, so the local sink must not trust them. It keeps the current
checks (no absolute paths, no `..`) and also opens each path component with `openat` and `O_NOFOLLOW`. This
closes the gap in 1.x between checking a path and using it. The same code protects a push.

**Measured with 1.1.3:** 10 tiny files took 14.4 s, about 1.4 s each. Setup therefore explains at most a quarter of
the 6 s below; the rest is still unexplained.

**Expected gain, not yet proven.** On folder pulls bbx took a median 295 s and mscp 234 s for 10 files, or about 6 s
more per file. New SSH logins, new connections restarting slowly, and the initial hash are the likely causes.
Step 1 of the plan measures this before the work starts.

## 6. Socket buffers (F7)

**Dropped.** 8, 16 and 32 streams measured 3.43, 3.91 and 3.85 MiB/s (1.1.3, 200 MiB pull, mean of 3). The rate levels
off at 16, so buffers are unlikely to help. The original idea is kept below.

bbx always sets 4 MiB socket buffers, which turns off Linux autotuning. The change is to set them only when `-w` is given.
`cp` always passes `-w` to the remote, so that must become conditional too. Ship it only if the benchmark shows
it is not slower. It does not touch the protocol, so it can go in a 1.1.x release.

## 7. Compatibility

| Item | Effect |
|---|---|
| 1.x with 2.0 | Refused, with an upgrade message |
| `-A` | Same purpose, but the destination is no longer changed in place |
| `-R` | Removed |
| JSON events | Existing events stay. `resumed_from` becomes `reused_bytes`, since reused data may not be a prefix |
| Failed copies | Now leave a partial that can take up the full file size on disk |
| Old `.name.bbx.<hex>.tmp` files | Not used or deleted; remove them by hand |

## 8. Tests

Each runs on loopback; the `cp` ones use the fake `ssh` approach already in `src/tests.rs`.

- **Resume:** `kill -9` the source, then the sink, at several points. Rerun. The result is identical and bytes sent stay
  within the missing data plus one chunk per stream.
- **Bad partial:** flip bytes, shorten it, lengthen it, fill it with zeros. The result is still identical.
- **Changed source:** change it between runs (correct result) and during a run (clear failure).
- **Destination safety:** after any failure, an existing destination is byte-for-byte unchanged.
- **Partial safety:** a symlink, a hard link, another owner's file, and a second bbx on the same destination are all refused.
- **Handshake:** replayed bytes, wrong key, mixed sessions, wrong stream count, and a 1.x peer in each direction.
- **Records:** oversized length, truncated record, reordered record, changed type.
- **Folders:** hostile paths, a parent swapped for a symlink mid-run, non-UTF-8 names, empty folders, 5000 small files,
  one unreadable file.
- **No deadlock:** a large resume with tiny socket buffers finishes.
- **Disk full** while resuming: the partial is kept.

## 9. Plan

Each step is one reviewable PR. Steps 3 to 7 go on a `2.0` branch, because `master` must stay releasable.

| # | Step | Covers |
|---|---|---|
| 1 | Measure: `-s 16` and `-s 32`, buffers on and off, and time per file in a folder | F7, F16 |
| 2 | 1.1.4: F7 if it helps, correct the `REPORT.md` "3×" claim, close C8 in `ROADMAP.md`, small fixes below | F7 |
| 3 | Records, handshake, version errors | F8, F12 |
| 4 | Chunk queue, hash while sending, `FILE_DONE`, `--verify` | F11 |
| 5 | Partial file and resume, `--fresh`, `-A` | F5, F10, F14 |
| 6 | Folder sessions | folder speed, F14 |
| 7 | `--retry`, `SPEC.md` rewrite, full benchmark against mscp, release 2.0.0 | F16 |

**Small 1.x fixes found while writing this (both fixed in 1.1.4):**

- In `engine.rs`, `reserve_space` was inserted between `sink_fail_cleanup` and its doc comment (1.1.3).
- In `finish_sink`, a failing `set_len` returns before the cleanup code and leaves a temp file behind.

**Ready to release 2.0.0 when:**

1. All tests in section 8 pass.
2. Single-file speed is no worse than 1.1.x on the benchmark link.
3. Folder speed is within 5% of mscp. If not, the release notes say so.
4. A 2 GiB copy killed at 90% finishes on rerun by sending about 10% of the data.

If step 1 shows that per-file overhead is not the cause of the folder gap, revisit section 5 before step 6.
Resume does not depend on it.

## 10. Decisions needed

| # | Question | Recommendation |
|---|---|---|
| 1 | Resume automatically, or only with `-A`? | Automatically. Content is checked, so it is safe |
| 2 | Drop the default read-back after writing? | Yes, with `--verify` to turn it on |
| 3 | Should `-A` need space for a second copy? | Yes. It keeps the existing destination safe |
| 4 | Refuse 1.x peers completely? | Yes. You control both ends |
