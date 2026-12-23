# BBX3 wire protocol

Protocol number **3**, used by bbx 2.x. Not compatible with bbx 1.x (`BBX2`) or bbcp.

All integers are little-endian. `u32`, `u64` and `i64` have their usual sizes.

## 1. Roles and streams

| Role | Meaning |
|------|---------|
| **source** | Reads files and sends them |
| **sink** | Receives files and writes them |

Either role may listen (the *accepter*) or connect (the *dialer*).

A session is **N** TCP connections, N = 1 to 64, and copies one file or one folder.
Stream **0** carries control messages in both directions, and file data like any other stream.
The sink writes only on stream 0.

## 2. Session key

Every session has a 32-byte pre-shared key (PSK), also when encryption is off.
`bbx cp` creates it and gives it to the remote agent over SSH, on standard input or as the
listener's `KEY` line. It never appears on a command line that bbx builds.

## 3. Handshake, once per stream

The streams do this in parallel. It takes one and a half round trips.

| Step | From | Bytes |
|------|------|-------|
| hello | dialer | `"BBX3"`, `flags u32`, `streams u32`, `id u32`, `session [32]`, `nonce [32]` |
| reply | accepter | `"BBX3"`, `session [32]`, `nonce [32]`, `proof [32]` |
| proof | dialer | `proof [32]` |

- `flags`: bit 0 = encrypted, bit 1 = the dialer is the source. Flags and stream count must equal
  the accepter's own settings.
- `session` is random and the same on all streams of a session. `nonce` is random per stream.
- With *T* = hello followed by the reply without its proof:
  - accepter proof = `BLAKE3-keyed(derive_key("bbx 3 handshake accepter proof", PSK), T)`
  - dialer proof = `BLAKE3-keyed(derive_key("bbx 3 handshake dialer proof", PSK), T)`
- Traffic keys are made the same way, one per stream and direction, with the contexts
  `"bbx 3 traffic dialer to accepter"` and `"bbx 3 traffic accepter to dialer"`.

The accepter drops a connection that fails, comes from another dialer session, or repeats a stream
id, and keeps waiting. At most 128 handshakes run at once; when more arrive, the oldest is dropped.

## 4. Records

After the handshake each direction is a sequence of records:

```
len u32 | type u8 | body
```

- `len` counts everything after itself. A body has at most 65600 bytes (64 KiB + 64).
- **Encrypted:** `type` and `body` are sealed with ChaCha20-Poly1305. The 16-byte tag follows the
  body and is included in `len`. The nonce is 4 zero bytes and a `u64` counter that starts at 0
  and grows by 1 per record. The 4 `len` bytes are the associated data.
- **Cleartext:** no tag. The handshake is authenticated, the records are not.

A changed, repeated, reordered or removed record fails authentication and ends the session. A
connection that closes before `BYE` is an error, so a cut-off stream is never taken for a complete one.

## 5. Messages

| Type | Name | From | Body |
|------|------|------|------|
| 1 | LIST | source | `flags u8`, `bytes u64`, `links u64` |
| 2 | FILE | source | `id u64`, `size u64`, `mode u32`, `mtime i64`, `mtime_nsec u32`, `path` |
| 3 | DIR | source | `id u64`, `mode u32`, `path` |
| 4 | SKIP | source | `kind u8` (0 = link or special file, 1 = could not be read), `n u32`, `path [n]`, `reason` |
| 5 | FILES_END | source | `count u64` of ids used |
| 6 | WANT | sink | `id u64`, `first u64`, `count u64`: chunks the sink does not have |
| 7 | HAVE | sink | `id u64`, `first u64`, `count u64` (at most 1024): chunks the sink has some data for |
| 8 | MATCH | sink | `id u64`, `chunk u64`: the sink's copy equals the hash |
| 9 | DATA | source | `id u64`, `offset u64`, file bytes (at most 64 KiB) |
| 10 | CHUNK_END | source | `id u64`, `chunk u64`, BLAKE3 hash (empty when hashing is off) |
| 11 | FILE_END | source | `id u64`, `status u8` (0 = sent), `reason` |
| 12 | FILE_DONE | sink | `id u64`, `status u8` (0 = written, 1 = already the same, 2 = failed), `reused u64`, `reason` |
| 13 | BYE | both | empty |
| 14 | ERROR | both | `retry u8` (1 = a connection problem), `reason` |
| 15 | PING | both | empty |
| 16 | HASH | source | `id u64`, `chunk u64`, BLAKE3 hash of the source's chunk |

LIST flags: bit 0 = folder, bit 1 = CHUNK_END carries hashes.

Paths are raw bytes, relative, separated by `/`, at most 4096 bytes. The path is empty when one file
is copied, and in the DIR message for the copied folder itself. Modes are permission bits only. Reasons are UTF-8, and the receiver escapes control characters before printing them.

## 6. Flow

1. The source lists everything, then sends LIST, SKIP, DIR and FILE messages and FILES_END on
   stream 0. Ids count up from 0. At most 256 entries may be waiting for FILE_DONE.
2. A chunk is 1 MiB; the last one of a file may be shorter. For each file the sink looks for a partial
   copy (and for the existing destination with `-A`). It answers with WANT and HAVE messages that
   cover every chunk exactly once, in order.
3. The source queues wanted chunks. For chunks in a HAVE it sends a HASH. The sink compares, and answers
   MATCH, or WANT for that one chunk. The sink never sends hashes of its own data: they would let a
   hostile source guess the content of existing files. For the same reason an existing destination
   is offered only in whole chunks, or when its size equals the source's.
4. Any stream takes the next queued chunk: DATA records in order, then CHUNK_END. Records of other
   types may appear between them on stream 0. Chunks of a file arrive in any order across streams.
5. When every chunk is sent or matched, the source checks that the file did not change and sends
   FILE_END.
6. The sink finishes the file when all chunks are settled, and sends FILE_DONE.
7. When every entry has its FILE_DONE, the source sends BYE on every stream. The sink then sets folder
   modes, writes the folder to disk, and answers BYE. A folder copy without that BYE has not succeeded.

A file that fails (unreadable, changed, disk error, wrong hash) gets status 2 and the others go on. A
protocol error or a lost connection ends the session, with an ERROR message when it can still be sent.

The sink is told nothing it has to believe: it refuses data it did not ask for, chunks sent twice,
hashes it did not offer a chunk for, and a BYE before every file is done.

## 7. Files at the sink

- Data goes to `.<name>.bbx.partial` next to the destination (a hash replaces the end of a very long
  name). It is opened without following links, must be a regular file with one name that belongs to
  the user, and is locked so two copies cannot share it.
- Every folder of a path is opened one by one without following links. `..`, `.`, empty parts and
  absolute paths are refused.
- Modes: with `--preserve`, which only the sink's user can set, the source's mode and time are applied.
  Otherwise a replaced file keeps its mode, and a new one gets the source's mode reduced by the umask.
  Set-id bits are never copied. Partial files, and folders that get their mode at the end, are private.
- To finish: check, write to disk, set mode and time, and rename over the destination. New files up to
  4 MiB in a folder are written to disk together before the final BYE. A file that replaces an
  existing one is always written to disk before the rename.
- After a failure the partial stays, and the old destination is untouched. The next run hashes the
  partial and trusts only chunks the source confirms.

## 8. Timeouts

| What | Limit |
|------|-------|
| Connect | 30 s |
| Whole handshake of one stream | 20 s |
| Waiting for all streams | `BBX_IO_TIMEOUT_SECS`, default 120 s. In `bbx cp` it starts when the first stream arrives, while the agent runs |
| Silence on stream 0, or inside a record | `BBX_IO_TIMEOUT_SECS` |

Both ends send PING on stream 0 at least every 2 s when it is quiet, so slow disks do not cause a timeout.

## 9. Threat model

**With encryption (default).** Someone who controls the network but does not have the key cannot read
or change the data, replay a session, mix streams of two sessions, or cut a file short unnoticed.
They can see sizes and timing, and can always break the connection.

**With `-E`.** The key still decides who may connect. Someone on the path can read the data and can
change it: BLAKE3 hashes without encryption find damage, not attacks. Cleartext is refused off
loopback unless `BBX_ALLOW_CLEAR=1`.

**The other end.** A peer with the key is not trusted with paths: a source cannot make the sink write
outside the destination folder, choose modes, or learn what existing files contain, and a sink can
only receive what the source listed. With `-A` or `--retry`, a source can find out whether an existing file equals
one it already has.

**Not covered.** A stolen key or a compromised machine, and an attacker who can write in the
destination folder as the same user.

## 10. Agent start

`bbx cp` runs `bbx sink|source --proto 3 ...` on the remote, and passes on its own I/O timeout. bbx 1.x does not know `--proto` and stops,
which `bbx cp` reports as an old version. A listener prints `PORT <n>` and `PROTO 3` on standard
output, and `KEY <hex>` when it created the key itself.
