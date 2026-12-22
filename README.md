# bbx — multi-stream bulk copy

> GitHub: **[uadhran/bbx-transfer](https://github.com/uadhran/bbx-transfer)** · CLI binary: **`bbx`**

Copies large files and folders between two machines over several TCP connections at once. SSH starts
the remote end; the data uses its own encrypted connections. An interrupted copy resumes when you run
the same command again.

**Not** rsync (no delta transfer inside shifted files, no deleting). **Not** QUIC. **Not** on crates.io (the crate named
`bbx` is unrelated).

**bbx 2.0 does not talk to 1.x.** Install the same version on both machines.

## Scope

| Use bbx when | Use something else when |
|--------------|-------------------------|
| Large files over a high-latency link | You need to mirror and delete → rsync |
| UDP is blocked, so QUIC tools fail | You need object storage → rclone |
| You control both ends and can open a TCP port range | Single-stream scp is already enough |

## Install (both ends)

```sh
rustup target add x86_64-unknown-linux-musl   # once
cargo build --release --target x86_64-unknown-linux-musl
# use target/x86_64-unknown-linux-musl/release/bbx on both ends
./scripts/install-remote.sh user@host /home/user/bin/bbx
export BBX_REMOTE=/home/user/bin/bbx
```

The musl build is static, so it also runs on servers with an older glibc.
[Releases](https://github.com/uadhran/bbx-transfer/releases) have the same build ready to download.

## Quick start

More recipes: **[USAGE.md](USAGE.md)**

```sh
export BBX_REMOTE=/path/to/bbx                      # on the remote host
bbx cp -P 1 big.bin user@host:~/big.bin             # push
bbx cp -P 1 user@host:~/big.bin ./big.bin           # pull
bbx cp -r -P 1 user@host:~/data ./data              # folder
bbx cp --retry 5 -P 1 user@host:~/big.bin ./big.bin # reconnect and resume by itself
```

Encryption and BLAKE3 checks are on by default.

## Resume

- Data goes to `.<name>.bbx.partial` next to the destination. The destination changes only when the
  whole file has arrived, so a failed copy leaves the old file as it was.
- Run the same command again to continue. bbx checks the partial copy against the source in 1 MiB
  chunks and sends only what is missing or different. At most one unfinished chunk per stream is lost.
- `--retry N` does this by itself after a dropped connection. It does not retry real errors such as
  a full disk or a wrong path.
- `--fresh` ignores the partial copy.
- `-A` also compares an existing destination and sends only the chunks that differ. This needs free
  space for a second copy while it runs. For a folder it skips files that are already the same.
- If you give up on a copy, delete the `.bbx.partial` file yourself.

## Flags

| Flag | Meaning |
|------|---------|
| `-r` | copy a folder, in one session |
| `-A` | also compare an existing destination, send only what differs |
| `--fresh` | ignore a partial copy and start again |
| `--retry N` | after a dropped connection, reconnect and resume up to N times (waits 5, 10, 20, 40, then 60 s) |
| `--verify` | read the finished file back from disk before the rename |
| `--preserve`, `-p` | keep mode and modification time (with `sink`/`source` by hand: give it to `sink`) |
| `-s N` | streams, 1 to 64 (default 8) |
| `-P SEC` | show progress |
| `-J` | JSON events on standard output |
| `-x RATE` | limit bytes per second (`10M`) |
| `-Z LO-HI` | listen port range, for firewalls |
| `-z` | connect in the other direction |
| `-w SIZE` | socket buffer size (default 4M) |
| `-c` / `-C` | chunk hashes on (default) / off |
| `-e` / `-E` | encryption on (default) / off |
| `-k HEX` | fixed session key; other local users can see it, so prefer `BBX_KEY` |
| `--key-stdin` | `sink` and `source` only: read the key from standard input |

| Variable | Meaning |
|----------|---------|
| `BBX_REMOTE` | path of bbx on the remote host |
| `BBX_ADVERTISE` | address the remote should connect to, if the detected one is wrong |
| `BBX_KEY` | fixed session key |
| `BBX_PORT_RANGE` | same as `-Z` |
| `BBX_BIND` | address to listen on |
| `BBX_IO_TIMEOUT_SECS` | give up on a silent connection after this long (default 120) |
| `BBX_AGENT_WAIT_SECS` | how long to wait for the remote bbx to exit |
| `BBX_PEER_ALLOW` | comma-separated addresses that may connect, or `any` |
| `BBX_PEER_DEFAULT=ssh` | allow only the SSH client's address |
| `BBX_ALLOW_CLEAR=1` | permit `-E` off loopback |

Remote paths: `user@host:path`, `host:path`, or IPv6 `user@[2001:db8::1]:path`.

## Firewalls

The listening side needs one open TCP port. That is the remote for a push, and your machine for
a pull; `-z` swaps them.

```sh
bbx cp -Z 50000-50063 big.bin user@host:~/big.bin   # open 50000-50063 on the remote
```

When the remote connects to you, it uses the address bbx detects. Set `BBX_ADVERTISE=203.0.113.10` if
that is wrong. By default a listener accepts only the address of the other host; if that is not the
address its connections come from, set `BBX_PEER_ALLOW`.

## Folders

Files and empty folders are copied. Symlinks and special files are skipped and named in a warning. One file that
cannot be copied does not stop the others: bbx lists it, finishes the rest, and exits with an error.

New files get the source's mode, reduced by your umask; replaced files keep theirs. A destination folder that is
itself a symlink is refused, unless you write it as `link/.`.

## Security

The session key goes to the remote through SSH and is not on the remote command line. Both ends prove
they have the key before any data moves, and every record is encrypted and authenticated with
ChaCha20-Poly1305. `-E` turns encryption off and is refused off loopback unless `BBX_ALLOW_CLEAR=1` (set it where you run `bbx cp`).
Details: [SPEC.md](SPEC.md#9-threat-model).

## Docs

- [USAGE.md](USAGE.md): commands to copy and paste
- [SPEC.md](SPEC.md): wire protocol
- [DESIGN-2.0.md](DESIGN-2.0.md): why 2.0 works this way
- [ROADMAP.md](ROADMAP.md): shipped, open and out of scope
- [CONTRIBUTING.md](CONTRIBUTING.md)

## License

MIT
