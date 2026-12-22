# Roadmap

Honest split: **shipped**, **open**, **out of scope for now**.

## Shipped

| Phase | What |
|-------|------|
| **P0–P4** | Multi-stream BBX2, push/pull/`-z`, BLAKE3, encrypt, resume, JSON, `-r`, timeouts/abort, `~/` expand, `BBX_KEY` env |
| **W1** | Listen port range `-Z` / `BBX_PORT_RANGE` |
| **W2** | `BBX_ADVERTISE` + route-toward-remote + default-route IP guess |
| **W3** | `scripts/install-remote.sh` + deploy docs |
| **W5** | Agent kill on failure; non-zero remote exit reported; timeout docs |
| **W4/W6** | README scope: TCP multi-stream internal tool; no crates.io |
| **0.7.0** | Stream-id handshake (fix multi-stream reorder / decrypt / bad magic); wrong-key fail-closed test; musl-first install |
| **Sec A** | `install-remote` DEST validation; PSK+salt AEAD derive; resume requires BLAKE3; `BBX_BIND`/`BBX_PEER_ALLOW`; `BBX_ADVERTISE` validation; agent wait `BBX_AGENT_WAIT_SECS`; C12 sink `-c`/`-C` honor/warn |
| **Sec B** | C1 max-streams 64 test; C3 sink progress reverse/connect pull; C4 `--preserve` mode+mtime; C5 rate limit `-x`; C9 GitHub Release musl binary on `v*` tags; C11 IPv6 `[host]:path`; tree `-r` 1 stream for small files + batch remote mkdir; partial dest cleanup on sink failure |
| **Sec C** | F8 sealed control meta under crypt; stream-id PSK MAC; payload AEAD AAD binds header; cleartext non-loopback refused (`BBX_ALLOW_CLEAR=1` override) |
| **0.8.0** | Sec A+B+C security/correctness batch; encrypt wire break vs 0.7.x |
| **0.8.1** | Fresh sink writes temp-then-rename (failed overwrite keeps dest); `-r` pull NUL listing; refuse symlink path components under dest |
| **0.9.0** | Library split (`src/lib.rs` + focused modules); external unit tests; encrypt wire still compatible with 0.8.x |
| **1.0.0** | Stable line starts here (same codebase as ex‑0.9.0); pre-1.0 GitHub releases retired |
| **1.0.1** | `-P` TTY progress via indicatif; fix duplicate final 100% line |
| **1.0.2** | Drop a bad handshake instead of aborting; `cp` listeners allow only the named peer unless `BBX_PEER_ALLOW=any`; pull and push `-z` stop when the remote SSH child has exited |
| **1.1.0** | Session key to the remote agent on stdin (`--key-stdin`), not `BBX_KEY=` in the ssh command; `-V` / `--version` |
| **1.1.1** | Test-only fix for the key-stdin command-line test; first 1.1.x release with binaries |
| **1.1.2** | `-r` pull uses each file's size from GNU find; files ≤1 MiB use 1 stream, larger files use `-s`; find without `-printf` warns and uses 1 stream |
| **1.1.3** | Disk space reserved before data arrives (Linux); `-r` pull warns about skipped symlinks and empty dirs; constant-time stream-id MAC check; timeouts matched by error kind; USAGE recipes default to encrypt + BLAKE3; CI runs clippy and `cargo audit` |
| **1.1.4** | A failed resize of the output no longer leaves a temp file; the `done` line says MiB/s, which is what it always measured; REPORT speed claims corrected |
| **2.0.0** (not released yet) | Protocol BBX3, both ends must be 2.x. Automatic resume, `--retry`, `--fresh`, `--verify`; `-A` compares an existing destination without changing it in place; a folder copies in one session with empty folders and non-UTF-8 names; challenge handshake; default 8 streams; `-R` removed |

Protocol: [SPEC.md](SPEC.md).

## Open

- Benchmark 2.0 against 1.1.4 and mscp on the real link, then release 2.0.0.

Ideas without a plan: include/exclude filters, `--dry-run`, copying symlinks. Open an issue if you need one.

## Closed — will not implement (product boundary)

These were research “gaps” that are **out of product scope**, not deferred bugs:

| ID | Item | Why closed |
|----|------|------------|
| F1 | QUIC data plane | Opposite of TCP/firewall wedge; different product |
| F2 | TLS/cert identity | PSK-over-SSH + Sec C data-plane crypto is the model |
| F4 | Delta/dedup | rsync/`sy` territory |
| F5 | S3 | Not this tool |
| F6 | bbcp wire compat | Different protocol by design |
| C8 | Windows | Not needed for this tool; 2.0 builds on Unix-like systems only |
| C10 | crates.io publish | Name `bbx` taken (BBCode); binary releases via GitHub (C9) |

Measured, not planned: larger or autotuned socket buffers. On our link 8, 16 and 32 streams pulled 200 MiB at
3.43, 3.91 and 3.85 MiB/s (mean of 3 runs, 1.1.3). The rate levels off at 16 streams, so buffers are unlikely to add
more. Buffers themselves were not tested.

## Version

| Version | Meaning |
|---------|---------|
| `1.0.z` | Patch: fixes / docs; no wire break |
| `1.y.0` | Minor: features; prefer peer-compatible |
| `2.0.0` | Major: intentional wire / upgrade-both-ends break |
