# Contributing

## Dev

```sh
cargo test
cargo build --release
./scripts/bench-local.sh   # optional
```

## Where to start

1. Read **[ROADMAP.md](ROADMAP.md)** — shipped vs open vs non-goals.  
2. Nothing is scheduled for 1.x, so open an issue before starting a change. Skip non-goals (QUIC, crates.io, Windows).  
3. Open a PR against `master`.  
4. Wire changes → update **[SPEC.md](SPEC.md)** in the same PR.  
5. Binary is `bbx`; GitHub repo is `bbx-transfer`. Do not publish as crate name `bbx` (taken).

## Rules of the road

- **One feature per PR** when possible.  
- **Acceptance**: add or extend a test / CI smoke for the behavior.  
- **No drive-by scope**: don’t claim bbcp parity or 1.0 without discussion.  
- Breaking protocol → new magic (`BBX3`), never silent layout changes to `BBX2`.

## Good first issues

Bug reports with a failing test, and documentation fixes, are the best place to start. Open a GitHub issue first if none exists yet.
