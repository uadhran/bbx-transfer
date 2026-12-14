# bbx benchmark harness

Compares bbx with scp, rsync, mscp, bbcp and rclone over one link, between this machine
and one remote host. Every transfer is checksum-verified; a wrong or missing file counts
as a failure, never as a result. No sudo is needed on either side.

## What it measures

| Phase | Dataset | What it answers |
|---|---|---|
| A | one random file (`FILE_MIB`, default 512 MiB), push and pull | each tool at its usual setting: single-connection tools at 1, the others at `MULTI_CONNS` (8) |
| B | same file | the effect of the connection count (`B_CONNS`, default 1 4 8) for mscp, bbcp, rclone and bbx |
| C | a folder of `TREE_FILES` × `TREE_FILE_MIB` random files | copying a folder of large files, each tool's directory mode |

Each cell runs `RUNS_A` / `RUNS_B` / `RUNS_C` times. Within a round the tool order is
shuffled (the same shuffle on every rerun), so a slow spell on the link does not land on
one tool. Rates are bytes divided by the wall time of the whole command, including ssh setup.

Random data is used on purpose: it does not compress, like the `.zst` files bbx usually
moves, and its size is controllable.

## Setup, once

1. **Key login to the remote.** Adding your key needs no sudo:

   ```
   ssh-keygen -t ed25519                     # skip if ~/.ssh/id_ed25519 exists
   ssh-copy-id -i ~/.ssh/id_ed25519.pub user@remote-host
   ssh -o BatchMode=yes user@remote-host true && echo key login works
   ```

2. **Config.** Copy it outside the repo and edit paths:

   ```
   cp benchmark/config.example ~/bbx-bench.conf
   ```

3. **Tools.**
   - bbx: the same version on both ends (`scripts/install-remote.sh`).
   - rclone: `benchmark/install-tools.sh -c ~/bbx-bench.conf rclone` downloads the latest
     release, verifies its SHA-256 against rclone's published list, and installs it to `RCLONE`.
   - mscp: uses your existing install (`MSCP`). It needs nothing on the remote.
   - bbcp: needs a binary on both ends. If you have none, either remove `bbcp` from `TOOLS`
     or build it from source as a normal user, then copy it to the remote with
     `benchmark/install-tools.sh -c ~/bbx-bench.conf bbcp-remote`.
   - `benchmark/install-tools.sh -c ~/bbx-bench.conf status` shows what is present on each side.

4. **Preflight and dry run:**

   ```
   benchmark/bench.sh -c ~/bbx-bench.conf check
   benchmark/bench.sh -c ~/bbx-bench.conf plan --phase A
   ```

   `check` must end with `check: all ok`. `plan` prints every command and an estimated
   runtime, and transfers nothing. Read it before the first real run.

## Running

```
benchmark/bench.sh -c ~/bbx-bench.conf run --phase A
```

- New transfers start only inside `WINDOW` (default 20:00-07:00). Outside it the run stops
  cleanly; run the same command the next evening and it continues where it left off.
  Add `--wait` to leave it running and sleep until the window reopens.
- Safe to interrupt or kill at any point. A rerun skips finished transfers and repeats the
  one that was cut off.
- If the remote stops answering ssh, the run stops without recording anything.
- Only one run can be active at a time.
- To run it detached: `nohup benchmark/bench.sh -c ~/bbx-bench.conf run --phase A --wait > ~/bbx-bench-A.out 2>&1 &`

Results go to `RESULTS_DIR` (default `~/bbx-bench-results`):

| File | Contents |
|---|---|
| `results.csv` | one row per transfer: time, cell, seconds, MiB/s, status, exit code, CPU %, peak memory |
| `logs/<phase>/` | the exact command and full output of every transfer |
| `versions.txt` | tool versions at both ends, per run |
| `state_<phase>.txt` | progress, used for resuming |

Status is `OK`, `FAIL` (non-zero exit), `TIMEOUT` (over `TRANSFER_TIMEOUT`), or `BADDATA`
(exit 0 but the checksum did not match).

## Summary

```
python3 benchmark/summarize.py ~/bbx-bench-results
```

Writes `summary.md` (median, min, max, run counts, failures, versions) and `chart_<phase>.svg`.
Standard Python only.

## Cleanup

```
benchmark/bench.sh -c ~/bbx-bench.conf clean     # local and remote work directories
rm -rf ~/bbx-bench-results                       # results, once you no longer need them
rm -f ~/.local/bench-tools/rclone                 # if installed by install-tools.sh
ssh user@remote-host 'rm -f ~/.local/bench-tools/bbcp'   # if copied by bbcp-remote
```

`clean` only deletes directories whose names contain `bbx-bench`.

## Notes and known limits

- One link only. Results describe this path, not networks in general.
- bbx clear mode: the remote bbx agent refuses cleartext unless `BBX_ALLOW_CLEAR=1` is set
  in its own environment, and `bbx cp` does not pass that on. The harness creates a small
  wrapper script in the remote work directory that sets it. Without it, `bbx cp -C -E`
  to a remote host fails.
- rclone runs with `--sftp-disable-hashcheck`; the harness checks every file itself.
  Whether rclone actually uses several streams for SFTP uploads is visible in its results;
  it is not assumed.
- CPU and memory cover the local process tree only, not the remote side.
- No raw link-capacity test (iperf3 needs a listener on the remote and is often absent).
