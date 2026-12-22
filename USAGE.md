# bbx — simple commands

**Rule:** same bbx version on both machines (check with `bbx -V`). Use **musl** build for remotes.

```bash
# once per shell (point at your local build or install path)
export BBX=./target/x86_64-unknown-linux-musl/release/bbx
# path to bbx *on the remote host*
export BBX_REMOTE=/path/to/bbx
```

---

## Install remote (once)

```bash
./scripts/install-remote.sh user@host /path/to/bbx
# example: ./scripts/install-remote.sh user@host ~/bin/bbx
```

---

## Push (local → remote)

```bash
$BBX cp -s 8 -P 1 \
  /local/path/file \
  user@host:/remote/path/file
```

## Pull (remote → local)

```bash
$BBX cp -s 8 -P 1 \
  user@host:/remote/path/file \
  /local/path/file
```

---

## Flags you actually use

| Flag | Meaning |
|------|---------|
| `-s 8` | 8 streams (good default). On a slow long-distance link also try `-s 16`: it was about 14% faster on ours, and `-s 32` added nothing |
| `-P 1` | progress every 1s |
| *(default)* | encrypt + BLAKE3 check (keep this) |
| `-A` | resume partial dest |
| `-r` | whole directory (slow if many tiny files) |
| `-Z 50000-50063` | firewall port range |

---

## Example: set host + dirs once

```bash
export BBX=./target/x86_64-unknown-linux-musl/release/bbx
export BBX_REMOTE=~/bin/bbx
HOST=user@host
RDIR=/remote/data
LDIR=/local/data

# pull one file
$BBX cp -s 8 -P 1 \
  "$HOST:$RDIR/example.csv.zst" \
  "$LDIR/example.csv.zst"

# push one file
$BBX cp -s 8 -P 1 \
  "$LDIR/example.clean.csv" \
  "$HOST:$RDIR/example.clean.csv"
```

---

## Trusted LAN only: no hash, no encryption

`-C -E` turns off both the BLAKE3 check and encryption. The data then has no
authentication either: anyone who can reach the port can feed or read the
file. Use it only on a network you trust. Off loopback it also needs
`BBX_ALLOW_CLEAR=1`:

```bash
BBX_ALLOW_CLEAR=1 $BBX cp -s 8 -P 1 -C -E /local/file user@host:/remote/file
```

---

## Optional alias (add to `~/.bashrc`)

```bash
alias bbx='/path/to/bbx'   # local binary
export BBX_REMOTE=/path/to/bbx   # remote binary path
```

Then: `bbx cp -s 8 -P 1 local user@host:remote`

---

## Don’t

- Mix different bbx versions on the two ends  
- Use `-r` for thousands of tiny files → use **rsync**  
- Put only a directory as dest for a single file → use **full file path**  
