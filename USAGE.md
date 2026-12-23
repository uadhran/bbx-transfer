# bbx — simple commands

**Rule:** the same bbx version on both machines (check with `bbx -V`). Version 2 does not talk to
version 1. Use the **musl** build for remotes.

```bash
# once per shell
export BBX=./target/x86_64-unknown-linux-musl/release/bbx   # bbx on this machine
export BBX_REMOTE=/path/to/bbx                              # bbx on the remote host
HOST=user@host
```

## Install on the remote (once)

```bash
./scripts/install-remote.sh $HOST /path/to/bbx
```

## Push and pull one file

```bash
$BBX cp -P 1 /local/path/file $HOST:/remote/path/file    # push
$BBX cp -P 1 $HOST:/remote/path/file /local/path/file    # pull
```

Give the full file path as the destination, not only the folder.

## The copy stopped halfway

Run the same command again. It continues where it stopped.

To let bbx reconnect by itself, for example for a long copy overnight:

```bash
$BBX cp --retry 10 -P 1 $HOST:/remote/big.zst /local/big.zst
```

To ignore what was already copied, add `--fresh`.

## Folders

```bash
$BBX cp -r -P 1 $HOST:/remote/folder /local/folder
```

Run it again with `-A` to send only what changed since the last copy:

```bash
$BBX cp -r -A -P 1 $HOST:/remote/folder /local/folder
```

`-A` reads both copies in full to compare them. It never deletes files.

## Useful flags

| Flag | Meaning |
|------|---------|
| `-P 1` | progress every second |
| `--retry 5` | reconnect and resume after a dropped connection |
| `-A` | send only what differs from the existing destination |
| `--verify` | read the result back from disk before finishing |
| `--preserve` | keep mode and modification time |
| `-s 16` | more streams than the default 8. On our long-distance link 16 was about 14% faster than 8 with bbx 1.1.3, and 32 added nothing |
| `-x 10M` | at most 10 MiB per second |
| `-Z 50000-50063` | firewall port range |

## Trusted network only: no hashes, no encryption

`-C -E` turns off the chunk hashes and encryption. The key still decides who may connect, but anyone on the
path can read and change the data. Off loopback it also needs `BBX_ALLOW_CLEAR=1`:

```bash
BBX_ALLOW_CLEAR=1 $BBX cp -P 1 -C -E /local/file $HOST:/remote/file
```

## Clean up a copy you gave up on

An unfinished copy is kept as a hidden file next to the destination:

```bash
ls -la /local/path/.file.bbx.partial
rm /local/path/.file.bbx.partial
```

## By hand, without SSH

```bash
bbx sink -l 0.0.0.0:50000 -o /data/file                     # prints PORT and KEY
BBX_KEY=<the key> bbx source -a host:50000 -i /data/file    # on the other machine
```

## Don't

- Mix bbx 1.x and 2.x on the two ends.
- Use `-r` to mirror with deletes: use **rsync**.
