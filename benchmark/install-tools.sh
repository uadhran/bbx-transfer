#!/usr/bin/env bash
# Install the comparison tools without sudo, into user directories.
#
#   install-tools.sh -c CONFIG rclone          download the latest rclone, verify its SHA-256, install to $RCLONE
#   install-tools.sh -c CONFIG bbcp-remote     copy the local $BBCP binary to $BBCP_REMOTE on the remote
#   install-tools.sh -c CONFIG status          show what is installed locally and on the remote
#
# mscp is not installed by this script (use your existing install). bbcp has no official
# checksummed binary release; see README.md for building it from source without sudo.
set -euo pipefail

die() { echo "install-tools: $*" >&2; exit 1; }
CONFIG=""
[[ ${1:-} == -c ]] && { CONFIG=${2:-}; shift 2; }
[[ -n $CONFIG && -f $CONFIG ]] || die "usage: $0 -c CONFIG {rclone|bbcp-remote|status}"
REMOTE="" SSH_KEY="" RCLONE="" BBCP="" BBCP_REMOTE="" MSCP=mscp BBX="" BBX_REMOTE=""
# shellcheck disable=SC1090
source "$CONFIG"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15)
[[ -n $SSH_KEY ]] && SSH_OPTS+=(-i "$SSH_KEY")
RCLONE_BASE_URL=${RCLONE_BASE_URL:-https://downloads.rclone.org}

install_rclone() {
    [[ -n $RCLONE && $RCLONE == /* ]] || die "set RCLONE to an absolute path in the config"
    command -v curl >/dev/null || die "curl is needed"
    command -v python3 >/dev/null || die "python3 is needed (used to unzip)"
    local tmp ver zip sums line
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' RETURN
    ver=$(curl -fsSL "$RCLONE_BASE_URL/version.txt" | awk '{print $2}')
    [[ $ver =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "unexpected rclone version string: $ver"
    zip="rclone-$ver-linux-amd64.zip"
    echo "rclone latest: $ver"
    curl -fsSL -o "$tmp/$zip" "$RCLONE_BASE_URL/$ver/$zip"
    curl -fsSL -o "$tmp/SHA256SUMS" "$RCLONE_BASE_URL/$ver/SHA256SUMS"
    line=$(grep -E "[[:space:]]\*?$zip\$" "$tmp/SHA256SUMS" | head -1 || true)
    [[ -n $line ]] || die "no checksum for $zip in SHA256SUMS"
    sums=${line%% *}
    echo "$sums  $tmp/$zip" | sha256sum -c --quiet - || die "checksum mismatch for $zip; not installed"
    echo "checksum ok"
    python3 - "$tmp/$zip" "$tmp/rclone" <<'PY'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
name = next(n for n in z.namelist() if n.endswith("/rclone"))
with z.open(name) as src, open(sys.argv[2], "wb") as dst:
    dst.write(src.read())
PY
    mkdir -p "$(dirname "$RCLONE")"
    install -m 0755 "$tmp/rclone" "$RCLONE"
    "$RCLONE" version | head -1
    echo "installed $RCLONE"
}

bbcp_remote() {
    [[ -x $BBCP ]] || die "no local bbcp at $BBCP"
    [[ $BBCP_REMOTE == /* ]] || die "set BBCP_REMOTE to an absolute path"
    ssh "${SSH_OPTS[@]}" "$REMOTE" "mkdir -p $(printf %q "$(dirname "$BBCP_REMOTE")")"
    scp "${SSH_OPTS[@]}" -q "$BBCP" "$REMOTE:$BBCP_REMOTE"
    ssh "${SSH_OPTS[@]}" "$REMOTE" "chmod 0755 $(printf %q "$BBCP_REMOTE") && $(printf %q "$BBCP_REMOTE") --version 2>&1 | head -1 || true"
    echo "copied $BBCP to $REMOTE:$BBCP_REMOTE"
}

status() {
    local b
    for b in "$MSCP" "$RCLONE" "$BBCP" "$BBX"; do
        [[ -n $b ]] || continue
        if command -v "$b" >/dev/null 2>&1; then echo "local ok:      $b"; else echo "local missing: $b"; fi
    done
    ssh "${SSH_OPTS[@]}" "$REMOTE" \
        "for b in $(printf %q "$BBX_REMOTE") ${BBCP_REMOTE:+$(printf %q "$BBCP_REMOTE")}; do if test -x \"\$b\"; then echo \"remote ok:      \$b\"; else echo \"remote missing: \$b\"; fi; done"
}

case ${1:-} in
    rclone) install_rclone ;;
    bbcp-remote) bbcp_remote ;;
    status) status ;;
    *) die "usage: $0 -c CONFIG {rclone|bbcp-remote|status}" ;;
esac
