#!/usr/bin/env bash
# bbx benchmark harness: compare bbx with scp, rsync, mscp, bbcp and rclone over one link.
# See benchmark/README.md. Needs bash 4+, ssh key login to the remote, and GNU coreutils.
set -uo pipefail

usage() {
    cat >&2 <<EOF
usage: $0 -c CONFIG COMMAND [options]

commands:
  check                    preflight: key login, tools and versions at both ends, disk space
  plan [--phase A|B|C]     print every transfer command and a time estimate; transfers nothing
  run --phase A|B|C [--wait]
                           run one phase; resumable. Outside WINDOW it stops, or with --wait
                           it sleeps until the window opens again
  clean                    delete the local and remote work directories (results are kept)
EOF
    exit 2
}

die() { echo "bench: $*" >&2; exit 1; }
log() { echo "bench: $(date '+%F %T') $*" >&2; }

CONFIG=""
while [[ $# -gt 0 ]]; do
    case $1 in
        -c|--config) CONFIG=${2:-}; shift 2 || usage ;;
        *) break ;;
    esac
done
[[ -n $CONFIG ]] || usage
[[ -f $CONFIG ]] || die "config not found: $CONFIG"
COMMAND=${1:-}
[[ -n $COMMAND ]] || usage
shift
PHASE=""
WAIT=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --phase) PHASE=${2:-}; shift 2 || usage ;;
        --wait) WAIT=1; shift ;;
        *) usage ;;
    esac
done

# ---- defaults, then config -------------------------------------------------
REMOTE="" SSH_KEY="" REMOTE_DIR="" LOCAL_DIR="" RESULTS_DIR=""
TOOLS="scp rsync rsyncW mscp bbcp rclone bbx_enc bbx_clear"
BBX="" BBX_REMOTE="" MSCP=mscp RCLONE=rclone BBCP=bbcp BBCP_REMOTE=""
WINDOW="" FILE_MIB=512 TREE_FILES=10 TREE_FILE_MIB=100
RUNS_A=5 RUNS_B=3 RUNS_C=3 B_CONNS="1 4 8" MULTI_CONNS=8
C_TOOLS="scp rsync mscp bbcp rclone bbx_enc"
TRANSFER_TIMEOUT=7200 EST_SINGLE_MIBS=1.0 EST_MULTI_MIBS=4.0
# shellcheck disable=SC1090
source "$CONFIG"

[[ $REMOTE == *@* ]] || die "REMOTE must be user@host"
R_USER=${REMOTE%@*}
R_HOST=${REMOTE#*@}
[[ $REMOTE_DIR =~ ^[A-Za-z0-9._-]*bbx-bench[A-Za-z0-9._-]*$ ]] \
    || die "REMOTE_DIR must be a plain name containing bbx-bench: $REMOTE_DIR"
[[ $LOCAL_DIR == /* && $LOCAL_DIR != *..* && $(basename "$LOCAL_DIR") == *bbx-bench* ]] \
    || die "LOCAL_DIR must be an absolute path whose last part contains bbx-bench: $LOCAL_DIR"
[[ $RESULTS_DIR == /* ]] || die "RESULTS_DIR must be an absolute path"
[[ -z $WINDOW || $WINDOW =~ ^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$ ]] \
    || die "WINDOW must look like 20:00-07:00"

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=30)
[[ -n $SSH_KEY ]] && SSH_OPTS+=(-i "$SSH_KEY")
SSH_CMD="ssh ${SSH_OPTS[*]}"
TIME_BIN=/usr/bin/time
SINGLE_TOOLS=" scp rsync rsyncW "

has_tool() { [[ " $TOOLS " == *" $1 "* ]]; }
remote() { ssh "${SSH_OPTS[@]}" "$REMOTE" "$@"; }

REMOTE_HOME=""
resolve_remote_home() {
    [[ -n $REMOTE_HOME ]] && return 0
    local err
    err=$(mktemp)
    if ! REMOTE_HOME=$(timeout 30 ssh "${SSH_OPTS[@]}" "$REMOTE" 'printf %s "$HOME"' </dev/null 2>"$err"); then
        echo "bench: cannot log in to $REMOTE with key login (no password prompts allowed). ssh said:" >&2
        sed 's/^/  /' "$err" >&2
        rm -f "$err"
        exit 1
    fi
    rm -f "$err"
    [[ $REMOTE_HOME == /* ]] || die "unexpected remote home: $REMOTE_HOME"
}

# ---- cells -----------------------------------------------------------------
# A cell is one (phase, dataset, direction, tool, connections) combination.
# Printed as: cell_id|dataset|direction|tool|conns
list_cells() {
    local phase=$1 dir tool n
    case $phase in
        A)
            for dir in push pull; do
                for tool in $TOOLS; do
                    if [[ $SINGLE_TOOLS == *" $tool "* ]]; then n=1; else n=$MULTI_CONNS; fi
                    echo "A_file_${dir}_${tool}_n${n}|file|$dir|$tool|$n"
                done
            done ;;
        B)
            for dir in push pull; do
                for tool in $TOOLS; do
                    [[ $SINGLE_TOOLS == *" $tool "* ]] && continue
                    for n in $B_CONNS; do
                        echo "B_file_${dir}_${tool}_n${n}|file|$dir|$tool|$n"
                    done
                done
            done ;;
        C)
            for dir in push pull; do
                for tool in $C_TOOLS; do
                    has_tool "$tool" || continue
                    [[ $tool == rsyncW ]] && continue
                    if [[ $SINGLE_TOOLS == *" $tool "* ]]; then n=1; else n=$MULTI_CONNS; fi
                    echo "C_tree_${dir}_${tool}_n${n}|tree|$dir|$tool|$n"
                done
            done ;;
        *) die "unknown phase: $phase (use A, B or C)" ;;
    esac
}

runs_for() { case $1 in A) echo "$RUNS_A" ;; B) echo "$RUNS_B" ;; C) echo "$RUNS_C" ;; esac; }
dataset_bytes() {
    if [[ $1 == file ]]; then echo $((FILE_MIB * 1048576)); else echo $((TREE_FILES * TREE_FILE_MIB * 1048576)); fi
}

# rclone on-the-fly sftp remote for an absolute remote path
rclone_spec() {
    echo ":sftp,host=${R_HOST},user=${R_USER},key_file=${SSH_KEY},known_hosts_file=${HOME}/.ssh/known_hosts:$1"
}

# Builds the command for one transfer into the array CMDV.
# Paths: file  push  local src/file.bin        -> remote out/<cell>/file.bin
#              pull  remote src/file.bin       -> local  out/<cell>/file.bin
#        tree  push  local src/tree            -> remote out/<cell>/tree
#              pull  remote src/tree           -> local  out/<cell>/tree
build_cmd() {
    local cell=$1 dataset=$2 dir=$3 tool=$4 n=$5
    local rh=${REMOTE_HOME:-'<remote-home>'}
    local lsrc rsrc ldst rdst lpar rpar bbcp_ssh
    lpar="$LOCAL_DIR/out/$cell"
    rpar="$rh/$REMOTE_DIR/out/$cell"
    if [[ $dataset == file ]]; then
        lsrc="$LOCAL_DIR/src/file.bin";    rsrc="$rh/$REMOTE_DIR/src/file.bin"
        ldst="$lpar/file.bin";             rdst="$rpar/file.bin"
    else
        lsrc="$LOCAL_DIR/src/tree";        rsrc="$rh/$REMOTE_DIR/src/tree"
        ldst="$lpar/tree";                 rdst="$rpar/tree"
    fi
    local src dst
    if [[ $dir == push ]]; then src=$lsrc; dst="$REMOTE:$rdst"; else src="$REMOTE:$rsrc"; dst=$ldst; fi
    local rflag=()
    [[ $dataset == tree ]] && rflag=(-r)
    # tree copies with scp/rsync/mscp/bbcp target the parent directory, which already exists
    local dst_parent
    if [[ $dir == push ]]; then dst_parent="$REMOTE:$rpar/"; else dst_parent="$lpar/"; fi

    case $tool in
        scp)
            if [[ $dataset == tree ]]; then
                CMDV=(scp "${SSH_OPTS[@]}" -o Compression=no -r "$src" "$dst_parent")
            else
                CMDV=(scp "${SSH_OPTS[@]}" -o Compression=no "$src" "$dst")
            fi ;;
        rsync|rsyncW)
            local extra=()
            [[ $tool == rsyncW ]] && extra=(-W --no-compress)
            if [[ $dataset == tree ]]; then
                CMDV=(rsync -a "${extra[@]}" -e "$SSH_CMD" "$src" "$dst_parent")
            else
                CMDV=(rsync -a "${extra[@]}" -e "$SSH_CMD" "$src" "$dst")
            fi ;;
        mscp)
            local key=()
            [[ -n $SSH_KEY ]] && key=(-i "$SSH_KEY")
            if [[ $dataset == tree ]]; then
                CMDV=("$MSCP" -n "$n" "${key[@]}" "$src" "$dst_parent")
            else
                CMDV=("$MSCP" -n "$n" "${key[@]}" "$src" "$dst")
            fi ;;
        bbcp)
            bbcp_ssh="ssh -x -a -oBatchMode=yes${SSH_KEY:+ -i $SSH_KEY} %I -l %U %H $BBCP_REMOTE"
            if [[ $dataset == tree ]]; then
                CMDV=("$BBCP" -s "$n" "${rflag[@]}" -S "$bbcp_ssh" -T "$bbcp_ssh" "$src" "$dst_parent")
            else
                CMDV=("$BBCP" -s "$n" -S "$bbcp_ssh" -T "$bbcp_ssh" "$src" "$dst")
            fi ;;
        rclone)
            local rs rd
            if [[ $dir == push ]]; then rs=$lsrc; rd=$(rclone_spec "$rdst"); else rs=$(rclone_spec "$rsrc"); rd=$ldst; fi
            if [[ $dataset == tree ]]; then
                CMDV=("$RCLONE" copy "$rs" "$rd" --transfers "$n" --checkers "$n" --multi-thread-streams 1
                      --sftp-disable-hashcheck --no-traverse -q)
            else
                CMDV=("$RCLONE" copyto "$rs" "$rd" --transfers 1 --checkers 1 --multi-thread-streams "$n"
                      --multi-thread-cutoff 1M --sftp-disable-hashcheck --no-traverse -q)
            fi ;;
        bbx_enc)
            CMDV=(env "BBX_REMOTE=$BBX_REMOTE" "$BBX" cp "${rflag[@]}" -s "$n" "$src" "$dst") ;;
        bbx_clear)
            # The remote agent also refuses cleartext unless BBX_ALLOW_CLEAR=1 is set in its own
            # environment, which bbx cp does not pass on; a wrapper in the remote work dir sets it.
            CMDV=(env "BBX_REMOTE=$rh/$REMOTE_DIR/bbx-clear-wrapper" BBX_ALLOW_CLEAR=1 "$BBX" cp "${rflag[@]}" -s "$n" -C -E "$src" "$dst") ;;
        *) die "unknown tool: $tool" ;;
    esac
}

# ---- datasets and digests --------------------------------------------------
# Digest of a file: sha256 of the content. Digest of a tree: sha256 of the sorted
# per-file sha256 listing, so names and contents both count.
DIGEST_FILE_CMD='sha256sum "$1" | cut -d" " -f1'
DIGEST_TREE_CMD='cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -d" " -f1'

local_digest() {
    local kind=$1 path=$2
    if [[ $kind == file ]]; then bash -c "$DIGEST_FILE_CMD" _ "$path"; else bash -c "$DIGEST_TREE_CMD" _ "$path"; fi
}
remote_digest() {
    local kind=$1 path=$2 cmd
    if [[ $kind == file ]]; then cmd=$DIGEST_FILE_CMD; else cmd=$DIGEST_TREE_CMD; fi
    remote "test -e $(printf %q "$path") && bash -c $(printf %q "$cmd") _ $(printf %q "$path")" </dev/null 2>/dev/null
}

make_random_file() { # path MiB
    local tmp="$1.part"
    head -c $(( $2 * 1048576 )) /dev/urandom >"$tmp" && mv -f "$tmp" "$1"
}

prepare_dataset() { # file|tree ; creates local copy, uploads remote copy, both verified
    local kind=$1 lpath rpath want got i
    mkdir -p "$LOCAL_DIR/src"
    if [[ $kind == file ]]; then
        lpath="$LOCAL_DIR/src/file.bin"
        if [[ ! -f $lpath || $(stat -c %s "$lpath") -ne $((FILE_MIB * 1048576)) ]]; then
            log "creating $FILE_MIB MiB random file"
            make_random_file "$lpath" "$FILE_MIB" || die "cannot create $lpath"
            rm -f "$LOCAL_DIR/src/file.sha256"
        fi
    else
        lpath="$LOCAL_DIR/src/tree"
        local count=0
        [[ -d $lpath ]] && count=$(find "$lpath" -type f | wc -l)
        if [[ $count -ne $TREE_FILES ]] || [[ -n $(find "$lpath" -type f ! -size "$((TREE_FILE_MIB * 1048576))c" 2>/dev/null) ]]; then
            log "creating tree of $TREE_FILES x $TREE_FILE_MIB MiB files"
            rm -rf "$lpath"; mkdir -p "$lpath"
            for ((i = 0; i < TREE_FILES; i++)); do
                make_random_file "$(printf '%s/f%03d.bin' "$lpath" "$i")" "$TREE_FILE_MIB" || die "cannot create tree"
            done
            rm -f "$LOCAL_DIR/src/tree.sha256"
        fi
    fi
    local cache="$LOCAL_DIR/src/$kind.sha256"
    if [[ ! -s $cache || $cache -ot $lpath ]]; then
        local_digest "$kind" "$lpath" >"$cache" || die "cannot hash $lpath"
    fi
    want=$(<"$cache")
    rpath="$REMOTE_HOME/$REMOTE_DIR/src/$(basename "$lpath")"
    got=$(remote_digest "$kind" "$rpath" || true)
    if [[ $got != "$want" ]]; then
        log "uploading $kind source to the remote (not timed)"
        remote "rm -rf $(printf %q "$rpath") && mkdir -p $(printf %q "$REMOTE_HOME/$REMOTE_DIR/src")" </dev/null \
            || die "cannot prepare remote src directory"
        if [[ $kind == file ]]; then
            scp "${SSH_OPTS[@]}" -q "$lpath" "$REMOTE:$rpath" </dev/null || die "upload failed"
        else
            scp "${SSH_OPTS[@]}" -q -r "$lpath" "$REMOTE:$REMOTE_HOME/$REMOTE_DIR/src/" </dev/null || die "upload failed"
        fi
        got=$(remote_digest "$kind" "$rpath" || true)
        [[ $got == "$want" ]] || die "remote $kind source does not match after upload"
    fi
    echo "$want"
}

# ---- window ----------------------------------------------------------------
in_window() {
    [[ -z $WINDOW ]] && return 0
    local s=${WINDOW%-*} e=${WINDOW#*-} now sm em
    now=$((10#$(date +%H) * 60 + 10#$(date +%M)))
    sm=$((10#${s%:*} * 60 + 10#${s#*:}))
    em=$((10#${e%:*} * 60 + 10#${e#*:}))
    if (( sm <= em )); then (( now >= sm && now < em )); else (( now >= sm || now < em )); fi
}
wait_for_window() {
    in_window && return 0
    if (( WAIT )); then
        log "outside window $WINDOW; waiting"
        while ! in_window; do sleep 60; done
        log "window open; continuing"
        return 0
    fi
    log "outside window $WINDOW; stopping. Rerun the same command later to continue."
    exit 0
}

# ---- versions --------------------------------------------------------------
tool_versions() {
    local t
    echo "local:  $(uname -srm)"
    echo "ssh:    $(ssh -V 2>&1)"
    for t in $TOOLS; do
        case $t in
            scp) ;;
            rsync|rsyncW) [[ $t == rsync ]] && echo "rsync:  $(rsync --version 2>&1 | head -1)" ;;
            mscp) echo "mscp:   $("$MSCP" -h 2>&1 | head -1)" ;;
            bbcp) echo "bbcp:   $("$BBCP" --version 2>&1 | head -1)"
                  echo "bbcp remote: $(remote "$(printf %q "$BBCP_REMOTE") --version 2>&1 | head -1" </dev/null 2>&1)" ;;
            rclone) echo "rclone: $("$RCLONE" version 2>&1 | head -1)" ;;
            bbx_enc) echo "bbx:    $("$BBX" --version 2>&1)"
                     echo "bbx remote: $(remote "$(printf %q "$BBX_REMOTE") --version 2>&1" </dev/null 2>&1)" ;;
        esac
    done
    echo "remote: $(remote 'uname -srm' </dev/null 2>&1)"
}

# ---- commands --------------------------------------------------------------
cmd_check() {
    local bad=0 t bin need_kib have_kib
    echo "== key login"
    resolve_remote_home
    echo "ok: $REMOTE (home $REMOTE_HOME)"
    echo "== local tools"
    for bin in ssh scp sha256sum timeout head find sort xargs; do
        command -v "$bin" >/dev/null || { echo "MISSING local: $bin"; bad=1; }
    done
    [[ -x $TIME_BIN ]] || echo "note: $TIME_BIN not found; CPU and memory will not be recorded"
    for t in $TOOLS; do
        case $t in
            scp) bin=scp ;; rsync|rsyncW) bin=rsync ;; mscp) bin=$MSCP ;; bbcp) bin=$BBCP ;;
            rclone) bin=$RCLONE ;; bbx_enc|bbx_clear) bin=$BBX ;; *) echo "unknown tool in TOOLS: $t"; bad=1; continue ;;
        esac
        if command -v "$bin" >/dev/null; then echo "ok: $t ($bin)"; else echo "MISSING: $t ($bin) - fix the path or remove it from TOOLS"; bad=1; fi
    done
    if has_tool rclone || has_tool mscp; then
        [[ -n $SSH_KEY && -r $SSH_KEY ]] || { echo "MISSING: SSH_KEY must be a readable private key for rclone/mscp"; bad=1; }
    fi
    echo "== remote tools"
    local rcheck="for b in sha256sum find sort xargs; do command -v \$b >/dev/null || echo MISSING remote: \$b; done"
    { has_tool rsync || has_tool rsyncW; } && rcheck+="; command -v rsync >/dev/null || echo MISSING remote: rsync"
    { has_tool bbx_enc || has_tool bbx_clear; } && rcheck+="; test -x $(printf %q "$BBX_REMOTE") || echo MISSING remote: bbx at $(printf %q "$BBX_REMOTE")"
    has_tool bbcp && rcheck+="; test -x $(printf %q "$BBCP_REMOTE") || echo MISSING remote: bbcp at $(printf %q "$BBCP_REMOTE")"
    local rout
    rout=$(remote "$rcheck" </dev/null 2>&1)
    if [[ -n $rout ]]; then echo "$rout"; bad=1; else echo "ok"; fi
    if has_tool bbx_enc || has_tool bbx_clear; then
        local lv rv
        lv=$("$BBX" --version 2>/dev/null)
        rv=$(remote "$(printf %q "$BBX_REMOTE") --version" </dev/null 2>/dev/null)
        if [[ -n $lv && $lv == "$rv" ]]; then echo "ok: bbx versions match ($lv)"
        else echo "WARN: bbx local '$lv' vs remote '$rv' - encrypted pull needs 1.1.0+ on both"; fi
    fi
    echo "== disk space"
    need_kib=$(( (FILE_MIB * 2 + TREE_FILES * TREE_FILE_MIB * 2) * 1024 * 11 / 10 ))
    mkdir -p "$LOCAL_DIR"
    have_kib=$(df -Pk "$LOCAL_DIR" | awk 'NR==2{print $4}')
    if (( have_kib < need_kib )); then echo "LOW local: ${have_kib} KiB free, need ${need_kib}"; bad=1; else echo "ok local: $((have_kib / 1024)) MiB free"; fi
    rmdir "$LOCAL_DIR" 2>/dev/null || true
    have_kib=$(remote 'df -Pk "$HOME" | awk "NR==2{print \$4}"' </dev/null)
    if [[ -z $have_kib ]] || (( have_kib < need_kib )); then echo "LOW remote: ${have_kib:-?} KiB free, need ${need_kib}"; bad=1; else echo "ok remote: $((have_kib / 1024)) MiB free"; fi
    echo "== versions"
    tool_versions
    if (( bad )); then echo "check: problems found"; exit 1; fi
    echo "check: all ok"
}

cmd_plan() {
    local phases=${PHASE:-"A B C"} p line cell dataset dir tool n runs bytes rate secs total_all=0
    REMOTE_HOME=""
    for p in $phases; do
        runs=$(runs_for "$p")
        local total=0 count=0
        echo "== phase $p ($runs runs per cell, order shuffled per round)"
        while IFS='|' read -r cell dataset dir tool n; do
            build_cmd "$cell" "$dataset" "$dir" "$tool" "$n"
            printf '%-32s %s\n' "$cell" "${CMDV[*]}"
            bytes=$(dataset_bytes "$dataset")
            if (( n == 1 )); then rate=$EST_SINGLE_MIBS; else rate=$EST_MULTI_MIBS; fi
            secs=$(awk -v b="$bytes" -v r="$rate" -v k="$runs" 'BEGIN{printf "%d", (b/1048576/r + 20) * k}')
            total=$((total + secs)); count=$((count + runs))
        done < <(list_cells "$p")
        printf 'phase %s: %d transfers, estimated %.1f hours\n\n' "$p" "$count" "$(awk -v s="$total" 'BEGIN{print s/3600}')"
        total_all=$((total_all + total))
    done
    printf 'estimate assumes %s MiB/s single-connection and %s MiB/s multi-connection, plus 20 s per transfer for setup and checks\n' \
        "$EST_SINGLE_MIBS" "$EST_MULTI_MIBS"
    printf 'total: %.1f hours\n' "$(awk -v s="$total_all" 'BEGIN{print s/3600}')"
}

health_check() {
    timeout 45 ssh "${SSH_OPTS[@]}" "$REMOTE" true </dev/null >/dev/null 2>&1 \
        || { log "remote $REMOTE not reachable; stopping without recording anything. Rerun to continue."; exit 1; }
}

CSV_HEADER="started,phase,round,cell,dataset,direction,tool,conns,bytes,seconds,mib_s,status,exit_code,max_rss_kb,cpu_pct,note"

run_one() { # round cell dataset dir tool n want
    local round=$1 cell=$2 dataset=$3 dir=$4 tool=$5 n=$6 want=$7
    local logf="$RESULTS_DIR/logs/$PHASE/r${round}_${cell}.log"
    local tf="$logf.time" started rc secs rss cpu status note="" got bytes mibs dstpath t0 t1
    local rpar="$REMOTE_HOME/$REMOTE_DIR/out/$cell" lpar="$LOCAL_DIR/out/$cell"
    # fresh, empty destination parent
    if [[ $dir == push ]]; then
        remote "rm -rf $(printf %q "$rpar") && mkdir -p $(printf %q "$rpar")" </dev/null || { log "cannot prepare remote destination"; exit 1; }
    else
        rm -rf "$lpar" && mkdir -p "$lpar" || die "cannot prepare local destination"
    fi
    build_cmd "$cell" "$dataset" "$dir" "$tool" "$n"
    { echo "# $(date -Is) round $round"; printf '%q ' "${CMDV[@]}"; echo; } >"$logf"
    started=$(date -Is)
    t0=$(date +%s.%N)
    if [[ -x $TIME_BIN ]]; then
        "$TIME_BIN" -o "$tf" -f '%e %M %P' timeout "$TRANSFER_TIMEOUT" "${CMDV[@]}" </dev/null >>"$logf" 2>&1
        rc=$?
    else
        timeout "$TRANSFER_TIMEOUT" "${CMDV[@]}" </dev/null >>"$logf" 2>&1
        rc=$?
    fi
    t1=$(date +%s.%N)
    secs=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
    rss="" cpu=""
    if [[ -s $tf ]]; then
        read -r _ rss cpu < <(tail -1 "$tf")
        cpu=${cpu%\%}
        [[ $rss =~ ^[0-9]+$ ]] || rss=""
        [[ $cpu =~ ^[0-9]+$ ]] || cpu=""
    fi
    rm -f "$tf"
    bytes=$(dataset_bytes "$dataset")
    if [[ $dataset == file ]]; then dstpath=file.bin; else dstpath=tree; fi
    if (( rc == 0 )); then
        if [[ $dir == push ]]; then got=$(remote_digest "$dataset" "$rpar/$dstpath" || true)
        else got=$(local_digest "$dataset" "$lpar/$dstpath" 2>/dev/null || true); fi
        if [[ $got == "$want" ]]; then status=OK
        else status=BADDATA; note="checksum mismatch or missing output at out/$cell/$dstpath"; fi
    elif (( rc == 124 )); then
        status=TIMEOUT; note="killed after ${TRANSFER_TIMEOUT}s"
    else
        status=FAIL
        note=$(tail -n 3 "$logf" | tr '\n,"' '  ' | cut -c1-200)
    fi
    if [[ $status == OK ]]; then
        mibs=$(awk -v b="$bytes" -v s="$secs" 'BEGIN{printf "%.3f", b/1048576/(s>0.001?s:0.001)}')
    else
        mibs=""
    fi
    # free the space again
    if [[ $dir == push ]]; then remote "rm -rf $(printf %q "$rpar")" </dev/null || true; else rm -rf "$lpar"; fi
    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,"%s"\n' \
        "$started" "$PHASE" "$round" "$cell" "$dataset" "$dir" "$tool" "$n" "$bytes" "$secs" "$mibs" \
        "$status" "$rc" "$rss" "$cpu" "$note" >>"$RESULTS_DIR/results.csv"
    echo "$round $cell" >>"$STATE"
    log "r$round $cell: $status ${mibs:+$mibs MiB/s }(${secs}s)"
}

cmd_run() {
    [[ $PHASE =~ ^[ABC]$ ]] || die "run needs --phase A, B or C"
    mkdir -p "$RESULTS_DIR/logs/$PHASE" "$LOCAL_DIR"
    exec 9>"$RESULTS_DIR/.lock"
    flock -n 9 || die "another run is already active (lock $RESULTS_DIR/.lock)"
    STATE="$RESULTS_DIR/state_$PHASE.txt"
    touch "$STATE"
    [[ -s $RESULTS_DIR/results.csv ]] || echo "$CSV_HEADER" >"$RESULTS_DIR/results.csv"
    wait_for_window
    resolve_remote_home
    { echo "== $(date -Is) phase $PHASE"; tool_versions; echo; } >>"$RESULTS_DIR/versions.txt"
    local dataset want runs round line cell ds dir tool n
    if [[ $PHASE == C ]]; then dataset="tree"; else dataset="file"; fi
    want=$(prepare_dataset "$dataset") || exit 1
    if has_tool bbx_clear; then
        printf '#!/bin/sh\n# created by bbx benchmark; removed by bench.sh clean\nexport BBX_ALLOW_CLEAR=1\nexec %s "$@"\n' \
            "$(printf %q "$BBX_REMOTE")" \
            | remote "cat > $(printf %q "$REMOTE_HOME/$REMOTE_DIR/bbx-clear-wrapper") && chmod 0755 $(printf %q "$REMOTE_HOME/$REMOTE_DIR/bbx-clear-wrapper")" \
            || die "cannot create the bbx-clear wrapper on the remote"
    fi
    runs=$(runs_for "$PHASE")
    mapfile -t CELLS < <(list_cells "$PHASE")
    (( ${#CELLS[@]} )) || die "no cells for phase $PHASE (check TOOLS)"
    for ((round = 1; round <= runs; round++)); do
        # same shuffled order on every rerun, different order per round
        local seed
        seed=$(printf 'bbx-bench-%s-%s' "$PHASE" "$round" | sha256sum | cut -c1-64)
        mapfile -t ORDER < <(printf '%s\n' "${CELLS[@]}" | shuf --random-source=<(yes "$seed"))
        for line in "${ORDER[@]}"; do
            IFS='|' read -r cell ds dir tool n <<<"$line"
            grep -qxF "$round $cell" "$STATE" && continue
            wait_for_window
            health_check
            run_one "$round" "$cell" "$ds" "$dir" "$tool" "$n" "$want"
        done
    done
    log "phase $PHASE complete. Summarize with: python3 $(dirname "$0")/summarize.py $RESULTS_DIR"
}

cmd_clean() {
    resolve_remote_home
    local rdir="$REMOTE_HOME/$REMOTE_DIR"
    [[ $rdir == "$REMOTE_HOME/"*bbx-bench* ]] || die "refusing to delete $rdir"
    log "removing remote $REMOTE:$rdir"
    remote "rm -rf $(printf %q "$rdir")" </dev/null || die "remote delete failed"
    log "removing local $LOCAL_DIR"
    rm -rf -- "$LOCAL_DIR"
    log "done. Results kept in $RESULTS_DIR"
}

case $COMMAND in
    check) cmd_check ;;
    plan) cmd_plan ;;
    run) cmd_run ;;
    clean) cmd_clean ;;
    *) usage ;;
esac
