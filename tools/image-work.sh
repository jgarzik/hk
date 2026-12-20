#!/bin/bash
#
# Sourced by the Debian image builders: a work directory that is gone when
# the builder is (killed with SIGKILL: when the next one starts), and a
# cache that forgets images no longer used. Not part of an image's input hash:
# nothing here may change what is built.

WORK= WORK_OUT= WORK_PID=

# work_begin <name> <out>: make $WORK, to build <out> (first as <out>.tmp).
# FD 8 holds it locked for as long as the builder lives
work_begin() {
    work_sweep "$1"
    WORK_OUT=$2
    trap work_end EXIT
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/$1.XXXXXX")
    exec 8< "$WORK"
    flock 8
}

# Remove the work directories <name> of killed builders: ours, not locked,
# and not so new that the builder may be about to lock it
work_sweep() {
    local dir
    while IFS= read -r -d '' dir; do
        if flock -n "$dir" true; then work_remove "$dir"; fi
    done < <(find "${TMPDIR:-/tmp}" -maxdepth 1 -type d -user "$(id -u)" -name "$1.??????" -mmin +1 -print0)
}

# Remove work directory <dir>. What mmdebstrap left in it belongs to its
# sub-uids, not to us
work_remove() {
    if ! rm -rf "$1" 2> /dev/null; then
        mmdebstrap --unshare-helper rm -rf "$1"/tmp/mmdebstrap.* || true
        rm -rf "$1" || true
    fi
}

# Remove $WORK and an unfinished <out>.tmp, after stopping mmdebstrap
work_end() {
    trap '' HUP INT TERM
    if [ -n "$WORK_PID" ]; then
        kill "$WORK_PID" 2> /dev/null || true
        wait "$WORK_PID" 2> /dev/null || true
        WORK_PID=
    fi
    work_remove "$WORK"
    exec 8>&-
    rm -f "$WORK_OUT".tmp*
    trap - EXIT HUP INT TERM
}

# mmdebstrap <args...> in a user namespace, its root and keys in $WORK/tmp
work_mmdebstrap() {
    local rc=0
    # Its other users must reach TMPDIR and write there
    chmod 711 "$WORK"
    mkdir -m 1777 "$WORK/tmp"
    # Close inherited FDs >= 3 in a subshell so mmdebstrap's apt InfoFD stays < 10
    # (dash rejects multi-digit FD redirections like `cat >&10`), while the parent
    # keeps flock on FD 9.
    (
        for fd_path in /proc/self/fd/*; do
            fd=${fd_path##*/}
            if [ "$fd" -gt 2 ] 2>/dev/null; then
                eval "exec ${fd}>&-" 2>/dev/null || true
            fi
        done
        export TMPDIR="$WORK/tmp"
        exec nice mmdebstrap --mode=unshare "$@"
    ) &
    # In the background: a signal ends `wait` at once, and work_end runs
    WORK_PID=$!
    wait "$WORK_PID" || rc=$?
    WORK_PID=
    return "$rc"
}

# cache_used <image>: note its use, and remove the images with other input
# hashes that no tree has used for two days (a tree that still wants one
# builds it again)
cache_used() {
    local name=${1##*/}
    touch -c "$1"
    find "${1%/*}" -maxdepth 1 -type f ! -name "$name" -mtime +1 -regextype posix-extended \
        -regex ".*/${name%-*}-[0-9a-f]{16}\.${name##*.}" -delete
}
