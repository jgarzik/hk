#!/bin/bash
# Guest verification runner for Debian systemd services + autotools + CPython
# workloads. Installed at /usr/local/bin/hk-apps-systemd-test inside
# debian-apps-systemd-<arch>.img.
#
# All Debian service units (nginx, redis-server, ssh, postgresql) and their
# default configs run 100% unmodified.

set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

CMDLINE=$(cat /proc/cmdline 2>/dev/null || true)
REQ_APPS=""
for tok in $CMDLINE; do
    case "$tok" in
        hk.apps=*) REQ_APPS=${tok#hk.apps=} ;;
    esac
done

if [ -n "$REQ_APPS" ]; then
    SUITE_LIST=$(printf '%s' "$REQ_APPS" | tr ',' ' ')
else
    SUITE_LIST="systemd nginx redis ssh postgres autotools cpython"
fi

FAIL=0

run_app() {
    local name=$1
    shift
    local t0 t1 out rc
    t0=$(date +%s)
    out=$("$@" 2>&1)
    rc=$?
    t1=$(date +%s)
    if [ "$rc" -eq 0 ]; then
        echo "APP $name: OK ($((t1 - t0))s)"
    else
        echo "APP $name: FAIL (rc=$rc, $((t1 - t0))s)"
        printf '%s\n' "$out" | tail -n 60 | sed 's/^/    /'
        FAIL=$((FAIL + 1))
    fi
}

wait_for_systemd() {
    local i=0 st=""
    while [ $i -lt 180 ]; do
        st=$(systemctl is-system-running 2>/dev/null || true)
        case "$st" in
            running|degraded|maintenance) break ;;
        esac
        sleep 0.5 2>/dev/null || sleep 1
        i=$((i + 1))
    done
    echo "SD_STATE=$st"
    if [ "$st" != "running" ]; then
        echo "--- SD_DIAG: failed units ---"
        systemctl --failed --no-pager 2>&1 || true
        for fu in $(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}'); do
            echo "--- SD_DIAG: status $fu ---"
            systemctl status --no-pager -l "$fu" 2>&1 || true
            echo "--- SD_DIAG: journal $fu ---"
            journalctl -u "$fu" -n 30 --no-pager 2>&1 || true
        done
    fi
}

check_systemd() {
    local st
    st=$(systemctl is-system-running 2>/dev/null || true)
    echo "system-state=$st"
    for u in nginx.service redis-server.service ssh.service postgresql.service; do
        local act
        act=$(systemctl is-active "$u" 2>/dev/null || true)
        echo "unit $u=$act"
        [ "$act" = "active" ] || {
            systemctl status --no-pager -l "$u" 2>&1 || true
            journalctl -u "$u" -n 30 --no-pager 2>&1 || true
            return 1
        }
    done
    [ "$st" = "running" ]
}

check_nginx() {
    # Unmodified Debian nginx.service listens on 0.0.0.0:80 and [::]:80.
    local b4 b6
    b4=$(curl -fsS --max-time 10 http://127.0.0.1/)
    echo "$b4" | grep -qi "Welcome to nginx" || { echo "bad v4 body: $b4"; return 1; }
    b6=$(curl -fsS --max-time 10 http://[::1]/)
    echo "$b6" | grep -qi "Welcome to nginx" || { echo "bad v6 body: $b6"; return 1; }

    # Concurrent requests + live reload under systemd
    local pids=() i
    for i in 1 2 3 4 5 6 7 8; do
        curl -fsS --max-time 10 http://127.0.0.1/ >/dev/null &
        pids+=($!)
    done
    for p in "${pids[@]}"; do
        wait "$p" || return 1
    done
    systemctl reload nginx.service || return 1
    curl -fsS --max-time 10 http://[::1]/ | grep -qi "Welcome to nginx"
}

check_redis() {
    # Unmodified Debian redis-server.service binds 127.0.0.1 and ::1 (port 6379).
    [ "$(redis-cli -h 127.0.0.1 ping)" = "PONG" ] || return 1
    [ "$(redis-cli -h ::1 ping)" = "PONG" ] || return 1
    [ "$(redis-cli set hk:k1 hello-systemd)" = "OK" ] || return 1
    [ "$(redis-cli get hk:k1)" = "hello-systemd" ] || return 1
    redis-cli del hk:cnt hk:list >/dev/null
    local i
    for i in $(seq 1 20); do
        redis-cli incr hk:cnt >/dev/null || return 1
    done
    [ "$(redis-cli get hk:cnt)" = "20" ] || return 1
    redis-cli rpush hk:list a b c >/dev/null || return 1
    [ "$(redis-cli llen hk:list)" = "3" ] || return 1

    # BGSAVE exercises fork() + COW + fsync() on ext4 under systemd hardening.
    # Poll INFO persistence (checking redis-cli exit status) so neither a crash
    # nor same-second LASTSAVE completion can false-pass or flake.
    local info tries=0 done=0
    redis-cli bgsave >/dev/null || return 1
    while [ $tries -lt 40 ]; do
        info=$(redis-cli info persistence 2>/dev/null | tr -d '\r') || return 1
        if printf '%s\n' "$info" | grep -qx 'rdb_bgsave_in_progress:0'; then
            printf '%s\n' "$info" | grep -qx 'rdb_last_bgsave_status:ok' || {
                echo "BGSAVE failed: $(printf '%s\n' "$info" | grep rdb_last_bgsave_status)"
                return 1
            }
            done=1
            break
        fi
        sleep 0.25 2>/dev/null || sleep 1
        tries=$((tries + 1))
    done
    [ "$done" = 1 ] || { echo "BGSAVE did not complete"; return 1; }
    [ "$(redis-cli ping)" = "PONG" ] || return 1
}

check_ssh() {
    # Unmodified Debian ssh.service: pubkey auth as debuser over IPv4 and IPv6
    local key=/home/debuser/.ssh/id_ed25519
    local opts="-i $key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10"
    local out4 out6
    out4=$(su - debuser -c "ssh $opts debuser@127.0.0.1 'echo SSH_V4_OK \$(id -un)'")
    [ "$out4" = "SSH_V4_OK debuser" ] || { echo "bad ssh v4: $out4"; return 1; }
    out6=$(su - debuser -c "ssh $opts debuser@::1 'echo SSH_V6_OK \$(id -un)'")
    [ "$out6" = "SSH_V6_OK debuser" ] || { echo "bad ssh v6: $out6"; return 1; }

    # PTY allocation + scp roundtrip over unmodified sshd
    local pty_out
    pty_out=$(su - debuser -c "ssh -tt $opts debuser@127.0.0.1 'tty && echo PTY_OK'" | tr -d '\r')
    echo "$pty_out" | grep -q '/dev/pts/' || { echo "no pty: $pty_out"; return 1; }
    echo "$pty_out" | grep -q 'PTY_OK' || { echo "missing PTY_OK: $pty_out"; return 1; }

    dd if=/dev/urandom of=/tmp/scp_src.bin bs=4096 count=16 status=none || return 1
    chmod 0644 /tmp/scp_src.bin
    su - debuser -c "scp $opts /tmp/scp_src.bin debuser@127.0.0.1:/tmp/scp_dst.bin" || return 1
    cmp -s /tmp/scp_src.bin /tmp/scp_dst.bin || { echo "scp mismatch"; return 1; }
    rm -f /tmp/scp_src.bin /tmp/scp_dst.bin
}

check_postgres() {
    # Unmodified Debian postgresql.service (PostgreSQL 17 cluster)
    su - postgres -c "psql -v ON_ERROR_STOP=1 -At -c 'SELECT 1+1'" | grep -qx '2' || return 1
    su - postgres -c "psql -v ON_ERROR_STOP=1" <<'SQL'
DROP DATABASE IF EXISTS hktest;
CREATE DATABASE hktest;
SQL
    su - postgres -c "psql -v ON_ERROR_STOP=1 -d hktest" <<'SQL'
CREATE TABLE kv (id SERIAL PRIMARY KEY, worker INT NOT NULL, val INT NOT NULL);
CREATE INDEX kv_worker_idx ON kv (worker);
INSERT INTO kv (worker, val) VALUES (0, 100);
SQL

    # 4 concurrent clients x 25 transactional commits (SysV+POSIX shm, WAL fsync, locks)
    local pids=() w
    for w in 1 2 3 4; do
        su - postgres -c "psql -v ON_ERROR_STOP=1 -d hktest -q" <<SQL &
$(for i in $(seq 1 25); do
    printf 'BEGIN; INSERT INTO kv (worker, val) VALUES (%d, %d); COMMIT;\n' "$w" "$i"
done)
SQL
        pids+=($!)
    done
    for p in "${pids[@]}"; do
        wait "$p" || return 1
    done

    su - postgres -c "psql -v ON_ERROR_STOP=1 -d hktest -c 'CHECKPOINT;'" >/dev/null || return 1
    local cnt sum
    cnt=$(su - postgres -c "psql -v ON_ERROR_STOP=1 -d hktest -At -c 'SELECT count(*) FROM kv'")
    sum=$(su - postgres -c "psql -v ON_ERROR_STOP=1 -d hktest -At -c 'SELECT sum(val) FROM kv'")
    # 1 initial row (100) + 4 workers * sum(1..25 = 325) = 101 rows, sum = 1400
    [ "$cnt" = "101" ] || { echo "unexpected row count: $cnt"; return 1; }
    [ "$sum" = "1400" ] || { echo "unexpected sum: $sum"; return 1; }
}

check_autotools() {
    # Real upstream GNU C autotools build: ./configure && make -j4 && make check
    rm -rf /tmp/build-gzip
    mkdir -p /tmp/build-gzip
    tar -xJf /usr/src/gzip-1.13.tar.xz -C /tmp/build-gzip --strip-components=1
    cd /tmp/build-gzip
    # Run as non-root debuser (GNU gnulib configure rejects root unless forced)
    chown -R debuser:debuser /tmp/build-gzip
    su - debuser -c "cd /tmp/build-gzip && ./configure --quiet && make -j4 && make check" || return 1
    # Verify built gzip binary round-trips cleanly
    /tmp/build-gzip/gzip -c /etc/passwd | /tmp/build-gzip/gzip -dc | cmp -s - /etc/passwd || return 1
    cd /
    rm -rf /tmp/build-gzip
}

check_cpython() {
    # Repeatable broad kernel-exercising CPython 3.13 stdlib test suite
    # (32 modules covering FS, IPC, signals, timers, pty/termios, threading,
    # multiprocessing, SQLite, TLS/SSL, asyncio, FTP/IMAP, and sockets).
    # Exclude IPPROTO_UDPLITE subtests from test_socket: upstream Linux 6.13+
    # removed UDP-Lite (CONFIG_INET_UDPLITE) completely.
    # Under emulated aarch64 TCG, reduce worker concurrency and raise the
    # per-test timeout so reference Linux arm64 does not time out.
    local jobs=4 tmo=120
    if [ "$(uname -m)" = "aarch64" ]; then
        jobs=2
        tmo=360
    fi
    python3 -m test -j"$jobs" --timeout="$tmo" -i '*UDPLITE*' \
        test_os test_posix test_io test_fileio test_select test_selectors \
        test_socket test_subprocess test_signal \
        test_threading test_mmap test_fcntl test_epoll test_poll \
        test_pty test_termios test_resource \
        test_tempfile test_shutil test_pathlib test_stat \
        test_sqlite3 test_zlib test_gzip test_tarfile test_hashlib \
        test_ftplib test_imaplib test_ssl test_asyncio \
        test_multiprocessing_fork test_concurrent_futures
}

check_cpython_audit() {
    # Full CPython discovery sweep: runs every stdlib test module and prints
    # per-module progress + complete failure summary directly to console.
    echo "=== CPYTHON_AUDIT_BEGIN ==="
    python3 -m test -j4 --timeout=45 -u none 2>&1 || true
    echo "=== CPYTHON_AUDIT_END ==="
}

wait_for_systemd

for app in $SUITE_LIST; do
    case "$app" in
        systemd)       run_app systemd check_systemd ;;
        nginx)         run_app nginx check_nginx ;;
        redis)         run_app redis check_redis ;;
        ssh)           run_app ssh check_ssh ;;
        postgres)      run_app postgres check_postgres ;;
        autotools)     run_app autotools check_autotools ;;
        cpython)
            t0=$(date +%s)
            if check_cpython 2>&1; then
                t1=$(date +%s)
                echo "APP cpython: OK ($((t1 - t0))s)"
            else
                rc=$?
                t1=$(date +%s)
                echo "APP cpython: FAIL (rc=$rc, $((t1 - t0))s)"
                FAIL=$((FAIL + 1))
            fi
            ;;
        cpython-audit)
            check_cpython_audit
            echo "APP cpython-audit: OK"
            ;;
        *)
            echo "APP $app: FAIL (unknown suite)"
            FAIL=$((FAIL + 1))
            ;;
    esac
done

if [ "$FAIL" -eq 0 ]; then
    echo "APPS_SYSTEMD DONE: OK"
else
    echo "APPS_SYSTEMD DONE: FAIL ($FAIL)"
fi

systemctl --no-block poweroff
exit 0
