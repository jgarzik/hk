#!/bin/bash
# Guest half of the application ladder (tools/debian/apps.sh): runs
# unmodified Debian programs and prints "APP <name>: OK" or "APP <name>:
# FAIL" for each, then "APPS DONE". The same script runs on Linux and hk.
# PID 1's only child; $APPS narrows the list.

export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root GIT_PAGER=cat
W=$(mktemp -d /tmp/apps.XXXXXX)
chmod 755 "$W"

# Until a command succeeds, 10 s at most
await() {
    local i
    for ((i = 0; i < 100; i++)); do
        "$@" > /dev/null 2>&1 && return
        sleep 0.1
    done
    echo "timed out waiting for: $*"
    return 1
}

app_strace() {
    cd "$W"
    # Entry and exit stops told apart, arguments and results decoded,
    # children followed
    strace -f -o t sh -c 'cat /etc/hostname /none 2> /dev/null; echo done; exit 3' > out || [ $? = 3 ]
    grep -qx hk-apps out
    grep -qE 'openat\(AT_FDCWD, "/etc/hostname", O_RDONLY\) = [0-9]+$' t
    grep -qE 'openat\(AT_FDCWD, "/none", O_RDONLY\) = -1 ENOENT' t
    grep -qE 'write\(1, "done\\n", 5\) += 5$' t
    grep -qE 'exit_group\(3\) += \?$' t
    grep -qF '+++ exited with 3 +++' t
    strace -c -o counts true
    grep -q execve counts
    # A running program: attach and detach
    sleep 100 &
    timeout 1 strace -p $! 2> a || true
    grep -q 'nanosleep' a
    kill -0 $!
    kill $!
}

app_procps() {
    cd "$W"
    ps aux | grep -qE '^root +1 '
    pmap -x $$ | tail -1 | grep -qE '^total kB +[1-9][0-9]* +[1-9][0-9]* +[1-9][0-9]*$'
    top -bn1 | grep -q 'MiB Mem'
    free | grep -qE '^Mem: +[1-9]'
    vmstat | tail -1 | grep -qE '[0-9]'
    sleep 100 &
    [ "$(pgrep -xn sleep)" = $! ]
    pkill -xn sleep
    uptime | grep -q 'load average'
}

app_sqlite() {
    cd "$W"
    sqlite3 a.db 'PRAGMA journal_mode=WAL; CREATE TABLE t(k INTEGER PRIMARY KEY, v TEXT);' |
        grep -qx wal
    sqlite3 a.db "BEGIN; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<20000)
        INSERT INTO t SELECT i, hex(i*7919) FROM n; COMMIT;"
    # Writers and readers at once: file locks and the shared WAL index
    local pids=() p
    for p in 1 2 3 4; do
        (for i in $(seq 25); do
            sqlite3 -cmd '.timeout 20000' a.db "INSERT INTO t(v) VALUES('w$p-$i');"
            sqlite3 -cmd '.timeout 20000' a.db 'SELECT count(*) FROM t;' > /dev/null
        done) &
        pids+=($!)
    done
    for p in "${pids[@]}"; do wait "$p"; done
    [ "$(sqlite3 a.db 'SELECT count(*) FROM t;')" = 20100 ]
    [ "$(sqlite3 a.db 'PRAGMA integrity_check;')" = ok ]
    sqlite3 a.db 'PRAGMA journal_mode=DELETE; VACUUM;' > /dev/null
    sqlite3 a.db .dump | sqlite3 b.db
    [ "$(sqlite3 b.db 'SELECT sum(k) FROM t;')" = "$(sqlite3 a.db 'SELECT sum(k) FROM t;')" ]
}

app_git() {
    cd "$W"
    git config --global user.name t
    git config --global user.email t@localhost
    git config --global init.defaultBranch main
    git init -q r
    cd r
    local i
    for i in $(seq 200); do echo "line $i" > "f$i"; done
    git add .
    git commit -qm one
    git checkout -qb side
    echo side >> f1
    git commit -qam side
    git checkout -q main
    echo main >> f2
    git commit -qam main
    git merge -q --no-edit side
    [ "$(git log --oneline | wc -l)" = 4 ]
    git gc -q --aggressive --prune=now
    git fsck --strict
    git clone -q "file://$W/r" ../c
    diff -r --exclude=.git . ../c
    [ -z "$(git -C ../c status --porcelain)" ]
}

app_redis() {
    mkdir "$W/redis"
    cd "$W/redis"
    local args=(--port 6390 --unixsocket "$W/redis/s" --dir "$W/redis" --appendonly yes --save '' --daemonize yes --logfile "$W/redis/log" --pidfile "$W/redis/pid")
    redis-server "${args[@]}" > /dev/null
    await redis-cli -p 6390 ping
    redis-cli -p 6390 set a hello | grep -qx OK
    redis-benchmark -p 6390 -q -c 20 -n 20000 -P 4 -t set,get,incr,lpush | tr '\r' '\n' | grep -c 'requests per second' | grep -qx 4
    redis-benchmark -s "$W/redis/s" -q -c 10 -n 5000 -t set,get > /dev/null
    # The child of a fork writes the snapshot from its copy-on-write memory
    redis-cli -p 6390 bgsave > /dev/null
    await eval 'redis-cli -p 6390 info persistence | grep -q rdb_bgsave_in_progress:0'
    redis-cli -p 6390 info persistence | grep -q rdb_last_bgsave_status:ok
    redis-cli -p 6390 bgrewriteaof > /dev/null
    await eval 'redis-cli -p 6390 info persistence | grep -q aof_rewrite_in_progress:0'
    redis-cli -p 6390 shutdown > /dev/null 2>&1 || true
    await eval '! kill -0 "$(cat pid)" 2> /dev/null'
    redis-server "${args[@]}" > /dev/null
    await eval 'redis-cli -p 6390 get a | grep -qx hello'
    redis-cli -p 6390 shutdown > /dev/null 2>&1 || true
}

app_nginx() {
    mkdir -p "$W/www"
    head -c 20000000 /dev/urandom > "$W/www/big"
    echo hello > "$W/www/index.html"
    cat > "$W/nginx.conf" <<CONF
worker_processes 2;
pid $W/nginx.pid;
error_log $W/nginx.err;
events { worker_connections 256; }
http {
    access_log $W/nginx.log;
    sendfile on; tcp_nopush on; gzip on;
    server { listen 127.0.0.1:8080 reuseport; root $W/www; }
    server { listen 127.0.0.1:8081; location / { proxy_pass http://127.0.0.1:8080; } }
}
CONF
    nginx -t -q -c "$W/nginx.conf"
    nginx -c "$W/nginx.conf"
    await curl -sf http://127.0.0.1:8080/
    [ "$(curl -sf http://127.0.0.1:8080/)" = hello ]
    curl -sf http://127.0.0.1:8080/big | cmp - "$W/www/big"
    curl -sf http://127.0.0.1:8081/big | cmp - "$W/www/big"
    curl -sf -r 1000-1999 http://127.0.0.1:8080/big | cmp - <(tail -c +1001 "$W/www/big" | head -c 1000)
    [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/none)" = 404 ]
    # 400 requests, 16 at a time, on kept connections
    curl -sfZ --parallel-max 16 "http://127.0.0.1:8080/index.html?[1-400]" | sort | uniq -c | grep -qE '^ *400 hello$'
    nginx -c "$W/nginx.conf" -s reload
    await curl -sf http://127.0.0.1:8080/
    nginx -c "$W/nginx.conf" -s quit
    await eval '! [ -e "$W/nginx.pid" ]'
    ! grep -E '\[(alert|crit|emerg)\]' "$W/nginx.err"
}

app_openssh() {
    cd "$W"
    mkdir -p /run/sshd /root/.ssh
    chmod 700 /root/.ssh
    ssh-keygen -q -t ed25519 -N '' -f host
    ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
    cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys
    cat > sshd_config <<CONF
Port 2222
ListenAddress 127.0.0.1
HostKey $W/host
PidFile $W/sshd.pid
UsePAM yes
PermitRootLogin prohibit-password
Subsystem sftp /usr/lib/openssh/sftp-server
CONF
    /usr/sbin/sshd -f "$W/sshd_config" -E "$W/sshd.log"
    local o=(-o Port=2222 -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=10)
    await ssh "${o[@]}" root@127.0.0.1 true
    [ "$(ssh "${o[@]}" root@127.0.0.1 'echo $((6*7)); exit 3'; echo "rc$?")" = $'42\nrc3' ]
    # A terminal of its own
    ssh -tt "${o[@]}" root@127.0.0.1 'tty; stty size' < /dev/null | grep -q /dev/pts/
    head -c 20000000 /dev/urandom > blob
    scp -q "${o[@]}" blob root@127.0.0.1:"$W/blob.scp"
    cmp blob blob.scp
    ssh "${o[@]}" root@127.0.0.1 "cat $W/blob" | cmp - blob
    # A forwarded port, carrying git
    if [ -d "$W/r" ]; then
        GIT_SSH_COMMAND="ssh ${o[*]}" git clone -q "ssh://root@127.0.0.1$W/r" viassh
        git -C viassh fsck
    fi
    kill "$(cat sshd.pid)"
}

app_cpuinfo() {
    [ "$(grep -c ^processor /proc/cpuinfo)" = "$(nproc)" ]
    lscpu | grep -E '^CPU\(s\): +[0-9]'
}

ok=true
for a in ${APPS:-cpuinfo procps strace sqlite git redis nginx openssh}; do
    start=$EPOCHREALTIME
    # A shell of its own, so errexit holds inside the function
    (set -eEuo pipefail; trap 'echo "line $LINENO: $BASH_COMMAND" >&2' ERR; "app_$a") > "$W/$a.out" 2>&1
    rc=$?
    ms=$(((${EPOCHREALTIME/./} - ${start/./}) / 1000))
    if [ $rc = 0 ]; then
        echo "APP $a: OK (${ms} ms)"
    else
        ok=false
        echo "APP $a: FAIL (rc $rc, ${ms} ms)"
        tail -n 25 "$W/$a.out" | sed 's/^/    /'
        tail -n 8 "$W"/{nginx.err,sshd.log,redis/log} 2> /dev/null | sed 's/^/    /'
    fi
done
$ok && echo "APPS DONE: OK" || echo "APPS DONE: FAIL"
