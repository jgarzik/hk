#!/bin/sh
#
# Differential guest test script run inside the Debian trixie rootfs on both
# reference Linux and hk. Output between HK_DEB_TEST_BEGIN and HK_DEB_TEST_END
# is normalized and diffed by tools/debian-diff.py.
#
# Usage: hk-deb-test [sh|full]

set -u

MODE=${1:-sh}
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

OUT=/tmp/hk-deb-test.out
{
    echo "=== HK_DEB_TEST_BEGIN ==="
    echo "mode=$MODE"

    # Basic shell, coreutils, pipes, subshells, exit status
    echo "arch=$(uname -m)"
    echo "id=$(id -u):$(id -g)"
    echo "pipe=$(printf 'c\na\nb\n' | sort | tr '\n' ',')"
    echo "wc=$(printf 'one two three\nfour five\n' | wc -l -w | awk '{print $1,$2}')"
    echo "sed=$(echo 'hello debian' | sed 's/debian/hk/')"

    # Filesystem basics on /tmp (create, read, chmod, rename, unlink)
    mkdir -p /tmp/hk-deb-test
    echo "payload-42" > /tmp/hk-deb-test/a
    chmod 0640 /tmp/hk-deb-test/a
    mv /tmp/hk-deb-test/a /tmp/hk-deb-test/b
    echo "file=$(cat /tmp/hk-deb-test/b)"
    echo "mode=$(stat -c '%a' /tmp/hk-deb-test/b)"
    rm -rf /tmp/hk-deb-test
    echo "rm=$(test ! -e /tmp/hk-deb-test && echo ok || echo fail)"

    # Basic /proc checks
    echo "proc_cmdline=$(test -r /proc/cmdline && echo ok || echo missing)"
    echo "proc_meminfo=$(grep -q '^MemTotal:' /proc/meminfo && echo ok || echo missing)"
    echo "proc_self=$(test -r /proc/self/status && echo ok || echo missing)"

    # Subshell + env + bash
    echo "bash=$(/bin/bash -c 'x=7; echo $((x * 6))')"

    if [ "$MODE" = full ]; then
        uid=$(su -s /bin/sh debuser -c 'id -u') || exit 1
        [ "$uid" = "$(id -u debuser)" ] && [ "$uid" != 0 ] || exit 1
        echo "su=$uid"
        echo HK_DEB_TEST_OK
    fi

    echo "=== HK_DEB_TEST_END ==="
} > "$OUT"
cat "$OUT"
rm -f "$OUT"
