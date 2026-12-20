#!/bin/sh
#
# Differential guest test script run inside the Debian trixie rootfs on both
# reference Linux and hk. Output between HK_DEB_TEST_BEGIN and HK_DEB_TEST_END
# is normalized and diffed by tools/debian/diff.py.
#
# Usage: hk-deb-test [sh|full|disk-ro|disk-rw]

set -eu

MODE=${1:-sh}
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

# `disk-ro` runs as PID 1 directly after switch_root onto a read-only ext4 root.
if [ "$MODE" = disk-ro ]; then
    mount -t proc proc /proc 2>/dev/null || true
    mount -t sysfs sysfs /sys 2>/dev/null || true
    mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
    arch=$(uname -m)
    idstr="$(id -u):$(id -g)"
    if grep -qE '^/dev/vda1 / ext4 ([^ ]*,)?ro(,| )' /proc/mounts; then
        root_mount="ext4:ro"
    else
        root_mount="fail"
    fi
    if touch /hk-ro-probe 2>/dev/null; then
        rm -f /hk-ro-probe
        ro_write="fail"
    else
        ro_write="erofs"
    fi
    os=$(. /etc/os-release && echo "$ID")
    coreutils=$(dpkg-query -W -f='${Status}' coreutils)
    blkid_uuid=$(blkid -c /dev/null -t UUID=6b4d2e10-0000-4000-8000-00000000de04 -o device)
    blkid_partuuid=$(blkid -c /dev/null -t PARTUUID=6b4d2e10-0000-4000-8000-00000000de01 -o device)
    printf '%s\n' \
        "=== HK_DEB_TEST_BEGIN ===" \
        "mode=disk-ro" \
        "arch=$arch" \
        "id=$idstr" \
        "root_mount=$root_mount" \
        "ro_write=$ro_write" \
        "os=$os" \
        "coreutils=$coreutils" \
        "blkid_uuid=$blkid_uuid" \
        "blkid_partuuid=$blkid_partuuid" \
        "HK_DEB_DISK_RO_OK" \
        "=== HK_DEB_TEST_END ==="
    exec /sbin/poweroff -f
fi

# What the network looks like, for the serial log of a failed download
net_state() {
    {
        echo "network state:"
        ip addr
        ip route
        getent ahostsv4 10.0.2.100 || echo "getent: $?"
    } >&2 || true
}

OUT=$(mktemp)
trap 'rc=$?; if [ "$rc" != 0 ]; then cat "$OUT"; echo "HK_DEB_TEST_FAIL: $rc"; fi; rm -f "$OUT"' EXIT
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

    if [ "$MODE" = disk-rw ]; then
        if grep -qE '^/dev/vda1 / ext4 ([^ ]*,)?rw(,| )' /proc/mounts; then
            echo "root_mount=ext4:rw"
        else
            echo "root_mount=fail"
            grep ' / ' /proc/mounts || true
            exit 1
        fi
        # Exercise create/chmod/chown/hardlink/symlink/rename/unlink directly on ext4 root.
        mkdir -p /var/tmp/hk-ext4-root
        echo "ext4-disk-payload" > /var/tmp/hk-ext4-root/a
        chmod 0640 /var/tmp/hk-ext4-root/a
        ln /var/tmp/hk-ext4-root/a /var/tmp/hk-ext4-root/hard
        ln -s hard /var/tmp/hk-ext4-root/sym
        mv /var/tmp/hk-ext4-root/a /var/tmp/hk-ext4-root/b
        [ "$(cat /var/tmp/hk-ext4-root/sym)" = "ext4-disk-payload" ]
        [ "$(stat -c '%h:%a' /var/tmp/hk-ext4-root/b)" = "2:640" ]
        rm -rf /var/tmp/hk-ext4-root
        [ ! -e /var/tmp/hk-ext4-root ]
        echo "ext4_rw=ok"
    fi

    if [ "$MODE" = full ] || [ "$MODE" = disk-rw ]; then
        uid=$(su -s /bin/sh debuser -c 'id -u') || exit 1
        [ "$uid" = "$(id -u debuser)" ] && [ "$uid" != 0 ] || exit 1
        echo "su=$uid"
        dir=$(mktemp -d)
        chmod 755 "$dir"
        echo private > "$dir/file"
        chmod 600 "$dir/file"
        ln "$dir/file" "$dir/hard"
        ln -s file "$dir/link"
        [ "$(stat -c %h "$dir/file")" = 2 ]
        [ "$(cat "$dir/link")" = private ]
        [ "$(find "$dir" -type f | wc -l)" = 2 ]
        echo links=ok

        sleep 60 &
        pid=$!
        grep -q "^Pid:[[:space:]]*$pid$" "/proc/$pid/status"
        ps -p "$pid" -o pid= | grep -qw "$pid"
        kill -TERM "$pid"
        status=0
        wait "$pid" 2>/dev/null || status=$?
        [ "$status" = 143 ]
        echo wait=$status

        mkdir "$dir/user"
        chown debuser "$dir/user"
        su -s /bin/sh debuser -c '
            set -e
            [ "$(id -un)" = debuser ]
            [ "$(id -gn)" = debuser ]
            if cat "$1/file" 2>/dev/null; then exit 1; fi
            echo user > "$1/user/data"
        ' sh "$dir"
        [ "$(stat -c %U "$dir/user/data")" = debuser ]
        [ "$(cat "$dir/user/data")" = user ]
        echo permissions=ok
        rm -rf "$dir"

        export DEBIAN_FRONTEND=noninteractive
        if dpkg-query -W hello >/dev/null 2>&1; then exit 1; fi
        # A single source, mapped to the configured mirror by the host peer.
        . /etc/os-release
        echo "deb http://deb.debian.org/debian $VERSION_CODENAME main" >/etc/apt/hk.list
        rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb
        cat >/etc/apt/apt.conf.d/99hk <<'APT'
Dir::Etc::sourcelist "/etc/apt/hk.list";
Dir::Etc::sourceparts "-";
Acquire::http::Proxy "http://10.0.2.100:3142";
Acquire::http::Pipeline-Depth "0";
Acquire::ForceIPv4 "true";
Acquire::Languages "none";
Acquire::Retries "0";
APT::Update::Error-Mode "any";
APT
        apt-get -q update >&2 || { net_state; exit 100; }
        apt-get -q install -y --no-install-recommends hello >&2
        [ "$(dpkg-query -W -f='${Status}' hello)" = "install ok installed" ]
        [ "$(hello)" = "Hello, world!" ]
        echo "hello=$(dpkg-query -W -f='${Version}' hello)"
        echo HK_DEB_TEST_OK
    fi

    echo "=== HK_DEB_TEST_END ==="
} > "$OUT"
cat "$OUT"
