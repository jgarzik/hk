#!/bin/sh
# Guest verification script for Debian L7 (DEB_SYSTEMD).
# Installed at /usr/local/bin/hk-systemd-test inside debian-systemd-<arch>.img.
#
# Modes:
#   probe  - Capture strace-friendly system status + unit checks + poweroff
#   boot   - Full differential L7 verification (systemd, units, ESP, swap,
#            autofs4 automount, networkd DHCP, journald, dbus, udevd) + poweroff
#   check  - Same verification lines without powering off (used inside login test)

set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

MODE=${1:-boot}

wait_for_target() {
    # Wait up to 90s for systemd to leave 'starting'/'initializing' (headroom for TCG/LOCKDEP).
    i=0
    while [ $i -lt 180 ]; do
        st=$(systemctl is-system-running 2>/dev/null || true)
        case "$st" in
            running|degraded|maintenance) break ;;
        esac
        sleep 0.5 2>/dev/null || sleep 1
        i=$((i + 1))
    done
}

wait_for_target

SYS_STATE=$(systemctl is-system-running 2>/dev/null || true)
FAILED_UNITS=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ',' | sed 's/,$//')
[ -n "$FAILED_UNITS" ] || FAILED_UNITS=none

PID1_COMM=$(ps -p 1 -o comm= 2>/dev/null | tr -d ' ')

# Core units
U_MULTI=$(systemctl is-active multi-user.target 2>/dev/null || true)
U_JOURNALD=$(systemctl is-active systemd-journald.service 2>/dev/null || true)
U_UDEVD=$(systemctl is-active systemd-udevd.service 2>/dev/null || true)
U_DBUS=$(systemctl is-active dbus.service 2>/dev/null || true)
U_NETD=$(systemctl is-active systemd-networkd.service 2>/dev/null || true)

# vfat ESP mounted by UUID at /boot/efi
ESP_FS=$(awk '$2 == "/boot/efi" { print $3; exit }' /proc/mounts 2>/dev/null || true)
ESP_SENT=$(cat /boot/efi/EFI/hk/sentinel.txt 2>/dev/null | tr -d '\r\n' || true)

# Block device swap activated by systemd .swap unit
SWAP_ACTIVE=$(awk 'NR > 1 && $2 == "partition" { print "yes"; exit }' /proc/swaps 2>/dev/null || true)

# autofs4 automount: check automount unit is active, then trigger mount on /mnt/auto
AUTO_UNIT=$(systemctl is-active mnt-auto.automount 2>/dev/null || true)
ls /mnt/auto >/dev/null 2>&1 || true
AUTO_MNT_UNIT=$(systemctl is-active mnt-auto.mount 2>/dev/null || true)
AUTO_FS=$(awk '$2 == "/mnt/auto" && $3 == "tmpfs" { print $3; exit }' /proc/mounts 2>/dev/null || true)

# Verify cgroup2 hierarchy populated by systemd
CG_PID1=$(cat /proc/1/cgroup 2>/dev/null | head -n 1 || true)
CG_MOUNT=$(awk '$2 == "/sys/fs/cgroup" { print $3; exit }' /proc/mounts 2>/dev/null || true)

# Verify systemd-networkd acquired an IPv4 lease (10.0.2.x) on the ethernet NIC
NET_OK=no
i=0
while [ $i -lt 60 ]; do
    if ip -4 -o addr show 2>/dev/null | grep -q 'inet 10\.0\.2\.'; then
        NET_OK=yes
        break
    fi
    sleep 0.5 2>/dev/null || sleep 1
    i=$((i + 1))
done

# Verify journald can be queried
if journalctl -n 1 --no-pager >/dev/null 2>&1; then
    SD_JOURNAL=ok
else
    SD_JOURNAL=fail
fi

# Verify dbus responds via systemctl show
if systemctl show -p Version --value >/dev/null 2>&1; then
    SD_DBUS=ok
else
    SD_DBUS=fail
fi

if [ "$SYS_STATE" != "running" ]; then
    echo "--- SD_DIAG: failed units ---"
    systemctl --failed --no-pager 2>&1 || true
    for fu in $(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}'); do
        echo "--- SD_DIAG: status $fu ---"
        systemctl status --no-pager -l "$fu" 2>&1 || true
    done
fi

cat <<EOF
=== HK_DEB_TEST_BEGIN ===
SD_PID1=$PID1_COMM
SD_STATE=$SYS_STATE
SD_FAILED=$FAILED_UNITS
SD_UNIT_multi-user.target=$U_MULTI
SD_UNIT_systemd-journald.service=$U_JOURNALD
SD_UNIT_systemd-udevd.service=$U_UDEVD
SD_UNIT_dbus.service=$U_DBUS
SD_UNIT_systemd-networkd.service=$U_NETD
SD_ESP_FS=${ESP_FS:-missing}
SD_ESP_SENTINEL=${ESP_SENT:-missing}
SD_SWAP=${SWAP_ACTIVE:-no}
SD_AUTOMOUNT_UNIT=$AUTO_UNIT
SD_AUTOMOUNT_TRIGGERED=${AUTO_MNT_UNIT}:${AUTO_FS:-none}
SD_CGROUP_FS=${CG_MOUNT:-missing}
SD_CGROUP_PID1=${CG_PID1:-missing}
SD_NET_DHCP=$NET_OK
SD_JOURNAL=$SD_JOURNAL
SD_DBUS_SYSTEMCTL=$SD_DBUS
HK_SYSTEMD_TEST_DONE
=== HK_DEB_TEST_END ===
EOF

case "$MODE" in
    probe)
        # Allow strace to flush before powering off
        sleep 2
        pkill -TERM strace 2>/dev/null || true
        sleep 1
        systemctl --no-block poweroff
        ;;
    boot)
        systemctl --no-block poweroff
        ;;
    check)
        ;;
esac
exit 0
