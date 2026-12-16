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
    # Wait up to 45s for systemd to leave 'starting'/'initializing'.
    i=0
    while [ $i -lt 90 ]; do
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

echo "SD_PID1=$(ps -p 1 -o comm= 2>/dev/null | tr -d ' ')"
echo "SD_STATE=$SYS_STATE"
echo "SD_FAILED=$FAILED_UNITS"

# Core units
for u in multi-user.target systemd-journald.service systemd-udevd.service dbus.service systemd-networkd.service; do
    st=$(systemctl is-active "$u" 2>/dev/null || true)
    echo "SD_UNIT_${u}=$st"
done

# vfat ESP mounted by UUID at /boot/efi
ESP_FS=$(awk '$2 == "/boot/efi" { print $3; exit }' /proc/mounts 2>/dev/null || true)
ESP_SENT=$(cat /boot/efi/EFI/hk/sentinel.txt 2>/dev/null | tr -d '\r\n' || true)
echo "SD_ESP_FS=${ESP_FS:-missing}"
echo "SD_ESP_SENTINEL=${ESP_SENT:-missing}"

# Block device swap activated by systemd .swap unit
SWAP_ACTIVE=$(awk 'NR > 1 && $2 == "partition" { print "yes"; exit }' /proc/swaps 2>/dev/null || true)
echo "SD_SWAP=${SWAP_ACTIVE:-no}"

# autofs4 automount: check automount unit is active, then trigger mount on /mnt/auto
AUTO_UNIT=$(systemctl is-active mnt-auto.automount 2>/dev/null || true)
echo "SD_AUTOMOUNT_UNIT=$AUTO_UNIT"
# Trigger autofs4 by accessing /mnt/auto
ls /mnt/auto >/dev/null 2>&1 || true
AUTO_MNT_UNIT=$(systemctl is-active mnt-auto.mount 2>/dev/null || true)
AUTO_FS=$(awk '$2 == "/mnt/auto" && $3 == "tmpfs" { print $3; exit }' /proc/mounts 2>/dev/null || true)
echo "SD_AUTOMOUNT_TRIGGERED=${AUTO_MNT_UNIT}:${AUTO_FS:-none}"

# Verify cgroup2 hierarchy populated by systemd
CG_PID1=$(cat /proc/1/cgroup 2>/dev/null | head -n 1 || true)
CG_MOUNT=$(awk '$2 == "/sys/fs/cgroup" { print $3; exit }' /proc/mounts 2>/dev/null || true)
echo "SD_CGROUP_FS=${CG_MOUNT:-missing}"
echo "SD_CGROUP_PID1=${CG_PID1:-missing}"

# Verify systemd-networkd acquired an IPv4 lease (10.0.2.x) on the ethernet NIC
NET_OK=no
i=0
while [ $i -lt 30 ]; do
    if ip -4 -o addr show 2>/dev/null | grep -q 'inet 10\.0\.2\.'; then
        NET_OK=yes
        break
    fi
    sleep 0.5 2>/dev/null || sleep 1
    i=$((i + 1))
done
echo "SD_NET_DHCP=$NET_OK"

# Verify journald can be queried
if journalctl -n 1 --no-pager >/dev/null 2>&1; then
    echo "SD_JOURNAL=ok"
else
    echo "SD_JOURNAL=fail"
fi

# Verify dbus responds via busctl or systemctl show
if systemctl show -p Version --value >/dev/null 2>&1; then
    echo "SD_DBUS_SYSTEMCTL=ok"
else
    echo "SD_DBUS_SYSTEMCTL=fail"
fi

if [ "$SYS_STATE" != "running" ]; then
    echo "--- SD_DIAG: failed units ---"
    systemctl --failed --no-pager 2>&1 || true
    for fu in $(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}'); do
        echo "--- SD_DIAG: status $fu ---"
        systemctl status --no-pager -l "$fu" 2>&1 || true
    done
fi

echo "HK_SYSTEMD_TEST_DONE"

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
