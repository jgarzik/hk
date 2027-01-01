import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
DEBIAN = TOOLS / "debian"
PASS = """=== HK_DEB_TEST_BEGIN ===
mode=full
file=payload-42
mode=640
su=1000
links=ok
wait=143
permissions=ok
hello=2.10-5
HK_DEB_TEST_OK
=== HK_DEB_TEST_END ===
Will now halt.
"""


class DiffTest(unittest.TestCase):
    def compare(self, linux, hk):
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("linux", "hk"))
            a.write_text(linux)
            b.write_text(hk)
            return subprocess.run(
                [sys.executable, DEBIAN / "diff.py", "--full", a, b],
                capture_output=True,
            ).returncode

    def reference(self, log):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "linux"
            path.write_text(log)
            return subprocess.run(
                [sys.executable, DEBIAN / "diff.py", "--reference", path],
                capture_output=True,
            ).returncode

    def test_disk_modes(self):
        disk_ro = """=== HK_DEB_TEST_BEGIN ===
mode=disk-ro
arch=x86_64
id=0:0
root_mount=ext4:ro
ro_write=erofs
os=debian
coreutils=install ok installed
blkid_uuid=/dev/vda1
blkid_partuuid=/dev/vda1
HK_DEB_DISK_RO_OK
=== HK_DEB_TEST_END ===
"""
        disk_rw = PASS.replace(
            "mode=full\n",
            "mode=disk-rw\nroot_mount=ext4:rw\next4_rw=ok\n",
        )
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("linux", "hk"))
            a.write_text(disk_ro)
            b.write_text(disk_ro)
            self.assertEqual(
                subprocess.run(
                    [sys.executable, DEBIAN / "diff.py", "--disk-ro", a, b],
                    capture_output=True,
                ).returncode,
                0,
            )
            a.write_text(disk_rw)
            b.write_text(disk_rw)
            self.assertEqual(
                subprocess.run(
                    [sys.executable, DEBIAN / "diff.py", "--disk-rw", a, b],
                    capture_output=True,
                ).returncode,
                0,
            )

    def test_full(self):
        self.assertEqual(self.compare(PASS, PASS), 0)
        self.assertEqual(self.compare(PASS, PASS.replace("1000", "1001")), 1)

    def test_kernel_message_inside_a_line(self):
        # Linux prints at once, also while the tty still sends the
        # guest's lines: at power-off a message lands inside one
        boot = "Booting from ROM..[    0.000000] Linux version 7.0\n"
        down = "[    0.633793] ACPI: PM: Preparing to enter S5\n"
        for at in ("mode=6", "links=ok", "links=ok\n", "=== HK_DEB_TEST_E"):
            with self.subTest(at=at):
                linux = boot + PASS.replace(at, at + down * 2)
                self.assertEqual(self.compare(linux, PASS), 0)
                wrong = linux.replace("su=1000", "su=1001")
                self.assertEqual(self.compare(wrong, PASS), 1)

    def test_kernel_message_inside_a_failure_marker(self):
        down = "[    0.633793] ACPI: PM: Preparing to enter S5\n"
        for line, rc in (("x=ok", 0), ("x=fail", 1), (f"x=fa{down}il", 1)):
            with self.subTest(line=line):
                log = PASS.replace("links=ok\n", f"links=ok\n{line}\n")
                self.assertEqual(self.reference(log), rc)

    def test_shutdown_banner_race(self):
        # halt can power the machine off before startpar relays the last
        # banner, and init may flush the runlevel message: an earlier
        # shutdown script's line still shows runlevel 0 ran
        raced = PASS.replace("Will now halt.", "Deactivating swap...done.")
        self.assertEqual(self.compare(PASS, raced), 0)

    def test_reference(self):
        self.assertEqual(self.reference(PASS), 0)
        self.assertEqual(self.reference(PASS.replace("OK", "FAIL")), 1)

    def test_matching_failures(self):
        for bad in (
            PASS * 2, PASS + "KERNEL PANIC", PASS.replace("OK", "FAIL"),
            PASS.replace("hello=", "bad="), PASS.replace("su=1000", "su=0"),
            PASS.replace("wait=143", ""), PASS.replace("permissions=ok", ""),
            PASS.replace("END", "bad"), PASS.replace("Will now halt.", ""),
        ):
            with self.subTest(log=bad):
                self.assertEqual(self.compare(bad, bad), 1)

    def test_systemd_mode(self):
        body = [
            "=== HK_DEB_TEST_BEGIN ===",
            "SD_PID1=systemd",
            "SD_STATE=running",
            "SD_FAILED=none",
            "SD_UNIT_multi-user.target=active",
            "SD_UNIT_systemd-journald.service=active",
            "SD_UNIT_systemd-udevd.service=active",
            "SD_UNIT_dbus.service=active",
            "SD_UNIT_systemd-networkd.service=active",
            "SD_ESP_FS=vfat",
            "SD_ESP_SENTINEL=hk-esp-ok",
            "SD_SWAP=yes",
            "SD_AUTOMOUNT_UNIT=active",
            "SD_AUTOMOUNT_TRIGGERED=active:tmpfs",
            "SD_CGROUP_FS=cgroup2",
            "SD_CGROUP_PID1=0::/init.scope",
            "SD_NET_DHCP=yes",
            "SD_JOURNAL=ok",
            "SD_DBUS_SYSTEMCTL=ok",
            "HK_SYSTEMD_TEST_DONE",
            "=== HK_DEB_TEST_END ===",
        ]
        linux_log = (
            "hk-debian-sd login: \x1b[!p\x1b]104\x07\x1b[?7h\x1b[6n\x1b[32766;32766H\x1b[6n"
            + "\n".join(f"[    9.327105] hk-systemd-test[6037]: {line}" for line in body)
            + "\n[   13.172759] systemd-shutdown[1]: All filesystems unmounted.\n"
        )
        hk_log = (
            "\n".join(f"hk-systemd-test[161]: {line}" for line in body)
            + "\nsystemd-shutdown[1]: All filesystems unmounted.\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            a, b = (Path(directory) / name for name in ("linux", "hk"))
            a.write_text(linux_log)
            b.write_text(hk_log)
            self.assertEqual(
                subprocess.run(
                    [sys.executable, DEBIAN / "diff.py", "--reference", "--systemd", a],
                    capture_output=True,
                ).returncode,
                0,
            )
            self.assertEqual(
                subprocess.run(
                    [sys.executable, DEBIAN / "diff.py", "--systemd", a, b],
                    capture_output=True,
                ).returncode,
                0,
            )
            for bad in (
                hk_log.replace("SD_SWAP=yes", "SD_SWAP=no"),
                hk_log.replace("SD_STATE=running", "SD_STATE=degraded"),
                hk_log.replace("All filesystems unmounted.", ""),
                hk_log + "MIGHT_ALLOC:FAIL\n",
            ):
                b.write_text(bad)
                self.assertEqual(
                    subprocess.run(
                        [sys.executable, DEBIAN / "diff.py", "--systemd", a, b],
                        capture_output=True,
                    ).returncode,
                    1,
                )
