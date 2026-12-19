"""Host-side regression tests for the Debian workload harness."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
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
                [sys.executable, TOOLS / "debian-diff.py", "--full", a, b],
                capture_output=True,
            ).returncode

    def test_builder_cpu(self):
        # Stop at mmdebstrap without downloading packages or publishing an image.
        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "mmdebstrap"
            stub.write_text('#!/bin/sh\n[ -z "${QEMU_CPU+x}" ] || exit 1\nexit 42\n')
            stub.chmod(0o755)
            for cpu in ("", "max"):
                env = dict(os.environ, PATH=directory + ":" + os.environ["PATH"],
                           DEBIAN_CACHE_DIR=directory, TMPDIR=directory, QEMU_CPU=cpu)
                result = subprocess.run([TOOLS / "debian-root.sh"], env=env, capture_output=True)
                self.assertEqual(result.returncode, 42, result.stderr)

    def test_unknown_rung(self):
        result = subprocess.run(
            [TOOLS / "debian-check.sh", "x86_64", "--target", "l8"],
            capture_output=True,
        )
        self.assertIn(b"unknown target", result.stderr)
        self.assertNotEqual(result.returncode, 0)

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
                    [sys.executable, TOOLS / "debian-diff.py", "--disk-ro", a, b],
                    capture_output=True,
                ).returncode,
                0,
            )
            a.write_text(disk_rw)
            b.write_text(disk_rw)
            self.assertEqual(
                subprocess.run(
                    [sys.executable, TOOLS / "debian-diff.py", "--disk-rw", a, b],
                    capture_output=True,
                ).returncode,
                0,
            )

    def test_full(self):
        self.assertEqual(self.compare(PASS, PASS), 0)
        self.assertEqual(self.compare(PASS, PASS.replace("1000", "1001")), 1)

    def test_shutdown_banner_race(self):
        # halt can power the machine off before startpar relays the last
        # banner, and init may flush the runlevel message: an earlier
        # shutdown script's line still shows runlevel 0 ran
        raced = PASS.replace("Will now halt.", "Deactivating swap...done.")
        self.assertEqual(self.compare(PASS, raced), 0)

    def test_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "linux"
            for data, rc in ((PASS, 0), (PASS.replace("OK", "FAIL"), 1)):
                path.write_text(data)
                result = subprocess.run(
                    [sys.executable, TOOLS / "debian-diff.py", "--reference", path],
                    capture_output=True,
                )
                self.assertEqual(result.returncode, rc)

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
                    [sys.executable, TOOLS / "debian-diff.py", "--reference", "--systemd", a],
                    capture_output=True,
                ).returncode,
                0,
            )
            self.assertEqual(
                subprocess.run(
                    [sys.executable, TOOLS / "debian-diff.py", "--systemd", a, b],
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
                        [sys.executable, TOOLS / "debian-diff.py", "--systemd", a, b],
                        capture_output=True,
                    ).returncode,
                    1,
                )


if __name__ == "__main__":
    unittest.main()
