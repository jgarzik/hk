"""Host-side regression tests for the Debian workload harness."""
import hashlib
import os
import signal
import subprocess
import sys
import tempfile
import time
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

    def leftovers(self, stub: str, script: str, command: list, sig: int | None) -> list[str]:
        """What `command` leaves in TMPDIR and the image cache, with the
        program `stub` replaced by `script`, which touches $STARTED; `sig`
        is sent to its process group then"""
        with tempfile.TemporaryDirectory() as directory:
            top = Path(directory)
            for name in ("bin", "tmp", "cache"):
                (top / name).mkdir()
            program = top / "bin" / stub
            program.write_text("#!/bin/sh\n" + script)
            program.chmod(0o755)
            started = top / "started"
            env = dict(os.environ, PATH=f"{top}/bin:{os.environ['PATH']}", TMPDIR=str(top / "tmp"),
                       DEBIAN_CACHE_DIR=str(top / "cache"), FETCH_CACHE_DIR=str(top / "cache"),
                       STARTED=str(started))
            proc = subprocess.Popen(command, env=env, start_new_session=True,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            end = time.monotonic() + 20
            while not started.exists() and time.monotonic() < end:
                time.sleep(0.02)
            self.assertTrue(started.exists())
            if sig is not None:
                os.killpg(proc.pid, sig)
            self.assertNotEqual(proc.wait(timeout=20), 0)
            # Its subshells, signalled too, may still be at it
            end = time.monotonic() + 5
            while True:
                left = [p.name for d in ("tmp", "cache") for p in (top / d).iterdir()
                        if p.suffix != ".lock"]
                if not left or time.monotonic() > end:
                    return left
                time.sleep(0.02)

    def test_interrupted_image_build_leaves_nothing(self):
        stub = 'mkdir "$TMPDIR/mmdebstrap.x"; touch "$STARTED"; exec sleep 30\n'
        for name in ("debian-root", "debian-systemd-root", "debian-apps-root"):
            for sig in (signal.SIGTERM, signal.SIGINT):
                command = [TOOLS / f"{name}.sh", "x86_64"]
                self.assertEqual(self.leftovers("mmdebstrap", stub, command, sig), [], (name, sig))

    def test_next_build_removes_a_killed_ones_directory(self):
        script = '. "$0"; work_begin hk-x "$TMPDIR/out"; echo "$WORK"; read -r _'
        with tempfile.TemporaryDirectory() as directory:
            def build():
                proc = subprocess.Popen(["bash", "-euc", script, TOOLS / "image-work.sh"],
                                        env=dict(os.environ, TMPDIR=directory), text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                work = Path(proc.stdout.readline().strip())
                os.utime(work, (time.time() - 300,) * 2)
                return proc, work

            killed, stale = build()
            live, kept = build()
            killed.kill()
            killed.communicate()
            self.assertTrue(stale.exists())
            last, own = build()
            self.assertEqual(set(Path(directory).iterdir()), {kept, own})
            for proc in (live, last):
                proc.communicate("\n")
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_interrupted_fetch_leaves_nothing(self):
        # A foreign architecture, so the archive is read with curl
        command = ["bash", "-c", 'set -euo pipefail; . "$1"; fetch_deb hello riscv64 "$TMPDIR/x" 1',
                   "bash", TOOLS / "fetch-deb.sh"]
        for end, sig in (("exec sleep 30", signal.SIGTERM), ("exec sleep 30", signal.SIGINT),
                         ("exit 1", None)):
            stub = f'touch "$STARTED"; {end}\n'
            self.assertEqual(self.leftovers("curl", stub, command, sig), [], (end, sig))

    def test_fetch_downloads_a_file_once(self):
        # Two trees at a time, then a third; a file with another hash is refused
        data = b"package"
        sha = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            top = Path(directory)
            stub = top / "curl"
            stub.write_text('#!/bin/sh\necho x >> "$LOG"; sleep 0.3\n'
                            'while [ "$1" != -o ]; do shift; done; printf package > "$2"\n')
            stub.chmod(0o755)
            env = dict(os.environ, PATH=f"{top}:{os.environ['PATH']}", LOG=str(top / "log"),
                       FETCH_CACHE_DIR=str(top / "cache"))

            def fetch(want, out):
                return subprocess.Popen(["bash", "-euc", '. "$1"; fetch_sha "$2" http://x/ "$3"',
                                         "bash", TOOLS / "fetch-deb.sh", want, top / out],
                                        env=env, stderr=subprocess.DEVNULL)

            both = [fetch(sha, name) for name in ("a", "b")]
            self.assertEqual([p.wait(timeout=20) for p in both], [0, 0])
            self.assertEqual(fetch(sha, "c").wait(timeout=20), 0)
            for name in ("a", "b", "c"):
                self.assertEqual((top / name).read_bytes(), data)
            self.assertEqual((top / "log").read_text(), "x\n")
            self.assertNotEqual(fetch("0" * 64, "d").wait(timeout=20), 0)
            self.assertFalse((top / "d").exists())
            left = {p.name for p in (top / "cache").iterdir() if p.suffix != ".lock"}
            self.assertEqual(left, {sha})

    def test_native_fetch_asks_apt(self):
        # An http source is fetched by URL and hash, another by apt itself
        data = b"package"
        for uri, log in (("http://x/p.deb", "curl\n"), ("mirror+file:/m/p.deb", "apt\n")):
            with tempfile.TemporaryDirectory() as directory:
                top = Path(directory)
                stubs = {
                    "dpkg": "echo amd64",
                    "apt-get": f"""if [ "$2" = --print-uris ]; then
                        echo "'{uri}' p.deb 7 SHA512:{hashlib.sha512(data).hexdigest()}"
                        else echo apt >> "$LOG"; printf package > p.deb; fi""",
                    "curl": """echo curl >> "$LOG"
                        while [ "$1" != -o ]; do shift; done; printf package > "$2\"""",
                }
                for name, script in stubs.items():
                    (top / name).write_text(f"#!/bin/sh\n{script}\n")
                    (top / name).chmod(0o755)
                env = dict(os.environ, PATH=f"{top}:{os.environ['PATH']}", LOG=str(top / "log"),
                           FETCH_CACHE_DIR=str(top / "cache"))
                subprocess.run([TOOLS / "fetch-deb.sh", "p", "amd64", top / "out"], env=env,
                               check=True)
                self.assertEqual((top / "out").read_bytes(), data)
                self.assertEqual((top / "log").read_text(), log)

    def test_stopped_harness_leaves_nothing(self):
        code = ("import pathlib, sys, tempfile, time; sys.path.insert(0, sys.argv[1]);"
                "from stop_signals import exit_on_signals; exit_on_signals()\n"
                "with tempfile.TemporaryDirectory():\n"
                "    pathlib.Path(sys.argv[2]).touch(); time.sleep(30)")
        command = ["sh", "-c", 'exec "$@" "$STARTED"', "sh", sys.executable, "-c", code, str(TOOLS)]
        self.assertEqual(self.leftovers("unused", "", command, signal.SIGTERM), [])

    def test_unused_images_are_dropped(self):
        with tempfile.TemporaryDirectory() as directory:
            names = {
                "used": f"debian-trixie-amd64-{'a' * 16}.cpio",
                "stale": f"debian-trixie-amd64-{'b' * 16}.cpio",
                "recent": f"debian-trixie-amd64-{'c' * 16}.cpio",
                "other_arch": f"debian-trixie-arm64-{'b' * 16}.cpio",
                "other_image": f"debian-systemd-trixie-amd64-{'b' * 16}.cpio",
                "lock": f"debian-trixie-amd64-{'b' * 16}.cpio.lock",
            }
            old = time.time() - 3 * 86400
            for key, name in names.items():
                (Path(directory) / name).touch()
                if key != "recent":
                    os.utime(Path(directory) / name, (old, old))
            used = Path(directory) / names["used"]
            subprocess.run(["bash", "-euc", '. "$0"; cache_used "$1"', TOOLS / "image-work.sh", used],
                           check=True)
            left = {p.name for p in Path(directory).iterdir()}
            self.assertEqual(left, set(names.values()) - {names["stale"]})
            self.assertGreater(used.stat().st_mtime, old + 86400)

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
