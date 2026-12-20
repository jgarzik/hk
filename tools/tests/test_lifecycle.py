import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
DEBIAN = TOOLS / "debian"


class LifecycleTest(unittest.TestCase):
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
        for name in ("root", "systemd-root", "apps-root"):
            for sig in (signal.SIGTERM, signal.SIGINT):
                command = [DEBIAN / f"{name}.sh", "x86_64"]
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

    def test_stopped_harness_leaves_nothing(self):
        code = ("import pathlib, sys, tempfile, time; sys.path.insert(0, sys.argv[1]);"
                "from stop_signals import exit_on_signals; exit_on_signals()\n"
                "with tempfile.TemporaryDirectory():\n"
                "    pathlib.Path(sys.argv[2]).touch(); time.sleep(30)")
        command = ["sh", "-c", 'exec "$@" "$STARTED"', "sh", sys.executable, "-c", code, str(TOOLS)]
        self.assertEqual(self.leftovers("unused", "", command, signal.SIGTERM), [])
