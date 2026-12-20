import hashlib
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]


class CacheTest(unittest.TestCase):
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
