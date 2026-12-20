import os
import subprocess
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
DEBIAN = TOOLS / "debian"


class BuilderTest(unittest.TestCase):
    def test_builder_cpu(self):
        # Stop at mmdebstrap without downloading packages or publishing an image.
        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "mmdebstrap"
            stub.write_text('#!/bin/sh\n[ -z "${QEMU_CPU+x}" ] || exit 1\nexit 42\n')
            stub.chmod(0o755)
            for cpu in ("", "max"):
                env = dict(os.environ, PATH=directory + ":" + os.environ["PATH"],
                           DEBIAN_CACHE_DIR=directory, TMPDIR=directory, QEMU_CPU=cpu)
                result = subprocess.run([DEBIAN / "root.sh"], env=env, capture_output=True)
                self.assertEqual(result.returncode, 42, result.stderr)

    def test_unknown_rung(self):
        result = subprocess.run(
            [DEBIAN / "check.sh", "x86_64", "--target", "l8"],
            capture_output=True,
        )
        self.assertIn(b"unknown target", result.stderr)
        self.assertNotEqual(result.returncode, 0)
