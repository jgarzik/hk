"""Host-side regression tests for the Debian workload harness."""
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

    def test_unknown_rung(self):
        result = subprocess.run(
            [TOOLS / "debian-check.sh", "x86_64", "--target", "l6"],
            capture_output=True,
        )
        self.assertIn(b"unknown target", result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_full(self):
        self.assertEqual(self.compare(PASS, PASS), 0)
        self.assertEqual(self.compare(PASS, PASS.replace("1000", "1001")), 1)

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


if __name__ == "__main__":
    unittest.main()
