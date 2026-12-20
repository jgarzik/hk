import unittest

from check_boot import failure


class BootTest(unittest.TestCase):
    complete = b"GETPID:OK\r\nBOOT_COMPLETE\r\nPowering off...\r\n"

    def test_shutdown(self):
        for arch in ("x86_64", "aarch64"):
            self.assertIsNone(failure(arch, self.complete))
        psci = b"BOOT_COMPLETE\nSystem shutdown via PSCI"
        self.assertIsNone(failure("aarch64", psci))
        self.assertTrue(failure("x86_64", psci))

    def test_incomplete(self):
        for log in (b"", b"Powering off", b"BOOT_COMPLETE\nPower", b"Powering off\nBOOT_COMPLETE"):
            self.assertTrue(failure("x86_64", log))

    def test_errors_anywhere(self):
        for error in (b"KERNEL PANIC", b"CASE:FAIL", b"Busy inodes after unmount"):
            self.assertTrue(failure("x86_64", error + self.complete))
            self.assertTrue(failure("aarch64", self.complete + error))
