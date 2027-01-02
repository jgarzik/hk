"""Unit tests for tools/mutants.py parser, mutator, and mutant specs."""

import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS_DIR))
import mutants  # noqa: E402


class TestMutants(unittest.TestCase):
    def test_parse_and_mutate_replace(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.mutant"
            p.write_text(
                "# Sample mutant\n"
                "scenario: host\n"
                "fails: my_test\n"
                "file: kernel/foo.rs\n"
                "replace:     let x = 1;\n"
                "with:     let x = 2;\n"
            )
            f = mutants.parse(p)
            self.assertEqual(f["scenario"], "host")
            self.assertEqual(f["fails"], "my_test")
            out = mutants.mutate("fn f() {\n    let x = 1;\n}\n", f, "sample")
            self.assertEqual(out, "fn f() {\n    let x = 2;\n}\n")

    def test_boot_mutant_of_a_module_is_refused(self):
        """Boots reuse the prebuilt modules: nothing would change."""
        spec = "scenario: {}\nfails: KBD\nfile: modules/a/lib.rs\nremove: x\n"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "module.mutant"
            p.write_text(spec.format("x86_64"))
            with self.assertRaises(ValueError):
                mutants.parse(p)
            p.write_text(spec.format("host"))
            self.assertEqual(mutants.parse(p)["scenario"], "host")

    def test_mutate_remove_occurrence(self):
        fields = {
            "scenario": "x86_64",
            "fails": "scenario",
            "file": "a.rs",
            "remove": "x",
            "occurrence": "2",
        }
        out = mutants.mutate("x\ny\nx\nz", fields, "occ")
        self.assertEqual(out, "x\ny\nz")

    def test_check_caught(self):
        fields = {"fails": "MOV_SS_DB"}
        self.assertTrue(mutants.check_caught(fields, False, "MOV_SS_DB:FAIL")[0])
        self.assertFalse(mutants.check_caught(fields, True, "MOV_SS_DB:OK")[0])
        # Another test's failure, or a boot cut short, proves nothing
        for log in ("MOV_SS_DB:OK\nOTHER:FAIL", "MOV_SS_DB:OK", ""):
            self.assertFalse(mutants.check_caught(fields, False, log)[0])
        msg = mutants.check_caught(fields, False, "MOV_SS_DB:OK\nOTHER:FAIL 3")[1]
        self.assertIn("OTHER:FAIL 3", msg)
        self.assertNotIn("MOV_SS_DB:OK", msg)
        host = "test sync::tests::MOV_SS_DB ... FAILED"
        self.assertTrue(mutants.check_caught(fields, False, host)[0])
        panic = {"fails": "BAD_IRET", "panics": "General Protection"}
        log = "!!! KERNEL PANIC !!!\nMessage: Fatal exception: {} at RIP=0x1"
        gp, pf = log.format("General Protection"), log.format("Page Fault")
        self.assertTrue(mutants.check_caught(panic, False, gp)[0])
        caught, why = mutants.check_caught(panic, False, pf)
        self.assertFalse(caught)
        self.assertIn("Page Fault", why)
        self.assertFalse(mutants.check_caught(panic, True, "BAD_IRET:OK")[0])
        self.assertTrue(
            mutants.check_caught({"fails": "scenario"}, False, "PANIC")[0]
        )
        self.assertFalse(
            mutants.check_caught({"fails": "scenario"}, True, "BOOT_COMPLETE")[0]
        )

    def test_mode_cmdline_and_timeout(self):
        self.assertEqual(mutants.boot_cmdline({}), "hk.r0_test")
        self.assertEqual(mutants.boot_cmdline({"mode": "r0"}), "hk.r0_test")
        self.assertEqual(mutants.boot_cmdline({"mode": "r1"}), "hk.r1_test")
        self.assertEqual(mutants.boot_cmdline({"mode": "full"}), "")
        self.assertEqual(mutants.boot_cmdline({"full": "true"}), "")
        self.assertEqual(
            mutants.boot_cmdline({"mode": "r1", "cmdline": "hk.net_test"}),
            "hk.net_test",
        )
        self.assertEqual(mutants.boot_timeout({}, 45, 120), 45)
        self.assertEqual(mutants.boot_timeout({"mode": "r1"}, 45, 120), 120)
        self.assertEqual(
            mutants.boot_timeout({"mode": "full"}, 45, 120),
            mutants.FULL_BOOT_TIMEOUT,
        )
        self.assertEqual(
            mutants.boot_timeout({"full": "true"}, 45, 120),
            mutants.FULL_BOOT_TIMEOUT,
        )

    def test_invalid_mode_or_conflict_rejected(self):
        base = "scenario: x86_64\nfails: T\nfile: kernel/a.rs\nremove: x\n"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.mutant"
            p.write_text(base + "mode: r9\n")
            with self.assertRaises(ValueError):
                mutants.parse(p)
            p.write_text(base + "mode: r1\nfull: true\n")
            with self.assertRaises(ValueError):
                mutants.parse(p)
            p.write_text(base + "mode: r1\n")
            self.assertEqual(mutants.parse(p)["mode"], "r1")

    def test_select_names_ring_and_glob(self):
        avail = ["cow-no-flush", "r0-a", "r0-b", "r1-x", "r1-y"]
        self.assertEqual(mutants.select_names(avail, []), avail)
        self.assertEqual(
            mutants.select_names(avail, [], ring="r1"), ["r1-x", "r1-y"]
        )
        self.assertEqual(
            mutants.select_names(avail, ["r0-*", "r1-x.mutant"]),
            ["r0-a", "r0-b", "r1-x"],
        )
        with self.assertRaises(ValueError):
            mutants.select_names(avail, ["nope-*"])

    def test_all_repo_mutants_parse_and_match_source(self):
        root = TOOLS_DIR.parent
        files = sorted((TOOLS_DIR / "mutants").glob("*.mutant"))
        self.assertGreater(len(files), 0, "expected Ring 0 mutants")
        for p in files:
            fields = mutants.parse(p)
            src = root / fields["file"]
            self.assertTrue(src.exists(), f"{p.name}: missing {fields['file']}")
            mutated = mutants.mutate(src.read_text(), fields, p.stem)
            self.assertNotEqual(mutated, src.read_text(), f"{p.name}: no-op")


if __name__ == "__main__":
    unittest.main()
