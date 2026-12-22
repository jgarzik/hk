import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
SCRIPT = TOOLS / "check-dup.py"


def _load_check_dup():
    spec = importlib.util.spec_from_file_location("check_dup", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_dup"] = module
    spec.loader.exec_module(module)
    return module


check_dup = _load_check_dup()


def _make_block(prefix: str, count: int) -> str:
    return "\n".join(f"    let {prefix}_{i} = compute_step({i}, state);" for i in range(count))


class NormalizeTest(unittest.TestCase):
    def test_normalization_filters_comments_whitespace_punct_and_imports(self):
        src = """//! Crate doc comment
/// Outer doc comment
// Line comment

use core::sync::atomic::AtomicUsize;
pub(crate) use crate::mm::{
    Page,
    Vma,
};

/* outer /* nested */ block comment */
fn  example( a:   u32,  b: u32 ) -> u32 {
    let url = "http://example.com/*keep*/"; // trailing comment
    let   sum   = a + b;
    {
    }
    );
    });
    sum
}
"""
        lines = check_dup.normalize_source(src)
        texts = [cl.text for cl in lines]
        self.assertEqual(
            texts,
            [
                "fn example( a: u32, b: u32 ) -> u32 {",
                'let url = "http://example.com/*keep*/";',
                "let sum = a + b;",
                "sum",
            ],
        )
        # Verify 1-based line numbers match original source.
        self.assertEqual([cl.line_no for cl in lines], [12, 13, 14, 19])

    def test_cfg_test_tail_and_inline_items_skipped_by_default(self):
        src = """#[cfg(test)]
use crate::mock::HostArch as Arch;

pub enum Backing {
    Real(u64),
    #[cfg(test)]
    Host(u64),
}

pub fn prod_one(x: u32) -> u32 {
    let y = x + 1;
    y * 2
}

#[cfg(test)]
#[allow(
    dead_code,
    unused_variables,
)]
mod tests {
    use super::*;

    #[test]
    fn sample() {
        let a = 1;
        let b = 2;
        assert_eq!(a + b, 3);
    }
}
"""
        without_tests = [cl.text for cl in check_dup.normalize_source(src, include_tests=False)]
        self.assertIn("pub fn prod_one(x: u32) -> u32 {", without_tests)
        self.assertIn("let y = x + 1;", without_tests)
        self.assertIn("Real(u64),", without_tests)
        self.assertNotIn("Host(u64),", without_tests)
        self.assertNotIn("mod tests {", without_tests)
        self.assertNotIn("assert_eq!(a + b, 3);", without_tests)

        with_tests = [cl.text for cl in check_dup.normalize_source(src, include_tests=True)]
        self.assertIn("mod tests {", with_tests)
        self.assertIn("assert_eq!(a + b, 3);", with_tests)
        self.assertIn("Host(u64),", with_tests)

    def test_is_test_path(self):
        self.assertTrue(check_dup.is_test_path("kernel/net/tcp/tests.rs"))
        self.assertTrue(check_dup.is_test_path("kernel/net/tcp/tests/tsq.rs"))
        self.assertTrue(check_dup.is_test_path("kernel/foo_test.rs"))
        self.assertTrue(check_dup.is_test_path("kernel/foo_tests.rs"))
        self.assertFalse(check_dup.is_test_path("kernel/net/tcp/mod.rs"))
        self.assertFalse(check_dup.is_test_path("kernel/net/tcp/contest.rs"))


class MatchingAndMergingTest(unittest.TestCase):
    def test_exact_12_line_match_and_below_window_ignored(self):
        block_11 = _make_block("short", 11)
        block_12 = _make_block("exact", 12)

        # 11 lines < window 12 -> no match even with min_windows=1.
        self.assertEqual(
            check_dup.analyze_files(
                {"a.rs": block_11, "b.rs": block_11},
                window=12,
                min_windows=1,
            ),
            [],
        )

        # 12 lines == window 12 -> exactly 1 window, 1 span of 12 normalized lines.
        reports = check_dup.analyze_files(
            {"a.rs": block_12, "b.rs": block_12},
            window=12,
            min_windows=1,
        )
        self.assertEqual(len(reports), 1)
        r = reports[0]
        self.assertEqual((r.file_a, r.file_b), ("a.rs", "b.rs"))
        self.assertEqual(r.windows, 1)
        self.assertEqual(r.norm_lines, 12)
        self.assertEqual(len(r.spans), 1)
        self.assertEqual(r.spans[0].a_start_line, 1)
        self.assertEqual(r.spans[0].a_end_line, 12)

    def test_span_merging_and_min_windows(self):
        # 15 identical lines -> 15 - 12 + 1 = 4 overlapping windows -> 1 merged span.
        shared_15 = _make_block("dup", 15)
        src_a = "// header\n\n" + shared_15 + "\n// unique\nlet tail_a = 1;\n"
        src_b = "use core::fmt;\n\n\n" + shared_15 + "\nlet tail_b = 2;\n"

        reports = check_dup.analyze_files(
            {"dir/a.rs": src_a, "dir/b.rs": src_b},
            window=12,
            min_windows=3,
        )
        self.assertEqual(len(reports), 1)
        r = reports[0]
        self.assertEqual(r.windows, 4)
        self.assertEqual(r.norm_lines, 15)
        self.assertEqual(len(r.spans), 1)
        span = r.spans[0]
        self.assertEqual((span.a_start_line, span.a_end_line), (3, 17))
        self.assertEqual((span.b_start_line, span.b_end_line), (4, 18))
        self.assertEqual(span.windows, 4)
        self.assertEqual(span.norm_lines, 15)

        # Threshold above 4 filters the pair out.
        self.assertEqual(
            check_dup.analyze_files(
                {"dir/a.rs": src_a, "dir/b.rs": src_b},
                window=12,
                min_windows=5,
            ),
            [],
        )

    def test_multiple_disjoint_spans_merged_separately(self):
        part1 = _make_block("alpha", 14)  # 3 windows
        part2 = _make_block("beta", 13)   # 2 windows
        src_a = part1 + "\nlet sep_a = 1;\n" + part2 + "\n"
        src_b = part1 + "\nlet sep_b = 99;\nlet extra = 2;\n" + part2 + "\n"

        reports = check_dup.analyze_files(
            {"a.rs": src_a, "b.rs": src_b},
            window=12,
            min_windows=3,
        )
        self.assertEqual(len(reports), 1)
        r = reports[0]
        self.assertEqual(r.windows, 5)
        self.assertEqual(r.norm_lines, 27)
        self.assertEqual(len(r.spans), 2)
        self.assertEqual(r.spans[0].windows, 3)
        self.assertEqual(r.spans[1].windows, 2)

    def test_same_file_flag_and_no_self_overlap(self):
        block = _make_block("repeat", 15)
        src = block + "\nlet middle = 42;\n" + block + "\n"

        # Ignored by default.
        self.assertEqual(
            check_dup.analyze_files({"only.rs": src}, window=12, min_windows=3),
            [],
        )
        # Reported when same_file=True.
        reports = check_dup.analyze_files(
            {"only.rs": src}, window=12, min_windows=3, same_file=True
        )
        self.assertEqual(len(reports), 1)
        self.assertEqual((reports[0].file_a, reports[0].file_b), ("only.rs", "only.rs"))
        self.assertEqual(reports[0].windows, 4)

        # Repeated identical single line should NOT self-overlap into adjacent windows.
        repeated_single = "\n".join(["let same = 1;"] * 18)
        self.assertEqual(
            check_dup.analyze_files(
                {"rep.rs": repeated_single}, window=12, min_windows=1, same_file=True
            ),
            [],
        )


class CliTest(unittest.TestCase):
    def _run_cli(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=cwd,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_cli_on_temp_directory_and_include_tests(self):
        shared = _make_block("shared", 15)
        test_dup = _make_block("test_only", 15)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.rs").write_text(
                f"pub fn f() {{\n{shared}\n}}\n\n#[cfg(test)]\nmod tests {{\n{test_dup}\n}}\n",
                encoding="utf-8",
            )
            (root / "b.rs").write_text(
                f"pub fn g() {{\n{shared}\n}}\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "unit.rs").write_text(
                f"fn t() {{\n{test_dup}\n}}\n",
                encoding="utf-8",
            )

            # Default run excludes tests/ and #[cfg(test)] tails.
            res = self._run_cli("--json", str(root), cwd=root)
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["files_scanned"], 2)
            self.assertEqual(data["total_pairs"], 1)
            self.assertEqual(data["pairs"][0]["file_a"], "a.rs")
            self.assertEqual(data["pairs"][0]["file_b"], "b.rs")
            self.assertEqual(data["pairs"][0]["windows"], 4)

            # --include-tests discovers the test-only duplicate pair too.
            res_inc = self._run_cli("--include-tests", "--json", str(root), cwd=root)
            self.assertEqual(res_inc.returncode, 0, res_inc.stderr)
            data_inc = json.loads(res_inc.stdout)
            self.assertEqual(data_inc["files_scanned"], 3)
            self.assertEqual(data_inc["total_pairs"], 2)
            pairs = {(p["file_a"], p["file_b"]) for p in data_inc["pairs"]}
            self.assertIn(("a.rs", "tests/unit.rs"), pairs)

            # Human-readable text output also succeeds.
            res_txt = self._run_cli("--top", "1", str(root), cwd=root)
            self.assertEqual(res_txt.returncode, 0, res_txt.stderr)
            self.assertIn("a.rs <-> b.rs", res_txt.stdout)

    def test_cli_diff_and_fail_on_new(self):
        base_dup = _make_block("shared", 15)   # 4 windows
        more_dup = _make_block("grown", 13)    # +2 windows

        def git(repo: Path, *args: str) -> None:
            proc = subprocess.run(
                ["git", *args],
                cwd=repo,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"git {args} failed: {proc.stderr}")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init")
            git(repo, "config", "user.email", "test@example.com")
            git(repo, "config", "user.name", "Test User")

            src_dir = repo / "kernel"
            src_dir.mkdir()
            (src_dir / "a.rs").write_text(f"pub fn a() {{\n{base_dup}\n}}\n", encoding="utf-8")
            (src_dir / "b.rs").write_text("pub fn b() {\n    let uniq = 1;\n}\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            # Commit 2: introduce a new cross-file duplicate pair.
            (src_dir / "b.rs").write_text(f"pub fn b() {{\n{base_dup}\n}}\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "add dup")

            res_new = self._run_cli(
                "--diff", "HEAD~1..HEAD", "--fail-on-new", "--json", "kernel", cwd=repo
            )
            self.assertEqual(res_new.returncode, 1)
            payload_new = json.loads(res_new.stdout)
            self.assertEqual(payload_new["total_pairs"], 1)
            p0 = payload_new["pairs"][0]
            self.assertEqual(p0["status"], "new")
            self.assertEqual(p0["prev_windows"], 0)
            self.assertEqual(p0["delta_windows"], 4)

            # Commit 3: grow the existing pair.
            (src_dir / "a.rs").write_text(
                f"pub fn a() {{\n{base_dup}\n    let sep_a = 1;\n{more_dup}\n}}\n",
                encoding="utf-8",
            )
            (src_dir / "b.rs").write_text(
                f"pub fn b() {{\n{base_dup}\n    let sep_b = 2;\n{more_dup}\n}}\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-m", "grow dup")

            res_grown = self._run_cli(
                "--diff", "HEAD~1..HEAD", "--fail-on-new", "--json", "kernel", cwd=repo
            )
            self.assertEqual(res_grown.returncode, 1)
            payload_grown = json.loads(res_grown.stdout)
            self.assertEqual(payload_grown["total_pairs"], 1)
            p1 = payload_grown["pairs"][0]
            self.assertEqual(p1["status"], "grown")
            self.assertEqual(p1["prev_windows"], 4)
            self.assertEqual(p1["delta_windows"], 2)

            # Commit 4: unrelated change -> diff clean, exit 0 even with --fail-on-new.
            (src_dir / "c.rs").write_text("pub fn c() -> u32 { 7 }\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "unrelated")

            res_clean = self._run_cli(
                "--diff", "HEAD~1..HEAD", "--fail-on-new", "kernel", cwd=repo
            )
            self.assertEqual(res_clean.returncode, 0, res_clean.stderr)
            self.assertIn("No new or grown", res_clean.stdout)

            # Working-tree diff (`HEAD..`) detects uncommitted duplication.
            (src_dir / "c.rs").write_text(f"pub fn c() {{\n{base_dup}\n}}\n", encoding="utf-8")
            res_wt = self._run_cli(
                "--diff", "HEAD..", "--fail-on-new", "--json", "kernel", cwd=repo
            )
            self.assertEqual(res_wt.returncode, 1)
            payload_wt = json.loads(res_wt.stdout)
            self.assertEqual(payload_wt["diff"]["head"], "WORKTREE")
            self.assertEqual(payload_wt["total_pairs"], 2)

    def test_fail_on_new_requires_diff(self):
        res = self._run_cli("--fail-on-new")
        self.assertEqual(res.returncode, 2)
        self.assertIn("--fail-on-new requires --diff", res.stderr)


if __name__ == "__main__":
    unittest.main()
