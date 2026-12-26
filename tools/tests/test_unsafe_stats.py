import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
SCRIPT = TOOLS / "unsafe-stats.py"


def _load():
    spec = importlib.util.spec_from_file_location("unsafe_stats", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["unsafe_stats"] = module
    spec.loader.exec_module(module)
    return module


us = _load()


def scan(src):
    counts, bare, muts = us.scan(src)
    return (counts.blocks, counts.fns, counts.impls, counts.documented), bare, muts


class SafetyCommentTest(unittest.TestCase):
    def test_comment_above_or_on_the_line(self):
        src = "// SAFETY: p is valid\nunsafe { *p }\nlet v = unsafe { *q }; // SAFETY: so is q\n"
        self.assertEqual(scan(src), ((2, 0, 0, 2), [], []))

    def test_block_without_comment_is_listed(self):
        self.assertEqual(scan("fn f() {\n    unsafe { g() }\n}\n"), ((1, 0, 0, 0), [2], []))

    def test_safety_without_colon_or_outside_a_comment_does_not_count(self):
        for src in (
            "// SAFETY of the arithmetic is argued elsewhere\nunsafe { g() }\n",
            "const SAFETY: u8 = 1;\nunsafe { g() }\n",
            'let s = "// SAFETY: no"; unsafe { g() }\n',
        ):
            self.assertEqual(scan(src)[1], [src.count("\n", 0, src.index("unsafe")) + 1], src)

    def test_comment_reaches_across_attributes_and_an_expression_head(self):
        src = (
            "// SAFETY: the table is initialised\n"
            "#[allow(clippy::x)]\n"
            "let v = match kind {\n"
            "    Kind::A => table\n"
            "        .get(i)\n"
            "        .map(|e| unsafe { e.read() }),\n"
            "};\n"
        )
        self.assertEqual(scan(src)[1], [6])
        src = "// SAFETY: the table is initialised\n#[allow(clippy::x)]\nlet v =\n    unsafe { table.read() };\n"
        self.assertEqual(scan(src)[1], [])

    def test_comment_does_not_cross_a_statement(self):
        src = "// SAFETY: for the first\nunsafe { a() };\nunsafe { b() };\n"
        self.assertEqual(scan(src), ((2, 0, 0, 1), [3], []))
        src = "let a = unsafe { x() }; // SAFETY: for x\nunsafe { y() };\n"
        self.assertEqual(scan(src), ((2, 0, 0, 1), [2], []))

    def test_block_comment_counts(self):
        self.assertEqual(scan("/* SAFETY: p is valid */\nunsafe { *p }\n")[1], [])


class ShapeTest(unittest.TestCase):
    def test_unsafe_and_brace_on_different_lines(self):
        self.assertEqual(scan("let v = unsafe\n{\n    g()\n};\n"), ((1, 0, 0, 0), [1], []))

    def test_extern_block_takes_no_comment(self):
        self.assertEqual(scan('unsafe extern "C" {\n    fn f();\n}\n'), ((0, 0, 0, 0), [], []))

    def test_impl_split_over_lines(self):
        self.assertEqual(scan("unsafe\nimpl Send for T {}\n"), ((0, 0, 1, 0), [1], []))
        self.assertEqual(scan("// SAFETY: T owns its data\nunsafe impl Send for T {}\n"), ((0, 0, 1, 1), [], []))

    def test_unsafe_fns_are_counted_not_checked(self):
        src = (
            "pub unsafe fn a() {}\n"
            'unsafe extern "C" fn b() {}\n'
            "macro_rules! m { ($name:ident) => { unsafe fn $name() {} } }\n"
            'type F = unsafe extern "C" fn(u8);\n'
        )
        self.assertEqual(scan(src), ((0, 3, 0, 0), [], []))

    def test_unsafe_in_comments_and_literals_is_not_code(self):
        src = (
            "// unsafe { a() } and static mut X\n"
            "/* unsafe impl Send for T {} /* nested */ unsafe { b() } */\n"
            'let s = "unsafe { c() } static mut";\n'
            'let r = r#"unsafe { d() } " static mut"#;\n'
            "let c = '{';\n"
        )
        self.assertEqual(scan(src), ((0, 0, 0, 0), [], []))


class StaticMutTest(unittest.TestCase):
    def test_found_however_it_is_written(self):
        for src in (
            "static mut X: u8 = 0;\n",
            "pub(crate) static mut X: u8 = 0;\n",
            "/* why */ static mut X: u8 = 0;\n",
            "static\n    mut X: u8 = 0;\n",
        ):
            self.assertEqual(scan(src)[2], [1], src)

    def test_static_lifetime_is_not_one(self):
        self.assertEqual(scan("fn f(x: &'static mut u8) -> &'static mut [u8] { g(x) }\n")[2], [])


class TreeTest(unittest.TestCase):
    def _tree(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return root

    def _run(self, root, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = us.main([*args, "--root", str(root)])
        return rc, out.getvalue()

    def test_rows_follow_the_directories(self):
        self.assertEqual(us.bucket(Path("abi/syms.rs")), "abi")
        self.assertEqual(us.bucket(Path("kernel/cpu.rs")), "(kernel top)")
        self.assertEqual(us.bucket(Path("kernel/mm/alloc/slab.rs")), "mm")
        self.assertEqual(us.bucket(Path("kernel/arch/mod.rs")), "arch")
        self.assertEqual(us.bucket(Path("kernel/arch/x86_64/mm/fault.rs")), "arch/x86_64")
        self.assertEqual(us.bucket(Path("modules/hk_mod/lib.rs")), "modules/hk_mod")
        self.assertEqual(us.bucket(Path("user/boot_tester/main.rs")), "user/boot_tester")

    def test_clean_tree_passes(self):
        root = self._tree({"kernel/a.rs": "// SAFETY: fine\nunsafe { g() }\n", "abi/b.rs": "pub unsafe fn f() {}\n"})
        rc, out = self._run(root, "--check")
        self.assertEqual(rc, 0, out)
        self.assertIn("TOTAL", out)
        self.assertIn("static mut: 0", out)

    def test_check_names_each_site(self):
        root = self._tree(
            {
                "kernel/mm/a.rs": "fn f() {\n    unsafe { g() }\n}\n",
                "user/boot_tester/b.rs": "static mut X: u8 = 0;\n",
            }
        )
        rc, out = self._run(root, "--check")
        self.assertEqual(rc, 1)
        self.assertIn("kernel/mm/a.rs:2", out)
        self.assertIn("user/boot_tester/b.rs:1", out)
        rc, _ = self._run(root)
        self.assertEqual(rc, 0)

    def test_check_fails_with_nothing_to_read(self):
        rc, out = self._run(self._tree({"README": "none"}), "--check")
        self.assertEqual(rc, 1)
        self.assertIn("no Rust source", out)

    def test_this_tree_passes(self):
        rc, out = self._run(TOOLS.parent, "--check")
        self.assertEqual(rc, 0, out[-2000:])


if __name__ == "__main__":
    unittest.main()
