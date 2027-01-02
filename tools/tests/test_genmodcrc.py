"""Unit tests for the DWARF signatures of tools/genmodcrc.py."""

import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS_DIR))
import genmodcrc  # noqa: E402


def cu(at: int) -> list[str]:
    return [f"  Compilation Unit @ offset {at:#x}:"]


def die(depth: int, off: int, tag: str, **attrs: str) -> list[str]:
    lines = [f" <{depth}><{off:x}>: Abbrev Number: 1 (DW_TAG_{tag})"]
    lines += [f"    <{off:x}>   DW_AT_{k} : {v}" for k, v in attrs.items()]
    return lines


U8 = die(1, 0x90, "base_type", name="u8", byte_size="1", encoding="7")

# A function that takes a pointer to an opaque struct
FUNC = (
    die(0, 0x10, "compile_unit")
    + die(1, 0x11, "subprogram", name="hk_f")
    + die(2, 0x12, "formal_parameter", type="<0x13>")
    + die(1, 0x13, "pointer_type", type="<0x80>")
)


def opaque(depth: int, field: str = "x") -> list[str]:
    return (
        die(depth, 0x80, "structure_type", name="Opaque", byte_size="1")
        + die(depth + 1, 0x81, "member", name=field, type="<0x90>",
              data_member_location="0")
    )


WANT = "fn(ptr(struct(Opaque,sz=1){x@0:base(u8,1,7)}))->void"


class TestSigs(unittest.TestCase):
    def sig(self, lines: list[str]) -> str:
        return genmodcrc.type_sigs(lines, {"hk_f"})["hk_f"]

    def test_type_in_the_same_unit(self):
        self.assertEqual(self.sig(cu(0) + FUNC + opaque(1) + U8), WANT)

    def test_type_in_another_unit(self):
        """However the compiler splits its units, the ABI is the same."""
        other = cu(0x70) + die(0, 0x71, "compile_unit") + opaque(1) + U8
        self.assertEqual(self.sig(cu(0) + FUNC + other), WANT)
        self.assertEqual(self.sig(other + cu(0) + FUNC), WANT)

    def test_layout_change_in_another_unit(self):
        head = cu(0) + FUNC + cu(0x70) + die(0, 0x71, "compile_unit")
        x, y = (self.sig(head + opaque(1, field) + U8) for field in "xy")
        self.assertNotEqual(x, y)

    def test_type_in_nested_namespaces(self):
        nested = []
        for depth in range(1, 9):
            nested += die(depth, 0x20 + depth, "namespace", name="n")
        self.assertEqual(self.sig(cu(0) + FUNC + nested + opaque(9) + U8), WANT)

    def test_method_of_the_same_name(self):
        """A mangled function is exported by its mangled name only."""
        method = die(1, 0x20, "subprogram", linkage_name="_ZN3foo4hk_fE",
                     name="hk_f")
        self.assertEqual(
            self.sig(cu(0) + method + FUNC + opaque(1) + U8), WANT)

    def test_missing_type_is_an_error(self):
        with self.assertRaises(RuntimeError):
            self.sig(cu(0) + FUNC)


if __name__ == "__main__":
    unittest.main()
