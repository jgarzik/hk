#!/usr/bin/env python3
"""DWARF-based per-symbol ABI CRC generator & modpost for hk .ko modules.

Inspired by Linux's `scripts/gendwarfksyms` and `scripts/mod/modpost.c`:
  - Reads exported symbols from ELF `.__ksymtab` / `__ksymtab`.
  - Parses DWARF `.debug_info` (via `readelf --debug-dump=info`) and recursively
    expands each exported function's return type, parameters, and every
    transitively referenced struct/union/enum (names, fields, byte sizes,
    member offsets) into a canonical ABI signature, then hashes it with CRC32.
  - Patches the `u32` CRC field in-place in `.__ksymtab` / `__ksymtab` and
    writes/updates Linux-format `Module.symvers`.
  - In `--modpost` mode, validates all undefined symbols of a `.ko` against
    `Module.symvers` and generates `.mod.S` with `.modinfo` (`vermagic`,
    `depends`) and `__versions` (or `__versions_ext_*` for long names).
"""

import argparse
import os
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path

KSYM_STRIDE = 32  # KernelSymbol: addr(8), name(8), namespace(8), crc(4), pad(4)
KSYM_CRC_OFF = 24
MODULE_NAME_LEN = 56

# Compiler intrinsics from compiler_builtins may not carry DWARF in the kernel
# binary; give them fixed canonical C ABI prototypes so their CRCs are stable.
BUILTIN_PROTOS = {
    "memcpy": "fn(ptr(void),ptr(const(void)),u64)->ptr(void)",
    "memmove": "fn(ptr(void),ptr(const(void)),u64)->ptr(void)",
    "memset": "fn(ptr(void),i32,u64)->ptr(void)",
    "memcmp": "fn(ptr(const(void)),ptr(const(void)),u64)->i32",
    "bcmp": "fn(ptr(const(void)),ptr(const(void)),u64)->i32",
}


class Elf64:
    """Minimal pure-Python ELF64 little-endian section/symbol/relocation reader."""

    SHT_SYMTAB = 2
    SHT_RELA = 4
    SHT_NOBITS = 8
    SHN_UNDEF = 0
    STB_WEAK = 2

    def __init__(self, path: Path):
        self.path = path
        raw = path.read_bytes()
        self._orig = raw
        self.data = bytearray(raw)
        if self.data[:4] != b"\x7fELF" or self.data[4] != 2 or self.data[5] != 1:
            raise RuntimeError(f"{path}: not a 64-bit little-endian ELF")
        (
            self.e_type,
            self.e_machine,
            _,
            _,
            _,
            self.e_shoff,
            _,
            _,
            _,
            _,
            self.e_shentsize,
            self.e_shnum,
            self.e_shstrndx,
        ) = struct.unpack_from("<HHIQQQIHHHHHH", self.data, 16)
        self.sections = []
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            sh = struct.unpack_from("<IIQQQQIIQQ", self.data, off)
            self.sections.append(
                {
                    "index": i,
                    "sh_name": sh[0],
                    "sh_type": sh[1],
                    "sh_flags": sh[2],
                    "sh_addr": sh[3],
                    "sh_offset": sh[4],
                    "sh_size": sh[5],
                    "sh_link": sh[6],
                    "sh_info": sh[7],
                    "sh_addralign": sh[8],
                    "sh_entsize": sh[9],
                }
            )
        shstr = self.section_bytes(self.sections[self.e_shstrndx])
        for s in self.sections:
            s["name"] = self._cstr(shstr, s["sh_name"])

    @staticmethod
    def _cstr(buf: bytes, off: int) -> str:
        end = buf.find(b"\x00", off)
        if end < 0:
            end = len(buf)
        return buf[off:end].decode("utf-8", errors="replace")

    def section_bytes(self, sec: dict) -> bytes:
        if sec["sh_type"] == self.SHT_NOBITS:
            return b""
        off = sec["sh_offset"]
        return bytes(self.data[off : off + sec["sh_size"]])

    def find_section(self, *names: str):
        for s in self.sections:
            if s["name"] in names:
                return s
        return None

    def va_to_cstr(self, va: int) -> str:
        for s in self.sections:
            if s["sh_type"] == self.SHT_NOBITS or s["sh_addr"] == 0:
                continue
            if s["sh_addr"] <= va < s["sh_addr"] + s["sh_size"]:
                off = s["sh_offset"] + (va - s["sh_addr"])
                return self._cstr(self.data, off)
        raise RuntimeError(f"{self.path}: VA {va:#x} not found in any ELF section")

    def symtab(self):
        symsec = next((s for s in self.sections if s["sh_type"] == self.SHT_SYMTAB), None)
        if symsec is None:
            return [], b""
        strtab = self.section_bytes(self.sections[symsec["sh_link"]])
        raw = self.section_bytes(symsec)
        syms = []
        for i in range(0, len(raw), 24):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", raw, i
            )
            syms.append(
                {
                    "name": self._cstr(strtab, st_name),
                    "bind": st_info >> 4,
                    "type": st_info & 0xF,
                    "shndx": st_shndx,
                    "value": st_value,
                    "size": st_size,
                }
            )
        return syms, strtab

    def read_ksymtab(self):
        """Return list of (sym_name, namespace, crc_file_offset)."""
        sec = self.find_section(".__ksymtab", "__ksymtab")
        if sec is None or sec["sh_size"] == 0:
            return []
        if sec["sh_size"] % KSYM_STRIDE != 0:
            raise RuntimeError(f"{self.path}: invalid __ksymtab size {sec['sh_size']}")

        # For ET_REL modules, pointers in __ksymtab are populated via RELA entries.
        relas_by_off = {}
        syms = []
        if self.e_type == 1:
            syms, _ = self.symtab()
            for rsec in self.sections:
                if rsec["sh_type"] == self.SHT_RELA and rsec["sh_info"] == sec["index"]:
                    rraw = self.section_bytes(rsec)
                    for i in range(0, len(rraw), 24):
                        r_off, r_info, r_addend = struct.unpack_from("<QQq", rraw, i)
                        r_sym = r_info >> 32
                        relas_by_off[r_off] = (r_sym, r_addend)

        def read_ptr_cstr(entry_off: int, field_off: int) -> str:
            if self.e_type == 1:
                rel = relas_by_off.get(entry_off + field_off)
                if rel is None:
                    return ""
                r_sym, r_addend = rel
                sym = syms[r_sym]
                target_sec = self.sections[sym["shndx"]]
                file_off = target_sec["sh_offset"] + sym["value"] + r_addend
                return self._cstr(self.data, file_off)
            ptr_val = struct.unpack_from("<Q", self.data, sec["sh_offset"] + entry_off + field_off)[0]
            if ptr_val == 0:
                return ""
            return self.va_to_cstr(ptr_val)

        out = []
        for entry_off in range(0, sec["sh_size"], KSYM_STRIDE):
            name = read_ptr_cstr(entry_off, 8)
            ns = read_ptr_cstr(entry_off, 16)
            crc_file_off = sec["sh_offset"] + entry_off + KSYM_CRC_OFF
            out.append((name, ns, crc_file_off))
        return out

    def patch_u32(self, file_off: int, val: int):
        struct.pack_into("<I", self.data, file_off, val & 0xFFFFFFFF)

    def save(self):
        if bytes(self.data) == self._orig:
            return
        st = self.path.stat()
        with open(self.path, "r+b") as f:
            f.write(self.data)
            f.truncate(len(self.data))
        # Preserve mtime so Cargo does not see its freshly linked kernel binary
        # as modified and trigger a redundant relink.
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns))


# ---------------------------------------------------------------------------
# DWARF DIE parser (via `readelf --debug-dump=info`)
# ---------------------------------------------------------------------------

RE_DIE = re.compile(r"^\s*<(\d+)><([0-9a-fA-F]+)>:\s+Abbrev Number:\s+\d+\s+\((DW_TAG_\w+)\)")
RE_ATTR = re.compile(r"^\s*<[0-9a-fA-F]+>\s+(DW_AT_\w+)\s*:\s*(.*)$")
RE_REF = re.compile(r"<0x([0-9a-fA-F]+)>")
RE_INT = re.compile(r"(-?(?:0x[0-9a-fA-F]+|\d+))")


def _extract_attr_str(val: str) -> str:
    # readelf prints strings as `(indirect string, offset: 0x...): foo` or `foo`
    if "): " in val:
        return val.rsplit("): ", 1)[1].strip()
    return val.strip()


def _extract_int(val: str) -> int:
    m = RE_INT.search(val)
    if not m:
        return 0
    return int(m.group(1), 0)


def parse_dwarf_type_sigs(elf_path: Path, target_syms: set[str]) -> dict[str, str]:
    """Run `readelf --debug-dump=info` and build canonical ABI strings for target_syms."""
    if not target_syms:
        return {}
    proc = subprocess.Popen(
        ["readelf", "--debug-dump=info", str(elf_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="replace",
    )
    assert proc.stdout is not None
    sigs = type_sigs(proc.stdout, target_syms)
    proc.wait()
    return sigs


# DIEs a signature is made of, whichever unit holds them
TYPE_TAGS = frozenset(
    f"DW_TAG_{t}"
    for t in (
        "array_type",
        "base_type",
        "const_type",
        "enumeration_type",
        "pointer_type",
        "structure_type",
        "subroutine_type",
        "typedef",
        "union_type",
        "volatile_type",
    )
)

# DIEs that matter only as children of a type or an exported function
PART_TAGS = frozenset(
    f"DW_TAG_{t}"
    for t in (
        "enumerator",
        "formal_parameter",
        "member",
        "subrange_type",
        "variant",
        "variant_part",
    )
)

REF_ATTRS = ("DW_AT_type", "DW_AT_abstract_origin", "DW_AT_specification")
INT_ATTRS = (
    "DW_AT_byte_size",
    "DW_AT_data_member_location",
    "DW_AT_encoding",
    "DW_AT_const_value",
    "DW_AT_discr_value",
    "DW_AT_count",
    "DW_AT_upper_bound",
)


def _set_attr(die: dict, attr: str, raw: str):
    """Store an attribute that signatures use, as readelf printed it."""
    # The list (a variant that several discriminants choose) as it is
    if attr in ("DW_AT_name", "DW_AT_linkage_name", "DW_AT_discr_list"):
        die["attrs"][attr] = _extract_attr_str(raw)
    elif attr in REF_ATTRS:
        rm = RE_REF.search(raw)
        if rm:
            die["attrs"][attr] = int(rm.group(1), 16)
    elif attr in INT_ATTRS:
        die["attrs"][attr] = _extract_int(raw)


def _exported_sym(die: dict, target_syms: set[str]) -> str | None:
    """The exported function a DW_TAG_subprogram describes, if it does."""
    if die["tag"] != "DW_TAG_subprogram":
        return None
    # Its plain name is its symbol only if it has no mangled one
    sym = die["attrs"].get("DW_AT_linkage_name") or die["attrs"].get("DW_AT_name")
    return sym if sym in target_syms else None


def read_dies(dump, target_syms: set[str]) -> tuple[dict[int, dict], dict[str, dict]]:
    """Read `readelf --debug-dump=info` lines: all types by offset, and the
    DIE of each exported function.

    A type may be in another compilation unit than its user (link-time
    optimization shares them), so those of the whole file are kept. The
    bulk of it, functions that are not exported, is dropped on the way.
    """
    dies: dict[int, dict] = {}
    funcs: dict[str, dict] = {}
    stack: list[dict] = []  # the DIEs that enclose the next one
    cur = None
    for line in dump:
        m = RE_DIE.match(line)
        if not m:
            am = RE_ATTR.match(line) if cur else None
            if am:
                _set_attr(cur, am.group(1), am.group(2).strip())
            continue
        depth, off, tag = int(m.group(1)), int(m.group(2), 16), m.group(3)
        # The attributes of the one before are complete
        if cur and (sym := _exported_sym(cur, target_syms)):
            funcs.setdefault(sym, cur)
            cur["kept"] = True
        del stack[depth:]
        parent = stack[-1] if stack else None
        part = tag in PART_TAGS and parent is not None and parent["kept"]
        kept = tag in TYPE_TAGS or part
        cur = {"off": off, "tag": tag, "attrs": {}, "children": [], "kept": kept}
        stack.append(cur)
        if kept:
            dies[off] = cur
        if part:
            parent["children"].append(off)
    if cur and (sym := _exported_sym(cur, target_syms)):
        funcs.setdefault(sym, cur)
    return dies, funcs


def type_sigs(dump, target_syms: set[str]) -> dict[str, str]:
    """The canonical ABI string of each of `target_syms` that `dump` has."""
    dies, funcs = read_dies(dump, target_syms)
    return {sym: _format_subprogram(dies, die) for sym, die in funcs.items()}


def _format_subprogram(dies: dict[int, dict], die: dict) -> str:
    # An exported function describes itself: a type it would take from
    # another DIE must not turn into `void` unseen
    args = [dies[c] for c in die["children"]]
    args = [c for c in args if c["tag"] == "DW_TAG_formal_parameter"]
    origins = {"DW_AT_abstract_origin", "DW_AT_specification"}
    if origins & die["attrs"].keys() or any("DW_AT_type" not in c["attrs"] for c in args):
        raise RuntimeError(f"exported function <{die['off']:#x}> is not complete")
    ret_s = _format_type(dies, die["attrs"].get("DW_AT_type"), set())
    params = [_format_type(dies, c["attrs"]["DW_AT_type"], set()) for c in args]
    return f"fn({','.join(params)})->{ret_s}"


def _format_members(dies: dict[int, dict], die: dict, visiting: set[int]) -> str:
    """The members of a struct or a union, or of an enum's variant.

    A Rust enum that holds data is a struct with a variant part: a member
    for the discriminant, and a variant for each value of it, with a member
    for what that one holds. The variant without a value is for all others.
    """
    out = []
    for c in (dies[cid] for cid in die["children"]):
        attrs = c["attrs"]
        if c["tag"] == "DW_TAG_member":
            off = attrs.get("DW_AT_data_member_location", 0)
            held = _format_type(dies, attrs.get("DW_AT_type"), visiting)
            out.append(f"{attrs.get('DW_AT_name', '')}@{off}:{held}")
        elif c["tag"] == "DW_TAG_variant_part":
            out.append(f"variants{{{_format_members(dies, c, visiting)}}}")
        elif c["tag"] == "DW_TAG_variant":
            value = attrs.get("DW_AT_discr_list", attrs.get("DW_AT_discr_value", "else"))
            out.append(f"{value}=>{{{_format_members(dies, c, visiting)}}}")
    return ";".join(out)


def _format_type(dies: dict[int, dict], ref: int | None, visiting: set[int]) -> str:
    if ref is None:
        return "void"
    if ref not in dies:
        raise RuntimeError(f"DWARF type <{ref:#x}> not found")
    if ref in visiting:
        d = dies[ref]
        return f"rec({d['attrs'].get('DW_AT_name', f'#{ref:x}')})"
    d = dies[ref]
    tag = d["tag"]
    attrs = d["attrs"]
    if tag == "DW_TAG_base_type":
        return f"base({attrs.get('DW_AT_name', '?')},{attrs.get('DW_AT_byte_size', 0)},{attrs.get('DW_AT_encoding', 0)})"
    if tag == "DW_TAG_pointer_type":
        visiting.add(ref)
        inner = _format_type(dies, attrs.get("DW_AT_type"), visiting)
        visiting.discard(ref)
        return f"ptr({inner})"
    if tag == "DW_TAG_const_type":
        return f"const({_format_type(dies, attrs.get('DW_AT_type'), visiting)})"
    if tag == "DW_TAG_volatile_type":
        return f"volatile({_format_type(dies, attrs.get('DW_AT_type'), visiting)})"
    if tag == "DW_TAG_typedef":
        return f"typedef({attrs.get('DW_AT_name', '')}={_format_type(dies, attrs.get('DW_AT_type'), visiting)})"
    if tag == "DW_TAG_array_type":
        elem = _format_type(dies, attrs.get("DW_AT_type"), visiting)
        bounds = []
        for cid in d["children"]:
            c = dies[cid]
            if c["tag"] == "DW_TAG_subrange_type":
                if "DW_AT_count" in c["attrs"]:
                    bounds.append(str(c["attrs"]["DW_AT_count"]))
                elif "DW_AT_upper_bound" in c["attrs"]:
                    bounds.append(str(c["attrs"]["DW_AT_upper_bound"] + 1))
        return f"arr({elem};{'x'.join(bounds)})"
    if tag == "DW_TAG_subroutine_type":
        ret_s = _format_type(dies, attrs.get("DW_AT_type"), visiting)
        ps = [
            _format_type(dies, dies[cid]["attrs"].get("DW_AT_type"), visiting)
            for cid in d["children"]
            if dies[cid]["tag"] == "DW_TAG_formal_parameter"
        ]
        return f"subr({','.join(ps)})->{ret_s}"
    if tag in ("DW_TAG_structure_type", "DW_TAG_union_type"):
        visiting.add(ref)
        name = attrs.get("DW_AT_name", "")
        sz = attrs.get("DW_AT_byte_size", 0)
        kind = "struct" if tag == "DW_TAG_structure_type" else "union"
        members = _format_members(dies, d, visiting)
        visiting.discard(ref)
        return f"{kind}({name},sz={sz}){{{members}}}"
    if tag == "DW_TAG_enumeration_type":
        name = attrs.get("DW_AT_name", "")
        sz = attrs.get("DW_AT_byte_size", 0)
        vals = []
        for cid in d["children"]:
            c = dies[cid]
            if c["tag"] == "DW_TAG_enumerator":
                vals.append(f"{c['attrs'].get('DW_AT_name', '')}={c['attrs'].get('DW_AT_const_value', 0)}")
        return f"enum({name},sz={sz}){{{','.join(vals)}}}"
    return f"{tag}({attrs.get('DW_AT_name', '')})"


def sig_crc32(sym: str, sig: str) -> int:
    crc = zlib.crc32(f"{sym}:{sig}".encode("utf-8")) & 0xFFFFFFFF
    return crc if crc != 0 else 1


def load_symvers(path: Path) -> dict[str, tuple[int, str, str]]:
    """Return {sym_name: (crc, owner, namespace)}."""
    res: dict[str, tuple[int, str, str]] = {}
    if not path.exists():
        return res
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        crc = int(parts[0], 16)
        sym = parts[1]
        owner = parts[2]
        ns = parts[3] if len(parts) > 3 else ""
        res[sym] = (crc, owner, ns)
    return res


def write_symvers(path: Path, entries: dict[str, tuple[int, str, str]]):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"0x{crc:08x}\t{sym}\t{owner}\t{ns}\n"
        for sym, (crc, owner, ns) in sorted(entries.items())
    ]
    path.write_text("".join(lines))


def cmd_patch_elf(elf_path: Path, owner: str, symvers_path: Path, append: bool):
    elf = Elf64(elf_path)
    ksyms = elf.read_ksymtab()
    entries = load_symvers(symvers_path) if append else {}
    if not ksyms:
        write_symvers(symvers_path, entries)
        return

    names = {name for name, _, _ in ksyms}
    dwarf_sigs = parse_dwarf_type_sigs(elf_path, names)

    for name, ns, crc_off in ksyms:
        sig = dwarf_sigs.get(name) or BUILTIN_PROTOS.get(name)
        if sig is None:
            raise RuntimeError(
                f"{elf_path}: no DWARF signature found for exported symbol '{name}' "
                f"(ensure debug = 2 and `#[unsafe(no_mangle)] pub extern \"C\" fn`)"
            )
        crc = sig_crc32(name, sig)
        elf.patch_u32(crc_off, crc)
        entries[name] = (crc, owner, ns)

    elf.save()
    write_symvers(symvers_path, entries)


def _asm_cstr(s: str) -> str:
    esc = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'.asciz "{esc}"'


def cmd_modpost(
    obj_path: Path,
    symvers_path: Path,
    mod_name: str,
    arch: str,
    release: str,
    out_asm: Path,
):
    symvers = load_symvers(symvers_path)
    if "module_layout" not in symvers:
        raise RuntimeError(f"{symvers_path}: missing sentinel symbol 'module_layout'")

    elf = Elf64(obj_path)
    syms, _ = elf.symtab()

    undefs: list[str] = []
    seen: set[str] = set()
    missing: list[str] = []
    deps: set[str] = set()

    for sym in syms[1:]:
        if sym["shndx"] != Elf64.SHN_UNDEF:
            continue
        name = sym["name"]
        if not name or name in seen:
            continue
        seen.add(name)
        if name in symvers:
            _, owner, _ = symvers[name]
            if owner not in ("vmlinux", mod_name):
                deps.add(owner)
            undefs.append(name)
        elif sym["bind"] == Elf64.STB_WEAK:
            continue
        else:
            missing.append(name)

    if missing:
        raise RuntimeError(
            f"modpost ({mod_name}): unresolved exported symbol(s): {', '.join(sorted(missing))}"
        )

    # Always version-check `module_layout` first.
    if "module_layout" not in seen:
        undefs.insert(0, "module_layout")

    vermagic = f"{release} SMP {arch}"
    dep_str = ",".join(sorted(deps))

    lines = [
        f"/* Auto-generated by tools/genmodcrc.py for {mod_name} */",
        '.section .modinfo,"a",@progbits',
        f"    {_asm_cstr(f'vermagic={vermagic}')}",
        f"    {_asm_cstr(f'depends={dep_str}')}",
        "",
    ]

    long_names = any(len(n.encode("utf-8")) >= MODULE_NAME_LEN for n in undefs)
    if long_names:
        lines.append('.section __versions_ext_crc,"a",@progbits')
        lines.append("    .balign 4")
        for n in undefs:
            crc, _, _ = symvers[n]
            lines.append(f"    .long 0x{crc:08x}")
        lines.append('.section __versions_ext_name,"a",@progbits')
        for n in undefs:
            lines.append(f"    {_asm_cstr(n)}")
    else:
        lines.append('.section __versions,"a",@progbits')
        lines.append("    .balign 8")
        for n in undefs:
            crc, _, _ = symvers[n]
            nb = n.encode("utf-8")
            pad = MODULE_NAME_LEN - len(nb) - 1
            lines.append(f"    .quad 0x{crc:08x}")
            lines.append(f"    {_asm_cstr(n)}")
            if pad > 0:
                lines.append(f"    .zero {pad}")

    out_asm.parent.mkdir(parents=True, exist_ok=True)
    out_asm.write_text("\n".join(lines) + "\n")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("patch-kernel", help="Compute DWARF CRCs and patch kernel .__ksymtab")
    pk.add_argument("kernel", type=Path)
    pk.add_argument("--symvers", type=Path, required=True)

    pm = sub.add_parser("patch-module", help="Compute DWARF CRCs for module exports & append to Module.symvers")
    pm.add_argument("module", type=Path)
    pm.add_argument("--name", required=True)
    pm.add_argument("--symvers", type=Path, required=True)

    mp = sub.add_parser("modpost", help="Generate .mod.S (.modinfo + __versions) for a module")
    mp.add_argument("obj", type=Path)
    mp.add_argument("--symvers", type=Path, required=True)
    mp.add_argument("--name", required=True)
    mp.add_argument("--arch", required=True, choices=["x86_64", "aarch64"])
    mp.add_argument("--release", default="6.12.0-hk")
    mp.add_argument("--out-asm", type=Path, required=True)

    args = p.parse_args()
    if args.cmd == "patch-kernel":
        cmd_patch_elf(args.kernel, "vmlinux", args.symvers, append=False)
    elif args.cmd == "patch-module":
        cmd_patch_elf(args.module, args.name, args.symvers, append=True)
    elif args.cmd == "modpost":
        cmd_modpost(args.obj, args.symvers, args.name, args.arch, args.release, args.out_asm)
    return 0


if __name__ == "__main__":
    sys.exit(main())
