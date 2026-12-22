#!/usr/bin/env python3
"""Cross-file Rust code duplication checker using normalized sliding windows.

Scans Rust source files under the given roots (default: kernel, modules, abi),
normalizes non-blank, non-comment code lines (skipping pure punctuation and
`use` imports, and optionally skipping test files and `#[cfg(test)]` items),
hashes sliding N-line windows (default: 12), and reports top duplicate file
pairs with merged contiguous spans.

Supports `--diff BASE..HEAD` (or `BASE..` for the working tree) to show only
newly introduced or grown cross-file duplicate pairs, with `--fail-on-new` for
CI/review gating.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_ROOTS: tuple[str, ...] = ("kernel", "modules", "abi")
PURE_PUNCT_RE = re.compile(r"^[{}\(\)\[\];,]+$")
USE_IMPORT_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?use\s+")
CFG_TEST_RE = re.compile(r"^#\[cfg\(\s*(?:test|all\(\s*test\b)")


@dataclass(frozen=True)
class CodeLine:
    """A normalized code line paired with its 1-based original line number."""

    line_no: int
    text: str


@dataclass(frozen=True)
class DupSpan:
    """A merged contiguous duplicate region between two files."""

    a_start_line: int
    a_end_line: int
    b_start_line: int
    b_end_line: int
    norm_lines: int
    windows: int

    def to_dict(self) -> dict[str, int]:
        return {
            "a_start_line": self.a_start_line,
            "a_end_line": self.a_end_line,
            "b_start_line": self.b_start_line,
            "b_end_line": self.b_end_line,
            "norm_lines": self.norm_lines,
            "windows": self.windows,
        }


@dataclass(frozen=True)
class PairReport:
    """Aggregated duplicate report for a pair of files."""

    file_a: str
    file_b: str
    windows: int
    norm_lines: int
    spans: tuple[DupSpan, ...]
    status: str | None = None
    prev_windows: int | None = None
    delta_windows: int | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "file_a": self.file_a,
            "file_b": self.file_b,
            "windows": self.windows,
            "norm_lines": self.norm_lines,
            "span_count": len(self.spans),
            "spans": [s.to_dict() for s in self.spans],
        }
        if self.status is not None:
            data["status"] = self.status
            data["prev_windows"] = self.prev_windows
            data["delta_windows"] = self.delta_windows
        return data


def is_test_path(rel_path: str) -> bool:
    """Return True if a POSIX relative path refers to a Rust test file."""
    parts = Path(rel_path).parts
    if any(part == "tests" for part in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return name == "tests.rs" or name.endswith("_test.rs") or name.endswith("_tests.rs")


def _strip_comments_and_measure_delims(
    line: str,
    block_depth: int,
) -> tuple[str, int, int, int, int, int, bool, bool]:
    """Strip Rust `//` and nested `/* ... */` comments outside literals.

    Returns:
        (code_text, new_block_depth, brace_opens, brace_closes,
         paren_delta, bracket_delta, has_top_semi, has_top_comma)
    """
    out: list[str] = []
    i = 0
    n = len(line)
    brace_opens = 0
    brace_closes = 0
    paren_delta = 0
    bracket_delta = 0
    has_top_semi = False
    has_top_comma = False
    in_string = False

    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                i += 1
            continue

        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        # Line comment (//, ///, //!)
        if ch == "/" and nxt == "/":
            break

        # Block comment start (/*, /**, /*!)
        if ch == "/" and nxt == "*":
            block_depth += 1
            i += 2
            continue

        # Raw string literal on a single line: r"...", r#"..."#, br#"..."#
        if ch == "r" and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
            j = i + 1
            while j < n and line[j] == "#":
                j += 1
            hashes = j - (i + 1)
            if j < n and line[j] == '"':
                end_marker = '"' + ("#" * hashes)
                end_idx = line.find(end_marker, j + 1)
                if end_idx != -1:
                    end_pos = end_idx + len(end_marker)
                    out.append(line[i:end_pos])
                    i = end_pos
                    continue

        # Regular string literal
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        # Character literal (e.g. '{', '\'', '\x7f', '\u{1f}'), avoiding lifetimes ('a)
        if ch == "'":
            if i + 2 < n and line[i + 1] != "\\" and line[i + 1] != "'" and line[i + 2] == "'":
                out.append(line[i : i + 3])
                i += 3
                continue
            if i + 2 < n and line[i + 1] == "\\":
                end_q = line.find("'", i + 2)
                if end_q != -1 and end_q - i <= 12:
                    out.append(line[i : end_q + 1])
                    i = end_q + 1
                    continue

        out.append(ch)
        if ch == "{":
            brace_opens += 1
        elif ch == "}":
            brace_closes += 1
        elif ch == "(":
            paren_delta += 1
        elif ch == ")":
            paren_delta -= 1
        elif ch == "[":
            bracket_delta += 1
        elif ch == "]":
            bracket_delta -= 1
        elif ch == ";" and paren_delta == 0 and bracket_delta == 0:
            has_top_semi = True
        elif ch == "," and paren_delta == 0 and bracket_delta == 0:
            has_top_comma = True
        i += 1

    return (
        "".join(out),
        block_depth,
        brace_opens,
        brace_closes,
        paren_delta,
        bracket_delta,
        has_top_semi,
        has_top_comma,
    )


def normalize_source(source: str, *, include_tests: bool = False) -> list[CodeLine]:
    """Extract normalized non-blank, non-comment code lines from Rust source."""
    result: list[CodeLine] = []
    block_depth = 0
    in_use = False

    # State for skipping #[cfg(test)] items when include_tests is False.
    cfg_test_pending = False
    cfg_test_indented = False
    cfg_test_paren_depth = 0
    cfg_test_bracket_depth = 0
    skipping_cfg_test_block = False
    cfg_test_brace_depth = 0

    for line_no, raw_line in enumerate(source.splitlines(), start=1):
        (
            code,
            block_depth,
            brace_opens,
            brace_closes,
            paren_delta,
            bracket_delta,
            has_top_semi,
            has_top_comma,
        ) = _strip_comments_and_measure_delims(raw_line, block_depth)

        norm = " ".join(code.split())

        if not include_tests:
            if skipping_cfg_test_block:
                cfg_test_brace_depth += brace_opens - brace_closes
                if cfg_test_brace_depth <= 0:
                    skipping_cfg_test_block = False
                    cfg_test_brace_depth = 0
                continue

            if cfg_test_pending:
                if not norm:
                    continue
                if cfg_test_bracket_depth > 0 or norm.startswith("#["):
                    # Chained or multi-line attributes on the same #[cfg(test)] item.
                    cfg_test_bracket_depth = max(0, cfg_test_bracket_depth + bracket_delta)
                    continue
                if brace_opens > 0:
                    cfg_test_pending = False
                    cfg_test_paren_depth = 0
                    cfg_test_bracket_depth = 0
                    cfg_test_brace_depth = brace_opens - brace_closes
                    if cfg_test_brace_depth > 0:
                        skipping_cfg_test_block = True
                    continue
                cfg_test_paren_depth = max(0, cfg_test_paren_depth + paren_delta)
                cfg_test_bracket_depth = max(0, cfg_test_bracket_depth + bracket_delta)
                if cfg_test_paren_depth == 0 and cfg_test_bracket_depth == 0:
                    if has_top_semi or (cfg_test_indented and has_top_comma):
                        cfg_test_pending = False
                continue

            if norm and CFG_TEST_RE.match(norm):
                cfg_test_pending = True
                cfg_test_indented = len(raw_line) > len(raw_line.lstrip(" \t"))
                cfg_test_paren_depth = 0
                cfg_test_bracket_depth = 0
                continue

        if not norm:
            continue

        if in_use:
            if ";" in norm:
                in_use = False
            continue

        if USE_IMPORT_RE.match(norm):
            if ";" not in norm:
                in_use = True
            continue

        if PURE_PUNCT_RE.match(norm):
            continue

        result.append(CodeLine(line_no=line_no, text=norm))

    return result


def discover_files_fs(
    roots: Sequence[str],
    *,
    base_dir: Path,
    include_tests: bool,
    cwd: Path | None = None,
) -> dict[str, str]:
    """Read all `.rs` files under `roots` from the filesystem."""
    resolve_dir = cwd if cwd is not None else base_dir
    base_resolved = base_dir.resolve()
    files: dict[str, str] = {}
    for root_str in roots:
        root_path = Path(root_str)
        if not root_path.is_absolute():
            root_path = resolve_dir / root_path
        if not root_path.exists():
            continue
        if root_path.is_file():
            candidates: Iterable[Path] = [root_path] if root_path.suffix == ".rs" else []
        else:
            candidates = _walk_rs_files(root_path)
        root_resolved = root_path.resolve()
        for path in candidates:
            path_resolved = path.resolve()
            try:
                rel = path_resolved.relative_to(base_resolved).as_posix()
                test_check_path = rel
            except ValueError:
                rel = path.as_posix()
                if root_path.is_dir():
                    test_check_path = path_resolved.relative_to(root_resolved).as_posix()
                else:
                    test_check_path = path.name
            if not include_tests and is_test_path(test_check_path):
                continue
            try:
                files[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return dict(sorted(files.items()))


def _walk_rs_files(root: Path) -> list[Path]:
    """Walk `root` for `.rs` files, skipping `target` and hidden VCS dirs."""
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in ("target", ".git")
        )
        for fname in sorted(filenames):
            if fname.endswith(".rs"):
                found.append(Path(dirpath) / fname)
    return found


def _run_git(args: Sequence[str], *, cwd: Path) -> bytes:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {err}")
    return proc.stdout


def discover_files_git(
    ref: str,
    roots: Sequence[str],
    *,
    repo_root: Path,
    include_tests: bool,
    cwd: Path | None = None,
) -> dict[str, str]:
    """Read all `.rs` files under `roots` at git revision `ref` in one batch."""
    # Verify ref resolves to a tree.
    _run_git(["rev-parse", "--verify", f"{ref}^{{tree}}"], cwd=repo_root)

    resolve_dir = cwd if cwd is not None else repo_root
    repo_resolved = repo_root.resolve()
    rel_roots: list[str] = []
    for r in roots:
        p = Path(r)
        candidate = p if p.is_absolute() else (resolve_dir / p)
        try:
            rel_root = candidate.resolve(strict=False).relative_to(repo_resolved).as_posix()
        except ValueError as exc:
            raise RuntimeError(f"root {r!r} is outside git repository {repo_root}") from exc
        if rel_root != ".":
            rel_roots.append(rel_root)

    ls_args = ["ls-tree", "-r", "--name-only", "-z", ref]
    if rel_roots:
        ls_args.extend(["--", *rel_roots])
    raw_names = _run_git(ls_args, cwd=repo_root)
    paths = [
        p
        for p in raw_names.decode("utf-8", errors="replace").split("\0")
        if p.endswith(".rs") and (include_tests or not is_test_path(p))
    ]
    paths.sort()
    if not paths:
        return {}

    # Batch-read all blobs with a single `git cat-file --batch` invocation.
    batch_input = "".join(f"{ref}:{p}\n" for p in paths).encode("utf-8")
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=repo_root,
        input=batch_input,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git cat-file --batch failed: {err}")

    out = proc.stdout
    pos = 0
    files: dict[str, str] = {}
    for p in paths:
        nl = out.index(b"\n", pos)
        header = out[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        parts = header.split()
        if len(parts) >= 2 and parts[1] == "missing":
            continue
        size = int(parts[2])
        content = out[pos : pos + size]
        pos += size + 1  # trailing newline after blob payload
        files[p] = content.decode("utf-8", errors="replace")
    return files


def _merge_matches(
    matches: Iterable[tuple[int, int]],
    lines_a: Sequence[CodeLine],
    lines_b: Sequence[CodeLine],
    window: int,
) -> tuple[DupSpan, ...]:
    """Merge overlapping/adjacent matching windows on the same diagonal."""
    by_diag: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for pos_a, pos_b in matches:
        by_diag[pos_a - pos_b].append((pos_a, pos_b))

    spans: list[DupSpan] = []
    for diag_matches in by_diag.values():
        diag_matches.sort()
        cur_start_a, cur_start_b = diag_matches[0]
        cur_end_a = cur_start_a + window
        cur_end_b = cur_start_b + window
        cur_windows = 1

        for pos_a, pos_b in diag_matches[1:]:
            if pos_a <= cur_end_a:
                cur_end_a = max(cur_end_a, pos_a + window)
                cur_end_b = max(cur_end_b, pos_b + window)
                cur_windows += 1
            else:
                spans.append(
                    DupSpan(
                        a_start_line=lines_a[cur_start_a].line_no,
                        a_end_line=lines_a[cur_end_a - 1].line_no,
                        b_start_line=lines_b[cur_start_b].line_no,
                        b_end_line=lines_b[cur_end_b - 1].line_no,
                        norm_lines=cur_end_a - cur_start_a,
                        windows=cur_windows,
                    )
                )
                cur_start_a, cur_start_b = pos_a, pos_b
                cur_end_a = pos_a + window
                cur_end_b = pos_b + window
                cur_windows = 1

        spans.append(
            DupSpan(
                a_start_line=lines_a[cur_start_a].line_no,
                a_end_line=lines_a[cur_end_a - 1].line_no,
                b_start_line=lines_b[cur_start_b].line_no,
                b_end_line=lines_b[cur_end_b - 1].line_no,
                norm_lines=cur_end_a - cur_start_a,
                windows=cur_windows,
            )
        )

    spans.sort(key=lambda s: (-s.windows, -s.norm_lines, s.a_start_line, s.b_start_line))
    return tuple(spans)


def analyze_files(
    files: dict[str, str],
    *,
    window: int = 12,
    min_windows: int = 3,
    include_tests: bool = False,
    same_file: bool = False,
) -> list[PairReport]:
    """Find duplicate window pairs across the given `{path: source}` mapping."""
    if window < 1:
        raise ValueError("window must be >= 1")
    if min_windows < 1:
        raise ValueError("min_windows must be >= 1")

    paths = sorted(files.keys())
    norm_files: list[list[CodeLine]] = [
        normalize_source(files[p], include_tests=include_tests) for p in paths
    ]

    buckets: dict[bytes, list[tuple[int, int]]] = defaultdict(list)
    for file_idx, code_lines in enumerate(norm_files):
        n = len(code_lines)
        if n < window:
            continue
        texts = [cl.text for cl in code_lines]
        for start in range(n - window + 1):
            chunk = "\n".join(texts[start : start + window]).encode("utf-8")
            digest = hashlib.blake2b(chunk, digest_size=16).digest()
            buckets[digest].append((file_idx, start))

    pair_matches: dict[tuple[int, int], set[tuple[int, int]]] = defaultdict(set)
    for occs in buckets.values():
        if len(occs) < 2:
            continue
        occ_count = len(occs)
        for i in range(occ_count):
            fa, pa = occs[i]
            for j in range(i + 1, occ_count):
                fb, pb = occs[j]
                if fa == fb:
                    if not same_file or abs(pa - pb) < window:
                        continue
                    pos_pair = (pa, pb) if pa < pb else (pb, pa)
                    pair_matches[(fa, fb)].add(pos_pair)
                elif fa < fb:
                    pair_matches[(fa, fb)].add((pa, pb))
                else:
                    pair_matches[(fb, fa)].add((pb, pa))

    reports: list[PairReport] = []
    for (fa, fb), matches in pair_matches.items():
        if len(matches) < min_windows:
            continue
        spans = _merge_matches(matches, norm_files[fa], norm_files[fb], window)
        total_norm_lines = sum(s.norm_lines for s in spans)
        reports.append(
            PairReport(
                file_a=paths[fa],
                file_b=paths[fb],
                windows=len(matches),
                norm_lines=total_norm_lines,
                spans=spans,
            )
        )

    reports.sort(key=lambda r: (-r.windows, -r.norm_lines, r.file_a, r.file_b))
    return reports


def diff_reports(
    base_reports: Sequence[PairReport],
    head_reports: Sequence[PairReport],
    *,
    min_windows: int = 3,
) -> list[PairReport]:
    """Return pairs newly introduced or grown between `base_reports` and `head_reports`."""
    base_by_pair: dict[tuple[str, str], int] = {
        (r.file_a, r.file_b): r.windows for r in base_reports
    }
    grown: list[PairReport] = []
    for r in head_reports:
        if r.windows < min_windows:
            continue
        prev = base_by_pair.get((r.file_a, r.file_b), 0)
        if r.windows > prev:
            delta = r.windows - prev
            status = "new" if prev == 0 else "grown"
            grown.append(
                PairReport(
                    file_a=r.file_a,
                    file_b=r.file_b,
                    windows=r.windows,
                    norm_lines=r.norm_lines,
                    spans=r.spans,
                    status=status,
                    prev_windows=prev,
                    delta_windows=delta,
                )
            )
    grown.sort(
        key=lambda r: (
            -(r.delta_windows or 0),
            -r.windows,
            -r.norm_lines,
            r.file_a,
            r.file_b,
        )
    )
    return grown


def parse_diff_spec(spec: str, *, repo_root: Path) -> tuple[str, str | None]:
    """Parse `BASE..HEAD`, `BASE...HEAD`, `BASE..`, or `BASE`.

    Returns `(base_ref, head_ref)` where `head_ref is None` means the working tree.
    """
    if "..." in spec:
        left, right = spec.split("...", 1)
        head_ref = right or "HEAD"
        merge_base = _run_git(["merge-base", left, head_ref], cwd=repo_root).decode().strip()
        return merge_base, head_ref
    if ".." in spec:
        left, right = spec.split("..", 1)
        if not left:
            raise ValueError(f"invalid --diff range {spec!r}: missing base revision")
        return left, (right if right else None)
    return spec, None


def format_text_report(
    reports: Sequence[PairReport],
    *,
    total_pairs: int,
    files_scanned: int,
    window: int,
    min_windows: int,
    roots: Sequence[str],
    diff_info: tuple[str, str] | None = None,
) -> str:
    """Format duplicate pair results for human-readable terminal output."""
    lines: list[str] = []
    roots_str = ", ".join(roots)
    if diff_info is not None:
        base_label, head_label = diff_info
        lines.append(
            f"Duplication diff ({base_label}..{head_label}) "
            f"[window={window}, min_windows={min_windows}, files={files_scanned}, roots={roots_str}]"
        )
        if not reports:
            lines.append("No new or grown cross-file duplicate pairs found.")
            return "\n".join(lines)
        lines.append(
            f"Found {total_pairs} new/grown pair(s) (showing {len(reports)}):"
        )
        lines.append("")
        lines.append(f"{'STATUS':<8} {'DELTA':>6} {'WIN':>6} {'LINES':>6} {'SPANS':>5}  PAIR")
        for r in reports:
            tag = "NEW" if r.status == "new" else "GROWN"
            delta_str = f"+{r.delta_windows}"
            lines.append(
                f"{tag:<8} {delta_str:>6} {r.windows:>6} {r.norm_lines:>6} {len(r.spans):>5}  "
                f"{r.file_a} <-> {r.file_b}"
            )
            for s in r.spans[:3]:
                lines.append(
                    f"         L{s.a_start_line}-L{s.a_end_line} <-> "
                    f"L{s.b_start_line}-L{s.b_end_line} ({s.windows}w, {s.norm_lines}L)"
                )
            if len(r.spans) > 3:
                lines.append(f"         ... +{len(r.spans) - 3} more span(s)")
    else:
        lines.append(
            f"Duplication report "
            f"[window={window}, min_windows={min_windows}, files={files_scanned}, roots={roots_str}]"
        )
        if not reports:
            lines.append("No duplicate pairs found.")
            return "\n".join(lines)
        lines.append(f"Found {total_pairs} pair(s) (showing {len(reports)}):")
        lines.append("")
        lines.append(f"{'WIN':>6} {'LINES':>6} {'SPANS':>5}  PAIR")
        for r in reports:
            lines.append(
                f"{r.windows:>6} {r.norm_lines:>6} {len(r.spans):>5}  "
                f"{r.file_a} <-> {r.file_b}"
            )
            for s in r.spans[:3]:
                lines.append(
                    f"       L{s.a_start_line}-L{s.a_end_line} <-> "
                    f"L{s.b_start_line}-L{s.b_end_line} ({s.windows}w, {s.norm_lines}L)"
                )
            if len(r.spans) > 3:
                lines.append(f"       ... +{len(r.spans) - 3} more span(s)")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Detect cross-file Rust code duplication using normalized sliding windows."
    )
    parser.add_argument(
        "roots",
        nargs="*",
        default=list(DEFAULT_ROOTS),
        help="Root directories or files to scan (default: kernel modules abi)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=12,
        help="Number of normalized code lines per sliding window (default: 12)",
    )
    parser.add_argument(
        "--min-windows",
        type=int,
        default=3,
        help="Minimum matching windows required to report a file pair (default: 3)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=30,
        help="Maximum number of pairs to display; 0 shows all (default: 30)",
    )
    parser.add_argument(
        "--include-tests",
        dest="include_tests",
        action="store_true",
        default=False,
        help="Include tests.rs, tests/ files, and #[cfg(test)] items",
    )
    parser.add_argument(
        "--no-tests",
        dest="include_tests",
        action="store_false",
        help="Exclude test files and #[cfg(test)] items (default)",
    )
    parser.add_argument(
        "--same-file",
        action="store_true",
        default=False,
        help="Also report non-overlapping duplicate windows within the same file",
    )
    parser.add_argument(
        "--diff",
        metavar="BASE..HEAD",
        default=None,
        help=(
            "Compare HEAD (or working tree for BASE.. / BASE) against BASE and "
            "report only newly introduced or grown duplicate pairs"
        ),
    )
    parser.add_argument(
        "--fail-on-new",
        action="store_true",
        default=False,
        help="Exit non-zero if --diff reports any new or grown duplicate pairs",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.window < 1:
        parser.error("--window must be >= 1")
    if args.min_windows < 1:
        parser.error("--min-windows must be >= 1")
    if args.top < 0:
        parser.error("--top must be >= 0")
    if args.fail_on_new and not args.diff:
        parser.error("--fail-on-new requires --diff")

    cwd = Path.cwd()
    diff_info: tuple[str, str] | None = None

    if args.diff is not None:
        try:
            repo_root = Path(
                _run_git(["rev-parse", "--show-toplevel"], cwd=cwd).decode().strip()
            )
            base_ref, head_ref = parse_diff_spec(args.diff, repo_root=repo_root)
            base_files = discover_files_git(
                base_ref,
                args.roots,
                repo_root=repo_root,
                include_tests=args.include_tests,
                cwd=cwd,
            )
            if head_ref is None:
                head_files = discover_files_fs(
                    args.roots,
                    base_dir=repo_root,
                    include_tests=args.include_tests,
                    cwd=cwd,
                )
                head_label = "WORKTREE"
            else:
                head_files = discover_files_git(
                    head_ref,
                    args.roots,
                    repo_root=repo_root,
                    include_tests=args.include_tests,
                    cwd=cwd,
                )
                head_label = head_ref
        except (RuntimeError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        # Use min_windows=1 on base so a pair that grew from 2 -> 3 shows prev=2 (+1)
        # rather than falsely appearing as brand-new from 0 -> 3.
        base_reports = analyze_files(
            base_files,
            window=args.window,
            min_windows=1,
            include_tests=args.include_tests,
            same_file=args.same_file,
        )
        head_reports = analyze_files(
            head_files,
            window=args.window,
            min_windows=args.min_windows,
            include_tests=args.include_tests,
            same_file=args.same_file,
        )
        all_reports = diff_reports(
            base_reports, head_reports, min_windows=args.min_windows
        )
        files_scanned = len(head_files)
        diff_info = (base_ref, head_label)
    else:
        files = discover_files_fs(
            args.roots,
            base_dir=cwd,
            include_tests=args.include_tests,
        )
        all_reports = analyze_files(
            files,
            window=args.window,
            min_windows=args.min_windows,
            include_tests=args.include_tests,
            same_file=args.same_file,
        )
        files_scanned = len(files)

    shown = all_reports if args.top == 0 else all_reports[: args.top]

    if args.json:
        payload: dict[str, object] = {
            "window": args.window,
            "min_windows": args.min_windows,
            "include_tests": args.include_tests,
            "same_file": args.same_file,
            "roots": list(args.roots),
            "files_scanned": files_scanned,
            "total_pairs": len(all_reports),
            "diff": (
                {"base": diff_info[0], "head": diff_info[1]}
                if diff_info is not None
                else None
            ),
            "pairs": [r.to_dict() for r in shown],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(
            format_text_report(
                shown,
                total_pairs=len(all_reports),
                files_scanned=files_scanned,
                window=args.window,
                min_windows=args.min_windows,
                roots=args.roots,
                diff_info=diff_info,
            )
        )

    if args.fail_on_new and all_reports:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
