# Rust idioms for hk: what pays off in LOC

Idioms (stable Rust, edition 2024) that cut boilerplate in the kernel crate.
Phase S1 items (struct-update defaults in `user/`, shared `util/bytes` LE/BE/NE
readers on `first_chunk`, `#[diagnostic::on_unimplemented]` on `util/pod`,
`current_mm()`, and single-pass `update_all_vma_flags`) are complete; only the
optional `is_multiple_of` readability pass and phase S2 comment cleanup remain.

## Remaining items

| # | Item | Lines saved | Risk | Prio |
|---|------|-------------|------|------|
| 8 | `is_multiple_of` for `% a == 0` | none | none | low |

---

## 8. `is_multiple_of` (1.87)

`% a == 0` sites and `& (PAGE_SIZE - 1) != 0` tests in mm/ remain.
Readability only, no LOC change. Hand-rolled
round-ups are gone, except `mm/heap.rs round_up` (run-time power-of-two
alignment on the allocation path: a mask, not a division), the wrapping
`mm/syscall.rs page_align` (Linux PAGE_ALIGN) and `mm/huge_page.rs` (mask
helpers next to their align-down twins).

## Comment LOC (not idioms; ROADMAP S2)

- `// =====` banner lines and `/// # Arguments` / `/// # Returns` sections
  on `sys_*` fns. These are the largest pure-comment LOC sinks; STYLE.md says
  comments should say why.
