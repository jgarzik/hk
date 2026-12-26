#!/bin/bash
#
# unsafe use per source directory (kernel/, modules/ and user/; doc/UNSAFE.md):
# unsafe blocks, unsafe fns, unsafe impls, and how many blocks and impls
# have a `// SAFETY:` comment above them (walking contiguous comment/attribute
# lines plus the enclosing expression head).
#
# With --check the exit status is 1 unless every block and impl has its
# comment and no `static mut` exists (the gate's and CI's rule).
#
# Usage: tools/unsafe-stats.sh [--check]   (or make unsafe-stats,
#        make unsafe-check)

cd "$(dirname "$0")/.." || exit 1

out=$(find abi kernel modules user -name '*.rs' |
    sort | xargs awk '
    FNR == 1 {
        # Track recent lines (ring of last 12 lines) to handle multi-line
        # `// SAFETY:` blocks and outer-statement `SAFETY:` comments without
        # falsely counting unrelated earlier comments.
        nwin = 0
        for (k = 0; k < 12; k++) win[k] = ""
    }
    function has_safety(cur,   k, s, code, code_seen) {
        if (cur ~ /SAFETY/) return 1
        code_seen = 0
        for (k = nwin - 1; k >= 0; k--) {
            s = win[k]
            if (s ~ /SAFETY/) return 1
            if (s ~ /^[ \t]*(\/\/|#\[|$)/) continue
            # Strip trailing inline comments before checking statement boundaries.
            code = s
            sub(/\/\/.*/, "", code)
            # Allow up to 3 enclosing expression lines (e.g. `let x =`, `match`,
            # `.then(||`, multi-line call arguments) between `// SAFETY:` and
            # `unsafe {` / `unsafe impl`.
            if (code ~ /[;{}][ \t]*$/) break
            code_seen++
            if (code_seen > 3) break
        }
        return 0
    }
    {
        d = FILENAME
        if (d ~ /^abi\//) {
            d = "abi"
        } else if (d ~ /^kernel\//) {
            sub(/^kernel\//, "", d)
            if (d ~ /\//) {
                split(d, a, "/")
                d = a[1]
                if (d == "arch" && a[2] !~ /\.rs$/) d = d "/" a[2]
            } else {
                d = "(kernel top)"
            }
        } else if (d ~ /^modules\//) {
            split(d, a, "/")
            d = "modules/" a[2]
        } else if (d ~ /^user\//) {
            split(d, a, "/")
            d = "user/" a[2]
        }
        line = $0
        sub(/\/\/.*/, "", line)
        ok = has_safety($0)
        n = gsub(/unsafe[ \t]*\{/, "&", line)
        blk[d] += n
        if (n && ok) doc[d] += n
        if (line ~ /unsafe[ \t]+(extern[ \t]+"[^"]*"[ \t]+)?fn[ \t]/) fn_[d]++
        if (line ~ /unsafe[ \t]+impl/) {
            imp[d]++
            if (ok) doc[d]++
        }
        dirs[d] = 1
        if (nwin < 12) {
            win[nwin++] = $0
        } else {
            for (k = 0; k < 11; k++) win[k] = win[k + 1]
            win[11] = $0
        }
    }
    END {
        for (d in dirs) {
            if (!(blk[d] + fn_[d] + imp[d])) continue
            t = blk[d] + imp[d]
            printf "%-18s %7d %7d %7d %8d%%\n", d, blk[d], fn_[d], imp[d], t ? 100 * doc[d] / t : 100
            B += blk[d]; F += fn_[d]; I += imp[d]; D += doc[d]
        }
        printf "%-18s %7d %7d %7d %8d%%\n", "TOTAL", B, F, I, (B + I) ? 100 * D / (B + I) : 100
    }')

printf "%-18s %7s %7s %7s %9s\n" dir blocks fns impls SAFETY%
grep -v '^TOTAL' <<< "$out" | sort -k2 -rn
total=$(grep '^TOTAL' <<< "$out")
muts=$(grep -rn --include=*.rs -E "^([^/]*[^/'])?\bstatic mut\b" abi kernel modules user)
nmut=$(grep -c . <<< "$muts")
echo "$total"
printf "static mut: %d\n" "$nmut"

[ "${1:-}" = --check ] || exit 0
rc=0
if [ "$(awk '{print $NF}' <<< "$total")" != "100%" ]; then
    echo "unsafe-check: an unsafe block or impl has no // SAFETY: comment"
    rc=1
fi
if [ "$nmut" -ne 0 ]; then
    echo "unsafe-check: static mut (doc/UNSAFE.md rule 6):"
    echo "$muts"
    rc=1
fi
exit $rc
