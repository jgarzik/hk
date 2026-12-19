#!/bin/bash
# Stage the firmware named by r8169 in the module initramfs. Use the same
# directory precedence as kernel/hw/firmware.rs for each file format.
set -euo pipefail

src=$1
dest=$2/lib/firmware
release=$3
[[ -d "$src" ]] || { echo "Missing firmware directory $src" >&2; exit 1; }
table="$(dirname "$0")/../modules/net/r8169/regs.rs"
names=$(sed -nE 's@.*fw_name: Some\("(rtl_nic/[a-zA-Z0-9_-]+\.fw)"\).*@\1@p' "$table" | sort -u)
[[ -n "$names" ]] || { echo "No r8169 firmware names in $table" >&2; exit 1; }

stage() {
    local name=$1 suffix dir path
    for suffix in '' .zst .xz; do
        for dir in "updates/$release" updates "$release" .; do
            path="$src/$dir/$name$suffix"
            [[ -s "$path" && -f "$path" ]] || continue
            mkdir -p "$dest/rtl_nic"
            (
                # Match the kernel's 64 MiB limit even for compressed input.
                ulimit -f 65536
                case "$suffix" in
                    .zst) zstd -qdc -- "$path" ;;
                    .xz)  xz -dc -- "$path" ;;
                    '')   cat -- "$path" ;;
                esac
            ) > "$dest/$name"
            [[ -s "$dest/$name" ]] || { echo "Empty firmware $path" >&2; exit 1; }
            echo "Staged $path"
            return
        done
    done
}

while IFS= read -r name; do
    stage "$name"
done <<< "$names"
