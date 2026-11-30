#!/usr/bin/env bash
# deploy/firecracker/build-mathlib-ext4.sh
# Packages a pinned Mathlib .olean cache directory into a shared read-only ext4 image
# for zero-copy host page-cache sharing across concurrent Firecracker microVMs.
set -euo pipefail

CACHE_DIR="${1:?Usage: build-mathlib-ext4.sh <mathlib_cache_dir> <output_ext4_path>}"
OUT_IMG="${2:?Usage: build-mathlib-ext4.sh <mathlib_cache_dir> <output_ext4_path>}"

if [ ! -d "$CACHE_DIR" ]; then
  echo "Error: cache directory not found: $CACHE_DIR" >&2
  exit 1
fi

# Size image to 115% of source directory + 64 MiB ext4 metadata headroom
SRC_MIB="$(du -sm "$CACHE_DIR" | awk '{print $1}')"
IMG_MIB="$(( (SRC_MIB * 115) / 100 + 64 ))"

mkdir -p "$(dirname "$OUT_IMG")"
rm -f "$OUT_IMG"
truncate -s "${IMG_MIB}M" "$OUT_IMG"
mke2fs -t ext4 -q -F -O ^has_journal -d "$CACHE_DIR" "$OUT_IMG"
tune2fs -O read-only "$OUT_IMG" >/dev/null 2>&1 || true
chmod 0444 "$OUT_IMG"

echo "[firecracker] Built read-only Mathlib ext4 image: $OUT_IMG (${IMG_MIB} MiB from ${SRC_MIB} MiB source)"
