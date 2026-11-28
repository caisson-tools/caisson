#!/usr/bin/env bash
# scripts/warm-mathlib-cache.sh
# Pre-populates the shared read-only Mathlib `.olean` cache volume for any pinned
# `lean-toolchain` + `lake-manifest.json` pair (Doc 04 §4 & Workstream E1).
#
# Usage:
#   scripts/warm-mathlib-cache.sh --toolchain ./env/lean-toolchain --manifest ./env/lake-manifest.json \
#       [--cache-root ./data/env_cache] [--modal-volume caisson-mathlib-cache]

set -euo pipefail

TOOLCHAIN_FILE=""
MANIFEST_FILE=""
CACHE_ROOT="${ENV_CACHE_ROOT:-./data/env_cache}"
MODAL_VOLUME=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --toolchain) TOOLCHAIN_FILE="$2"; shift 2 ;;
    --manifest) MANIFEST_FILE="$2"; shift 2 ;;
    --cache-root) CACHE_ROOT="$2"; shift 2 ;;
    --modal-volume) MODAL_VOLUME="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$TOOLCHAIN_FILE" || -z "$MANIFEST_FILE" ]]; then
  echo "Usage: $0 --toolchain <lean-toolchain> --manifest <lake-manifest.json> [--cache-root ./data/env_cache] [--modal-volume caisson-mathlib-cache]" >&2
  exit 2
fi

if [[ ! -f "$TOOLCHAIN_FILE" || ! -f "$MANIFEST_FILE" ]]; then
  echo "Error: toolchain or manifest file not found." >&2
  exit 1
fi

# Compute exact deterministic environment_lock_hash matching caisson-lean precheck & server:
# sha256(trim(lean-toolchain) + "\n" + raw(lake-manifest.json))
LOCK_HASH="$(python3 - "$TOOLCHAIN_FILE" "$MANIFEST_FILE" <<'PY'
import hashlib, sys
tc = open(sys.argv[1], "r", encoding="utf-8").read().strip().encode("utf-8")
mf = open(sys.argv[2], "rb").read()
h = hashlib.sha256()
h.update(tc)
h.update(b"\n")
h.update(mf)
print(h.hexdigest())
PY
)"

TARGET_DIR="${CACHE_ROOT}/${LOCK_HASH}/mathlib"
echo "[warm-cache] Pinned toolchain : $(tr -d '\r\n' < "$TOOLCHAIN_FILE")"
echo "[warm-cache] Lock hash        : ${LOCK_HASH}"
echo "[warm-cache] Target directory : ${TARGET_DIR}"

if [[ -d "$TARGET_DIR" && -f "${CACHE_ROOT}/${LOCK_HASH}/cache-manifest.json" ]]; then
  echo "[warm-cache] Cache already populated for ${LOCK_HASH}; skipping download."
else
  TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/caisson-warm-XXXXXX")"
  trap 'rm -rf "$TMP_WORK"' EXIT

  cp "$TOOLCHAIN_FILE" "${TMP_WORK}/lean-toolchain"
  cp "$MANIFEST_FILE" "${TMP_WORK}/lake-manifest.json"

  cat > "${TMP_WORK}/lakefile.toml" <<'EOF'
name = "caisson_cache_warmer"
defaultTargets = ["Warm"]

[[require]]
name = "mathlib"
scope = "leanprover-community"

[[lean_lib]]
name = "Warm"
EOF
  printf 'import Mathlib.Data.Nat.Prime.Basic\n' > "${TMP_WORK}/Warm.lean"

  echo "[warm-cache] Fetching prebuilt Mathlib .olean cache via lake exe cache get..."
  (
    cd "$TMP_WORK"
    lake exe cache get
  )

  if [[ -d "${CACHE_ROOT}/${LOCK_HASH}" ]]; then
    chmod -R u+w "${CACHE_ROOT}/${LOCK_HASH}" || true
  fi
  mkdir -p "$TARGET_DIR"

  shopt -s nullglob
  COPIED_LIBS=0
  for pkg_lib in "${TMP_WORK}"/.lake/packages/*/.lake/build/lib/lean "${TMP_WORK}"/.lake/packages/*/.lake/build/lib; do
    if [[ -d "$pkg_lib" ]]; then
      cp -rn "$pkg_lib"/. "$TARGET_DIR"/ 2>/dev/null || cp -r "$pkg_lib"/. "$TARGET_DIR"/
      COPIED_LIBS=$((COPIED_LIBS + 1))
    fi
  done

  OLEAN_COUNT="$(find "$TARGET_DIR" -name '*.olean' | wc -l | tr -d ' ')"
  cat > "${CACHE_ROOT}/${LOCK_HASH}/cache-manifest.json" <<EOF
{
  "environment_lock_hash": "${LOCK_HASH}",
  "lean_toolchain": "$(tr -d '\r\n' < "$TOOLCHAIN_FILE")",
  "copied_package_libs": ${COPIED_LIBS},
  "olean_count": ${OLEAN_COUNT},
  "warmed_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF

  chmod -R a-w "${CACHE_ROOT}/${LOCK_HASH}"
  echo "[warm-cache] Populated ${OLEAN_COUNT} .olean files into read-only cache ${TARGET_DIR}"
fi

if [[ -n "$MODAL_VOLUME" ]]; then
  echo "[warm-cache] Syncing ${CACHE_ROOT}/${LOCK_HASH} -> Modal volume '${MODAL_VOLUME}'..."
  modal volume put "$MODAL_VOLUME" "${CACHE_ROOT}/${LOCK_HASH}" "/${LOCK_HASH}"
  echo "[warm-cache] Modal volume sync complete."
fi
