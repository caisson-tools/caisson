#!/usr/bin/env bash
# deploy/firecracker/build-rootfs.sh
# Builds a pre-warmed read-only ext4 Firecracker verifier rootfs from the Caisson math-lean4 Docker image.
set -euo pipefail

OUT_IMG="${1:-/opt/caisson/firecracker/rootfs-verifier.ext4}"
ROOTFS_SIZE_MIB="${CAISSON_FC_ROOTFS_MIB:-2048}"
IMAGE_TAG="${CAISSON_VERIFIER_IMAGE:-caisson-math-lean4:v1}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[firecracker] Exporting verifier image $IMAGE_TAG into staging rootfs..."
CID="$(docker create "$IMAGE_TAG" /bin/true)"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true; rm -rf "$TMP_DIR"' EXIT
docker export "$CID" | tar -C "$TMP_DIR" -xf -

install -m 0755 "$SCRIPT_DIR/guest-init.sh" "$TMP_DIR/sbin/caisson-guest-init"
mkdir -p "$TMP_DIR/work/input" "$TMP_DIR/work/output" "$TMP_DIR/work/env_cache" "$TMP_DIR/work/tmp" "$TMP_DIR/mnt/work"

# Ensure unprivileged verifier user (65532:65532) exists
if ! grep -q ':65532:' "$TMP_DIR/etc/passwd" 2>/dev/null; then
  echo 'verifier:x:65532:65532:Caisson Verifier:/work:/bin/sh' >> "$TMP_DIR/etc/passwd"
fi
if ! grep -q ':65532:' "$TMP_DIR/etc/group" 2>/dev/null; then
  echo 'verifier:x:65532:' >> "$TMP_DIR/etc/group"
fi

mkdir -p "$(dirname "$OUT_IMG")"
rm -f "$OUT_IMG"
truncate -s "${ROOTFS_SIZE_MIB}M" "$OUT_IMG"
mke2fs -t ext4 -q -F -d "$TMP_DIR" "$OUT_IMG"
e2fsck -fy "$OUT_IMG" || true

echo "[firecracker] Built pre-warmed rootfs image: $OUT_IMG (${ROOTFS_SIZE_MIB} MiB)"
