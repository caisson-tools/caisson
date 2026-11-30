#!/bin/sh
# deploy/firecracker/guest-init.sh
# Minimal PID 1 guest init script baked into /sbin/caisson-guest-init inside the Firecracker rootfs.
# Mounts ephemeral work disk (/dev/vdb) and optional read-only Mathlib ext4 (/dev/vdc),
# drops privileges to UID/GID 65532, runs the verifier, flushes result.json, and halts cleanly.
set -eu

export PATH="/usr/local/bin:/usr/bin:/bin:/opt/elan/bin"

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o rw,nosuid,nodev,size=512m tmpfs /work/tmp

# Parse kernel cmdline arguments (caisson.verifier=..., caisson.mathlib_dev=...)
VERIFIER_KIND="math-lean4"
MATHLIB_DEV="none"
for arg in $(cat /proc/cmdline); do
  case "$arg" in
    caisson.verifier=*) VERIFIER_KIND="${arg#caisson.verifier=}" ;;
    caisson.mathlib_dev=*) MATHLIB_DEV="${arg#caisson.mathlib_dev=}" ;;
  esac
done

mkdir -p /mnt/work /work/input /work/output /work/env_cache
mount -t ext4 -o rw,nosuid,nodev /dev/vdb /mnt/work
mount --bind -o ro /mnt/work/input /work/input
mount --bind /mnt/work/output /work/output
chown 65532:65532 /work/output /work/tmp

if [ "$MATHLIB_DEV" != "none" ] && [ -b "$MATHLIB_DEV" ]; then
  mount -t ext4 -o ro,nosuid,nodev "$MATHLIB_DEV" /work/env_cache
fi

EXIT_CODE=0
if [ "$VERIFIER_KIND" = "node-ts-repo" ]; then
  su -s /bin/sh -c "node /opt/caisson/verifiers/node-ts-repo/verify.mjs" verifier || EXIT_CODE=$?
else
  su -s /bin/sh -c "python3 /opt/caisson/verifiers/math-lean4/run.py" verifier || EXIT_CODE=$?
fi

sync
umount /work/output /work/input /mnt/work || true
if [ "$MATHLIB_DEV" != "none" ]; then
  umount /work/env_cache || true
fi

# Emit marker for host diagnostics and power off cleanly via keyboard-controller reset (reboot=k)
echo "CAISSON_GUEST_EXIT=${EXIT_CODE}"
reboot -f
