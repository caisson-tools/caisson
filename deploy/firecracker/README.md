# Caisson Firecracker MicroVM Sandbox Backend (E3-4)

Bare-metal KVM microVM execution backend for Caisson's verification worker (`CAISSON_SANDBOX_BACKEND=firecracker`).

## Architecture & Security Invariants

1. **Zero Network Egress by Construction:** Every microVM boots with `"network-interfaces": []` — no virtio-net NIC exists inside the guest kernel.
2. **Pre-Warmed Read-Only Rootfs (`vda`):** Alpine/Debian verifier image with Lean 4 / Comparator / Python / Node pre-installed and mounted read-only.
3. **Zero-Copy Shared Mathlib Cache (`vdc`):** Pinned Mathlib `.olean` build tree packaged into a read-only ext4 image (`mathlib.ext4`), shared across concurrent microVMs via the host Linux page cache.
4. **Ephemeral Per-Run Work Disk (`vdb`):** Bounded 512 MiB ext4 image populated with `/input` via `mke2fs -d` (no root mount required), receiving `/output/result.json` extracted via `debugfs`, then deleted immediately on exit.
5. **Defense in Depth:** Firecracker Jailer (`--uid 65532 --gid 65532 --new-pid-ns --cgroup-version 2`), `--seccomp-level 2`, `smt: false`, and per-drive IOPS/bandwidth rate limiters.

## Unit Economics Target (`< $0.09 / verified artifact`)

- Reference bare-metal KVM node: 16 vCPU / 64 GiB RAM (`~$220/mo`, e.g., Hetzner AX52 / Bare Metal).
- Concurrency density: 8 concurrent `2 vCPU / 4 GiB` microVMs per node.
- At 25% utilization, 12s avg run + 0.25s boot, 70% pass rate, 1.35x safety buffer + $0.04 control-plane overhead: **~$0.041 / verified artifact** (more than 2x below the `$0.09` target).

## Host Provisioning

```bash
# 1. Build pre-warmed verifier rootfs ext4
sudo ./deploy/firecracker/build-rootfs.sh /opt/caisson/firecracker/rootfs-verifier.ext4

# 2. Build read-only Mathlib ext4 image for your pinned environment_lock_hash
sudo ./deploy/firecracker/build-mathlib-ext4.sh /data/env_cache/<lock_hash> /data/env_cache/<lock_hash>/mathlib.ext4

# 3. Enable Firecracker backend in worker environment
export CAISSON_SANDBOX_BACKEND=firecracker
export CAISSON_FC_KERNEL=/opt/caisson/firecracker/vmlinux.bin
export CAISSON_FC_ROOTFS=/opt/caisson/firecracker/rootfs-verifier.ext4
export CAISSON_FC_MATHLIB_EXT4=/data/env_cache/<lock_hash>/mathlib.ext4
export CAISSON_WORKER_CONCURRENCY=8
```
