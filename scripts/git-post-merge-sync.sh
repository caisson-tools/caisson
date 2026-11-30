#!/usr/bin/env bash
# scripts/git-post-merge-sync.sh
# Mirrors verified `main` commits from the self-assembly bare Git repository
# to a configurable remote GitHub `staging` branch (CAISSON_STAGING_REMOTE).
# HARD GUARDRAIL: Refuses to ever push to production, prod, main, or master.
#
# Usage:
#   CAISSON_STAGING_REMOTE=git@github.com:org/caisson.git \
#     scripts/git-post-merge-sync.sh /data/repos/caisson-self-assembly.git [commit_sha]

set -euo pipefail

BARE_REPO="${1:-}"
COMMIT_SHA="${2:-HEAD}"
REMOTE_URL="${CAISSON_STAGING_REMOTE:-}"
TARGET_BRANCH="${CAISSON_STAGING_BRANCH:-staging}"

if [[ -z "$BARE_REPO" ]]; then
  echo '{"ok":false,"error":"Usage: git-post-merge-sync.sh <bare_repo_dir> [commit_sha]"}' >&2
  exit 2
fi

if [[ ! -d "$BARE_REPO" ]]; then
  echo "{\"ok\":false,\"error\":\"Bare repository not found: ${BARE_REPO}\"}" >&2
  exit 2
fi

# Hard safety block: NEVER push automatically to production or main/master
case "${TARGET_BRANCH,,}" in
  main|master|prod|production|release|release/*)
    echo "{\"ok\":false,\"error\":\"REFUSED: post-merge sync may NEVER push to protected branch '${TARGET_BRANCH}'\"}" >&2
    exit 3
    ;;
esac

if [[ -z "$REMOTE_URL" ]]; then
  echo "{\"ok\":true,\"skipped\":true,\"reason\":\"CAISSON_STAGING_REMOTE not configured\",\"branch\":\"${TARGET_BRANCH}\"}"
  exit 0
fi

RESOLVED_SHA="$(git --git-dir="$BARE_REPO" rev-parse --verify "${COMMIT_SHA}^{commit}")"

PUSH_FLAGS=(--atomic)
if [[ "${CAISSON_STAGING_FORCE_WITH_LEASE:-0}" == "1" ]]; then
  PUSH_FLAGS+=(--force-with-lease)
fi

git --git-dir="$BARE_REPO" push "${PUSH_FLAGS[@]}" "$REMOTE_URL" "${RESOLVED_SHA}:refs/heads/${TARGET_BRANCH}"

echo "{\"ok\":true,\"synced\":true,\"commit_sha\":\"${RESOLVED_SHA}\",\"target_branch\":\"${TARGET_BRANCH}\",\"timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}"
