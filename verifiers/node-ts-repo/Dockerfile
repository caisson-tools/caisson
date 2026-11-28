# verifiers/node-ts-repo/Dockerfile
# Canonical BYOV oci_container verifier for Caisson merge_target = 'repo_root' (Doc 04 v1.1 + Decision 13).
# Build & pin immutable digest before registering workspace:
#   docker build -t caisson/verifier-node-ts-repo:v1 verifiers/node-ts-repo
#   docker inspect --format='{{index .RepoDigests 0}}' caisson/verifier-node-ts-repo:v1

FROM node:22-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 make g++ git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /verifier /work/input /work/env_cache /work/tmp /work/output \
    && chown -R 65532:65532 /work

COPY verify.mjs /verifier/verify.mjs
RUN chmod 555 /verifier/verify.mjs

ENV HOME=/work/tmp \
    NPM_CONFIG_CACHE=/work/tmp/.npm \
    NODE_ENV=test

USER 65532:65532
ENTRYPOINT ["node", "/verifier/verify.mjs"]
