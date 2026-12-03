# packs/foundry-evm/verifier/Dockerfile
# Single-stage zero-network OCI/Modal verifier for foundry-evm@v1 (U4-1).
# Pre-bakes Foundry (forge/cast), solc 0.8.28 binary (/usr/local/bin/solc),
# and an offline read-only forge-std cache (/opt/caisson-foundry/lib/forge-std).

FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Foundry (forge + cast) into /usr/local/bin
ENV FOUNDRY_DIR=/opt/foundry
RUN curl -fsSL https://foundry.paradigm.xyz | bash \
    && /opt/foundry/bin/foundryup \
    && install -m 0555 /opt/foundry/bin/forge /usr/local/bin/forge \
    && install -m 0555 /opt/foundry/bin/cast /usr/local/bin/cast \
    && rm -rf /opt/foundry

# Pre-bake offline forge-std library and warm solc 0.8.28 binary for zero-network runs
RUN mkdir -p /opt/caisson-foundry/lib /verifier /work/input /work/tmp /work/output \
    && git clone --depth 1 https://github.com/foundry-rs/forge-std.git /opt/caisson-foundry/lib/forge-std \
    && rm -rf /opt/caisson-foundry/lib/forge-std/.git \
    && mkdir -p /tmp/warm/src \
    && printf '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\nsolc = "0.8.28"\n' > /tmp/warm/foundry.toml \
    && printf '// SPDX-License-Identifier: MIT\npragma solidity 0.8.28;\ncontract Warm { function ping() external pure returns (uint256) { return 1; } }\n' > /tmp/warm/src/Warm.sol \
    && (cd /tmp/warm && forge build --use 0.8.28) \
    && SOLC_BIN="$(find /root/.svm -type f -name 'solc-0.8.28*' | head -n 1)" \
    && test -n "$SOLC_BIN" \
    && install -m 0555 "$SOLC_BIN" /usr/local/bin/solc \
    && rm -rf /tmp/warm /root/.svm \
    && chmod -R a=rX /opt/caisson-foundry \
    && chown -R 65532:65532 /work

COPY run.py /verifier/run.py
RUN chmod 555 /verifier/run.py \
    && ln -sf /verifier/run.py /usr/local/bin/caisson-verify-foundry.py \
    && (id -u 65532 >/dev/null 2>&1 || useradd -u 65532 -M -s /usr/sbin/nologin caisson)

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/work/tmp \
    CAISSON_FOUNDRY_STD_CACHE=/opt/caisson-foundry/lib/forge-std \
    CAISSON_SOLC_BIN=/usr/local/bin/solc

USER 65532:65532
ENTRYPOINT ["python3", "/verifier/run.py"]
