FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends curl git ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*

ENV ELAN_HOME=/opt/elan PATH=/opt/elan/bin:$PATH
RUN curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \
    | sh -s -- -y --default-toolchain leanprover/lean4:v4.33.1

# Comparator's v4.33.0 sources are built against the fixture's v4.33.1 toolchain.
ARG COMPARATOR_REV=3927ad383f208ae977c340a91c48ac9b497d2097
COPY separate-export.patch /opt/separate-export.patch
RUN git init /opt/comparator \
    && git -C /opt/comparator fetch --depth=1 https://github.com/leanprover/comparator.git "$COMPARATOR_REV" \
    && git -C /opt/comparator checkout --detach FETCH_HEAD \
    && cd /opt/comparator \
    && git apply /opt/separate-export.patch \
    && ELAN_TOOLCHAIN=leanprover/lean4:v4.33.1 lake build lean4export comparator \
    && install .lake/build/bin/comparator /usr/local/bin/comparator \
    && install .lake/packages/lean4export/.lake/build/bin/lean4export /usr/local/bin/lean4export \
    && rm -rf /opt/comparator

ARG TARGETARCH
RUN curl -fsSL "https://github.com/Zouuup/landrun/releases/download/v0.2.0/landrun-linux-${TARGETARCH:-amd64}" \
    -o /usr/local/bin/landrun && chmod 0555 /usr/local/bin/landrun

ENV PATH=/opt/elan/toolchains/leanprover--lean4---v4.33.1/bin:$PATH TMPDIR=/work/tmp
COPY run.py /verifier/run.py
RUN chmod 555 /verifier/run.py

USER 65532:65532
ENTRYPOINT ["python3", "/verifier/run.py"]
