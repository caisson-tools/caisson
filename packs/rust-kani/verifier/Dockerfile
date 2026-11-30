FROM rust:1.85-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
RUN cargo install --locked kani-verifier && cargo kani setup
COPY run.py /usr/local/bin/caisson-verify-rust-kani.py
RUN chmod +x /usr/local/bin/caisson-verify-rust-kani.py && useradd -u 65532 -M -s /usr/sbin/nologin caisson
USER 65532:65532
ENTRYPOINT ["python3", "/usr/local/bin/caisson-verify-rust-kani.py"]
