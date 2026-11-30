# verifiers/counterexample-py/Dockerfile
# Canonical BYOV oci_container verifier for math-counterexample@v1 (Track 3 / E2-4).
# Build & pin immutable digest before registering workspace:
#   docker build -t caisson/math-counterexample:v1 verifiers/counterexample-py
#   docker inspect --format='{{index .RepoDigests 0}}' caisson/math-counterexample:v1

FROM python:3.12-slim

RUN mkdir -p /verifier /work/input /work/tmp /work/output \
    && chown -R 65532:65532 /work

COPY run.py /verifier/run.py
RUN chmod 555 /verifier/run.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/work/tmp

USER 65532:65532
ENTRYPOINT ["python3", "/verifier/run.py"]
