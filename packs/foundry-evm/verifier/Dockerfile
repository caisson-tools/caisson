FROM ghcr.io/foundry-rs/foundry:stable AS foundry

FROM python:3.12-slim
COPY --from=foundry /usr/local/bin/forge /usr/local/bin/forge
COPY --from=foundry /usr/local/bin/cast /usr/local/bin/cast
COPY run.py /usr/local/bin/caisson-verify-foundry.py
RUN chmod +x /usr/local/bin/caisson-verify-foundry.py && useradd -u 65532 -M -s /usr/sbin/nologin caisson
USER 65532:65532
ENTRYPOINT ["python3", "/usr/local/bin/caisson-verify-foundry.py"]
