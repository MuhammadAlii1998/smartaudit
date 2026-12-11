# Echidna 2.3.1 (pinned Trail of Bits image) with the project's pinned solc set.
ARG SOLC_IMAGE=smartaudit/solc:multi
FROM ${SOLC_IMAGE} AS solc
FROM trailofbits/echidna:v2.3.1@sha256:730de1120065d2a8bfd1da836fca67db468b7e0b7248be6ddb31644bd9e254af
COPY --from=solc /opt/solc /opt/solc
COPY --from=solc /usr/local/bin/solc /opt/solc/bin/solc
ENV PATH=/opt/solc/bin:/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONWARNINGS=ignore
RUN echidna --version | grep -q '2.3.1'
USER 65534:65534
ENTRYPOINT []
CMD ["echidna", "--version"]
