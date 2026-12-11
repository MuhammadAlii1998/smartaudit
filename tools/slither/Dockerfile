# Slither 0.11.4 (shipped in the pinned Trail of Bits Echidna image, which also carries
# crytic-compile 0.3.11), with the project's pinned solc set on PATH ahead of solc-select.
ARG SOLC_IMAGE=smartaudit/solc:multi
FROM ${SOLC_IMAGE} AS solc
FROM trailofbits/echidna:v2.3.1@sha256:730de1120065d2a8bfd1da836fca67db468b7e0b7248be6ddb31644bd9e254af
COPY --from=solc /opt/solc /opt/solc
COPY --from=solc /usr/local/bin/solc /opt/solc/bin/solc
ENV PATH=/opt/solc/bin:/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONWARNINGS=ignore
RUN slither --version | grep -qx '0.11.4'
USER 65534:65534
ENTRYPOINT []
CMD ["slither", "--version"]
