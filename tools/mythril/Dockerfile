# Mythril 0.24.8 (pinned official image) with the project's pinned solc set replacing the
# image's single solc, so Mythril never downloads a compiler at run time (the sandbox has no network).
ARG SOLC_IMAGE=smartaudit/solc:multi
FROM ${SOLC_IMAGE} AS solc
FROM mythril/myth:0.24.8@sha256:49e11758e359d0b410f648df5bbcba28a52e091a78e4772b5c02b9043666b4ff
USER root
COPY --from=solc /opt/solc /opt/solc
COPY --from=solc /usr/local/bin/solc /usr/local/bin/solc
ENV PYTHONWARNINGS=ignore
RUN myth version | grep -q 'v0.24.8'
USER 65534:65534
ENTRYPOINT []
CMD ["myth", "version"]
