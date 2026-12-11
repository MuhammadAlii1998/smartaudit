# Multi-version solc, fetched from binaries.soliditylang.org with SHA-256 checks.
# Build: docker build -t smartaudit/solc:multi tools/solc
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS fetch
ARG SOLC_VERSIONS="0.4.26 0.5.17 0.6.12 0.7.6 0.8.19 0.8.20 0.8.24 0.8.26 0.8.28 0.8.39"
COPY fetch_solc.py releases.json /
COPY cache/ /cache/
RUN python /fetch_solc.py --dest /opt/solc --cache /cache ${SOLC_VERSIONS}

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY --from=fetch /opt/solc /opt/solc
COPY solc-shim.sh /usr/local/bin/solc
USER 65534:65534
ENTRYPOINT []
CMD ["solc", "--version"]
