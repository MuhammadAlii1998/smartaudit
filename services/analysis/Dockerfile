# Analysis API for the web server. It starts the sandboxed tool containers through the host's
# Docker daemon, so the workspace folder has the same path inside and outside (see the compose file).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG DOCKER_CLI_VERSION=27.5.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && curl -fsSL "https://download.docker.com/linux/static/stable/$(uname -m)/docker-${DOCKER_CLI_VERSION}.tgz" \
    | tar -xz -C /tmp && mv /tmp/docker/docker /usr/local/bin/docker && rm -rf /tmp/docker \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY services/analysis/pyproject.toml services/analysis/pyproject.toml
COPY services/analysis/smartaudit_analysis services/analysis/smartaudit_analysis
COPY config config
RUN pip install --no-cache-dir ./services/analysis
ENV SMARTAUDIT_SANDBOX=docker SMARTAUDIT_MODE=web SMARTAUDIT_CONFIG_DIR=/app/config \
    TMPDIR=/var/lib/smartaudit/work PYTHONUNBUFFERED=1
EXPOSE 8787
CMD ["python", "-m", "smartaudit_analysis"]
