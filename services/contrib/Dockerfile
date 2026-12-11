FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /app
COPY services/contrib/pyproject.toml services/contrib/pyproject.toml
COPY services/contrib/smartaudit_contrib services/contrib/smartaudit_contrib
RUN pip install --no-cache-dir ./services/contrib && useradd -r -u 10001 contrib
USER 10001
ENV PYTHONUNBUFFERED=1
EXPOSE 8788
CMD ["python", "-m", "smartaudit_contrib.app"]
