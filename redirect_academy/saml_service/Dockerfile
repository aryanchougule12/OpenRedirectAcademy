# Standalone synthetic SAML RelayState training service.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY redirect_academy ./redirect_academy
RUN python -m pip install --no-cache-dir .

ENV SAML_ORIGIN=http://localhost:8193
EXPOSE 8193
HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8193/health', timeout=2).read()"

CMD ["uvicorn", "redirect_academy.saml_service:app", "--host", "0.0.0.0", "--port", "8193"]
