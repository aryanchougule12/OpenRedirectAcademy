# Apache httpd 2.4 redirect fixture for the Open Redirect Academy lab.
# NOTE: This image is UNVERIFIED - no Docker daemon was available in the build
# environment, so it has never been built or run. It is provided for the
# integration stage to wire into compose.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN apt-get update \
    && apt-get install -y --no-install-recommends apache2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY redirect_academy ./redirect_academy
RUN pip install --no-cache-dir -e .

ENV APACHE_BIND=0.0.0.0 \
    APACHE_PORT=8190 \
    APACHE_ORIGIN=http://localhost:8190 \
    PORTAL_BACKEND=http://academy:8181 \
    APACHE_SERVER_ROOT=/tmp/academy-apache \
    APACHE_RUN_USER=www-data \
    APACHE_RUN_GROUP=www-data

EXPOSE 8190

HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8190/health', timeout=2).read()"

CMD ["python", "-m", "redirect_academy.apache_service.launcher"]
