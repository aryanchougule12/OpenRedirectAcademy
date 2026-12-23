FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY redirect_academy ./redirect_academy
RUN python -m pip install --no-cache-dir .
EXPOSE 8181 8182 8183 8184
CMD ["redirect-academy", "serve", "--host", "0.0.0.0"]
