FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY redirect_academy ./redirect_academy
RUN python -m pip install --no-cache-dir .
EXPOSE 8181 8182 8183 8184
CMD ["redirect-academy", "serve", "--host", "0.0.0.0"]
