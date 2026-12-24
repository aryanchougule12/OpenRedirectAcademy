# Loopback-only nginx 1.24 reverse-proxy fixture for the redirect lab.
#
# The Compose integration job builds and exercises this image. Local Docker
# verification still depends on a Docker-capable environment.
FROM nginx:1.24@sha256:f6daac2445b0ce70e64d77442ccf62839f3f1b4c24bf6746a857eff014e798c8

# Replace the stock config with our rendered-at-start template.
RUN rm -f /etc/nginx/conf.d/default.conf
COPY redirect_academy/nginx_service/nginx.conf.template /etc/nginx/nginx.conf.template
COPY redirect_academy/nginx_service/entrypoint.sh /usr/local/bin/academy-nginx-entrypoint.sh
RUN chmod +x /usr/local/bin/academy-nginx-entrypoint.sh

ENV NGINX_PREFIX=/tmp/academy-nginx \
    NGINX_LISTEN_ADDR=0.0.0.0 \
    NGINX_PORT=8189 \
    PORTAL_HOST=academy \
    PORTAL_PORT=8181

EXPOSE 8189
ENTRYPOINT ["/usr/local/bin/academy-nginx-entrypoint.sh"]

