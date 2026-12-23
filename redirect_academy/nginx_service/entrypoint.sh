#!/bin/sh
# Render the nginx template from environment variables and run nginx in the
# foreground. Used by the container image only; the pytest fixture renders the
# config itself via launcher.render_config().
set -eu

PREFIX="${NGINX_PREFIX:-/tmp/academy-nginx}"
LISTEN_ADDR="${NGINX_LISTEN_ADDR:-0.0.0.0}"
PORT="${NGINX_PORT:-8189}"
PORTAL_HOST="${PORTAL_HOST:-academy}"
PORTAL_PORT="${PORTAL_PORT:-8181}"

mkdir -p "$PREFIX/logs"
sed -e "s|__PREFIX__|$PREFIX|g" \
    -e "s|__LISTEN_ADDR__|$LISTEN_ADDR|g" \
    -e "s|__PORT__|$PORT|g" \
    -e "s|__PORTAL_HOST__|$PORTAL_HOST|g" \
    -e "s|__PORTAL_PORT__|$PORTAL_PORT|g" \
    /etc/nginx/nginx.conf.template > "$PREFIX/nginx.conf"

exec nginx -p "$PREFIX" -c "$PREFIX/nginx.conf"
