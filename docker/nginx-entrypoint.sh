#!/bin/sh
set -e

MODE=$(printf '%s' "${ENABLE_SSL:-True}" | tr '[:upper:]' '[:lower:]')

if [ "$MODE" = "false" ] || [ "$MODE" = "0" ] || [ "$MODE" = "no" ]; then
    echo "[EAPMS Nginx] ENABLE_SSL=${ENABLE_SSL} -> Starting in HTTP-only mode (port 80)."
    cp /etc/nginx/templates-eapms/nginx-http.conf /etc/nginx/conf.d/default.conf
else
    echo "[EAPMS Nginx] ENABLE_SSL=${ENABLE_SSL:-True} -> Starting in HTTPS/TLS mode (ports 80/443)."
    cp /etc/nginx/templates-eapms/nginx-ssl.conf /etc/nginx/conf.d/default.conf
fi

exec nginx -g "daemon off;"
