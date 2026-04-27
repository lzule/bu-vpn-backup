#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${DOMAIN:-vpn.example.com}"
WEBROOT="/var/www/certbot"
NGINX_SITE="/etc/nginx/sites-available/${DOMAIN}"
LOCAL_FULL_CONF="${LOCAL_FULL_CONF:-$(cd "$(dirname "$0")" && pwd)/templates/nginx.vpn.example.conf}"

if ! command -v certbot >/dev/null 2>&1; then
  echo "certbot not found" >&2
  exit 1
fi

sudo mkdir -p "${WEBROOT}"

echo "[1/3] issuing certificate for ${DOMAIN}"
sudo certbot certonly --webroot -w "${WEBROOT}" -d "${DOMAIN}" --agree-tos --register-unsafely-without-email --non-interactive

echo "[2/3] enabling tls site config"
sudo cp "${LOCAL_FULL_CONF}" "${NGINX_SITE}"


echo "[3/3] validating and reloading nginx"
sudo nginx -t
sudo systemctl reload nginx

echo "done"
