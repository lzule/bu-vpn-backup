#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${DOMAIN:-panel.example.com}"
WEBROOT="/var/www/certbot"
SITE="/etc/nginx/sites-available/${DOMAIN}"
LOCAL_HTTP_CONF="${LOCAL_HTTP_CONF:-$(cd "$(dirname "$0")" && pwd)/templates/nginx.panel.example.http.conf}"
LOCAL_TLS_CONF="${LOCAL_TLS_CONF:-$(cd "$(dirname "$0")" && pwd)/templates/nginx.panel.example.conf}"

sudo mkdir -p "${WEBROOT}"
sudo cp "${LOCAL_HTTP_CONF}" "${SITE}"
if [ ! -e "/etc/nginx/sites-enabled/${DOMAIN}" ]; then
  sudo ln -s "${SITE}" "/etc/nginx/sites-enabled/${DOMAIN}"
fi

sudo nginx -t
sudo systemctl reload nginx

sudo certbot certonly --webroot -w "${WEBROOT}" -d "${DOMAIN}" --agree-tos --register-unsafely-without-email --non-interactive

sudo cp "${LOCAL_TLS_CONF}" "${SITE}"
sudo nginx -t
sudo systemctl reload nginx

echo "panel https enabled"
