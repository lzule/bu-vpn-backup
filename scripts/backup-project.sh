#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/backup-output"
TS="$(date +%Y%m%d-%H%M%S)"
ARCHIVE_BASE="bu-vpn-backup-${TS}"
ARCHIVE_PATH="${OUT_DIR}/${ARCHIVE_BASE}.tar.gz"
INCLUDE_SECRETS=0

if [[ "${1:-}" == "--include-secrets" ]]; then
  INCLUDE_SECRETS=1
fi

mkdir -p "${OUT_DIR}"

EXCLUDES=(
  "--exclude=.git"
  "--exclude=backup-output"
  "--exclude=panel-api/data"
  "--exclude=*.db"
  "--exclude=*.db-wal"
  "--exclude=*.db-shm"
)

if [[ "${INCLUDE_SECRETS}" -eq 0 ]]; then
  EXCLUDES+=(
    "--exclude=secrets.env"
    "--exclude=panel-api/.env"
    "--exclude=panel-api/admin-credentials.txt"
  )
fi

tar -czf "${ARCHIVE_PATH}" \
  -C "${ROOT_DIR}" \
  "${EXCLUDES[@]}" \
  .

echo "backup created: ${ARCHIVE_PATH}"
if [[ "${INCLUDE_SECRETS}" -eq 0 ]]; then
  echo "mode: sanitized (secrets excluded)"
else
  echo "mode: includes secrets (store offline only)"
fi

