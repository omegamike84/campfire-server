#!/usr/bin/env bash
# Safe Campfire Server upgrade script with mandatory pre-migration PostgreSQL backup.
# Usage: ./scripts/upgrade.sh [--no-build] [--compose-file docker-compose.yml]

set -euo pipefail

COMPOSE_FILE="docker-compose.yml"
DO_BUILD=1
BACKUP_DIR="./backups"

read_env_var() {
  local env_file="$1"
  local target_key="$2"
  local line key val
  [[ -f "${env_file}" ]] || return 0
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ "${line}" =~ ^[[:space:]]*(#|$) ]] && continue
    [[ "${line}" == *=* ]] || continue
    key="${line%%=*}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    [[ "${key}" == "${target_key}" ]] || continue
    val="${line#*=}"
    if [[ "${#val}" -ge 2 && "${val:0:1}" == '"' && "${val: -1}" == '"' ]]; then
      val="${val:1:${#val}-2}"
    elif [[ "${#val}" -ge 2 && "${val:0:1}" == "'" && "${val: -1}" == "'" ]]; then
      val="${val:1:${#val}-2}"
    fi
    printf '%s' "${val}"
    return 0
  done < "${env_file}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-build)
      DO_BUILD=0
      shift
      ;;
    --compose-file)
      COMPOSE_FILE="${2:?Missing path after --compose-file}"
      shift 2
      ;;
    -h|--help)
      printf 'Usage: %s [--no-build] [--compose-file PATH]\n' "$0"
      exit 0
      ;;
    *)
      printf 'Error: unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${COMPOSE_FILE}" ]]; then
  printf 'Error: compose file not found: %s\n' "${COMPOSE_FILE}" >&2
  exit 1
fi

ENV_PG_USER="$(read_env_var .env POSTGRES_USER)"
ENV_PG_DB="$(read_env_var .env POSTGRES_DB)"
PG_USER="${POSTGRES_USER:-${ENV_PG_USER:-campfire}}"
PG_DB="${POSTGRES_DB:-${ENV_PG_DB:-campfire}}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="${BACKUP_DIR}/pre-upgrade-${TIMESTAMP}.sql.gz"
BACKUP_VERIFIED=0

cleanup_incomplete_backup() {
  if [[ "${BACKUP_VERIFIED}" -eq 0 && -f "${BACKUP_FILE}" ]]; then
    rm -f "${BACKUP_FILE}"
  fi
}
trap cleanup_incomplete_backup EXIT INT TERM

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

printf '[1/5] Taking mandatory pre-migration pg_dump snapshot -> %s\n' "${BACKUP_FILE}"
(
  umask 077
  docker compose -f "${COMPOSE_FILE}" exec -T postgres \
    pg_dump -U "${PG_USER}" --no-owner --no-privileges "${PG_DB}" \
    | gzip -c > "${BACKUP_FILE}"
)

printf '[2/5] Verifying gzip snapshot integrity...\n'
if [[ ! -s "${BACKUP_FILE}" ]]; then
  printf 'Error: backup snapshot is empty: %s\n' "${BACKUP_FILE}" >&2
  exit 1
fi
gzip -t "${BACKUP_FILE}"
BACKUP_VERIFIED=1
BACKUP_BYTES="$(wc -c < "${BACKUP_FILE}" | tr -d '[:space:]')"
printf '      Verified OK (%s bytes)\n' "${BACKUP_BYTES}"

printf '[3/5] Pulling pinned container images...\n'
docker compose -f "${COMPOSE_FILE}" pull caddy postgres livekit

if [[ "${DO_BUILD}" -eq 1 ]]; then
  printf '[4/5] Building and starting updated api image...\n'
  docker compose -f "${COMPOSE_FILE}" up -d --build
else
  printf '[4/5] Starting updated services (--no-build; api is build-only so pull is skipped)...\n'
  docker compose -f "${COMPOSE_FILE}" up -d
fi

printf '[5/5] Running Alembic database migrations (upgrade head)...\n'
docker compose -f "${COMPOSE_FILE}" exec -T api alembic upgrade head

cat <<EOF

Upgrade complete!

Pre-migration snapshot saved at:
  ${BACKUP_FILE}

Rollback instructions (if needed):
  1. Stop API writers:
     docker compose -f "${COMPOSE_FILE}" stop api
  2. Restore database snapshot:
     gzip -dc "${BACKUP_FILE}" | docker compose -f "${COMPOSE_FILE}" exec -T postgres \\
       psql -v ON_ERROR_STOP=1 -U "${PG_USER}" -d "${PG_DB}"
  3. Revert to previous commit/image tag and start services:
     docker compose -f "${COMPOSE_FILE}" up -d --build
EOF
