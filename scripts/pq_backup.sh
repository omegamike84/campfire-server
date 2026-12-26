#!/usr/bin/env bash
# Docker Compose wrapper for offline Hybrid X25519 + ML-KEM-768 PQ backup & restore.
#
# Usage:
#   ./scripts/pq_backup.sh keygen  <pub_path> <priv_path>
#   ./scripts/pq_backup.sh backup  <pub_path> <out_archive.cfbak>
#   ./scripts/pq_backup.sh restore <priv_path> <in_archive.cfbak> <target_dir>

set -euo pipefail

COMPOSE_FILE="${CAMPFIRE_COMPOSE_FILE:-docker-compose.yml}"

usage() {
  cat >&2 <<EOF
Usage:
  $0 keygen  <out_pub_path> <out_priv_path>
  $0 backup  <pub_key_path> <out_archive.cfbak>
  $0 restore <priv_key_path> <in_archive.cfbak> <target_dir>

Environment:
  CAMPFIRE_COMPOSE_FILE   Compose file path (default: docker-compose.yml)
EOF
  exit 2
}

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

if [[ $# -lt 1 ]]; then
  usage
fi

CMD="$1"
shift

ENV_PG_USER="$(read_env_var .env POSTGRES_USER)"
ENV_PG_DB="$(read_env_var .env POSTGRES_DB)"
PG_USER="${POSTGRES_USER:-${ENV_PG_USER:-campfire}}"
PG_DB="${POSTGRES_DB:-${ENV_PG_DB:-campfire}}"
HOST_UID_GID="$(id -u):$(id -g)"

case "${CMD}" in
  keygen)
    [[ $# -eq 2 ]] || usage
    PUB_OUT="$1"
    PRIV_OUT="$2"
    PUB_DIR="$(mkdir -p "$(dirname "${PUB_OUT}")" && cd "$(dirname "${PUB_OUT}")" && pwd)"
    PRIV_DIR="$(mkdir -p "$(dirname "${PRIV_OUT}")" && cd "$(dirname "${PRIV_OUT}")" && pwd)"
    PUB_BASE="$(basename "${PUB_OUT}")"
    PRIV_BASE="$(basename "${PRIV_OUT}")"
    if [[ "${PUB_DIR}" == "${PRIV_DIR}" ]]; then
      docker compose -f "${COMPOSE_FILE}" run --rm --no-deps --user "${HOST_UID_GID}" \
        -v "${PUB_DIR}:/backup-keys" \
        api campfire-admin backup-keygen \
          --out-pub "/backup-keys/${PUB_BASE}" \
          --out-priv "/backup-keys/${PRIV_BASE}"
    else
      docker compose -f "${COMPOSE_FILE}" run --rm --no-deps --user "${HOST_UID_GID}" \
        -v "${PUB_DIR}:/backup-pub" \
        -v "${PRIV_DIR}:/backup-priv" \
        api campfire-admin backup-keygen \
          --out-pub "/backup-pub/${PUB_BASE}" \
          --out-priv "/backup-priv/${PRIV_BASE}"
    fi
    printf 'Store %s offline in a safe location (never on the Campfire server).\n' "${PRIV_OUT}"
    ;;

  backup)
    [[ $# -eq 2 ]] || usage
    PUB_PATH="$1"
    OUT_ARCHIVE="$2"
    [[ -f "${PUB_PATH}" ]] || { printf 'Error: public key not found: %s\n' "${PUB_PATH}" >&2; exit 1; }
    PUB_ABS="$(cd "$(dirname "${PUB_PATH}")" && pwd)/$(basename "${PUB_PATH}")"
    OUT_DIR="$(mkdir -p "$(dirname "${OUT_ARCHIVE}")" && cd "$(dirname "${OUT_ARCHIVE}")" && pwd)"
    OUT_BASE="$(basename "${OUT_ARCHIVE}")"
    OUT_FINAL="${OUT_DIR}/${OUT_BASE}"
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/campfire-pgdump-XXXXXX")"
    chmod 700 "${TMP_DIR}"
    TMP_DUMP="${TMP_DIR}/db.dump"
    OUT_TMP="${OUT_DIR}/.${OUT_BASE}.tmp.$$"
    cleanup_backup() {
      rm -rf "${TMP_DIR}"
      rm -f "${OUT_TMP}"
    }
    trap cleanup_backup EXIT INT TERM

    printf '[1/2] Dumping PostgreSQL database (%s)...\n' "${PG_DB}" >&2
    docker compose -f "${COMPOSE_FILE}" exec -T postgres \
      pg_dump -U "${PG_USER}" --format=custom --no-owner --no-privileges "${PG_DB}" \
      > "${TMP_DUMP}"
    [[ -s "${TMP_DUMP}" ]] || { printf 'Error: pg_dump produced empty file\n' >&2; exit 1; }
    # Parent TMP_DIR is 0700 (private to host user); 0644 lets container uid 10001 read the mount.
    chmod 644 "${TMP_DUMP}"

    printf '[2/2] Encrypting dump + /data/uploads + server_identity.key.enc with X25519+ML-KEM-768...\n' >&2
    # Write ciphertext to container /tmp (writable by uid 10001) and stream raw bytes to host
    # so the resulting .cfbak is host-owned mode 0600 without requiring uid 10001 on host dirs.
    (
      umask 077
      docker compose -f "${COMPOSE_FILE}" run --rm --no-deps -T \
        -v "${PUB_ABS}:/backup-pub.key:ro" \
        -v "${TMP_DUMP}:/backup-db.dump:ro" \
        api sh -c \
        'set -e; campfire-admin backup --pub-key /backup-pub.key --db-dump /backup-db.dump --uploads-dir /data/uploads --server-key-path /data/server_identity.key.enc --out /tmp/backup.cfbak >&2 && cat /tmp/backup.cfbak && rm -f /tmp/backup.cfbak' \
        > "${OUT_TMP}"
    )
    [[ -s "${OUT_TMP}" ]] || { printf 'Error: backup produced empty archive\n' >&2; exit 1; }
    chmod 600 "${OUT_TMP}"
    mv -f "${OUT_TMP}" "${OUT_FINAL}"
    printf 'Saved encrypted backup: %s (mode 0600)\n' "${OUT_FINAL}"
    ;;

  restore)
    [[ $# -eq 3 ]] || usage
    PRIV_PATH="$1"
    IN_ARCHIVE="$2"
    TARGET_DIR="$3"
    [[ -f "${PRIV_PATH}" ]] || { printf 'Error: private key not found: %s\n' "${PRIV_PATH}" >&2; exit 1; }
    [[ -f "${IN_ARCHIVE}" ]] || { printf 'Error: archive not found: %s\n' "${IN_ARCHIVE}" >&2; exit 1; }
    PRIV_ABS="$(cd "$(dirname "${PRIV_PATH}")" && pwd)/$(basename "${PRIV_PATH}")"
    ARC_ABS="$(cd "$(dirname "${IN_ARCHIVE}")" && pwd)/$(basename "${IN_ARCHIVE}")"
    mkdir -p "${TARGET_DIR}"
    chmod 700 "${TARGET_DIR}"
    TARGET_ABS="$(cd "${TARGET_DIR}" && pwd)"

    docker compose -f "${COMPOSE_FILE}" run --rm --no-deps --user "${HOST_UID_GID}" \
      -v "${PRIV_ABS}:/backup-priv.key:ro" \
      -v "${ARC_ABS}:/backup-in.cfbak:ro" \
      -v "${TARGET_ABS}:/restore-out" \
      api campfire-admin restore \
        --priv-key /backup-priv.key \
        --in /backup-in.cfbak \
        --target-dir /restore-out
    ;;

  *)
    usage
    ;;
esac
