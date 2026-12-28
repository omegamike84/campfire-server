#!/usr/bin/env bash
# Turnkey < 60s Campfire Server Bootstrapper
# Supports: --mode acme | tailscale | lan
#
# Generates CSPRNG secrets into .env (0600), syncs livekit.yaml, optionally
# provisions Tailscale MagicDNS TLS certs, starts Docker Compose, runs
# Alembic migrations, creates the single-use Owner bootstrap invite, and prints
# the canonical campfire://join/<domain>[:<port>]/<code> deep link + QR code.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MODE=""
DOMAIN=""
COMMUNITY_NAME="Campfire Community"
OWNER_USERNAME=""
OWNER_DISPLAY_NAME=""
BIND_ADDR="0.0.0.0"
HTTPS_PORT="443"
OUTPUT_DIR="${REPO_ROOT}"
FORCE="false"
NON_INTERACTIVE="false"
DRY_RUN="false"
NO_START="false"

usage() {
    cat <<'EOF'
Usage: bootstrap_campfire.sh [OPTIONS]

Options:
  --mode acme|tailscale|lan   Deployment TLS mode (required in --non-interactive)
  --domain HOST               Public FQDN, Tailscale MagicDNS host, or LAN IP/hostname
  --community-name NAME       Community display name (default: "Campfire Community")
  --owner-username USER       Suggested owner username for bootstrap invite
  --owner-display-name NAME   Suggested owner display name for bootstrap invite
  --bind-addr IP              Host bind IP for Caddy ports (default: 0.0.0.0)
  --https-port PORT           Host HTTPS port (default: 443)
  --output-dir DIR            Target directory for .env and livekit.yaml (default: repo root)
  --force                     Overwrite an existing .env file
  --non-interactive           Never prompt on stdin; fail if required inputs are missing
  --dry-run                   Generate .env/livekit.yaml, print commands & sample QR; do not start Docker
  --no-start                  Generate .env/livekit.yaml (and Tailscale cert if applicable); skip docker compose up
  -h, --help                  Show this help and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            MODE="${2:-}"
            shift 2
            ;;
        --domain)
            DOMAIN="${2:-}"
            shift 2
            ;;
        --community-name)
            COMMUNITY_NAME="${2:-}"
            shift 2
            ;;
        --owner-username)
            OWNER_USERNAME="${2:-}"
            shift 2
            ;;
        --owner-display-name)
            OWNER_DISPLAY_NAME="${2:-}"
            shift 2
            ;;
        --bind-addr)
            BIND_ADDR="${2:-}"
            shift 2
            ;;
        --https-port)
            HTTPS_PORT="${2:-}"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="${2:-}"
            shift 2
            ;;
        --force)
            FORCE="true"
            shift
            ;;
        --non-interactive)
            NON_INTERACTIVE="true"
            shift
            ;;
        --dry-run)
            DRY_RUN="true"
            shift
            ;;
        --no-start)
            NO_START="true"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

rand_hex() {
    local nbytes="$1"
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "${nbytes}"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "import secrets; print(secrets.token_hex(${nbytes}))"
    else
        echo "Error: neither openssl nor python3 is available for CSPRNG generation" >&2
        exit 1
    fi
}

render_qr() {
    local uri="$1"
    if command -v qrencode >/dev/null 2>&1; then
        qrencode -t UTF8 "${uri}"
    elif command -v python3 >/dev/null 2>&1; then
        python3 "${SCRIPT_DIR}/render_qr.py" "${uri}"
    else
        echo "(Install qrencode or python3 to render terminal QR code)"
    fi
}

detect_tailscale_host() {
    if ! command -v tailscale >/dev/null 2>&1; then
        return 1
    fi
    local dns=""
    if command -v python3 >/dev/null 2>&1; then
        dns="$(tailscale status --json 2>/dev/null | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    name = (data.get("Self") or {}).get("DNSName") or ""
    print(name.rstrip("."))
except Exception:
    pass
' || true)"
    fi
    if [[ -n "${dns}" ]]; then
        echo "${dns}"
        return 0
    fi
    local ts_ip=""
    ts_ip="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
    if [[ -n "${ts_ip}" ]]; then
        echo "${ts_ip}"
        return 0
    fi
    return 1
}

reject_control_chars() {
    local label="$1"
    local val="$2"
    if [[ "${val}" == *$'\r'* || "${val}" == *$'\n'* ]]; then
        echo "Error: ${label} must not contain CR/LF/NUL characters" >&2
        exit 2
    fi
    if [[ "${val}" =~ [[:cntrl:]] ]]; then
        echo "Error: ${label} must not contain control characters" >&2
        exit 2
    fi
}

validate_ip_literal() {
    local label="$1"
    local val="$2"
    reject_control_chars "${label}" "${val}"
    if [[ -z "${val}" || "${val}" =~ [[:space:]] ]]; then
        echo "Error: ${label} must be a valid IP literal" >&2
        exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
        if ! python3 -c 'import ipaddress, sys; ipaddress.ip_address(sys.argv[1])' "${val}" 2>/dev/null; then
            echo "Error: ${label} must be a valid IPv4 or IPv6 literal" >&2
            exit 2
        fi
    else
        # Pure bash fallback for IPv4 dotted quad.
        if ! [[ "${val}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            echo "Error: ${label} must be a valid IP literal" >&2
            exit 2
        fi
        local IFS='.'
        local -a octets=(${val})
        local oct
        for oct in "${octets[@]}"; do
            if (( 10#${oct} < 0 || 10#${oct} > 255 )); then
                echo "Error: ${label} must be a valid IP literal" >&2
                exit 2
            fi
        done
    fi
}

validate_domain() {
    local val="$1"
    reject_control_chars "--domain" "${val}"
    if [[ -z "${val}" || "${val}" =~ [[:space:]] ]]; then
        echo "Error: --domain must not be empty or contain whitespace" >&2
        exit 2
    fi
    if [[ "${val}" == -* ]]; then
        echo "Error: --domain must not start with '-'" >&2
        exit 2
    fi
    if [[ "${val}" == *..* ]]; then
        echo "Error: --domain must not contain '..'" >&2
        exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
        if ! python3 - "${val}" <<'PYEOF'
import ipaddress, re, sys
val = sys.argv[1]
if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in val):
    sys.exit(1)
if val.startswith("[") and val.endswith("]"):
    inner = val[1:-1]
    try:
        ipaddress.IPv6Address(inner)
    except ValueError:
        sys.exit(1)
    sys.exit(0)
try:
    ipaddress.IPv4Address(val)
    sys.exit(0)
except ValueError:
    pass
if len(val) > 253 or val.startswith("-") or ".." in val:
    sys.exit(1)
label_re = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
labels = val.split(".")
if not labels or not all(label_re.match(lbl) for lbl in labels):
    sys.exit(1)
PYEOF
        then
            echo "Error: --domain '${val}' must be a valid RFC-1123 hostname, IPv4, or bracketed IPv6 literal" >&2
            exit 2
        fi
    else
        # Pure bash fallback
        if [[ "${val}" =~ ^\[[0-9A-Fa-f:]+\]$ ]]; then
            return 0
        fi
        if [[ ${#val} -gt 253 ]]; then
            echo "Error: --domain exceeds 253 characters" >&2
            exit 2
        fi
        if ! [[ "${val}" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]; then
            echo "Error: --domain '${val}' must be a valid RFC-1123 hostname, IPv4, or bracketed IPv6 literal" >&2
            exit 2
        fi
    fi
}

if [[ -z "${MODE}" ]]; then
    if [[ "${NON_INTERACTIVE}" == "true" ]]; then
        echo "Error: --mode acme|tailscale|lan is required in --non-interactive mode" >&2
        exit 2
    fi
    read -r -p "Deployment mode [acme/tailscale/lan] (default: acme): " MODE
    MODE="${MODE:-acme}"
fi

case "${MODE}" in
    acme|tailscale|lan) ;;
    *)
        echo "Error: invalid --mode '${MODE}' (expected acme, tailscale, or lan)" >&2
        exit 2
        ;;
esac

if ! [[ "${HTTPS_PORT}" =~ ^[0-9]+$ ]] || (( HTTPS_PORT < 1 || HTTPS_PORT > 65535 )); then
    echo "Error: --https-port must be an integer between 1 and 65535" >&2
    exit 2
fi

if [[ "${MODE}" == "tailscale" && -z "${DOMAIN}" ]]; then
    DOMAIN="$(detect_tailscale_host || true)"
fi

if [[ -z "${DOMAIN}" ]]; then
    if [[ "${NON_INTERACTIVE}" == "true" ]]; then
        echo "Error: --domain is required in --non-interactive mode" >&2
        exit 2
    fi
    read -r -p "Server domain / hostname: " DOMAIN
fi

reject_control_chars "--community-name" "${COMMUNITY_NAME}"
validate_ip_literal "--bind-addr" "${BIND_ADDR}"

if [[ -z "${DOMAIN}" ]]; then
    echo "Error: domain cannot be empty" >&2
    exit 2
fi

# Reject CR/LF/control chars and whitespace before stripping scheme/path.
reject_control_chars "--domain" "${DOMAIN}"
if [[ "${DOMAIN}" =~ [[:space:]] ]]; then
    echo "Error: --domain must not contain whitespace" >&2
    exit 2
fi

# Strip accidental scheme/path/trailing slash if passed.
DOMAIN="${DOMAIN#https://}"
DOMAIN="${DOMAIN#http://}"
DOMAIN="${DOMAIN%%/*}"
DOMAIN="${DOMAIN%.}"

validate_domain "${DOMAIN}"

mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR="$(cd "${OUTPUT_DIR}" && pwd)"

ENV_FILE="${OUTPUT_DIR}/.env"
if [[ -f "${ENV_FILE}" && "${FORCE}" != "true" ]]; then
    echo "Error: ${ENV_FILE} already exists. Refusing to overwrite without --force." >&2
    exit 1
fi

SECRET_KEY="$(rand_hex 32)"          # 64 hex chars (256-bit)
PG_PASSWORD="$(rand_hex 24)"         # 48 hex chars (192-bit)
LK_API_KEY="cf$(rand_hex 12)"        # cf + 24 hex chars
LK_API_SECRET="$(rand_hex 24)"       # 48 hex chars (192-bit)

if [[ "${HTTPS_PORT}" == "443" ]]; then
    AUTHORITY="${DOMAIN}"
else
    AUTHORITY="${DOMAIN}:${HTTPS_PORT}"
fi

if [[ "${MODE}" == "acme" ]]; then
    USE_EXTERNAL_IP="true"
    COMPOSE_ARGS=(-f "${REPO_ROOT}/docker-compose.yml")
    HTTP_PORT="80"
else
    USE_EXTERNAL_IP="false"
    HTTP_PORT="80"
    if [[ "${MODE}" == "tailscale" ]]; then
        COMPOSE_ARGS=(-f "${REPO_ROOT}/docker-compose.yml" -f "${REPO_ROOT}/docker-compose.tailscale.yml")
    else
        COMPOSE_ARGS=(-f "${REPO_ROOT}/docker-compose.yml" -f "${REPO_ROOT}/docker-compose.lan.yml")
    fi
fi

# Write .env with strict 0600 permissions.
(
    umask 077
    cat > "${ENV_FILE}" <<EOF
# Generated by scripts/bootstrap_campfire.sh (mode=${MODE})
CAMPFIRE_DEPLOY_MODE=${MODE}
CAMPFIRE_DOMAIN=${DOMAIN}
CAMPFIRE_HOME_DOMAIN=${DOMAIN}
CAMPFIRE_COMMUNITY_NAME=${COMMUNITY_NAME}
CAMPFIRE_BIND_ADDR=${BIND_ADDR}
CAMPFIRE_HTTP_PORT=${HTTP_PORT}
CAMPFIRE_HTTPS_PORT=${HTTPS_PORT}
CAMPFIRE_PUBLIC_BASE_URL=https://${AUTHORITY}
CAMPFIRE_LIVEKIT_PUBLIC_URL=wss://${AUTHORITY}/livekit
CAMPFIRE_REQUIRE_INVITE=true
CAMPFIRE_SECRET_KEY=${SECRET_KEY}
POSTGRES_DB=campfire
POSTGRES_USER=campfire
POSTGRES_PASSWORD=${PG_PASSWORD}
CAMPFIRE_LIVEKIT_API_KEY=${LK_API_KEY}
CAMPFIRE_LIVEKIT_API_SECRET=${LK_API_SECRET}
CAMPFIRE_LOG_LEVEL=INFO
EOF
)
chmod 600 "${ENV_FILE}"

# Sync livekit.yaml inside OUTPUT_DIR (copy from repo root if OUTPUT_DIR differs).
SRC_LIVEKIT="${REPO_ROOT}/livekit.yaml"
DST_LIVEKIT="${OUTPUT_DIR}/livekit.yaml"
if [[ ! -f "${SRC_LIVEKIT}" ]]; then
    echo "Error: template ${SRC_LIVEKIT} not found" >&2
    exit 1
fi
if [[ "${DST_LIVEKIT}" != "${SRC_LIVEKIT}" ]]; then
    cp "${SRC_LIVEKIT}" "${DST_LIVEKIT}"
fi

# Update webhook.api_key and rtc.use_external_ip atomically via python3 if available, else sed.
if command -v python3 >/dev/null 2>&1; then
    python3 - "${DST_LIVEKIT}" "${LK_API_KEY}" "${USE_EXTERNAL_IP}" <<'PYEOF'
import re, sys
path, api_key, use_ext = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path, "r", encoding="utf-8").read()
text = re.sub(
    r"(?m)^(\s*use_external_ip:\s*)(true|false)\s*$",
    rf"\g<1>{use_ext}",
    text,
)
text = re.sub(
    r"(?m)^(\s*api_key:\s*).*$",
    rf"\g<1>{api_key}",
    text,
)
with open(path, "w", encoding="utf-8") as fh:
    fh.write(text)
PYEOF
else
    sed -i.bak -E "s|^([[:space:]]*use_external_ip:[[:space:]]*)(true|false)[[:space:]]*$|\1${USE_EXTERNAL_IP}|" "${DST_LIVEKIT}"
    sed -i.bak -E "s|^([[:space:]]*api_key:[[:space:]]*).*$|\1${LK_API_KEY}|" "${DST_LIVEKIT}"
    rm -f "${DST_LIVEKIT}.bak"
fi

# Provision Tailscale MagicDNS TLS certificate when applicable.
CERT_DIR="${OUTPUT_DIR}/certs"
if [[ "${MODE}" == "tailscale" && "${DRY_RUN}" != "true" ]]; then
    if ! command -v tailscale >/dev/null 2>&1; then
        echo "Error: tailscale CLI not found; install Tailscale or use --mode lan" >&2
        exit 1
    fi
    (
        umask 077
        mkdir -p "${CERT_DIR}"
        chmod 700 "${CERT_DIR}"
        tailscale cert \
            --cert-file "${CERT_DIR}/${DOMAIN}.crt" \
            --key-file "${CERT_DIR}/${DOMAIN}.key" \
            -- "${DOMAIN}"
        chmod 600 "${CERT_DIR}/${DOMAIN}.key"
    )
fi

COMPOSE_CMD=(docker compose --env-file "${ENV_FILE}" "${COMPOSE_ARGS[@]}")
OWNER_ARGS=()
if [[ -n "${OWNER_USERNAME}" ]]; then
    OWNER_ARGS+=(--username "${OWNER_USERNAME}")
fi
if [[ -n "${OWNER_DISPLAY_NAME}" ]]; then
    OWNER_ARGS+=(--display-name "${OWNER_DISPLAY_NAME}")
fi

if [[ "${DRY_RUN}" == "true" ]]; then
    SAMPLE_CODE="DRYRUN_SAMPLE_CODE"
    DEEP_LINK="campfire://join/${AUTHORITY}/${SAMPLE_CODE}"
    echo "=== Campfire Bootstrap Dry Run (mode=${MODE}) ==="
    echo "Wrote .env (mode 0600): ${ENV_FILE}"
    echo "Synced livekit.yaml (use_external_ip=${USE_EXTERNAL_IP}): ${DST_LIVEKIT}"
    echo "Would run:"
    echo "  ${COMPOSE_CMD[*]} up -d --build"
    echo "  ${COMPOSE_CMD[*]} exec -T api alembic upgrade head"
    echo "  ${COMPOSE_CMD[*]} exec -T api campfire-admin create-owner ${OWNER_ARGS[*]}"
    echo ""
    echo "Sample Deep Link: ${DEEP_LINK}"
    echo "Web URL         : https://${AUTHORITY}"
    echo ""
    render_qr "${DEEP_LINK}"
    exit 0
fi

if [[ "${NO_START}" == "true" ]]; then
    echo "=== Campfire Bootstrap Configured (--no-start, mode=${MODE}) ==="
    echo "Wrote .env (mode 0600): ${ENV_FILE}"
    echo "Synced livekit.yaml (use_external_ip=${USE_EXTERNAL_IP}): ${DST_LIVEKIT}"
    echo "Start later with:"
    echo "  ${COMPOSE_CMD[*]} up -d --build"
    exit 0
fi

echo "Starting Campfire stack (${MODE})..."
"${COMPOSE_CMD[@]}" up -d --build

echo "Waiting for API service health..."
for attempt in $(seq 1 60); do
    if "${COMPOSE_CMD[@]}" exec -T api python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" >/dev/null 2>&1; then
        break
    fi
    if [[ "${attempt}" -eq 60 ]]; then
        echo "Error: API did not become healthy within 60 seconds" >&2
        exit 1
    fi
    sleep 1
done

echo "Running database migrations..."
"${COMPOSE_CMD[@]}" exec -T api alembic upgrade head

echo "Creating single-use owner bootstrap invite..."
OWNER_OUT="$("${COMPOSE_CMD[@]}" exec -T api campfire-admin create-owner "${OWNER_ARGS[@]}")"
echo "${OWNER_OUT}"

INVITE_CODE="$(printf '%s\n' "${OWNER_OUT}" | sed -n 's/^Invite code: //p' | head -n1 | tr -d '\r')"
if [[ -z "${INVITE_CODE}" ]]; then
    echo "Error: failed to extract Invite code from campfire-admin output" >&2
    exit 1
fi

DEEP_LINK="campfire://join/${AUTHORITY}/${INVITE_CODE}"
echo ""
echo "=== Campfire Ready ==="
echo "Web URL  : https://${AUTHORITY}"
echo "Join URI : ${DEEP_LINK}"
echo ""
render_qr "${DEEP_LINK}"
