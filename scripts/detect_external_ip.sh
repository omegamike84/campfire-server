#!/usr/bin/env bash
# Detect LAN IPv4 and (optionally) public IPv4 for Campfire / LiveKit setup.
# Prints ready-to-paste livekit.yaml and .env snippets WITHOUT mutating any files.
# Safe to run offline: public IP detection uses short timeouts and never fails.

set -euo pipefail

detect_lan_ipv4() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    # Ask the kernel routing table which local IPv4 address reaches the default gateway.
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}' || true)"
  fi
  if [[ -z "${ip}" ]] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | head -n1 || true)"
  fi
  if [[ -z "${ip}" ]] && command -v python3 >/dev/null 2>&1; then
    ip="$(python3 - <<'PY' 2>/dev/null || true
import socket
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    s.connect(("192.0.2.1", 80))
    print(s.getsockname()[0])
    s.close()
except OSError:
    pass
PY
)"
  fi
  printf '%s' "${ip}"
}

detect_public_ipv4() {
  if [[ "${CAMPFIRE_OFFLINE:-0}" == "1" ]]; then
    return 0
  fi
  local ip=""
  local endpoints=(
    "https://api.ipify.org"
    "https://ifconfig.me/ip"
  )
  if command -v curl >/dev/null 2>&1; then
    for url in "${endpoints[@]}"; do
      ip="$(curl -4fsS --connect-timeout 2 --max-time 3 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
      if [[ "${ip}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
        printf '%s' "${ip}"
        return 0
      fi
    done
  fi
  return 0
}

LAN_IP="$(detect_lan_ipv4)"
PUBLIC_IP="$(detect_public_ipv4)"

printf '=== Campfire Network Address Detection ===\n'
printf 'LAN IPv4    : %s\n' "${LAN_IP:-<not detected>}"
printf 'Public IPv4 : %s\n\n' "${PUBLIC_IP:-<offline or unavailable>}"

printf '%s\n' '--- Option A: Public VPS (direct public IP / ACME) ---'
if [[ -n "${PUBLIC_IP}" ]]; then
  cat <<EOF
# livekit.yaml:
rtc:
  use_external_ip: false
  node_ip: ${PUBLIC_IP}

# .env:
CAMPFIRE_BIND_ADDR=0.0.0.0
CAMPFIRE_DOMAIN=campfire.example.com
CAMPFIRE_LIVEKIT_PUBLIC_URL=wss://campfire.example.com/livekit
EOF
else
  cat <<'EOF'
# Public IP could not be detected (offline or blocked outbound HTTPS).
# livekit.yaml:
rtc:
  use_external_ip: true
EOF
fi

printf '\n%s\n' '--- Option B: Tailscale / Private VPN (recommended zero-domain) ---'
cat <<'EOF'
# livekit.yaml:
rtc:
  use_external_ip: false
  # node_ip: <your-tailscale-ipv4>   # e.g. 100.x.y.z

# .env:
CAMPFIRE_BIND_ADDR=<your-tailscale-ipv4>
CAMPFIRE_DOMAIN=<node>.<tailnet>.ts.net
CAMPFIRE_LIVEKIT_PUBLIC_URL=wss://<node>.<tailnet>.ts.net/livekit
EOF

printf '\n%s\n' '--- Option C: Local LAN ---'
cat <<EOF
# livekit.yaml:
rtc:
  use_external_ip: false
  node_ip: ${LAN_IP:-<your-lan-ipv4>}

# .env:
CAMPFIRE_BIND_ADDR=${LAN_IP:-0.0.0.0}
CAMPFIRE_DOMAIN=localhost
CAMPFIRE_LIVEKIT_PUBLIC_URL=wss://${LAN_IP:-localhost}/livekit
EOF
