#!/usr/bin/env bash
# Safe environment verification for Sprint 4 Purple Team
# This script performs non-destructive checks (ping, basic HTTP) to verify
# the monitoring and analysis components are reachable.

set -euo pipefail

# Default hosts (override via args or env)
VEL_HOST=${VEL_HOST:-192.0.2.51}
HIVE_HOST=${HIVE_HOST:-192.0.2.53}
WAZUH_HOST=${WAZUH_HOST:-192.0.2.40}
SURICATA_HOST=${SURICATA_HOST:-192.0.2.50}
MISP_HOST=${MISP_HOST:-192.0.2.54}

TIMEOUT=3

echo "Verifying connectivity to core SOC components (non-destructive checks)"

check_ping(){
  host=$1
  printf "Ping %s: " "$host"
  if ping -c 1 -W $TIMEOUT "$host" >/dev/null 2>&1; then
    echo "OK"
  else
    echo "FAIL"
  fi
}

check_http(){
  url=$1
  printf "HTTP %s: " "$url"
  code=$(curl -sS --max-time $TIMEOUT -o /dev/null -w "%{http_code}" "$url" 2>/dev/null || true)
  if [ -n "$code" ] && [ "$code" != "000" ]; then
    echo "reachable (HTTP $code)"
  else
    echo "unreachable"
  fi
}

check_ping "$VEL_HOST"
check_http "http://$VEL_HOST:8000/"

check_ping "$HIVE_HOST"
check_http "http://$HIVE_HOST:9000/"
check_http "http://$HIVE_HOST:9001/"  # Cortex (if on same host)

check_ping "$WAZUH_HOST"
check_http "http://$WAZUH_HOST:5601/" || true

check_ping "$SURICATA_HOST"

check_ping "$MISP_HOST"
check_http "http://$MISP_HOST/"

echo "Environment checks complete. Review output above for any FAIL/unreachable items."

exit 0
