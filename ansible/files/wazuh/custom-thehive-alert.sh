#!/usr/bin/env bash
# Wazuh → TheHive alert forwarder (no Python dependencies)
# - Reads a Wazuh alert JSON from stdin (configured via <alert_format>json</alert_format>)
# - Sends it to TheHive as an Alert using the REST API
#
# Config file (JSON): /var/ossec/etc/custom-thehive-alert.json

set -euo pipefail

CONFIG_PATH="/var/ossec/etc/custom-thehive-alert.json"

if [[ ! -f "$CONFIG_PATH" ]]; then
  echo "Missing config: $CONFIG_PATH" >&2
  exit 1
fi

# Wazuh integratord usually invokes scripts as:
#   <script> <alert_file> <rule_id> <agent_id>
# The alert payload is stored in <alert_file>.
# For manual tests, we also support JSON piped on stdin.

ALERT_JSON=""

if [[ -n "${1:-}" && -f "${1}" ]]; then
  ALERT_JSON="$(cat -- "$1")"
else
  # Read stdin once (manual tests / fallback)
  ALERT_JSON="$(cat)"
fi

if [[ -z "$ALERT_JSON" ]]; then
  echo "Empty alert payload (no readable alert file arg, and stdin empty)" >&2
  exit 1
fi

THEHIVE_URL="$(jq -r '.thehive_url // empty' "$CONFIG_PATH")"
API_KEY="$(jq -r '.api_key // empty' "$CONFIG_PATH")"
ORG="$(jq -r '.organisation // empty' "$CONFIG_PATH")"
VERIFY_TLS="$(jq -r '.verify_tls // false' "$CONFIG_PATH")"
TIMEOUT="$(jq -r '.timeout_seconds // 5' "$CONFIG_PATH")"

if [[ -z "$THEHIVE_URL" || -z "$API_KEY" ]]; then
  echo "Config missing thehive_url/api_key" >&2
  exit 1
fi

# Extract a few key fields from the Wazuh alert
RULE_DESC="$(jq -r '.rule.description // "Wazuh Alert"' <<<"$ALERT_JSON")"
RULE_LEVEL="$(jq -r '.rule.level // 0' <<<"$ALERT_JSON")"
SOURCE_REF="$(jq -r '.id // .data.id // .agent.id // empty' <<<"$ALERT_JSON")"
if [[ -z "$SOURCE_REF" ]]; then
  # fallback to hash of payload to reduce duplicates
  SOURCE_REF="wazuh-$(printf '%s' "$ALERT_JSON" | sha256sum | awk '{print $1}')"
fi

# Map Wazuh level (0-15) to TheHive severity (1-4)
SEVERITY=2
if [[ "$RULE_LEVEL" -ge 14 ]]; then
  SEVERITY=4
elif [[ "$RULE_LEVEL" -ge 12 ]]; then
  SEVERITY=3
elif [[ "$RULE_LEVEL" -ge 7 ]]; then
  SEVERITY=2
else
  SEVERITY=1
fi

# TheHive 5 alert API is commonly /api/v1/alert; some setups also expose /api/alert.
# We'll try v1 first, then fallback.
ENDPOINTS=("/api/v1/alert" "/api/alert")

# Use compact JSON for description to avoid huge multiline bodies
DESC_COMPACT="$(jq -c '.' <<<"$ALERT_JSON")"

PAYLOAD="$(jq -c -n \
  --arg title "$RULE_DESC" \
  --arg description "$DESC_COMPACT" \
  --arg source "wazuh" \
  --arg sourceRef "$SOURCE_REF" \
  --arg type "external" \
  --argjson severity "$SEVERITY" \
  '{
    title: $title,
    description: $description,
    type: $type,
    source: $source,
    sourceRef: $sourceRef,
    severity: $severity,
    tlp: 2,
    tags: ["wazuh"],
    artifacts: []
  }'
)"

CURL_TLS_ARGS=()
if [[ "$VERIFY_TLS" == "false" ]]; then
  CURL_TLS_ARGS+=("-k")
fi

ORG_ARGS=()
if [[ -n "$ORG" ]]; then
  ORG_ARGS+=("-H" "X-Organisation: ${ORG}")
fi

for path in "${ENDPOINTS[@]}"; do
  url="${THEHIVE_URL%/}${path}"
  http_code=$(curl -sS -o /tmp/thehive_alert_create_body.json -w "%{http_code}" \
    --max-time "$TIMEOUT" \
    "${CURL_TLS_ARGS[@]}" \
    "${ORG_ARGS[@]}" \
    -H "Authorization: Bearer ${API_KEY}" \
    -H "Accept: application/json" \
    -H "Content-Type: application/json" \
    -X POST \
    --data "$PAYLOAD" \
    "$url" || true)

  # 201 created, 200 ok, 409 conflict (already exists) => success for idempotency
  if [[ "$http_code" == "201" || "$http_code" == "200" || "$http_code" == "409" ]]; then
    exit 0
  fi

  # If endpoint not found, try next
  if [[ "$http_code" == "404" ]]; then
    continue
  fi

done

echo "Failed to create TheHive alert (last HTTP=${http_code})" >&2
cat /tmp/thehive_alert_create_body.json >&2 || true
exit 1
