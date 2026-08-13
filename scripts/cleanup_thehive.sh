export THEHIVE_URL="${THEHIVE_URL:-http://localhost:19000}"
export THEHIVE_API_KEY="<THEHIVE_API_KEY>"
export THEHIVE_ORG="PORTFOLIO_ORG"   # set if needed

auth=(-H "Authorization: Bearer ${THEHIVE_API_KEY}" -H "Accept: application/json")
if [[ -n "$THEHIVE_ORG" ]]; then
  auth+=(-H "X-Organisation: ${THEHIVE_ORG}")
fi

delete_collection() {
  local list_path_one="$1"
  local list_path_two="$2"
  local delete_path_one="$3"
  local delete_path_two="$4"
  local page_file="/tmp/thehive_collection.json"
  local http_code list_path count ids_json

  list_path=""
  for candidate in "$list_path_one" "$list_path_two"; do
    [[ -n "$candidate" ]] || continue
    http_code=$(curl -sS -o "$page_file" -w "%{http_code}" "${auth[@]}" "$THEHIVE_URL${candidate}" 2>/dev/null || true)
    if [[ "$http_code" == "200" ]]; then
      list_path="$candidate"
      break
    fi
  done

  if [[ -z "$list_path" ]]; then
    echo "No working list endpoint found for ${list_path_one}" >&2
    exit 1
  fi

  while true; do
    http_code=$(curl -sS -o "$page_file" -w "%{http_code}" "${auth[@]}" \
      -H "Range: 0-299" \
      "$THEHIVE_URL${list_path}" 2>/dev/null || true)

    if [[ "$http_code" != "200" ]]; then
      echo "Failed to list ${list_path} (HTTP ${http_code})" >&2
      cat "$page_file" >&2 || true
      exit 1
    fi

    mapfile -t ids < <(
      jq -r '
        if type == "array" then
          .[] | (.id // ._id // empty)
        else
          (.data // .items // [])[]? | (.id // ._id // empty)
        end
      ' < "$page_file"
    )

    count="${#ids[@]}"
    if [[ "$count" -eq 0 ]]; then
      break
    fi

    ids_json="$(printf '%s\n' "${ids[@]}" | jq -R . | jq -s .)"

    if ! curl -sS -X POST "${auth[@]}" \
      -H "Content-Type: application/json" \
      --data "$ids_json" \
      "$THEHIVE_URL${delete_path_one}" >/dev/null \
      && ! curl -sS -X POST "${auth[@]}" \
        -H "Content-Type: application/json" \
        --data "$ids_json" \
        "$THEHIVE_URL${delete_path_two}" >/dev/null; then
      echo "Failed to bulk delete ${count} items via ${delete_path_one} or ${delete_path_two}" >&2
      exit 1
    fi
  done
}

delete_alerts_bulk() {
  delete_collection "/api/v1/alert" "/api/alert" "/api/v1/alert/delete/_bulk" "/api/alert/delete/_bulk"
}

delete_cases_one_by_one() {
  local page_file="/tmp/thehive_case_collection.json"
  local http_code

  while true; do
    http_code=$(curl -sS -o "$page_file" -w "%{http_code}" "${auth[@]}" \
      -H "Range: 0-299" \
      "$THEHIVE_URL/api/case" 2>/dev/null || true)

    if [[ "$http_code" != "200" ]]; then
      http_code=$(curl -sS -o "$page_file" -w "%{http_code}" "${auth[@]}" \
        -H "Range: 0-299" \
        "$THEHIVE_URL/api/v1/case" 2>/dev/null || true)
    fi

    if [[ "$http_code" != "200" ]]; then
      echo "Failed to list cases (HTTP ${http_code})" >&2
      cat "$page_file" >&2 || true
      exit 1
    fi

    mapfile -t case_ids < <(
      jq -r '
        if type == "array" then
          .[] | (.id // ._id // empty)
        else
          (.data // .items // [])[]? | (.id // ._id // empty)
        end
      ' < "$page_file"
    )

    if [[ "${#case_ids[@]}" -eq 0 ]]; then
      break
    fi

    for case_id in "${case_ids[@]}"; do
      [[ -n "$case_id" ]] || continue
      if ! curl -sS -X DELETE "${auth[@]}" "$THEHIVE_URL/api/case/$case_id" >/dev/null \
        && ! curl -sS -X DELETE "${auth[@]}" "$THEHIVE_URL/api/v1/case/$case_id" >/dev/null; then
        echo "Failed to delete case ${case_id}" >&2
        exit 1
      fi
    done
  done
}

delete_alerts_bulk
delete_cases_one_by_one
