#!/bin/bash
set -euo pipefail
OUT=/tmp/enrichment_validation_enrichment_1779455621
mkdir -p "$OUT"
API_KEY='<CORTEX_API_KEY>'
CORTEX='http://127.0.0.1:9001'
THEHIVE_API_KEY='<THEHIVE_API_KEY>'
THEHIVE_ORG='PORTFOLIO_ORG'

# Install system deps and python packages
sudo apt-get update -y
sudo apt-get install -y python3-pip jq
sudo pip3 install --upgrade pip
sudo pip3 install vt filetype pymisp

# Restart cortex-related services if present
services=$(systemctl list-units --type=service --no-legend | awk '{print $1}' | grep -i cortex || true)
if [ -n "$services" ]; then
  echo "Restarting services: $services"
  for s in $services; do
    sudo systemctl restart "$s" || true
  done
  sleep 5
fi

# Define analyzers to run (id:dataType:data:outfile)
analyzers=(
  "a1b4c51b3cbd2f8d0501643327c11e20:ip:192.0.2.56:vt_ip_rerun.json"
  "a1b4c51b3cbd2f8d0501643327c11e20:domain:malicious-test.example.com:vt_domain_rerun.json"
  "a1b4c51b3cbd2f8d0501643327c11e20:hash:d41d8cd98f00b204e9800998ecf8427e:vt_hash_rerun.json"
  "25856d8c1094ff5fcd6ad5db1f696d54:ip:192.0.2.56:misp_ip_rerun.json"
)

ids=""
for item in "${analyzers[@]}"; do
  IFS=':' read -r aid dtype data outfile <<< "$item"
  printf '{"dataType":"%s","data":"%s"}' "$dtype" "$data" | \
    curl -sS -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" -X POST --data-binary @- $CORTEX/api/analyzer/$aid/run > "$OUT/$outfile" || true
  id=$(jq -r '.id // ._id // empty' "$OUT/$outfile" 2>/dev/null || true)
  echo "launched $id for $aid ($dtype) -> $outfile"
  if [ -n "$id" ]; then ids="$ids $id"; fi
done

# Poll each job until Success/Failure or timeout
for id in $ids; do
  echo "Polling job $id"
  for i in {1..24}; do
    curl -sS -H "Authorization: Bearer $API_KEY" "$CORTEX/api/job/$id" > "$OUT/job_$id.json" || true
    status=$(jq -r '.status // empty' "$OUT/job_$id.json" 2>/dev/null || echo '')
    echo "  iter $i status=$status"
    if [ "$status" = "Success" ] || [ "$status" = "Failure" ] || [ -z "$status" ]; then
      break
    fi
    sleep 5
  done
  curl -sS -H "Authorization: Bearer $API_KEY" "$CORTEX/api/job/$id/report" > "$OUT/job_${id}_report.json" || true
done

# Attach any reports to TheHive case
case_id=$(jq -r '._id // .id' "$OUT/01_case_created.json" 2>/dev/null || true)
if [ -n "$case_id" ]; then
  for rpt in "$OUT"/job_*_report.json; do
    [ -s "$rpt" ] || continue
    echo "Attaching $rpt to case $case_id"
    curl -sS -H "Authorization: Bearer $THEHIVE_API_KEY" -H "X-Organisation: $THEHIVE_ORG" \
      -F "file=@$rpt" -F "title=$(basename $rpt)" -F "description=Automated analyzer report" \
      http://127.0.0.1:9000/api/case/$case_id/attachment > "$OUT/attach_$(basename $rpt).json" || true
  done
else
  echo "No case_id found, skipping attachment"
fi

ls -lah "$OUT"
echo "SCRIPT_DONE"
