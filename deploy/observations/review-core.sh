#!/usr/bin/env bash
set +x
set -euo pipefail

review_image="${1:?Usage: sudo bash ./review-core.sh IMAGE [PRIVATE_RULES_BASENAME] [PRIVATE_MAPPING_BASENAME]}"
review_rules="${2:-}"
review_mapping="${3:-}"
if [ "$#" -gt 3 ] || [[ ! "$review_image" =~ ^lmps-observation:review-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_REVIEW_IMAGE; exit 1
fi
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
test -f /home/admin/fraud_observation/admin.env
test -d /home/admin/fraud_observation/private
for review_file in "$review_rules" "$review_mapping"; do
  if [ -n "$review_file" ]; then
    if [[ ! "$review_file" =~ ^[A-Za-z][A-Za-z0-9_.-]{0,80}\.json$ ]]; then
      echo PRIVATE_REVIEW_BASENAME_REQUIRED; exit 1
    fi
    test -f "/home/admin/fraud_observation/private/$review_file"
  fi
done
docker build -t "$review_image" .
review_rules_path=""
review_mapping_path=""
if [ -n "$review_rules" ]; then review_rules_path="/run/observer/$review_rules"; fi
if [ -n "$review_mapping" ]; then review_mapping_path="/run/observer/$review_mapping"; fi

for review_action in inspect-mapping review-core; do
  docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
    --env-file /home/admin/fraud_observation/admin.env \
    --env "LMPS_OBSERVATION_ACTIVITY_RULES_FILE=$review_rules_path" \
    --env "LMPS_OBSERVATION_MAPPING_FILE=$review_mapping_path" \
    --env LMPS_OBSERVATION_RUNTIME_MAPPING_FILE= \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$review_image" -observation-config /run/observer/intake.json -observation-action "$review_action"
done
echo CORE_REVIEW_COMPLETE_NO_ACTIVATION
