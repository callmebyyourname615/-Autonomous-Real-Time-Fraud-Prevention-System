#!/usr/bin/env bash
set +x
set -euo pipefail

rules_image="${1:?Usage: sudo bash ./run-activity-rules.sh IMAGE [PRIVATE_RULES_BASENAME]}"
rules_file="${2:-}"
if [ "$#" -gt 2 ] || [[ ! "$rules_image" =~ ^lmps-observation:volume-rules-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_ACTIVITY_RULES_IMAGE
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo RUN_WITH_SUDO_BASH
  exit 1
fi
if [ -n "$rules_file" ] && [[ ! "$rules_file" =~ ^[A-Za-z][A-Za-z0-9_.-]{0,80}\.json$ ]]; then
  echo PRIVATE_RULES_BASENAME_REQUIRED
  exit 1
fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
test -f /home/admin/fraud_observation/runtime.env
test -d /home/admin/fraud_observation/private
rules_path=""
if [ -n "$rules_file" ]; then
  test -f "/home/admin/fraud_observation/private/$rules_file"
  rules_path="/run/observer/$rules_file"
fi
docker build -t "$rules_image" .
docker run --rm --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --env-file /home/admin/fraud_observation/runtime.env \
  --env "LMPS_OBSERVATION_ACTIVITY_RULES_FILE=$rules_path" \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  "$rules_image" \
  -observation-config /run/observer/intake.json \
  -observation-action inspect-activity-rules
