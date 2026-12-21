#!/usr/bin/env bash
set +x
set -euo pipefail
if [ "$#" -ne 3 ] || [[ ! "$1" =~ ^lmps-observation:evaluation-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo 'Usage: sudo bash ./recover-evaluation.sh IMAGE RFC3339_MINUTE NONSENSITIVE_REVIEW_REF'
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
  --env-file /home/admin/fraud_observation/admin.env \
  --env "LMPS_EVALUATION_RECOVER_MINUTE=$2" --env "LMPS_EVALUATION_RECOVERY_REF=$3" \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  "$1" -observation-config /run/observer/intake.json -observation-action recover-evaluation
