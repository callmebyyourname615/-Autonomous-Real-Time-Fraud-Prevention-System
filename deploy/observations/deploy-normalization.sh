#!/usr/bin/env bash
set +x
set -euo pipefail

normalization_image="${1:?Usage: sudo bash ./deploy-normalization.sh IMAGE}"
if [ "$#" -ne 1 ] || [[ ! "$normalization_image" =~ ^lmps-observation:normalization-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_NORMALIZATION_IMAGE
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo RUN_WITH_SUDO_BASH
  exit 1
fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
test -f /home/admin/fraud_observation/admin.env
test -f /home/admin/fraud_observation/runtime.env
test -d /home/admin/fraud_observation/private
if [ "$(docker inspect --format '{{.State.Running}}' lmps-source-preparation)" != true ]; then
  echo PREPARATION_WORKER_MUST_BE_RUNNING_BEFORE_THIS_UPGRADE
  exit 1
fi
docker build -t "$normalization_image" .

normalization_action() {
  docker run --rm --network host --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    --env-file "/home/admin/fraud_observation/$1" \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$normalization_image" \
    -observation-config /run/observer/intake.json \
    -observation-action "$2"
}

# Validate the existing finite configuration and worker before interrupting it.
normalization_action runtime.env check-processing
normalization_resume=0
trap 'if [ "$normalization_resume" = 1 ]; then docker start lmps-source-preparation || echo PREPARATION_RESTORE_FAILED_CHECK_CONTAINER >&2; fi' EXIT
normalization_resume=1
docker stop --timeout 45 lmps-source-preparation
normalization_action admin.env migrate-normalization
docker start lmps-source-preparation
normalization_resume=0
# With no explicit runtime mapping file, preserve a current binding or create an UNMAPPED default.
normalization_action admin.env configure-normalization
sleep 3
normalization_action runtime.env check-normalization
