#!/usr/bin/env bash
set +x
set -euo pipefail

activity_image="${1:?Usage: sudo bash ./deploy-activity.sh IMAGE}"
if [ "$#" -ne 1 ] || [[ ! "$activity_image" =~ ^lmps-observation:activity-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_ACTIVITY_IMAGE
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
docker build -t "$activity_image" .

activity_action() {
  docker run --rm --network host --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    --env-file "/home/admin/fraud_observation/$1" \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$activity_image" \
    -observation-config /run/observer/intake.json \
    -observation-action "$2"
}

activity_action runtime.env check-normalization
activity_resume=0
trap 'if [ "$activity_resume" = 1 ]; then docker start lmps-source-preparation || echo PREPARATION_RESTORE_FAILED_CHECK_CONTAINER >&2; fi' EXIT
activity_resume=1
docker stop --timeout 45 lmps-source-preparation
activity_action admin.env migrate-activity
activity_action admin.env configure-activity
docker start lmps-source-preparation
activity_resume=0
sleep 3
activity_action runtime.env check-activity
activity_action runtime.env inspect-activity
