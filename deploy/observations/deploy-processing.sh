#!/usr/bin/env bash
set +x
set -euo pipefail

processing_image="${1:?Usage: sudo bash ./deploy-processing.sh IMAGE}"
if [ "$#" -ne 1 ] || [[ ! "$processing_image" =~ ^lmps-observation:processing-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_PROCESSING_IMAGE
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
if docker container inspect lmps-source-preparation >/dev/null 2>&1; then
  echo PROCESSING_CONTAINER_ALREADY_EXISTS_REVIEW_BEFORE_REPEATING
  exit 1
fi
if [ "$(docker inspect --format '{{.State.Running}}' lmps-observation-consumer)" != true ]; then
  echo OBSERVATION_CONSUMER_MUST_BE_RUNNING_BEFORE_THIS_CUTOVER
  exit 1
fi
docker build -t "$processing_image" .

processing_admin_action() {
  docker run --rm --network host --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    --env-file /home/admin/fraud_observation/admin.env \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$processing_image" \
    -observation-config /run/observer/intake.json \
    -observation-action "$1"
}

processing_resume=0
trap 'if [ "$processing_resume" = 1 ]; then docker start lmps-observation-consumer || echo OBSERVATION_RESTORE_FAILED_CHECK_CONTAINER >&2; fi' EXIT
processing_resume=1
docker stop --timeout 45 lmps-observation-consumer
processing_admin_action migrate-processing
docker start lmps-observation-consumer
processing_resume=0
processing_admin_action configure-processing

docker run -d --name lmps-source-preparation \
  --restart unless-stopped --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --log-opt max-size=10m --log-opt max-file=3 \
  --env-file /home/admin/fraud_observation/runtime.env \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  "$processing_image" \
  -observation-config /run/observer/intake.json \
  -observation-action run-processing

sleep 3
docker exec lmps-source-preparation /app/fraud-worker \
  -observation-config /run/observer/intake.json \
  -observation-action check-processing
