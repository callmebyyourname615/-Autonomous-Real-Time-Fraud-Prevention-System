#!/usr/bin/env bash
set +x
set -euo pipefail

signal_image="${1:?Usage: sudo bash ./deploy-signal-cases.sh IMAGE}"
if [ "$#" -ne 1 ] || [[ ! "$signal_image" =~ ^lmps-observation:cases-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_SIGNAL_CASE_IMAGE; exit 1
fi
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
test -f /home/admin/fraud_observation/admin.env
test -f /home/admin/fraud_observation/runtime.env
test -d /home/admin/fraud_observation/private
command -v flock >/dev/null
umask 077
exec 9>/home/admin/fraud_observation/evaluation-deploy.lock
if ! flock -n 9; then echo EVALUATION_DEPLOYMENT_ALREADY_RUNNING; exit 1; fi
signal_name=lmps-volume-evaluation
signal_prior="$(docker inspect --format '{{.Config.Image}}' "$signal_name")"
if [[ ! "$signal_prior" =~ ^lmps-observation:evaluation-[0-9]{8}T[0-9]{6}Z$ ]] ||
 [ "$(docker inspect --format '{{index .Config.Labels "lmps.evaluation.contract"}}' "$signal_name")" != lmps-durable-volume-evaluation-v1 ] ||
 [ "$(docker inspect --format '{{json .Config.Cmd}}' "$signal_name")" != '["-observation-config","/run/observer/intake.json","-observation-action","run-evaluation"]' ]; then
  echo EXISTING_EVALUATOR_REVIEW_REQUIRED; exit 1
fi
if [ "$(docker inspect --format '{{.State.Running}}' "$signal_name")" != true ]; then
  echo EXISTING_EVALUATOR_MUST_BE_HEALTHY_REVIEW_PREVIOUS_ATTEMPT; exit 1
fi
docker build -t "$signal_image" .
signal_action() {
  docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
    --env-file "/home/admin/fraud_observation/$1" \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$signal_image" -observation-config /run/observer/intake.json -observation-action "$2"
}
signal_action runtime.env check-evaluation
signal_resume=0
trap 'if [ "$signal_resume" = 1 ]; then docker start "$signal_name" || echo SIGNAL_CASE_EVALUATOR_RESTART_FAILED_CHECK_STATE >&2; fi' EXIT
signal_resume=1
docker stop --timeout 45 "$signal_name"
signal_action admin.env migrate-signal-cases
docker start "$signal_name"
signal_resume=0
for signal_attempt in 1 2 3 4 5 6; do
  sleep 5
  if signal_action runtime.env check-signal-cases; then
    signal_action admin.env list-signal-cases
    echo SIGNAL_CASES_READY_EXISTING_EVALUATOR_RETAINED
    exit 0
  fi
done
echo SIGNAL_CASE_READINESS_FAILED_KEEP_METADATA_INSPECT_LOGS
exit 1
