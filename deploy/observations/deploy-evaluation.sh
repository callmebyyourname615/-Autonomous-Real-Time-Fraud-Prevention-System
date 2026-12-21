#!/usr/bin/env bash
set +x
set -euo pipefail

evaluation_image="${1:?Usage: sudo bash ./deploy-evaluation.sh IMAGE [PRIVATE_RULES_BASENAME]}"
evaluation_file="${2:-}"
if [ "$#" -gt 2 ] || [[ ! "$evaluation_image" =~ ^lmps-observation:evaluation-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_EVALUATION_IMAGE
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
if [ -n "$evaluation_file" ] && [[ ! "$evaluation_file" =~ ^[A-Za-z][A-Za-z0-9_.-]{0,80}\.json$ ]]; then
  echo PRIVATE_RULES_BASENAME_REQUIRED
  exit 1
fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
test -f /home/admin/fraud_observation/admin.env
test -f /home/admin/fraud_observation/runtime.env
test -d /home/admin/fraud_observation/private
if ! command -v flock >/dev/null 2>&1; then echo EVALUATION_DEPLOY_FLOCK_REQUIRED; exit 1; fi
umask 077
exec 9>/home/admin/fraud_observation/evaluation-deploy.lock
if ! flock -n 9; then echo EVALUATION_DEPLOYMENT_ALREADY_RUNNING; exit 1; fi
if [ -n "$evaluation_file" ]; then test -f "/home/admin/fraud_observation/private/$evaluation_file"; fi
evaluation_container=lmps-volume-evaluation
evaluation_stamp="${evaluation_image#lmps-observation:evaluation-}"
evaluation_backup="$evaluation_container-before-$evaluation_stamp"
evaluation_failed="$evaluation_container-failed-$evaluation_stamp"
evaluation_prior_image=""
evaluation_prior_running=false
if docker container inspect "$evaluation_container" >/dev/null 2>&1; then
  evaluation_prior_image="$(docker inspect --format '{{.Config.Image}}' "$evaluation_container")"
  evaluation_prior_running="$(docker inspect --format '{{.State.Running}}' "$evaluation_container")"
  if [[ ! "$evaluation_prior_image" =~ ^lmps-observation:evaluation-[0-9]{8}T[0-9]{6}Z$ ]] ||
    [ "$(docker inspect --format '{{index .Config.Labels "lmps.evaluation.contract"}}' "$evaluation_container")" != lmps-durable-volume-evaluation-v1 ]; then
    echo EXISTING_CONTAINER_IS_NOT_OWNED_EVALUATION_SERVICE
    exit 1
  fi
fi
if [ "$evaluation_prior_image" != "$evaluation_image" ]; then
  for evaluation_reserved in "$evaluation_backup" "$evaluation_failed"; do
    if docker container inspect "$evaluation_reserved" >/dev/null 2>&1; then
      echo RESERVED_RECOVERY_CONTAINER_EXISTS_REVIEW_PREVIOUS_ATTEMPT
      exit 1
    fi
  done
fi
docker build -t "$evaluation_image" .

evaluation_action() {
  local evaluation_env="$1" evaluation_action_name="$2"
  local -a evaluation_args=(run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges
    --env-file "/home/admin/fraud_observation/$evaluation_env"
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly)
  if [ "$evaluation_action_name" = configure-evaluation ] && [ -z "$evaluation_file" ]; then
    # Absence preserves an existing same-scope policy; never inherit an accidental admin.env file selection.
    docker "${evaluation_args[@]}" --entrypoint /bin/sh "$evaluation_image" -c \
      'unset LMPS_OBSERVATION_ACTIVITY_RULES_FILE; exec /app/fraud-worker -observation-config /run/observer/intake.json -observation-action configure-evaluation'
  else
    local evaluation_path=""
    if [ "$evaluation_action_name" = configure-evaluation ]; then evaluation_path="/run/observer/$evaluation_file"; fi
    docker "${evaluation_args[@]}" --env "LMPS_OBSERVATION_ACTIVITY_RULES_FILE=$evaluation_path" "$evaluation_image" \
      -observation-config /run/observer/intake.json -observation-action "$evaluation_action_name"
  fi
}
evaluation_check() {
  docker exec "$evaluation_container" /app/fraud-worker -observation-config /run/observer/intake.json -observation-action check-evaluation || return 1
  docker exec "$evaluation_container" /app/fraud-worker -observation-config /run/observer/intake.json -observation-action inspect-evaluations
}
evaluation_wait() {
  local evaluation_attempt
  for evaluation_attempt in 1 2 3 4 5 6; do
    sleep 5
    if evaluation_check; then return 0; fi
  done
  echo EVALUATION_STARTUP_READINESS_EXHAUSTED >&2
  return 1
}

# Metadata preparation completes before any evaluator cutover; source services keep their current lifecycle.
evaluation_action runtime.env check-activity
evaluation_action admin.env migrate-evaluation
evaluation_action admin.env configure-evaluation
if [ "$evaluation_prior_image" = "$evaluation_image" ] && [ "$evaluation_prior_running" = true ]; then
  evaluation_wait
  exit 0
fi

evaluation_restore=1
evaluation_cleanup() {
  local evaluation_exit=$?
  if [ "$evaluation_restore" = 1 ] && [ "$evaluation_exit" -ne 0 ]; then
    if docker container inspect "$evaluation_backup" >/dev/null 2>&1; then
      if docker container inspect "$evaluation_container" >/dev/null 2>&1; then
        docker stop --timeout 45 "$evaluation_container" || echo EVALUATION_CANDIDATE_STOP_FAILED >&2
        docker rename "$evaluation_container" "$evaluation_failed" || echo EVALUATION_FAILED_CONTAINER_RENAME_FAILED >&2
      fi
      docker rename "$evaluation_backup" "$evaluation_container" || echo EVALUATION_ROLLBACK_RENAME_FAILED >&2
      if [ "$evaluation_prior_running" = true ]; then docker start "$evaluation_container" || echo EVALUATION_ROLLBACK_START_FAILED >&2; fi
    elif [ -n "$evaluation_prior_image" ] && [ "$evaluation_prior_image" != "$evaluation_image" ]; then
      if [ "$evaluation_prior_running" = true ]; then docker start "$evaluation_container" || echo EVALUATION_RESTORE_START_FAILED >&2; fi
    elif docker container inspect "$evaluation_container" >/dev/null 2>&1; then
      docker stop --timeout 45 "$evaluation_container" || echo EVALUATION_CANDIDATE_STOP_FAILED >&2
    fi
    echo EVALUATION_CUTOVER_FAILED_METADATA_AND_EVIDENCE_RETAINED >&2
  fi
  return "$evaluation_exit"
}
trap evaluation_cleanup EXIT
if [ -n "$evaluation_prior_image" ] && [ "$evaluation_prior_image" != "$evaluation_image" ]; then
  docker stop --timeout 45 "$evaluation_container"
  docker rename "$evaluation_container" "$evaluation_backup"
fi
if [ "$evaluation_prior_image" = "$evaluation_image" ]; then
  docker start "$evaluation_container"
else
  docker run -d --name "$evaluation_container" --restart unless-stopped --network host --read-only \
    --label lmps.evaluation.contract=lmps-durable-volume-evaluation-v1 \
    --cap-drop ALL --security-opt no-new-privileges --log-opt max-size=10m --log-opt max-file=3 \
    --env-file /home/admin/fraud_observation/runtime.env --env LMPS_OBSERVATION_ACTIVITY_RULES_FILE= \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$evaluation_image" -observation-config /run/observer/intake.json -observation-action run-evaluation
fi
evaluation_wait
evaluation_restore=0
