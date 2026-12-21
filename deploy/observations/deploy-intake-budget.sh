#!/usr/bin/env bash
set +x
set -euo pipefail

budget_image="${1:?Usage: sudo bash ./deploy-intake-budget.sh IMAGE}"
if [ "$#" -ne 1 ] || [[ ! "$budget_image" =~ ^lmps-observation:budgetfair-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_INTAKE_BUDGET_IMAGE; exit 1
fi
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
test -f /home/admin/fraud_observation/runtime.env
test -d /home/admin/fraud_observation/private
command -v flock >/dev/null
command -v python3 >/dev/null
umask 077
exec 9>/home/admin/fraud_observation/evaluation-deploy.lock
if ! flock -n 9; then echo OBSERVATION_DEPLOYMENT_ALREADY_RUNNING; exit 1; fi
budget_name=lmps-observation-consumer
budget_stamp="${budget_image##*:}"
budget_old="$budget_name-before-$budget_stamp"
budget_failed="$budget_name-failed-$budget_stamp"
if docker container inspect "$budget_old" >/dev/null 2>&1 || docker container inspect "$budget_failed" >/dev/null 2>&1; then
  echo PREVIOUS_INTAKE_CUTOVER_REQUIRES_REVIEW; exit 1
fi

# Read only selected container metadata; never print inherited environment values.
docker inspect "$budget_name" | python3 -c '
import json,sys
c=json.load(sys.stdin)[0]; h=c["HostConfig"]
ok=(c["State"]["Running"] and c["Config"]["Image"].startswith("lmps-observation:")
 and c["Config"]["Entrypoint"]==["/app/fraud-worker"]
 and c["Config"]["Cmd"]==["-observation-config","/run/observer/intake.json","-observation-action","run"]
 and c["Config"]["User"]=="10001:10001" and h["NetworkMode"]=="host" and h["ReadonlyRootfs"]
 and "ALL" in (h.get("CapDrop") or []) and not h.get("CapAdd") and not h.get("Privileged")
 and any(x in (h.get("SecurityOpt") or []) for x in ["no-new-privileges","no-new-privileges:true"])
 and len(c["Mounts"])==1 and c["Mounts"][0]["Type"]=="bind"
 and c["Mounts"][0]["Source"]=="/home/admin/fraud_observation/private"
 and c["Mounts"][0]["Destination"]=="/run/observer" and not c["Mounts"][0]["RW"]
 and not any(x.startswith("LMPS_OBSERVATION_ADMIN_DATABASE_URL=") for x in c["Config"].get("Env",[])))
if not ok: sys.exit("EXISTING_INTAKE_REVIEW_REQUIRED")
'
docker build -t "$budget_image" .
budget_check() {
  docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
    --env-file /home/admin/fraud_observation/runtime.env \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$budget_image" -observation-config /run/observer/intake.json -observation-action check
}
budget_rc=0
budget_report="$(budget_check)" || budget_rc=$?
printf '%s\n' "$budget_report"
printf '%s\n' "$budget_report" | python3 -c '
import json,sys
r=json.load(sys.stdin)
if r.get("code") not in ("CHECKS_PASSED","OBSERVATION_WORKER_NOT_READY"): sys.exit("INTAKE_STORAGE_OR_SCOPE_PREFLIGHT_FAILED")
if r.get("mode")!="OBSERVATION_SHADOW" or r.get("productionReady") is not False or r.get("scoringEnabled") is not False: sys.exit("INTAKE_MODE_REVIEW_REQUIRED")
'
if [ "$budget_rc" -ne 0 ]; then echo EXISTING_INTAKE_UNHEALTHY_STORAGE_PREFLIGHT_VALIDATED; fi
budget_prior_id="$(docker inspect --format '{{.Image}}' "$budget_name")"
docker image tag "$budget_prior_id" "lmps-observation:before-$budget_stamp"
budget_restore=1
budget_rollback() {
  if docker container inspect "$budget_old" >/dev/null 2>&1; then
    if docker container inspect "$budget_name" >/dev/null 2>&1; then
      docker stop --timeout 45 "$budget_name" || return 1
      docker rename "$budget_name" "$budget_failed" || return 1
    fi
    docker rename "$budget_old" "$budget_name" || return 1
  fi
  docker start "$budget_name" || return 1
  echo ORIGINAL_INTAKE_RESTORED_PREVIOUS_HEALTH_PROBLEM_MAY_REMAIN
}
trap 'budget_exit=$?; trap - EXIT; if [ "$budget_restore" = 1 ]; then budget_rollback || echo INTAKE_RESTORE_FAILED_MANUAL_REVIEW_REQUIRED >&2; fi; exit "$budget_exit"' EXIT
docker stop --timeout 45 "$budget_name"
docker rename "$budget_name" "$budget_old"
docker run -d --name "$budget_name" --restart on-failure:3 --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --log-opt max-size=10m --log-opt max-file=3 \
  --env-file /home/admin/fraud_observation/runtime.env \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  "$budget_image" -observation-config /run/observer/intake.json -observation-action run
for budget_attempt in 1 2 3 4 5 6 7 8; do
  sleep 5
  if [ "$(docker inspect --format '{{.State.Running}}' "$budget_name")" = true ] && budget_check; then
    budget_restore=0
    echo INTAKE_BUDGET_PATCH_READY_VERIFY_PROGRESS_AND_EVALUATOR
    exit 0
  fi
done
docker logs --tail 30 "$budget_name"
echo INTAKE_PATCH_NOT_READY_RESTORING_PREVIOUS_CONTAINER
exit 1
