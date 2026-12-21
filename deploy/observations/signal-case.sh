#!/usr/bin/env bash
set +x
set -euo pipefail

signal_image="${1:?Usage: signal-case.sh IMAGE status|list|inspect|ack|resolve ...}"
signal_command="${2:?Command required}"
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
if [[ ! "$signal_image" =~ ^lmps-observation:cases-[0-9]{8}T[0-9]{6}Z$ ]]; then echo INVALID_SIGNAL_CASE_IMAGE; exit 1; fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
signal_env=admin.env
signal_id="" signal_revision="" signal_operation="" signal_reference="" signal_state="" signal_after="" signal_after_id=""
case "$signal_command" in
  status)
    [ "$#" -eq 2 ] || exit 1
    signal_action=check-signal-cases; signal_env=runtime.env ;;
  list)
    if [ "$#" -ne 2 ] && [ "$#" -ne 3 ] && [ "$#" -ne 5 ]; then echo INVALID_SIGNAL_CASE_LIST_ARGUMENTS; exit 1; fi
    signal_action=list-signal-cases; signal_state="${3:-OPEN}"; signal_after="${4:-}"; signal_after_id="${5:-}" ;;
  inspect)
    [ "$#" -eq 3 ] || exit 1
    signal_action=inspect-signal-case; signal_id="$3" ;;
  ack|resolve)
    [ "$#" -eq 6 ] || { echo CASE_ID_REVISION_OPERATION_UUID_REVIEW_TICKET_REQUIRED; exit 1; }
    signal_action="$signal_command-signal-case"; signal_id="$3"; signal_revision="$4"; signal_operation="$5"; signal_reference="$6" ;;
  *) echo INVALID_SIGNAL_CASE_COMMAND; exit 1 ;;
esac
test -f "/home/admin/fraud_observation/$signal_env"
test -d /home/admin/fraud_observation/private
docker image inspect "$signal_image" >/dev/null
docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
  --env-file "/home/admin/fraud_observation/$signal_env" \
  --env "LMPS_SIGNAL_CASE_ID=$signal_id" --env "LMPS_SIGNAL_EXPECTED_REVISION=$signal_revision" \
  --env "LMPS_SIGNAL_OPERATION_ID=$signal_operation" --env "LMPS_SIGNAL_REVIEW_REF=$signal_reference" \
  --env "LMPS_SIGNAL_CASE_STATE=$signal_state" --env "LMPS_SIGNAL_AFTER_CREATED_AT=$signal_after" --env "LMPS_SIGNAL_AFTER_ID=$signal_after_id" \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  "$signal_image" -observation-config /run/observer/intake.json -observation-action "$signal_action"
