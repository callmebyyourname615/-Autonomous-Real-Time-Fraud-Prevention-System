#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ "$(id -u)" -ne 0 ]; then
  echo 'USAGE_SUDO_BASH_RUN_SENDER_INPUT_REQUEST_BASENAME_OPTIONAL_POLICY_BASENAME'; exit 1
fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
sender_image="$(python3 sender-input.py image packet.json)"
sender_root="${LMPS_SENDER_OPERATOR_ROOT:-/home/admin/fraud_observation}"
sender_root="$(readlink -f -- "$sender_root")"
test -d "$sender_root/private"
test -f "$sender_root/admin.env"
sender_request="$1"
sender_policy="${2:-}"
for sender_name in "$sender_request" "$sender_policy"; do
  if [ -n "$sender_name" ]; then
    [[ "$sender_name" =~ ^[A-Za-z][A-Za-z0-9_.-]{0,80}\.json$ ]] || { echo PRIVATE_JSON_BASENAME_REQUIRED; exit 1; }
    test -f "$sender_root/private/$sender_name"
    test ! -L "$sender_root/private/$sender_name"
    test "$(stat -c '%a' "$sender_root/private/$sender_name")" = 600
  fi
done
test "$(stat -c '%a' "$sender_root/private")" = 700
sender_output="$(mktemp -d "$sender_root/sender-input-evidence.XXXXXX")"
capture_sender() {
  local name="$1"; shift
  if "$@" > "$sender_output/$name.partial" 2> "$sender_output/$name.stderr"; then
    mv -n -- "$sender_output/$name.partial" "$sender_output/$name"
  else
    local result=$?
    printf 'SENDER_INPUT_FAILED_RETAIN_PRIVATE_PARTIALS\n%s\n' "$sender_output"
    return "$result"
  fi
}
capture_sender image-build.log docker build -t "$sender_image" .
capture_sender image-worker.sha256 docker run --rm --network none --read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /usr/bin/sha256sum "$sender_image" /app/fraud-worker
read -r sender_expected_hash _ < <(sha256sum fraud-worker)
read -r sender_image_hash _ < "$sender_output/image-worker.sha256"
if [ "$sender_expected_hash" != "$sender_image_hash" ]; then echo SENDER_INPUT_IMAGE_WORKER_MISMATCH; exit 1; fi

capture_sender access-paths.bin python3 sender-input.py access-paths "$sender_root/private/intake.json" "$sender_policy"
sender_access_paths=()
while IFS= read -r -d '' sender_access_path; do sender_access_paths+=("$sender_access_path"); done < "$sender_output/access-paths.bin"
sender_access_check='test "$(id -u):$(id -g)" = "10001:10001" || exit 1; for path do test -f "$path" && test ! -L "$path" && test -r "$path" && test "$(stat -c %a "$path")" = 600 || exit 1; done; echo SENDER_INPUT_ACCESS_CONFIRMED_UID10001_GID10001'
capture_sender collection-access.log docker run --rm --network none --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh \
  --mount "type=bind,src=$sender_root/private,dst=/run/observer,readonly" \
  "$sender_image" -c "$sender_access_check" -- "${sender_access_paths[@]}"
capture_sender capture-action.txt python3 sender-input.py capture-action "$sender_root/private/$sender_request"
read -r sender_capture_action < "$sender_output/capture-action.txt"
case "$sender_capture_action" in collect-sender-input|collect-sender-window) ;; *) echo INVALID_SENDER_CAPTURE_ACTION; exit 1 ;; esac
capture_sender capture.json docker run --rm --interactive --network host --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges \
  --env-file "$sender_root/admin.env" --env LMPS_ENV=observation-shadow \
  --env LMPS_OBSERVATION_DATABASE_URL= --env LMPS_OBSERVATION_QUERY_DATABASE_URL= \
  --mount "type=bind,src=$sender_root/private,dst=/run/observer,readonly" \
  "$sender_image" -observation-config /run/observer/intake.json -observation-action "$sender_capture_action" \
  < "$sender_root/private/$sender_request"
if capture_sender preparation.log python3 sender-input.py prepare "$sender_output/capture.json" "$sender_output"; then
  :
else
  sender_result=$?
  if [ "$sender_result" -eq 3 ]; then
    echo SENDER_INPUT_NO_TARGETS_NO_FRAUD_CONCLUSION
    capture_sender collection-report.log python3 sender-input.py collection-summary "$sender_output/capture.json"
    cat -- "$sender_output/collection-report.log"
  fi
  exit "$sender_result"
fi
capture_sender history-handoff.log python3 sender-input.py handoff-history "$sender_output"
sender_window_evidence_path=""
sender_evaluation_paths=("${sender_access_paths[@]}" /run/capture/source-history.ndjson)
if [ -f "$sender_output/sender-window-evidence.json" ]; then
  sender_window_evidence_path=/run/capture/sender-window-evidence.json
  sender_evaluation_paths+=("$sender_window_evidence_path")
fi
capture_sender evaluation-access.log docker run --rm --network none --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh \
  --mount "type=bind,src=$sender_root/private,dst=/run/observer,readonly" \
  --mount "type=bind,src=$sender_output,dst=/run/capture,readonly" \
  "$sender_image" -c "$sender_access_check" -- "${sender_evaluation_paths[@]}"
sender_policy_path=""
if [ -n "$sender_policy" ]; then sender_policy_path="/run/observer/$sender_policy"; fi
# No env-file, database credentials, network or writable source mounts reach the evaluator.
capture_sender evaluation.json docker run --rm --interactive --network none --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges --env LMPS_ENV=observation-shadow \
  --env LMPS_OBSERVATION_SOURCE_HISTORY_FILE=/run/capture/source-history.ndjson \
  --env "LMPS_OBSERVATION_SENDER_POLICY_FILE=$sender_policy_path" \
  --env "LMPS_OBSERVATION_SENDER_WINDOW_EVIDENCE_FILE=$sender_window_evidence_path" \
  --mount "type=bind,src=$sender_root/private,dst=/run/observer,readonly" \
  --mount "type=bind,src=$sender_output,dst=/run/capture,readonly" \
  "$sender_image" -observation-config /run/observer/intake.json -observation-action evaluate-sender-frequency \
  < "$sender_output/sender-query.json"
capture_sender report.log python3 sender-input.py summarize "$sender_output/capture.json" "$sender_output/evaluation.json" "$sender_output"
cat -- "$sender_output/report.log"
printf '\nSENDER_INPUT_OFFLINE_SAMPLE_COMPLETE_NO_ACTIVATION\n%s\n' "$sender_output"
