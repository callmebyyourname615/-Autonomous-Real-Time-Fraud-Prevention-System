#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

if [ "$#" -ne 2 ] || [ "$(id -u)" -ne 0 ]; then
  echo USAGE_SUDO_BASH_PREPARE_SENDER_POLICY_REQUEST_BASENAME_NEW_POLICY_BASENAME; exit 1
fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
policy_image="$(python3 sender-input.py image packet.json)"
policy_root="$(readlink -f -- "${LMPS_SENDER_OPERATOR_ROOT:-/home/admin/fraud_observation}")"
test -d "$policy_root/private"
test "$(stat -c '%a' "$policy_root/private")" = 700
for policy_name in "$1" "$2"; do
  [[ "$policy_name" =~ ^[A-Za-z][A-Za-z0-9_.-]{0,80}\.json$ ]] || { echo PRIVATE_JSON_BASENAME_REQUIRED; exit 1; }
done
test -f "$policy_root/private/$1"
test ! -L "$policy_root/private/$1"
test "$(stat -c '%a' "$policy_root/private/$1")" = 600
test ! -e "$policy_root/private/$2"
test ! -L "$policy_root/private/$2"
test ! -e "$policy_root/private/$2.partial"
test ! -L "$policy_root/private/$2.partial"
policy_output="$(mktemp -d "$policy_root/sender-policy-evidence.XXXXXX")"
capture_policy() {
  local name="$1"; shift
  if "$@" > "$policy_output/$name.partial" 2> "$policy_output/$name.stderr"; then
    mv -n -- "$policy_output/$name.partial" "$policy_output/$name"
  else
    local result=$?
    printf 'SENDER_POLICY_FAILED_RETAIN_PRIVATE_PARTIALS\n%s\n' "$policy_output"
    return "$result"
  fi
}
capture_policy image-build.log docker build --network=none -t "$policy_image" .
capture_policy image-worker.sha256 docker run --rm --network none --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges --entrypoint /usr/bin/sha256sum "$policy_image" /app/fraud-worker
read -r policy_expected_hash _ < <(sha256sum fraud-worker)
read -r policy_image_hash _ < "$policy_output/image-worker.sha256"
test "$policy_expected_hash" = "$policy_image_hash" || { echo SENDER_POLICY_IMAGE_WORKER_MISMATCH; exit 1; }
capture_policy access-paths.bin python3 sender-input.py access-paths "$policy_root/private/intake.json" ""
policy_access_paths=()
while IFS= read -r -d '' policy_access_path; do policy_access_paths+=("$policy_access_path"); done < "$policy_output/access-paths.bin"
policy_access_check='test "$(id -u):$(id -g)" = "10001:10001" || exit 1; for path do test -f "$path" && test ! -L "$path" && test -r "$path" && test "$(stat -c %a "$path")" = 600 || exit 1; done; echo SENDER_POLICY_ACCESS_CONFIRMED'
capture_policy access.log docker run --rm --network none --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh \
  --mount "type=bind,src=$policy_root/private,dst=/run/observer,readonly" \
  "$policy_image" -c "$policy_access_check" -- "${policy_access_paths[@]}"
# This action loads only the private configuration/keys and explicit stdin; no DB/env-file/history enters the container.
capture_policy candidate-policy.json docker run --rm --interactive --network none --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges --env LMPS_ENV=observation-shadow \
  --env LMPS_OBSERVATION_ADMIN_DATABASE_URL= --env LMPS_OBSERVATION_DATABASE_URL= --env LMPS_OBSERVATION_QUERY_DATABASE_URL= \
  --mount "type=bind,src=$policy_root/private,dst=/run/observer,readonly" \
  "$policy_image" -observation-config /run/observer/intake.json -observation-action prepare-sender-policy \
  < "$policy_root/private/$1"
capture_policy publication.json python3 sender-input.py publish-policy "$policy_output/candidate-policy.json" "$policy_root/private" "$2"
cat -- "$policy_output/publication.json"
printf '\nSENDER_POLICY_PREPARED_NO_COLLECTION_OR_ACTIVATION\n%s\n' "$policy_output"
