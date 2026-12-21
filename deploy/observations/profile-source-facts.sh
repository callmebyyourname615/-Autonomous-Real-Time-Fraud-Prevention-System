#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

profile_image="${1:?Usage: sudo bash ./profile-source-facts.sh IMAGE [PRIVATE_SCHEME_BASENAME] [PRIVATE_MAPPING_BASENAME]}"
profile_scheme="${2:-}"
profile_mapping="${3:-}"
if [ "$#" -gt 3 ] || [[ ! "$profile_image" =~ ^lmps-observation:source-facts-[0-9a-f]{7,40}$ ]]; then
  echo INVALID_SOURCE_FACTS_IMAGE; exit 1
fi
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
test -f /home/admin/fraud_observation/admin.env
test -d /home/admin/fraud_observation/private
: "${PGUSER:?EXISTING_APPROVED_CATALOG_READER_REQUIRED}"
export PGCONNECT_TIMEOUT=5

profile_scheme_path=""
profile_mapping_path=""
for profile_file in "$profile_scheme" "$profile_mapping"; do
  if [ -n "$profile_file" ]; then
    if [[ ! "$profile_file" =~ ^[A-Za-z][A-Za-z0-9_.-]{0,80}\.json$ ]]; then
      echo PRIVATE_PROFILE_BASENAME_REQUIRED; exit 1
    fi
    test -f "/home/admin/fraud_observation/private/$profile_file"
  fi
done
if [ -n "$profile_scheme" ]; then profile_scheme_path="/run/observer/$profile_scheme"; fi
if [ -n "$profile_mapping" ]; then profile_mapping_path="/run/observer/$profile_mapping"; fi

profile_output="$(mktemp -d /home/admin/fraud_observation/source-profile-evidence.XXXXXX)"
capture_profile() {
  local name="$1"; shift
  if "$@" > "$profile_output/$name.partial" 2> "$profile_output/$name.stderr"; then
    mv -- "$profile_output/$name.partial" "$profile_output/$name"
  else
    local result=$?
    printf 'SOURCE_PROFILE_FAILED_RETAIN_PRIVATE_PARTIALS\n%s\n' "$profile_output"
    return "$result"
  fi
}

# Existing private PGUSER/PGPASSFILE/PGPASSWORD environment; no credential discovery or grant change.
capture_profile metadata.json psql -XqAt -w -h 127.0.0.1 -p 5432 -U "$PGUSER" \
  -d lapnet_eslip_db -v ON_ERROR_STOP=1 -f discover-source-metadata.sql
capture_profile image-build.log docker build -t "$profile_image" .
capture_profile current-profile.json docker run --rm --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --env-file /home/admin/fraud_observation/admin.env \
  --env LMPS_ENV=observation-shadow \
  --env "LMPS_OBSERVATION_QR_SCHEMES_FILE=$profile_scheme_path" \
  --env "LMPS_OBSERVATION_MAPPING_FILE=$profile_mapping_path" \
  --env LMPS_OBSERVATION_RUNTIME_MAPPING_FILE= \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  "$profile_image" -observation-config /run/observer/intake.json \
  -observation-action inspect-source-readiness
printf 'SOURCE_PROFILE_CAPTURED_NO_ACTIVATION\n%s\n' "$profile_output"
