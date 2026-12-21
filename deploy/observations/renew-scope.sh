#!/usr/bin/env bash
set +x
set -euo pipefail

renew_image="${1:?Usage: sudo bash ./renew-scope.sh IMAGE}"
if [ "$#" -ne 1 ] || [[ ! "$renew_image" =~ ^lmps-observation:evaluation-[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo INVALID_RENEWAL_IMAGE; exit 1
fi
if [ "$(id -u)" -ne 0 ]; then echo RUN_WITH_SUDO_BASH; exit 1; fi
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
command -v flock >/dev/null
command -v python3 >/dev/null
test -f /home/admin/fraud_observation/admin.env
test -f /home/admin/fraud_observation/runtime.env
umask 077
exec 9>/home/admin/fraud_observation/evaluation-deploy.lock
if ! flock -n 9; then echo EVALUATION_DEPLOYMENT_ALREADY_RUNNING; exit 1; fi

# An evaluator must not continue with a binding being replaced underneath it.
if docker container inspect lmps-volume-evaluation >/dev/null 2>&1; then
  echo EXISTING_EVALUATOR_REQUIRES_SEPARATE_SCOPE_CUTOVER_REVIEW; exit 1
fi
for renew_name in lmps-observation-consumer lmps-source-preparation; do
  renew_cmd="$(docker inspect --format '{{json .Config.Cmd}}' "$renew_name")"
  case "$renew_name:$renew_cmd" in
    'lmps-observation-consumer:["-observation-config","/run/observer/intake.json","-observation-action","run"]') ;;
    'lmps-source-preparation:["-observation-config","/run/observer/intake.json","-observation-action","run-processing"]') ;;
    *) echo UNEXPECTED_SOURCE_WORKER_COMMAND_REVIEW_REQUIRED; exit 1 ;;
  esac
  renew_mount="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/run/observer"}}{{.Source}}:{{.RW}}{{end}}{{end}}' "$renew_name")"
  if [ "$renew_mount" != /home/admin/fraud_observation/private:false ]; then
    echo UNEXPECTED_SOURCE_WORKER_PRIVATE_MOUNT; exit 1
  fi
done
docker build -t "$renew_image" .

python3 - <<'PY'
import json, os, stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

root = Path('/home/admin/fraud_observation/private')
current, pending = root/'intake.json', root/'intake-renewal.json'
def read(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or stat.S_IMODE(s.st_mode) != 0o600 or (s.st_uid, s.st_gid) != (10001,10001) or s.st_size > 65536:
        raise ValueError()
    def closed(pairs):
        d = {}
        for k,v in pairs:
            if k in d: raise ValueError()
            d[k] = v
        return d
    return json.loads(path.read_text(), object_pairs_hook=closed)
def expiry(d):
    t = datetime.fromisoformat(d['expiresAt'].replace('Z','+00:00'))
    if t.tzinfo is None: raise ValueError()
    return t
try:
    s = root.lstat()
    if not stat.S_ISDIR(s.st_mode) or stat.S_IMODE(s.st_mode) != 0o700 or (s.st_uid,s.st_gid) != (10001,10001): raise ValueError()
    original = read(current)
    members = 'ACLE BCEL BFL BOC EASYTAX ICBC IDB ITMX JDB LDB LFX LVB MJB Mmoney.JDB PSV STB Umoney.MB VMB VTB'.split()
    if set(original) != {'mode','database','consumer','members','expiresAt','tokenContract','keys'} or original['mode'] != 'OBSERVATION_SHADOW' or original['database'] != 'lapnet_eslip_db' or original['consumer'] != 'lmps_observer' or sorted(original['members']) != sorted(members): raise ValueError()
    now = datetime.now(timezone.utc)
    if pending.exists() or pending.is_symlink():
        selected = read(pending)
        if {k:v for k,v in original.items() if k != 'expiresAt'} != {k:v for k,v in selected.items() if k != 'expiresAt'} or expiry(original) > now: raise ValueError()
    elif expiry(original) > now:
        selected = original
    else:
        selected = dict(original, expiresAt=(now+timedelta(days=7)).isoformat())
        backup = root/('intake.before-renewal-'+now.strftime('%Y%m%dT%H%M%S%fZ')+'.json')
        os.link(current, backup)
        fd = os.open(pending, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
        with os.fdopen(fd,'w') as f:
            os.fchown(f.fileno(),10001,10001)
            f.write(json.dumps(selected,indent=2)+'\n'); f.flush(); os.fsync(f.fileno())
    if not now < expiry(selected) <= now+timedelta(days=7): raise ValueError()
    directory_fd = os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(directory_fd)
    finally: os.close(directory_fd)
    print('RENEWAL_EXPIRES_UTC:',expiry(selected).astimezone(timezone.utc).isoformat())
    print('RENEWAL_MEMBERS:',len(selected['members']))
except Exception:
    raise SystemExit('PRIVATE_SCOPE_RENEWAL_PREPARATION_FAILED_REVIEW_REQUIRED')
PY

renew_config=/run/observer/intake.json
if [ -f /home/admin/fraud_observation/private/intake-renewal.json ]; then
  renew_config=/run/observer/intake-renewal.json
fi
renew_incomplete=1
trap 'if [ "$renew_incomplete" = 1 ]; then echo SCOPE_RENEWAL_INCOMPLETE_KEEP_PENDING_CONFIG_AND_REVIEW_OUTPUT >&2; fi' EXIT
docker stop --timeout 45 lmps-source-preparation lmps-observation-consumer

for renew_action in configure configure-processing configure-normalization configure-activity; do
  docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
    --env-file /home/admin/fraud_observation/admin.env \
    --env LMPS_OBSERVATION_RUNTIME_MAPPING_FILE= --env LMPS_OBSERVATION_MAPPING_EVIDENCE_REF= \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$renew_image" -observation-config "$renew_config" -observation-action "$renew_action"
done

python3 - <<'PY'
import os
from pathlib import Path
root = Path('/home/admin/fraud_observation/private')
pending = root/'intake-renewal.json'
if pending.exists(): os.replace(pending,root/'intake.json')
fd = os.open(root,os.O_RDONLY|os.O_DIRECTORY)
try: os.fsync(fd)
finally: os.close(fd)
print('SCOPE_CONFIG_PUBLISHED')
PY
docker start lmps-source-preparation lmps-observation-consumer
renew_ready=0
for renew_try in 1 2 3 4 5 6; do
  sleep 5
  if docker run --rm --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
    --env-file /home/admin/fraud_observation/runtime.env \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    "$renew_image" -observation-config /run/observer/intake.json -observation-action check-activity; then
    renew_ready=1; break
  fi
done
if [ "$renew_ready" != 1 ]; then echo SCOPE_RENEWAL_WORKERS_NOT_READY_REVIEW_LOGS; exit 1; fi
renew_incomplete=0
echo SEVEN_DAY_SCOPE_READY
