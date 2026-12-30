#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SOURCE_DIR="$(cd "$(dirname "$0")" && pwd)"
case "${1:-}" in
  --upgrade-check|--upgrade|--upgrade-rollback|--verify-packet)
    exec /usr/bin/python3 -I "$SOURCE_DIR/upgrade-existing-core.py" "$@"
    ;;
esac
if [[ -e "$SOURCE_DIR/release.json" ]]; then
  printf '%s\n' 'ERROR: Use the coherent packet --upgrade-check or --upgrade entrypoint.' >&2
  exit 1
fi
PKG=lmps-core-alerts
HEALTH_URL=http://175.3.1.35:8887/api/portal/v1/health
CURRENT_STAGE=preflight

stage() {
  CURRENT_STAGE=$1
  printf 'DEPLOY_STAGE %s\n' "$CURRENT_STAGE"
  printf '%s\n' "$CURRENT_STAGE" >> "$RECORD/progress.log"
}

record_failure() {
  local code=$1 line=$2 name
  printf '{"stage":"%s","exitCode":%s,"line":%s}\n' \
    "$CURRENT_STAGE" "$code" "$line" > "$RECORD/failure.json"
  printf 'DEPLOY_FAILURE stage=%s exit=%s line=%s record=%s\n' \
    "$CURRENT_STAGE" "$code" "$line" "$RECORD" >&2
  if [[ -f "$RECORD/health.json" ]]; then
    cp -- "$RECORD/health.json" "$RECORD/health.at-failure.json" || true
  fi
  tmux list-panes -a -F '#S|#{pane_id}|#{pane_pid}|#{pane_dead}|#{pane_current_command}' \
    > "$RECORD/panes.at-failure.txt" 2>&1 || true
  for name in shadow-worker portal-live core-candidate-trainer; do
    if pane_info "$name"; then
      tmux capture-pane -p -t "$CURRENT_PANE" -S -120 \
        > "$RECORD/$name.at-failure.log" 2>&1 || true
    fi
  done
}

die() { echo "ERROR: $*" >&2; exit 1; }
[[ $(id -u) == 0 ]] || die 'Run with sudo bash.'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || die 'Requires Linux x86_64 app01.'
for tool in tmux curl node sha256sum tar flock awk readlink python3 cp; do
  command -v "$tool" >/dev/null || die "Missing command: $tool"
done
exec 9>/run/lock/lmps-core-alerts.lock
flock -n 9 || die 'Another Core alert deployment/rollback is running.'
exec 8>/run/lock/lmps-whatsapp77.lock
flock -n 8 || die 'The earlier Portal deployment/rollback helper is running.'

pane_info() {
  local rows count
  rows=$(tmux list-panes -a -F '#{session_name}|#{pane_id}|#{pane_pid}|#{pane_dead}') || return 1
  rows=$(printf '%s\n' "$rows" | awk -F '|' -v name="$1" '$1 == name {print $2 " " $3 " " $4}')
  count=$(printf '%s\n' "$rows" | awk 'NF {n++} END {print n+0}')
  [[ $count == 1 ]] || return 1
  read -r CURRENT_PANE CURRENT_PID CURRENT_DEAD <<< "$rows"
  [[ $CURRENT_PANE =~ ^%[0-9]+$ && $CURRENT_PID =~ ^[0-9]+$ && $CURRENT_DEAD =~ ^[01]$ ]]
}

process_token() {
  node - "$1" "$2" <<'NODE'
const fs = require('node:fs');
const path = require('node:path');
try {
  const [pid, role] = process.argv.slice(2);
  const root = `/proc/${pid}`;
  if (fs.statSync(root).uid !== 0) process.exit(1);
  const exe = fs.readlinkSync(`${root}/exe`).replace(/ \(deleted\)$/, '');
  const args = fs.readFileSync(`${root}/cmdline`, 'utf8').split('\0').filter(Boolean);
  if (role === 'shadow-worker') {
    const i = args.indexOf('-observation-action');
    if (path.basename(exe) !== 'fraud-worker-linux-amd64' || i < 0 || args[i+1] !== 'run-shadow-rules') process.exit(1);
  } else if (role === 'core-candidate-trainer') {
    if (!/^python3?(\.[0-9]+)?$/.test(path.basename(exe)) || !args.some(a => path.basename(a) === 'run-core-candidates.py')) process.exit(1);
  } else if (role !== 'portal-live'  || !/^node(js)?$/.test(path.basename(exe)) ||
      !args.some(a => path.basename(a) === 'portal-standalone-main.js')) process.exit(1);
  const stat = fs.readFileSync(`${root}/stat`, 'utf8');
  const start = stat.slice(stat.lastIndexOf(')') + 2).split(/\s+/)[19];
  if (!/^\d+$/.test(start)) process.exit(1);
  console.log(`${pid}:${start}`);
} catch { process.exit(1); }
NODE
}

stop_session() {
  local name=$1 pane pid token current
  case "$name" in shadow-worker|portal-live|core-candidate-trainer) ;; *) return 1 ;; esac
  if ! tmux has-session -t "=$name" 2>/dev/null; then return 0; fi
  pane_info "$name" || return 1
  pane=$CURRENT_PANE
  pid=$CURRENT_PID
  if [[ $CURRENT_DEAD == 1 ]]; then tmux kill-session -t "=$name"; return; fi
  token=$(process_token "$pid" "$name") || return 1
  [[ $(process_token "$pid" "$name") == "$token" ]] || return 1
  kill -TERM "$pid" || return 1
  for ((i=0; i<30; i++)); do
    current=$(process_token "$pid" "$name") || current=
    if [[ $current != "$token" ]]; then
      if ! tmux has-session -t "=$name" 2>/dev/null; then return 0; fi
      pane_info "$name" || return 1
      [[ $CURRENT_PANE == "$pane" && $CURRENT_PID == "$pid" ]] || return 1
      if [[ $CURRENT_DEAD == 1 ]]; then tmux kill-session -t "=$name"; return; fi
    fi
    sleep 1
  done
  echo "ERROR: $name did not stop; no force kill or unrelated session stop was used." >&2
  return 1
}

health_ok() {
  curl --fail --silent --max-time 12 "$HEALTH_URL" > "$RECORD/health.json" || return 1
  node - "$RECORD/health.json" <<'NODE'
const fs = require('node:fs');
try {
  const h = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const safe = ['scoringEnabled', 'dispatchEnabled', 'blockingEnabled', 'productionReady'];
  if (h.contract !== 'lmps-portal-health-v1' || h.state !== 'AVAILABLE' ||
      h.alertMode !== 'HIGH_RISK_ALERT_ONLY' || h.shadowEngine?.state !== 'AVAILABLE' ||
      h.shadowEngine?.runtime?.ready !== true || safe.some(k => h[k] !== false)) process.exit(1);
} catch { process.exit(1); }
NODE
}

wait_ready() {
  for ((attempt=0; attempt<30; attempt++)); do
    if tmux has-session -t '=shadow-worker' 2>/dev/null &&
       tmux has-session -t '=portal-live' 2>/dev/null && health_ok; then
      sleep 2
      if tmux has-session -t '=shadow-worker' 2>/dev/null &&
         tmux has-session -t '=portal-live' 2>/dev/null && health_ok; then return 0; fi
    fi
    sleep 2
  done
  return 1
}

restore_previous() {
  stop_session core-candidate-trainer || return 1
  stop_session portal-live || return 1
  stop_session shadow-worker || return 1
  tmux new-session -d -s shadow-worker -c "$OLD_WORKER_DIR" "$OLD_WORKER_CMD" || return 1
  tmux new-session -d -s portal-live -c "$OLD_PORTAL_DIR" "$OLD_PORTAL_CMD" || return 1
  wait_ready || return 1
  python3 "$RECORD/trainer-hold.py" resume "$RECORD/held-trainer.json"
}

if [[ ${1:-} == --rollback ]]; then
  [[ $# == 2 ]] || die 'Usage: install-core-alerts.sh --rollback RELEASE_DIRECTORY'
  RECORD="$2/.rollout"
  [[ -r "$RECORD/previous.sh" ]] || die 'Missing saved previous release information.'
  # This file is generated below inside a fresh root-owned 0700 release directory.
  # shellcheck disable=SC1091
  source "$RECORD/previous.sh"
  restore_previous || die 'Rollback incomplete. Inspect the two tmux sessions before another attempt.'
  echo 'PREVIOUS WORKER/PORTAL RESTORED; legacy trainer resumed; no test message was sent.'
  exit 0
fi
[[ $# == 1 && ( $1 == --apply || $1 == --check ) ]] || die 'Usage: install-core-alerts.sh --check|--apply|--rollback RELEASE_DIRECTORY'
MODE=$1
[[ -r "$SOURCE_DIR/SHA256SUMS" ]] || die 'Extract the complete bundle first.'
(cd "$SOURCE_DIR" && sha256sum -c SHA256SUMS >/dev/null)
DIR=$(mktemp -d "/home/admin/$PKG.XXXXXX")
[[ ! -e "$SOURCE_DIR/.rollout" ]] || die 'Use the fresh extracted bundle for an upgrade.'
cp -R "$SOURCE_DIR/." "$DIR/"
(cd "$DIR" && sha256sum -c SHA256SUMS >/dev/null)
[[ -x "$DIR/fraud-worker-linux-amd64" ]] || die 'Worker is not executable.'
RECORD="$DIR/.rollout"
mkdir -m 700 "$RECORD"
cp -- "$DIR/trainer-hold.py" "$RECORD/trainer-hold.py"
tmux has-session -t '=core-candidate-trainer' 2>/dev/null && die 'A candidate trainer already exists. Preserve its release and use its rollback/status first.'
python3 "$RECORD/trainer-hold.py" check "$RECORD/held-trainer.json"

for name in shadow-worker portal-live; do
  tmux has-session -t "=$name" 2>/dev/null || die "Missing root-owned tmux session: $name. No service was stopped."
  pane_info "$name" || die "Cannot identify the single pane in $name. No service was stopped."
  [[ $CURRENT_DEAD == 0 ]] || die "$name has exited. No service was stopped."
  token=$(process_token "$CURRENT_PID" "$name") || die "Unrecognized process in $name. No service was stopped."
  role=worker
  if [[ $name == portal-live ]]; then role=portal; fi
  printf '%s\n' "$CURRENT_PID" > "$RECORD/$role.pid"
  printf '%s\n' "$token" > "$RECORD/$role.token"
done
node - "$RECORD" "$DIR" <<'NODE'
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
try {
  const [record, release] = process.argv.slice(2);
  const q = s => "'" + s.replace(/'/g, "'\\''") + "'";
  const sha = p => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  const token = root => {
    const text = fs.readFileSync(`${root}/stat`, 'utf8');
    return path.basename(root) + ':' + text.slice(text.lastIndexOf(')') + 2).split(/\s+/)[19];
  };
  const writeCandidate = (environment,state) => {
    const envFile = path.join(record,'candidate.env0');
    fs.writeFileSync(envFile,Object.entries(environment).map(([k,v])=>k+'='+v+'\0').join(''),{mode:0o600});
    const body='#!/usr/bin/env bash\nset -euo pipefail\n'+
      'while IFS= read -r -d "" entry; do export "$entry"; done < '+q(envFile)+'\n'+
      'cd '+q(release)+'\nexec python3 '+q(path.join(release,'run-core-candidates.py'))+
      ' --worker '+q(path.join(release,'fraud-worker-linux-amd64'))+' --state-dir '+q(state)+'\n';
    fs.writeFileSync(path.join(record,'candidate.new.sh'),body,{mode:0o700});
    fs.writeFileSync(path.join(record,'candidate-state.txt'),state,{mode:0o600});
  };
  for (const role of ['worker', 'portal']) {
    const pid = fs.readFileSync(`${record}/${role}.pid`, 'utf8').trim();
    const proc = `/proc/${pid}`;
    const initial = token(proc);
    if (initial !== fs.readFileSync(`${record}/${role}.token`, 'utf8').trim()) throw Error();
    const args = fs.readFileSync(`${proc}/cmdline`, 'utf8').split('\0').filter(Boolean);
    const env = {};
    for (const pair of fs.readFileSync(`${proc}/environ`, 'utf8').split('\0').filter(Boolean)) {
      const eq = pair.indexOf('=');
      const k = pair.slice(0, eq);
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) || eq < 1) throw Error();
      if (['TMUX','TMUX_PANE','PWD','OLDPWD','SHLVL','_'].includes(k)) continue;
      if (['UID','EUID','PPID','SHELLOPTS','BASHOPTS'].includes(k)) throw Error();
      env[k] = pair.slice(eq + 1);
    }
    const backup = `${record}/old-${role}`;
    fs.mkdirSync(backup, {mode:0o700});
    const exeName = role === 'worker' ? 'fraud-worker-linux-amd64' : 'node';
    const oldExe = `${backup}/${exeName}`;
    fs.copyFileSync(`${proc}/exe`, oldExe);
    fs.chmodSync(oldExe, 0o700);
    if (sha(oldExe) !== sha(`${proc}/exe`)) throw Error();
    const elf = fs.readFileSync(oldExe).subarray(0,20);
    if (elf.subarray(0,4).toString('hex') !== '7f454c46' || elf.readUInt16LE(18) !== 62) throw Error();
    let oldArgs = args.slice(1), newArgs = args.slice(1);
    const oldEnv = {...env}, newEnv = {...env};
    if (role === 'worker') {
      const i = args.indexOf('-observation-config');
      if (i < 0 || !path.isAbsolute(args[i+1]) || !fs.statSync(args[i+1]).isFile()) throw Error();
      const oldRoot = fs.readlinkSync(`${proc}/cwd`).replace(/ \(deleted\)$/, '');
      const inputs = ['LMPS_SHADOW_BASELINE_FILE','LMPS_SHADOW_FEEDBACK_FILE','LMPS_SHADOW_ML_MODEL_FILE','LMPS_SHADOW_GRAPH_RISK_FILE','LMPS_SHADOW_SUPERVISED_FILE','LMPS_SHADOW_SIGNALS_FILE'];
      const outputs = ['LMPS_SHADOW_SUMMARY_FILE','LMPS_SHADOW_MERCHANTS_FILE','LMPS_SHADOW_FEATURES_DIR'];
      if ([...inputs,...outputs].some(k => env[k] && !path.isAbsolute(env[k]))) throw Error();
      if (inputs.some(k => env[k]?.startsWith(oldRoot + '/') && !fs.existsSync(env[k]))) throw Error();
      const baseline = env.LMPS_SHADOW_BASELINE_FILE;
      if (!baseline || !path.isAbsolute(baseline) || !fs.statSync(baseline).isFile() ||
          !env.LMPS_SHADOW_FEATURES_DIR || !fs.statSync(env.LMPS_SHADOW_FEATURES_DIR).isDirectory()) throw Error();
      const auditPath = env.LMPS_SHADOW_DECISION_FILE || path.join(path.dirname(baseline),'core-decision-latest.json');
      if (!path.isAbsolute(auditPath)) throw Error();
      newEnv.LMPS_SHADOW_DECISION_FILE = auditPath;
      fs.writeFileSync(path.join(record,'decision-path.txt'),auditPath,{mode:0o600});
      const candidateEnv = {...newEnv, LMPS_OBSERVATION_CONFIG:args[i+1]};
      delete candidateEnv.LMPS_OBSERVATION_ADMIN_DATABASE_URL;
      const candidateState = path.join(path.dirname(baseline),'core-candidates');
      writeCandidate(candidateEnv,candidateState);

    } else {
      const script = args.findIndex(a => path.basename(a) === 'portal-standalone-main.js');
      const cwd = fs.readlinkSync(`${proc}/cwd`);
      const entry = path.resolve(cwd, args[script]);
      const oldRoot = path.dirname(path.dirname(entry));
      if (script < 1 || !fs.statSync(entry).isFile() ||
          !oldRoot.startsWith('/home/admin/lmps-')) throw Error();
      for (const k of ['LMPS_PORTAL_STATE_DIR','LMPS_WA_STATE_FILE','LMPS_OBSERVATION_CONFIG']) {
        if (env[k] && !path.isAbsolute(env[k])) throw Error();
      }
      for (const item of ['core-portal','portal-dist','fraud-worker-linux-amd64','infra']) {
        const src = path.join(oldRoot,item);
        if (!fs.existsSync(src)) throw Error();
        fs.cpSync(src, path.join(backup,item), {recursive:true, errorOnExist:true, force:false});
      }
      for (const k of ['LMPS_REPO_ROOT','LMPS_PORTAL_STATIC_DIR','LMPS_SHADOW_WORKER_BIN']) {
        if (oldEnv[k] === oldRoot || oldEnv[k]?.startsWith(oldRoot + '/')) oldEnv[k] = backup + oldEnv[k].slice(oldRoot.length);
      }
      oldArgs[script-1] = path.join(backup,'core-portal/portal-standalone-main.js');
      newArgs[script-1] = path.join(release,'core-portal/portal-standalone-main.js');
      // Preserve the exact deployed frontend and policy files.
      for (const item of ['portal-dist','infra']) fs.cpSync(path.join(oldRoot,item),path.join(release,item),{recursive:true,errorOnExist:true,force:false});
      newEnv.LMPS_SHADOW_DECISION_FILE = fs.readFileSync(path.join(record,'decision-path.txt'),'utf8');
      newEnv.LMPS_REPO_ROOT = release;
      newEnv.LMPS_PORTAL_STATIC_DIR = path.join(release,'portal-dist');
      newEnv.LMPS_SHADOW_WORKER_BIN = path.join(release,'fraud-worker-linux-amd64');
    }
    const writeLaunch = (kind, environment, exe, argv, cwd) => {
      const envFile = `${record}/${role}.${kind}.env0`;
      fs.writeFileSync(envFile, Object.entries(environment).map(([k,v]) => k+'='+v+'\0').join(''), {mode:0o600});
      const body = '#!/usr/bin/env bash\nset -euo pipefail\n' +
        'while IFS= read -r -d "" entry; do export "$entry"; done < '+q(envFile)+'\n' +
        'cd '+q(cwd)+'\nexec '+[exe,...argv].map(q).join(' ')+'\n';
      fs.writeFileSync(`${record}/${role}.${kind}.sh`, body, {mode:0o700});
    };
    writeLaunch('old', oldEnv, oldExe, oldArgs, backup);
    writeLaunch('new', newEnv, role === 'worker' ? `${release}/fraud-worker-linux-amd64` : oldExe, newArgs, release);
    if (initial !== token(proc)) throw Error();
    fs.writeFileSync(`${record}/${role}.backup.sha256`, sha(oldExe)+'  '+oldExe+'\n', {mode:0o600});
  }
  console.log('Rollback executables, Portal assets, arguments and private environment snapshots saved.');
} catch {
  console.error('ERROR: Cannot make a verified rollback snapshot; no service was stopped.');
  process.exit(1);
}
NODE
for role in worker portal; do
  bash -n "$RECORD/$role.old.sh"
  bash -n "$RECORD/$role.new.sh"
  sha256sum -c "$RECORD/$role.backup.sha256" >/dev/null
done
"$DIR/fraud-worker-linux-amd64" -h > "$RECORD/new-worker-help.txt" 2>&1
bash -n "$RECORD/candidate.new.sh"
"$RECORD/old-worker/fraud-worker-linux-amd64" -h > "$RECORD/worker-help.txt" 2>&1
"$RECORD/old-portal/node" --check "$RECORD/old-portal/core-portal/portal-standalone-main.js" > "$RECORD/portal-check.txt" 2>&1
"$RECORD/old-portal/node" --check "$DIR/core-portal/portal-standalone-main.js" > "$RECORD/new-portal-check.txt" 2>&1
OLD_WORKER_DIR="$RECORD/old-worker"
OLD_PORTAL_DIR="$RECORD/old-portal"
printf -v OLD_WORKER_CMD 'exec bash %q' "$RECORD/worker.old.sh"
printf -v OLD_PORTAL_CMD 'exec bash %q' "$RECORD/portal.old.sh"
for name in OLD_WORKER_DIR OLD_PORTAL_DIR OLD_WORKER_CMD OLD_PORTAL_CMD; do
  printf '%s=%q\n' "$name" "${!name}" >> "$RECORD/previous.sh"
done
health_ok || die 'Current Core health is not ready/safe. No service was stopped.'
echo "Verified Core alert bundle. Fresh release: $DIR"
printf 'Manual rollback: sudo bash %q --rollback %q\n' "$DIR/install-core-alerts.sh" "$DIR"

on_failure() {
  trap - ERR INT TERM
  record_failure "$1" "$2" || echo 'Failure snapshot incomplete; continuing rollback.' >&2
  echo 'DEPLOY FAILED; attempting to restore the previous launchers.' >&2
  if restore_previous; then
    echo 'PREVIOUS RELEASE RESTORED. The Core alert upgrade was NOT accepted.' >&2
  else
    echo "ROLLBACK INCOMPLETE. Keep $RECORD and inspect the two tmux sessions." >&2
  fi
  exit 1
}
if [[ $MODE == --check ]]; then
  echo 'PREFLIGHT PASSED; no running process was stopped, paused or restarted.'
  exit 0
fi
on_hold_failure() {
  trap - ERR INT TERM
  record_failure "$1" "$2" || echo 'Failure snapshot incomplete; continuing trainer recovery.' >&2
  if ! python3 "$RECORD/trainer-hold.py" resume "$RECORD/held-trainer.json"; then
    echo "TRAINER RESUME INCOMPLETE. Preserve $RECORD and inspect ai-trainer." >&2
  fi
  exit 1
}
trap 'on_hold_failure "$?" "$LINENO"' ERR
trap 'on_hold_failure 130 "$LINENO"' INT
trap 'on_hold_failure 143 "$LINENO"' TERM
stage hold-trainer
python3 "$RECORD/trainer-hold.py" hold "$RECORD/held-trainer.json"
trap 'on_failure "$?" "$LINENO"' ERR
trap 'on_failure 130 "$LINENO"' INT
trap 'on_failure 143 "$LINENO"' TERM
stage stop-previous-portal
stop_session portal-live
stage stop-previous-worker
stop_session shadow-worker
printf -v new_worker_cmd 'umask 077; exec bash %q >> %q 2>&1' "$RECORD/worker.new.sh" "$RECORD/worker.new.log"
printf -v new_portal_cmd 'umask 077; exec bash %q >> %q 2>&1' "$RECORD/portal.new.sh" "$RECORD/portal.new.log"
stage start-new-worker
tmux new-session -d -s shadow-worker -c "$DIR" "$new_worker_cmd"
stage start-new-portal
tmux new-session -d -s portal-live -c "$DIR" "$new_portal_cmd"
stage wait-new-health
wait_ready
printf -v candidate_cmd 'umask 077; exec bash %q >> %q 2>&1' "$RECORD/candidate.new.sh" "$RECORD/candidate.new.log"
stage start-candidate-controller
tmux new-session -d -s core-candidate-trainer -c "$DIR" "$candidate_cmd"
sleep 2
stage verify-candidate-controller
pane_info core-candidate-trainer
[[ $CURRENT_DEAD == 0 ]]
process_token "$CURRENT_PID" core-candidate-trainer >/dev/null
trap - ERR INT TERM
stage running
echo "CORE ALERT UPGRADE RUNNING; Core health/ALERT_ONLY checks passed: http://175.3.1.35:8887"
echo 'Candidate training runs every six hours; automatic model activation is disabled.'
echo "Candidate status/log directory: $(cat "$RECORD/candidate-state.txt")"
echo 'Legacy ai-trainer is held in memory for rollback. Preserve both trainer sessions.'
echo 'Actual alert evidence, target capacity and WhatsApp receipt require operator verification.'
