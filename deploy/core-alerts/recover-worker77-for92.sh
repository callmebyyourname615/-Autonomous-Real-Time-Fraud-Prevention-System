#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
OPS_DIR="$(cd "$(dirname "$0")" && pwd)"

OLD=/home/admin/lmps-portal-core-app01-5c5fd690459b.deploy-v2.jlbEs1
ARCHIVE=/home/admin/lmps-core-alerts-complete-20261227.tar.gz
PENDING=3729087
START=
die() { printf 'ERROR %s\n' "$1" >&2; exit 1; }
[[ $# == 0 ]] || die NO_ARGUMENTS_SUPPORTED
[[ $(id -u) == 0 && $(uname -s) == Linux && $(uname -m) == x86_64 ]] || die ROOT_LINUX_X86_64_REQUIRED
for tool in tmux sudo pgrep sha256sum tar flock stat readlink awk sed tail grep python3; do
  command -v "$tool" >/dev/null || die "MISSING_COMMAND_$tool"
done
exec 9>/run/lock/lmps-core-alerts.lock
flock -n 9 || die DEPLOYMENT_ALREADY_RUNNING
exec 8>/run/lock/lmps-whatsapp77.lock
flock -n 8 || die LEGACY_DEPLOYMENT_ALREADY_RUNNING

trap 'exit 130' INT
trap 'exit 143' TERM HUP
no_worker() {
  local status=0
  pgrep -f -- '-observation-action(=|[[:space:]])run-shadow-rules' >/dev/null || status=$?
  case $status in
    0) die EXISTING_SHADOW_ACTION_FOUND_NO_NEW_WORKER_STARTED ;;
    1) return 0 ;;
    *) die SHADOW_PROCESS_CHECK_UNAVAILABLE ;;
  esac
}
private_root_file() {
  local file=$1 mode
  [[ -f $file && ! -L $file && $(stat -c %u "$file") == 0 ]] || die UNTRUSTED_SAVED_LAUNCH_FILE
  mode=$(stat -c %a "$file")
  (( (8#$mode & 077) == 0 )) || die SAVED_LAUNCH_FILE_NOT_PRIVATE
}
for directory in "$OLD" "$OLD/.rollout"; do
  [[ -d $directory && ! -L $directory && $(stat -c %u "$directory") == 0 ]] || die UNTRUSTED_SAVED_RELEASE
  mode=$(stat -c %a "$directory")
  (( (8#$mode & 077) == 0 )) || die SAVED_RELEASE_NOT_PRIVATE
done
(cd "$OPS_DIR" && sha256sum -c SHA256SUMS >/dev/null)
private_root_file "$OLD/.rollout/worker.new.sh"
private_root_file "$OLD/.rollout/worker.new.env0"
printf '%s  %s\n' 84069cc0bf8ed43b17d06e816f8ec9ab4e03162e6d325e5b83746c9d544c4b7e "$OLD/.rollout/deploy-whatsapp77-v2.sh" | sha256sum -c -
printf '%s  %s\n' 40a2f0c534bb2ae0d3ae18aeea83b2ca8b0557d2d9bec41cb446bae0f4b464af "$OLD/fraud-worker-linux-amd64" | sha256sum -c -
printf '%s  %s\n' b9d20b83a0fee87a8d80c9360e94ad77deffcd9db1446e5fe10dedf3a3e60ee7 "$ARCHIVE" | sha256sum -c -
[[ -x $OLD/fraud-worker-linux-amd64 ]] || die SAVED_WORKER_NOT_EXECUTABLE
bash -n "$OLD/.rollout/worker.new.sh"
root_rows=$(tmux list-panes -a -F '#S|#{pane_pid}|#{pane_dead}') || die ROOT_TMUX_UNAVAILABLE
[[ -z $(printf '%s\n' "$root_rows" | awk -F '|' '$1=="shadow-worker" {print $2}') ]] || die ROOT_SHADOW_SESSION_ALREADY_EXISTS
no_worker
admin_rows=$(sudo -u admin -- tmux list-panes -a -F '#S|#{pane_pid}|#{pane_dead}|#{pane_id}') || die ADMIN_TMUX_UNAVAILABLE
[[ $(printf '%s\n' "$admin_rows" | awk -F '|' '$1=="shadow-worker" {print $2 "|" $3}') == "$PENDING|0" ]] || die ADMIN_SHADOW_PANE_CHANGED
ADMIN_PANE=$(printf '%s\n' "$admin_rows" | awk -F '|' '$1=="shadow-worker" {print $4}')
[[ $ADMIN_PANE =~ ^%[0-9]+$ ]] || die ADMIN_PANE_ID_UNAVAILABLE
[[ $(readlink "/proc/$PENDING/exe") == /usr/bin/sudo ]] || die PENDING_PROCESS_IS_NOT_SUDO
[[ -z $(cat "/proc/$PENDING/task/$PENDING/children") ]] || die PENDING_SUDO_HAS_CHILDREN
START=$(awk '{print $22}' "/proc/$PENDING/stat")
[[ $START =~ ^[0-9]+$ ]] || die PENDING_PROCESS_IDENTITY_UNAVAILABLE
prompt=$(sudo -u admin -- tmux capture-pane -pt "$ADMIN_PANE" -S -20) || die ADMIN_PROMPT_UNAVAILABLE
printf '%s\n' "$prompt" | sed '/^[[:space:]]*$/d' | tail -n 1 | grep -Eiq 'password.*:[[:space:]]*$' || die ADMIN_PANE_IS_NOT_WAITING_FOR_PASSWORD
unset prompt
RECOVERY=$(mktemp -d /home/admin/lmps92-recovery.XXXXXX)
SOURCE=$(mktemp -d /home/admin/lmps92-upload.XXXXXX)
printf 'Recovery record: %s\n' "$RECOVERY"
tar --no-same-owner -C "$SOURCE" -xzf "$ARCHIVE"
(cd "$SOURCE" && sha256sum -c SHA256SUMS > "$RECOVERY/payload-check.log")
python3 "$OPS_DIR/correct-bundle-operations.py" "$SOURCE"
(cd "$SOURCE" && sha256sum -c SHA256SUMS > "$RECOVERY/corrected-payload-check.log")
python3 "$SOURCE/trainer-hold.py" check "$RECOVERY/trainer-preflight.json"
[[ -r $SOURCE/install-core-alerts.sh ]] || die INSTALLER_MISSING
bash -n "$SOURCE/install-core-alerts.sh"
printf 'pid=%s start=%s\n' "$PENDING" "$START" > "$RECOVERY/cancelled-sudo.txt"

# Interrupt the pinned password waiter; tmux resumes stopped direct pane processes.
no_worker
python3 "$OPS_DIR/interrupt-pending-sudo.py" "$PENDING" "$START"
no_worker
printf 'Pending admin sudo cancelled; restoring the saved worker context.\n'
printf -v launch 'exec bash %q >> %q 2>&1' "$OLD/.rollout/worker.new.sh" "$RECOVERY/worker-recovery.log"
tmux new-session -d -s shadow-worker -c "$OLD" "$launch"
ROOT_PID=
for ((i=0; i<20; i++)); do
  ROOT_PID=$(tmux list-panes -a -F '#S|#{pane_pid}|#{pane_dead}' | awk -F '|' '$1=="shadow-worker" && $3==0 {print $2}')
  if [[ $ROOT_PID =~ ^[0-9]+$ ]] && [[ $(readlink "/proc/$ROOT_PID/exe" 2>/dev/null) == "$OLD/fraud-worker-linux-amd64" ]]; then break; fi
  sleep 0.5
done
[[ $ROOT_PID =~ ^[0-9]+$ ]] || die "RECOVERY_WORKER_EXITED_SEE_$RECOVERY"
[[ $(readlink "/proc/$ROOT_PID/exe") == "$OLD/fraud-worker-linux-amd64" ]] || die "RECOVERY_WORKER_NOT_RECOGNIZED_SEE_$RECOVERY"
sleep 2
[[ $(readlink "/proc/$ROOT_PID/exe") == "$OLD/fraud-worker-linux-amd64" ]] || die "RECOVERY_WORKER_EXITED_SEE_$RECOVERY"
printf 'Saved worker process restored as root, pid=%s. Starting the guarded installer with corrected trainer operations.\n' "$ROOT_PID"
flock -u 8
flock -u 9
exec 8>&-
exec 9>&-
trap - INT TERM HUP
exec bash "$SOURCE/install-core-alerts.sh" --apply
