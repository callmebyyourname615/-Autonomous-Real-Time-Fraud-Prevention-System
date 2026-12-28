#!/usr/bin/env python3
"""Fit isolated Core candidates from retained serving snapshots; never activate them."""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', required=True)
    parser.add_argument('--state-dir', required=True)
    parser.add_argument('--interval-seconds', type=int, default=21600)
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    if args.interval_seconds < 300:
        parser.error('interval must be at least 300 seconds')
    worker, state = Path(args.worker), Path(args.state_dir)
    if not worker.is_absolute() or not worker.is_file() or not state.is_absolute():
        parser.error('absolute existing worker and absolute state directory required')
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.umask(0o077)
    lock = (state / 'controller.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    stopping = False
    child = None

    def stop(_number, _frame):
        nonlocal stopping
        stopping = True
        if child is not None and child.poll() is None:
            child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def now():
        return datetime.now(timezone.utc).isoformat()

    def log(message):
        line = '[' + now() + '] ' + message
        print(line, flush=True)
        with (state / 'progress.log').open('a') as output:
            output.write(line + '\n')

    def status(document):
        pending = state / 'status.json.pending'
        pending.write_text(json.dumps(document, indent=2) + '\n')
        os.replace(pending, state / 'status.json')

    while not stopping and not (state / 'STOP').exists():
        started = now()
        record = {'contract': 'lmps-core-candidate-cycle-v1', 'startedAtUtc': started,
                  'automaticActivation': False, 'stages': [], 'status': 'RUNNING'}
        if shutil.disk_usage(state).free < 5 * (1 << 30):
            record['status'] = 'DISK_SPACE_LOW'
        else:
            import tempfile
            cycle = Path(tempfile.mkdtemp(prefix='cycle-', dir=state))
            record['directory'] = str(cycle)
            env = os.environ.copy()
            env.pop('LMPS_OBSERVATION_ADMIN_DATABASE_URL', None)
            env.update({
                'LMPS_SHADOW_ML_MODEL_FILE': str(cycle / 'core-iforest-model-v1.json.gz'),
                'LMPS_SHADOW_ML_SUMMARY_FILE': str(cycle / 'core-ml-summary.json'),
                'LMPS_SHADOW_GRAPH_RISK_FILE': str(cycle / 'core-graph-risk-v1.json.gz'),
                'LMPS_SHADOW_GRAPH_SUMMARY_FILE': str(cycle / 'core-graph-summary.json'),
                'LMPS_SHADOW_SUPERVISED_FILE': str(cycle / 'core-supervised-model-v1.json.gz'),
                'LMPS_SHADOW_QUALITY_FILE': str(cycle / 'core-quality-report.json'),
                'LMPS_SHADOW_UNCERTAINTY_FILE': str(cycle / 'uncertainty-queue.json'),
            })
            # These serving paths are inputs only. All candidate/model reports go to cycle.
            config = env.get('LMPS_OBSERVATION_CONFIG', '')
            if not Path(config).is_absolute() or not Path(config).is_file():
                raise RuntimeError('ABSOLUTE_OBSERVATION_CONFIG_REQUIRED')
            for action in ('train-ai-model', 'train-graph-risk', 'train-quality-check'):
                if stopping:
                    break
                status(record)
                log('Starting ' + action + '; directory=' + str(cycle))
                stage_started = time.monotonic()
                with (cycle / (action + '.stdout.json')).open('xb') as output, \
                        (cycle / (action + '.stderr.log')).open('xb') as error:
                    child = subprocess.Popen([str(worker), '-observation-config', config,
                                              '-observation-action', action],
                                             stdin=subprocess.DEVNULL, stdout=output,
                                             stderr=error, env=env, cwd=cycle)
                    deadline = time.monotonic() + 1800
                    reason = ''
                    try:
                        while child.poll() is None:
                            if stopping or time.monotonic() >= deadline or shutil.disk_usage(state).free < 5 * (1 << 30):
                                reason = 'INTERRUPTED' if stopping else 'TIME_OR_STORAGE_BUDGET_EXCEEDED'
                                child.terminate()
                                try:
                                    child.wait(timeout=10)
                                except subprocess.TimeoutExpired:
                                    child.kill()
                                    child.wait()
                                break
                            try:
                                child.wait(timeout=10)
                            except subprocess.TimeoutExpired:
                                log(action + ' running; elapsed_seconds=' + str(int(time.monotonic() - stage_started)))
                        result = {'action': action, 'exitCode': child.returncode, 'reason': reason}
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
                        child = None
                record['stages'].append(result)
                log(action + ' exited; code=' + str(result['exitCode']))
            record['status'] = 'INTERRUPTED' if stopping else (
                'CANDIDATES_READY_FOR_REVIEW' if len(record['stages']) == 3 and
                all(item['exitCode'] == 0 for item in record['stages']) else 'CYCLE_FAILED')
        record['completedAtUtc'] = now()
        status(record)
        with (state / 'cycles.jsonl').open('a') as journal:
            journal.write(json.dumps(record) + '\n')
        log('Cycle ' + record['status'] + '; automatic_activation=false')
        if args.once:
            return 0 if record['status'] == 'CANDIDATES_READY_FOR_REVIEW' else 1
        deadline = time.monotonic() + args.interval_seconds
        while not stopping and not (state / 'STOP').exists() and time.monotonic() < deadline:
            time.sleep(min(1, max(0, deadline - time.monotonic())))
    log('Controller stopped; retained all candidate directories')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
