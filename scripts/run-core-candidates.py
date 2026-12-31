#!/usr/bin/env python3
"""Fit isolated Core candidates from frozen feature inputs; never activate them."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

MIN_FREE_BYTES = 5 * (1 << 30)
COPY_MAX_BYTES = 8 * (1 << 30)
COPY_MAX_FILES = 512
COPY_SECONDS = 15 * 60
COPY_CHUNK_BYTES = 4 * (1 << 20)
REPORT_MAX_BYTES = 1 << 20
STAGE_SECONDS = 30 * 60
FEATURES_ENV = 'LMPS_SHADOW_FEATURES_DIR'
DEFAULT_FEATURES = '/home/admin/lmps_portal_state/features'
HISTORY_NAME = 'features-historical.jsonl'
HISTORY_METHOD = 'WAVE2_POINT_IN_TIME_V1'
INSPECT_ACTION = 'inspect-core-feature-inputs'
INSPECT_COUNTS = (
    'filesScanned', 'rowsRead', 'skippedContractRows', 'skippedHistoricalMethodRows',
    'compatibleHistoricalRows', 'selectedRows', 'selectedHistoricalRows', 'selectedLiveRows',
    'historicalPopulationRows', 'livePopulationRows',
)
EVENT_CLOCKS = ('earliestEventAtUtc', 'latestEventAtUtc')
UTC_CLOCK = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z')


class CycleError(RuntimeError):
    """A fixed failure code safe to include in status and follow logs."""


def now():
    return datetime.now(timezone.utc).isoformat()


def file_identity(info):
    return info.st_dev, info.st_ino


def file_version(info):
    return file_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def source_directory(path, *, parent=None, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if private and info.st_mode & 0o077:
            raise CycleError('HISTORY_DIRECTORY_NOT_PRIVATE')
        yield fd
        current = os.stat(path, dir_fd=parent, follow_symlinks=False)
        if file_identity(info) != file_identity(current):
            raise CycleError('INPUT_DIRECTORY_CHANGED')
        if private and current.st_mode & 0o077:
            raise CycleError('HISTORY_DIRECTORY_NOT_PRIVATE')
    finally:
        os.close(fd)


def open_source(directory, name):
    def opener(path, flags):
        return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)

    return open(name, 'rb', buffering=0, opener=opener)


def open_stat(source, private=False):
    info = os.fstat(source.fileno())
    if not stat.S_ISREG(info.st_mode) or (private and info.st_mode & 0o077):
        raise OSError('Expected a regular input file with the required permissions')
    return info


def strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('Duplicate JSON key')
        obj[key] = value
    return obj


def reject_json_constant(_token):
    raise ValueError('Non-JSON constant')


def read_private_report(directory, name, error_code):
    try:
        with open_source(directory, name) as source:
            initial = open_stat(source, private=True)
            version = file_version(initial)
            if not 0 < initial.st_size <= REPORT_MAX_BYTES:
                raise ValueError('Invalid report size')
            raw = source.read(REPORT_MAX_BYTES + 1)
            if (len(raw) != initial.st_size
                    or file_version(os.fstat(source.fileno())) != version
                    or file_version(os.stat(name, dir_fd=directory, follow_symlinks=False)) != version):
                raise ValueError('Report changed')
        result = json.loads(raw, object_pairs_hook=strict_json_object, parse_constant=reject_json_constant)
        if not isinstance(result, dict):
            raise ValueError('Expected a JSON object')
        return result, version
    except (OSError, ValueError, RecursionError):
        raise CycleError(error_code) from None


def validate_inspection(report, file_count):
    configuration = report.get('configuration')
    inputs = report.get('featureInputs')
    if (report.get('action') != INSPECT_ACTION or report.get('code') != 'CHECKS_PASSED'
            or not isinstance(configuration, str) or not configuration.strip()
            or report.get('readOnly') is not True
            or any(report.get(key) is not False for key in ('sourceWrites', 'blockingEnabled', 'productionReady'))
            or not isinstance(inputs, dict)
            or inputs.get('contract') != 'lmps-core-feature-inputs-v1'
            or inputs.get('selectionMethod') != 'LATEST_EVENT_TIME_V1'
            or type(inputs.get('maxRows')) is not int or inputs['maxRows'] != 180000
            or any(type(inputs.get(key)) is not int or inputs[key] < 0 for key in INSPECT_COUNTS)):
        raise CycleError('FEATURE_INSPECTION_REPORT_INVALID')

    selected = inputs['selectedRows']
    historical = inputs['selectedHistoricalRows']
    live = inputs['selectedLiveRows']
    eligible = inputs['rowsRead'] - inputs['skippedContractRows'] - inputs['skippedHistoricalMethodRows']
    if (inputs['filesScanned'] != file_count or (not file_count and inputs['rowsRead'])
            or not selected <= min(inputs['maxRows'], eligible)
            or not historical <= inputs['compatibleHistoricalRows'] <= eligible
            or selected != historical + live
            or inputs['historicalPopulationRows'] > historical or inputs['livePopulationRows'] > live):
        raise CycleError('FEATURE_INSPECTION_COUNTS_INVALID')

    clocks = [inputs.get(key) for key in EVENT_CLOCKS]
    try:
        if selected:
            if not all(isinstance(clock, str) and UTC_CLOCK.fullmatch(clock) for clock in clocks):
                raise ValueError('Invalid event clocks')
            for clock in clocks:
                datetime.fromisoformat(clock)
            first, last = ((clock[:19], clock[20:-1].ljust(9, '0')) for clock in clocks)
            if first > last:
                raise ValueError('Reversed event clocks')
        elif clocks != ['', '']:
            raise ValueError('Expected empty event clocks')
    except ValueError:
        raise CycleError('FEATURE_INSPECTION_CLOCKS_INVALID') from None
    keys = ('contract', 'selectionMethod', 'maxRows', *INSPECT_COUNTS, *EVENT_CLOCKS)
    return configuration, {key: inputs[key] for key in keys}


def verify_source_version(previous, current, appendable):
    if file_version(previous) == file_version(current):
        return
    if (not appendable or file_identity(current) != file_identity(previous)
            or current.st_size <= previous.st_size):
        raise CycleError('FEATURE_SOURCE_CHANGED')


def hash_prefix(source, size, guard, target=None):
    digest = hashlib.sha256()
    last = b''
    remaining = size
    while remaining:
        guard()
        chunk = source.read(min(remaining, COPY_CHUNK_BYTES))
        if not chunk:
            raise CycleError('FEATURE_SOURCE_SHORT_READ')
        if target is not None:
            target.write(chunk)
        digest.update(chunk)
        remaining -= len(chunk)
        last = chunk[-1:]
    return digest.hexdigest(), last


def copy_feature(directory, name, snapshot, origin, files, guard):
    guard()
    if len(files) >= COPY_MAX_FILES:
        raise CycleError('FEATURE_COPY_FILE_BUDGET_EXCEEDED')
    captured = now()
    appendable = origin == 'serving'
    with open_source(directory, name) as source:
        initial = open_stat(source)
        size = initial.st_size
        if size + sum(item['sourcePrefixBytes'] for item in files) > COPY_MAX_BYTES:
            raise CycleError('FEATURE_COPY_BYTE_BUDGET_EXCEEDED')
        guard(size)
        with (snapshot / name).open('xb') as target:
            digest, last = hash_prefix(source, size, guard, target)
            if size and last != b'\n':
                raise CycleError('FEATURE_COPY_PARTIAL_JSONL_ROW')
            copied = os.fstat(source.fileno())
            verify_source_version(initial, copied, appendable)
            # Recheck the bounded prefix even if growth looks like an ordinary append.
            source.seek(0)
            checked_digest, _ = hash_prefix(source, size, guard)
            if checked_digest != digest:
                raise CycleError('FEATURE_SOURCE_CHANGED')
            checked = os.fstat(source.fileno())
            verify_source_version(copied, checked, appendable)
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            verify_source_version(checked, current, appendable)
            guard()
            target.flush()
            os.fchmod(target.fileno(), 0o400)
    files.append({'name': name, 'source': origin, 'sourcePrefixBytes': size,
                  'sourceSizeAtVerificationBytes': current.st_size, 'sha256': digest,
                  'capturedAtUtc': captured, 'verifiedAtUtc': now()})


def copy_serving_features(path, snapshot, files, guard):
    try:
        with source_directory(path) as directory, os.scandir(directory) as entries:
            names = []
            for entry in entries:
                guard()
                if entry.name.endswith('.jsonl') and not entry.is_dir(follow_symlinks=False):
                    names.append(entry.name)
                    if len(names) > COPY_MAX_FILES:
                        raise CycleError('FEATURE_COPY_FILE_BUDGET_EXCEEDED')
            for name in sorted(names):
                copy_feature(directory, name, snapshot, 'serving', files, guard)
    except OSError:
        raise CycleError('SERVING_FEATURE_COPY_IO_FAILED') from None


def copy_history_features(path, snapshot, files, guard, configuration):
    if any(item['name'] == HISTORY_NAME for item in files):
        raise CycleError('HISTORY_FEATURE_FILENAME_COLLISION')
    try:
        with source_directory(path, private=True) as run:
            manifest_name = 'run.json'
            manifest, manifest_version = read_private_report(run, manifest_name, 'HISTORY_RUN_METADATA_INVALID')
            if manifest.get('status') != 'CANDIDATE_READY_FOR_REVIEW':
                raise CycleError('HISTORY_RUN_NOT_COMPLETE')
            if manifest.get('featureMethod') != HISTORY_METHOD:
                raise CycleError('HISTORY_FEATURE_METHOD_MISMATCH')
            report_name = 'train-shadow-baseline.stdout.json'
            report, report_version = read_private_report(run, report_name, 'HISTORY_BASELINE_REPORT_INVALID')
            training = report.get('training')
            history_configuration = report.get('configuration')
            if (report.get('action') != 'train-shadow-baseline' or report.get('code') != 'CHECKS_PASSED'
                    or not isinstance(training, dict)
                    or not isinstance(history_configuration, str) or not history_configuration.strip()):
                raise CycleError('HISTORY_BASELINE_REPORT_INVALID')
            if training.get('featureMethod') != HISTORY_METHOD:
                raise CycleError('HISTORY_FEATURE_METHOD_MISMATCH')
            if history_configuration != configuration:
                raise CycleError('HISTORY_CONFIGURATION_MISMATCH')
            with source_directory('features', parent=run) as features:
                copy_feature(features, HISTORY_NAME, snapshot, 'explicit-history', files, guard)
            for name, version in ((manifest_name, manifest_version), (report_name, report_version)):
                if file_version(os.stat(name, dir_fd=run, follow_symlinks=False)) != version:
                    raise CycleError('HISTORY_METADATA_CHANGED')
    except OSError:
        raise CycleError('HISTORY_INPUT_IO_FAILED') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', required=True)
    parser.add_argument('--state-dir', required=True)
    parser.add_argument('--historical-run-dir', type=Path,
                        help='Explicit completed current-method history run to include in each cycle')
    parser.add_argument('--interval-seconds', type=int, default=21600)
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    if args.interval_seconds < 300:
        parser.error('interval must be at least 300 seconds')
    worker, state = Path(args.worker), Path(args.state_dir)
    if not worker.is_absolute() or not worker.is_file() or not state.is_absolute():
        parser.error('absolute existing worker and absolute state directory required')
    serving = Path(os.environ.get(FEATURES_ENV) or DEFAULT_FEATURES).absolute()
    historical = args.historical_run_dir
    if any(state.resolve().is_relative_to(path.resolve()) for path in (serving, historical) if path is not None):
        parser.error('candidate state must be outside feature and history source directories')
    os.umask(0o077)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = (state / 'controller.lock').open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print('CANDIDATE_CONTROLLER_ALREADY_RUNNING', flush=True)
        return 1
    stopping = False
    child = None

    def stop(_number, _frame):
        nonlocal stopping
        stopping = True
        if child is not None and child.poll() is None:
            child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def should_stop():
        return stopping or (state / 'STOP').exists()

    def log(message):
        line = '[' + now() + '] ' + message
        print(line, flush=True)
        with (state / 'progress.log').open('a') as output:
            output.write(line + '\n')

    def status(document):
        pending = state / 'status.json.pending'
        pending.write_text(json.dumps(document, indent=2) + '\n')
        os.replace(pending, state / 'status.json')

    def begin_stage(record, label):
        if should_stop():
            raise CycleError('INTERRUPTED')
        record['activeStage'] = label
        status(record)
        log('Starting ' + label + '; directory=' + record['directory'])

    def run_stage(record, cycle, env, action, label):
        nonlocal child
        begin_stage(record, label)
        started = time.monotonic()
        deadline = started + STAGE_SECONDS
        next_progress = started + 10
        reason = ''
        output_path = cycle / (label + '.stdout.json')
        try:
            with output_path.open('xb') as output, (cycle / (label + '.stderr.log')).open('xb') as error:
                if should_stop():
                    raise CycleError('INTERRUPTED')
                if shutil.disk_usage(state).free < MIN_FREE_BYTES:
                    raise CycleError('TIME_OR_STORAGE_BUDGET_EXCEEDED')
                child = subprocess.Popen([str(worker), '-observation-config', env['LMPS_OBSERVATION_CONFIG'],
                                          '-observation-action', action],
                                         stdin=subprocess.DEVNULL, stdout=output, stderr=error, env=env, cwd=cycle)
                try:
                    while child.poll() is None:
                        current = time.monotonic()
                        if should_stop():
                            reason = 'INTERRUPTED'
                        elif current >= deadline or shutil.disk_usage(state).free < MIN_FREE_BYTES:
                            reason = 'TIME_OR_STORAGE_BUDGET_EXCEEDED'
                        elif action == INSPECT_ACTION and os.fstat(output.fileno()).st_size > REPORT_MAX_BYTES:
                            reason = 'FEATURE_INSPECTION_OUTPUT_BUDGET_EXCEEDED'
                        if reason:
                            child.terminate()
                            try:
                                child.wait(timeout=10)
                            except subprocess.TimeoutExpired:
                                child.kill()
                                child.wait()
                            break
                        try:
                            child.wait(timeout=min(1, deadline - current))
                        except subprocess.TimeoutExpired:
                            if current >= next_progress:
                                log(label + ' running; elapsed_seconds=' + str(int(current - started)))
                                next_progress = current + 10
                    if should_stop():
                        reason = 'INTERRUPTED'
                    elif not reason and action == INSPECT_ACTION and os.fstat(output.fileno()).st_size > REPORT_MAX_BYTES:
                        reason = 'FEATURE_INSPECTION_OUTPUT_BUDGET_EXCEEDED'
                    result = {'action': action, 'exitCode': child.returncode, 'reason': reason}
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
                    child = None
        except OSError:
            raise CycleError('CANDIDATE_WORKER_IO_FAILED') from None
        if label != action:
            result['stage'] = label
        record['stages'].append(result)
        log(label + ' exited; code=' + str(result['exitCode']) + ('; ' + reason if reason else ''))
        if reason:
            raise CycleError(reason)
        return result, output_path.name

    def inspect(record, cycle, cycle_fd, env, label, files):
        result, output = run_stage(record, cycle, env, INSPECT_ACTION, label)
        if result['exitCode'] != 0:
            raise CycleError('FEATURE_INSPECTION_STAGE_FAILED')
        report, _ = read_private_report(cycle_fd, output, 'FEATURE_INSPECTION_REPORT_INVALID')
        configuration, inputs = validate_inspection(report, len(files))
        result.update(configuration=configuration, featureInputs=inputs)
        log(label + ' validated; files=' + str(inputs['filesScanned']) +
            '; selected_rows=' + str(inputs['selectedRows']) +
            '; historical_population_rows=' + str(inputs['historicalPopulationRows']))
        return configuration, inputs

    def fit_cycle(record, cycle):
        env = os.environ.copy()
        env.pop('LMPS_OBSERVATION_ADMIN_DATABASE_URL', None)
        config = Path(env.get('LMPS_OBSERVATION_CONFIG', ''))
        if not config.is_absolute() or not config.is_file():
            raise CycleError('ABSOLUTE_OBSERVATION_CONFIG_REQUIRED')
        config_version = file_version(config.stat())
        snapshot = cycle / 'features'
        snapshot.mkdir(mode=0o700)
        env.update({
            FEATURES_ENV: str(snapshot),
            'LMPS_SHADOW_ML_MODEL_FILE': str(cycle / 'core-iforest-model-v1.json.gz'),
            'LMPS_SHADOW_ML_SUMMARY_FILE': str(cycle / 'core-ml-summary.json'),
            'LMPS_SHADOW_GRAPH_RISK_FILE': str(cycle / 'core-graph-risk-v1.json.gz'),
            'LMPS_SHADOW_GRAPH_SUMMARY_FILE': str(cycle / 'core-graph-summary.json'),
            'LMPS_SHADOW_SUPERVISED_FILE': str(cycle / 'core-supervised-model-v1.json.gz'),
            'LMPS_SHADOW_QUALITY_FILE': str(cycle / 'core-quality-report.json'),
            'LMPS_SHADOW_UNCERTAINTY_FILE': str(cycle / 'uncertainty-queue.json'),
        })
        copy_deadline = time.monotonic() + COPY_SECONDS

        def guard_copy(additional_bytes=0):
            if should_stop():
                raise CycleError('INTERRUPTED')
            if time.monotonic() >= copy_deadline:
                raise CycleError('FEATURE_COPY_TIME_BUDGET_EXCEEDED')
            if shutil.disk_usage(state).free < MIN_FREE_BYTES + additional_bytes:
                raise CycleError('FEATURE_COPY_DISK_SPACE_LOW')

        files = []
        capture_started = now()
        begin_stage(record, 'copy-serving-features')
        copy_serving_features(serving, snapshot, files, guard_copy)
        guard_copy()
        capture_completed = now()
        if historical is None:
            snapshot.chmod(0o500)

        with source_directory(cycle) as cycle_fd:
            configuration, serving_inputs = inspect(record, cycle, cycle_fd, env, INSPECT_ACTION, files)
            if historical is not None:
                begin_stage(record, 'copy-explicit-history')
                guard_copy()
                copy_history_features(historical, snapshot, files, guard_copy, configuration)
                snapshot.chmod(0o500)
                guard_copy()
                capture_completed = now()
                final_configuration, combined = inspect(record, cycle, cycle_fd, env, INSPECT_ACTION + '-combined', files)
                if final_configuration != configuration:
                    raise CycleError('FEATURE_INSPECTION_CONFIGURATION_CHANGED')
                new_rows = combined['rowsRead'] - serving_inputs['rowsRead']
                new_compatible = combined['compatibleHistoricalRows'] - serving_inputs['compatibleHistoricalRows']
                if new_rows <= 0 or new_rows != new_compatible:
                    raise CycleError('HISTORY_FEATURE_ROWS_INVALID_OR_UNAVAILABLE')

            manifest = {
                'contract': 'lmps-core-candidate-feature-copy-v1',
                'captureMode': 'PER_FILE_PREFIX', 'startedAtUtc': capture_started, 'completedAtUtc': capture_completed,
                'configuration': configuration, 'files': files, 'fileCount': len(files),
                'sourcePrefixBytes': sum(item['sourcePrefixBytes'] for item in files),
                'maxFiles': COPY_MAX_FILES, 'maxSourcePrefixBytes': COPY_MAX_BYTES,
                'copyBudgetSeconds': COPY_SECONDS,
            }
            with (cycle / 'feature-inputs.json').open('x', encoding='utf-8') as output:
                json.dump(manifest, output, indent=2)
                output.write('\n')
                output.flush()
                os.fchmod(output.fileno(), 0o400)
            record['featureManifest'] = 'feature-inputs.json'
            log('Feature inputs frozen; files=' + str(len(files)) +
                '; source_prefix_bytes=' + str(manifest['sourcePrefixBytes']))

            # Baseline and feedback remain separate serving inputs; only the features are frozen.
            models_ready = True
            for action in ('train-ai-model', 'train-graph-risk', 'train-quality-check'):
                if file_version(config.stat()) != config_version:
                    raise CycleError('OBSERVATION_CONFIGURATION_CHANGED')
                result, output = run_stage(record, cycle, env, action, action)
                if result['exitCode'] != 0:
                    models_ready = False
                    continue
                report, _ = read_private_report(cycle_fd, output, 'CANDIDATE_MODEL_REPORT_INVALID')
                if report.get('configuration') != configuration:
                    raise CycleError('OBSERVATION_CONFIGURATION_CHANGED')
            return models_ready

    while not should_stop():
        started = now()
        record = {'contract': 'lmps-core-candidate-cycle-v1', 'startedAtUtc': started,
                  'automaticActivation': False, 'stages': [], 'status': 'RUNNING'}
        if shutil.disk_usage(state).free < MIN_FREE_BYTES:
            record['status'] = 'DISK_SPACE_LOW'
        else:
            try:
                cycle = Path(tempfile.mkdtemp(prefix='cycle-', dir=state))
                record['directory'] = str(cycle)
                ready = fit_cycle(record, cycle)
                record['status'] = 'CANDIDATES_READY_FOR_REVIEW' if ready else 'CYCLE_FAILED'
            except CycleError as error:
                record['failureCode'] = str(error)
                record['status'] = 'CYCLE_FAILED'
            except OSError:
                record['failureCode'] = 'CANDIDATE_CYCLE_IO_FAILED'
                record['status'] = 'CYCLE_FAILED'
            if should_stop():
                record['status'] = 'INTERRUPTED'
                record.setdefault('failureCode', 'INTERRUPTED')
            record.pop('activeStage', None)
        record['completedAtUtc'] = now()
        status(record)
        with (state / 'cycles.jsonl').open('a') as journal:
            journal.write(json.dumps(record) + '\n')
        failure = '; ' + record['failureCode'] if 'failureCode' in record else ''
        log('Cycle ' + record['status'] + failure + '; automatic_activation=false')
        if args.once:
            return 0 if record['status'] == 'CANDIDATES_READY_FOR_REVIEW' else 1
        deadline = time.monotonic() + args.interval_seconds
        while not should_stop() and time.monotonic() < deadline:
            time.sleep(min(1, max(0, deadline - time.monotonic())))
    log('Controller stopped; retained all candidate directories')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
