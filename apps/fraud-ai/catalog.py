"""Signed, immutable synthetic datasets with role-separated chronological partitions."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from behavior import validate_behavior
from datasets import USES, canonical, make_bundle, utc
from intake import timestamp
from outcomes import OutcomeError, actor, capture, connect, recheck
from splits import chronological_split, verify_locked_test

ROOT = Path(__file__).resolve().parents[2]
CLOCKS = ('train_start', 'train_end', 'validation_start', 'validation_end', 'test_start', 'test_end', 'frozen_at')
FEATURES = ('amountLak', 'medianLak', 'attempts5m', 'attempts1m', 'attempts10m', 'attempts1h',
            'attempts24h', 'distinctRecipients5m', 'attemptAmount5mLak')
PARTS = ('TRAIN', 'VALIDATION', 'TEST', 'AUDIT')
SCHEMA = 'synthetic-frozen-dataset-v1'
MAX_PART_BYTES = 67108864
MAX_ACTIVITY_COUNT = 1_000_000_000


def sha(data):
    return hashlib.sha256(data).hexdigest()


def key_file(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 16384:
        raise OutcomeError('INVALID_DATASET_KEY')
    return path.resolve()


def signature(mode, data, key, signed=None):
    key = key_file(key)
    workspace = Path.cwd() / 'artifacts'
    workspace.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='dataset-sign-', dir=workspace) as directory:
        folder = Path(directory)
        manifest, sig = folder / 'manifest.json', folder / 'manifest.sig'
        manifest.write_bytes(data)
        if signed is not None:
            sig.write_text(signed, encoding='ascii')
        executable = ROOT / 'bin' / ('sign.exe' if os.name == 'nt' else 'sign')
        command = [str(executable)] if executable.is_file() else ['go', 'run', './tools/sign']
        result = subprocess.run([*command, '--mode', mode, '--input', str(manifest), '--signature', str(sig),
                                 '--key' if mode == 'sign' else '--public', str(key)],
                                cwd=ROOT, capture_output=True, timeout=30)
        if result.returncode:
            raise OutcomeError('DATASET_SIGNATURE_INVALID')
        return sig.read_text(encoding='ascii').strip()


def validate_profile(profile, observed, median):
    if (not isinstance(profile, dict) or set(profile) != {'schemaVersion', 'catalogVersion', 'catalogSha256',
            'asOf', 'calendar', 'basis', 'maxAgeSeconds', 'windows'}
            or profile['schemaVersion'] != 'synthetic-daily-profile-v1'
            or not isinstance(profile['catalogVersion'], str) or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', profile['catalogVersion'])
            or not isinstance(profile['catalogSha256'], str) or not re.fullmatch('[0-9a-f]{64}', profile['catalogSha256'])
            or timestamp(profile['asOf']) != observed or profile['calendar'] != 'UTC'
            or profile['basis'] != 'SYNTHETIC_DAILY_REFERENCE_AMOUNTS'
            or type(profile['maxAgeSeconds']) is not int or not 1 <= profile['maxAgeSeconds'] <= 604800
            or not isinstance(profile['windows'], list) or len(profile['windows']) != 3):
        raise ValueError('Invalid retained profile evidence')
    end = observed.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    for days, window in zip((7, 30, 90), profile['windows']):
        if (not isinstance(window, dict) or set(window) != {'days', 'startDay', 'endDayExclusive', 'observedDays',
                'coverageBps', 'status', 'reason', 'medianLak', 'latestKnownAt', 'latestObservationDay', 'ageSeconds'}
                or type(window['days']) is not int or window['days'] != days
                or window['startDay'] != (end - timedelta(days=days)).date().isoformat()
                or window['endDayExclusive'] != end.date().isoformat()
                or type(window['observedDays']) is not int or not 0 <= window['observedDays'] <= days
                or type(window['coverageBps']) is not int or window['coverageBps'] != window['observedDays'] * 10000 // days):
            raise ValueError('Invalid retained profile window')
        if window['observedDays']:
            day = datetime.strptime(window['latestObservationDay'], '%Y-%m-%d').replace(tzinfo=timezone.utc)
            if (not end - timedelta(days=days) <= day < end or not day + timedelta(days=1) <= timestamp(window['latestKnownAt']) <= observed
                    or type(window['ageSeconds']) is not int or window['ageSeconds'] != int((observed - day - timedelta(days=1)).total_seconds())):
                raise ValueError('Invalid profile knowledge/age')
        elif any(window[name] is not None for name in ('latestObservationDay', 'latestKnownAt', 'ageSeconds')):
            raise ValueError('Empty profile window contains observations')
        if window['status'] == 'AVAILABLE':
            if (window['observedDays'] != days or window['reason'] != 'COMPLETE_FRESH_HISTORY'
                    or window['ageSeconds'] > profile['maxAgeSeconds'] or type(window['medianLak']) is not int
                    or not 0 < window['medianLak'] <= 9223372036854775807):
                raise ValueError('Invalid available profile median')
        elif (window['status'] != 'UNAVAILABLE' or window['medianLak'] is not None
                or not ((window['reason'] == 'INSUFFICIENT_HISTORY' and window['observedDays'] < days)
                        or (window['reason'] == 'STALE' and window['observedDays'] == days and window['ageSeconds'] > profile['maxAgeSeconds'])
                        or (window['reason'] == 'CATALOG_NOT_CURRENT' and window['observedDays'] == 0))):
            raise ValueError('Invalid unavailable profile state')
    if profile['windows'][0]['status'] != 'AVAILABLE' or profile['windows'][0]['medianLak'] != median:
        raise ValueError('Retained primary profile differs from scoring baseline')


def feature_row(row, transaction):
    try:
        decision = transaction['decision']
        evidence = decision['evidence']
        signals = evidence['signals']
        observed = timestamp(transaction['decision_at'])
        if (decision['mode'] != 'SYNTHETIC' or decision['requestId'] != row['request_id']
                or timestamp(decision['decidedAt']) != observed or observed > timestamp(row['known_at'])
                or decision['featureVersion'] != 'synthetic-velocity-v1'
                or signals['version'] != decision['featureVersion']
                or decision['modelVersion'] != 'synthetic-median-v1'):
            raise ValueError('Incompatible feature evidence')
        values = {name: signals[name] for name in FEATURES[3:]}
        values.update(amountLak=evidence['amountLak'], medianLak=evidence['medianLak'], attempts5m=decision['attempts5m'])
        if any(type(values[name]) is not int or not 0 <= values[name] <= MAX_ACTIVITY_COUNT for name in FEATURES[2:-1]):
            raise ValueError('Invalid feature counts')
        if (any(type(values[name]) is not int or not 0 < values[name] <= 9223372036854775807 for name in FEATURES[:2])
                or str(values['amountLak']) != str(transaction['amount'])
                or not isinstance(values['attemptAmount5mLak'], str)
                or not re.fullmatch('[0-9]{1,40}', values['attemptAmount5mLak'])):
            raise ValueError('Invalid feature amounts')
        values['amountLak'], values['medianLak'] = str(values['amountLak']), str(values['medianLak'])
        result = {**row, 'member': transaction['member'], 'service': transaction['service'],
                'currency': transaction['currency'], 'occurred_at': transaction['txn_at'],
                'decision_at': observed.isoformat(), 'features': [values[name] for name in FEATURES],
                'versions': {name: decision[name] for name in ('featureVersion', 'modelVersion', 'policyVersion')},
                'policy_sha256': evidence.get('policySha256')}
        baseline = {'schemaVersion': 'synthetic-retained-baseline-v1', 'status': 'UNAVAILABLE',
                    'reason': 'LEGACY_POLICY_METADATA_ABSENT', 'score': None, 'action': None, 'policyMode': None, 'policyVersion': None}
        if decision.get('policyMode') is not None:
            baseline.update(status='AVAILABLE', reason='IMMUTABLE_EFFECTIVE_DECISION', score=decision.get('score'),
                            action=decision.get('action'), policyMode=decision['policyMode'], policyVersion=decision['policyVersion'])
        validate_baseline(baseline, decision['policyVersion'])
        result['baseline'] = baseline
        if 'profile' in evidence:
            profile = evidence['profile']
            validate_profile(profile, observed, int(values['medianLak']))
            result['context'] = {'schemaVersion': 'synthetic-risk-context-v1', 'profile': profile}
        if 'riskContext' in evidence:
            activity = evidence['riskContext']
            validate_activity(activity, observed)
            result.setdefault('context', {'schemaVersion': 'synthetic-risk-context-v1'})['activity'] = activity
        if 'behavior' in evidence:
            validate_behavior(evidence['behavior'], observed, int(values['amountLak']))
            result.setdefault('context', {'schemaVersion': 'synthetic-risk-context-v1'})['behavior'] = evidence['behavior']
        return result
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        raise OutcomeError('DATASET_FEATURE_EVIDENCE_UNAVAILABLE') from error


def validate_baseline(baseline, policy_version=None):
    if (not isinstance(baseline, dict) or set(baseline) != {'schemaVersion', 'status', 'reason', 'score', 'action', 'policyMode', 'policyVersion'}
            or baseline['schemaVersion'] != 'synthetic-retained-baseline-v1'):
        raise ValueError('Invalid retained baseline')
    if baseline['status'] == 'AVAILABLE':
        if (baseline['reason'] != 'IMMUTABLE_EFFECTIVE_DECISION' or type(baseline['score']) is not int
                or not 0 <= baseline['score'] <= 100 or baseline['action'] not in ('ALLOW', 'MONITOR', 'BLOCK')
                or baseline['policyMode'] not in ('OFF', 'SHADOW', 'ENFORCE')
                or not isinstance(baseline['policyVersion'], str) or not re.fullmatch('[A-Za-z0-9_-]{1,100}', baseline['policyVersion'])
                or (policy_version is not None and baseline['policyVersion'] != policy_version)
                or (baseline['policyMode'] in ('OFF', 'SHADOW') and baseline['action'] != 'ALLOW')
                or (baseline['policyMode'] == 'OFF' and baseline['score'] != 0)):
            raise ValueError('Invalid available baseline')
    elif (baseline['status'] != 'UNAVAILABLE' or baseline['reason'] not in ('NOT_RETAINED', 'LEGACY_POLICY_METADATA_ABSENT')
          or any(baseline[name] is not None for name in ('score', 'action', 'policyMode', 'policyVersion'))):
        raise ValueError('Invalid unavailable baseline')


def validate_activity(activity, observed):
    if (not isinstance(activity, dict) or set(activity) != {'schemaVersion', 'asOf', 'basis', 'windowStart',
            'windowEnd', 'priorAttempts24h', 'recipient', 'unresolved'}
            or activity['schemaVersion'] != 'synthetic-risk-context-v1'
            or activity['basis'] != 'AUTHENTICATED_RETAINED_LOCAL_ACTIVITY'
            or timestamp(activity['asOf']) != observed or timestamp(activity['windowEnd']) != observed
            or timestamp(activity['windowStart']) != observed - timedelta(hours=24)
            or type(activity['priorAttempts24h']) is not int or not 0 <= activity['priorAttempts24h'] < MAX_ACTIVITY_COUNT):
        raise ValueError('Invalid retained activity')
    recipient, unresolved = activity['recipient'], activity['unresolved']
    if (not isinstance(recipient, dict) or set(recipient) != {'status', 'priorAttempts', 'lastSeenAt'}
            or type(recipient['priorAttempts']) is not int or not 0 <= recipient['priorAttempts'] <= activity['priorAttempts24h']
            or (recipient['priorAttempts'] == 0 and (recipient['status'] != 'NOT_OBSERVED_IN_RETAINED_WINDOW' or recipient['lastSeenAt'] is not None))
            or (recipient['priorAttempts'] > 0 and (recipient['status'] != 'OBSERVED'
                or not observed - timedelta(hours=24) <= timestamp(recipient['lastSeenAt']) <= observed))):
        raise ValueError('Invalid retained recipient activity')
    if (not isinstance(unresolved, dict) or set(unresolved) != {'status', 'reason', 'scanLimit', 'ready', 'sending', 'unknown'}
            or type(unresolved['scanLimit']) is not int or unresolved['scanLimit'] != 10000):
        raise ValueError('Invalid retained unresolved activity')
    counts = [unresolved[name] for name in ('ready', 'sending', 'unknown')]
    if unresolved['status'] == 'AVAILABLE':
        if (unresolved['reason'] != 'COMPLETE_RETAINED_STATE' or not all(type(n) is int and 0 <= n <= 10000 for n in counts)
                or sum(counts) > 10000):
            raise ValueError('Invalid available state counts')
    elif unresolved['status'] != 'UNAVAILABLE' or unresolved['reason'] != 'STATE_LIMIT' or any(n is not None for n in counts):
        raise ValueError('Invalid unavailable state counts')


class DatasetCatalog:
    def __init__(self, database_url):
        self.database_url = database_url

    @staticmethod
    def receipt(row):
        return {'mode': 'SYNTHETIC', 'build_id': row['build_id'], 'version': row['version']}

    @staticmethod
    def existing(connection, identity, build_id, request_sha256):
        row = connection.execute('SELECT * FROM outcome_store.dataset_builds WHERE issuer=%s AND build_id=%s',
                                 (identity['issuer'], build_id)).fetchone()
        if row and (row['request_sha256'] != request_sha256 or row['principal_snapshot'] != identity):
            raise OutcomeError('DATASET_BUILD_CONFLICT')
        return row

    def build(self, build_id, schedule, expires_at, key, public):
        if not isinstance(build_id, str) or not re.fullmatch(r'SIM-[A-Za-z0-9_-]{1,120}', build_id):
            raise OutcomeError('INVALID_DATASET_BUILD_ID')
        if not isinstance(schedule, dict) or set(schedule) != set(CLOCKS):
            raise OutcomeError('INVALID_DATASET_SCHEDULE')
        schedule = {name: utc(schedule[name]) for name in CLOCKS}
        expires_at = utc(expires_at)
        request = {'schedule': {name: value.isoformat() for name, value in schedule.items()},
                   'expires_at': expires_at.isoformat(), 'public_key_sha256': sha(key_file(public).read_bytes())}
        request_sha256 = sha(canonical(request))
        with connect(self.database_url) as connection:
            identity = actor(connection, 'READER')
            previous = self.existing(connection, identity, build_id, request_sha256)
            if previous:
                recheck(connection, identity)
                return self.receipt(previous)
            intake, snapshot = capture(connection, schedule['frozen_at'])
            recheck(connection, identity)
        split = chronological_split(intake, **schedule)
        verify_locked_test(split, split['test_sha256'])
        bundle = make_bundle(intake, schedule['frozen_at'], snapshot['captured_at'], expires_at)
        transactions = {row['request_id']: row for row in snapshot['transactions']}
        payloads = {name: canonical([feature_row(row, transactions[row['request_id']]) for row in split['rows'][name.lower()]])
                    for name in PARTS[:3]}
        snapshot['captured_at'] = snapshot['captured_at'].isoformat()
        payloads['AUDIT'] = canonical({'snapshot': snapshot, 'bundle': bundle, 'split': split})
        if any(len(data) > MAX_PART_BYTES for data in payloads.values()):
            raise OutcomeError('DATASET_PART_LIMIT')
        manifest = {'mode': 'SYNTHETIC', 'schema_version': SCHEMA, 'issuer': identity['issuer'], 'build_id': build_id,
                    'members': identity['members'], 'request_sha256': request_sha256,
                    'issued_at': snapshot['captured_at'], 'expires_at': expires_at.isoformat(),
                    'frozen_at': schedule['frozen_at'].isoformat(), 'schedule': request['schedule'],
                    'allowed_uses': USES, 'feature_order': list(FEATURES), 'test_outcomes_sha256': split['test_sha256'],
                    'feature_basis': 'IMMUTABLE_SYNTHETIC_SERVING_SNAPSHOT',
                    'network_independence': 'NOT_ASSESSED', 'real_reporting_maturity': 'NOT_ESTABLISHED',
                    'parts': {name: {'sha256': sha(data), 'bytes': len(data)} for name, data in payloads.items()}}
        data = canonical(manifest)
        signed = signature('sign', data, key)
        signature('verify', data, public, signed)
        version = sha(data)
        with connect(self.database_url) as connection:
            if actor(connection, 'READER') != identity:
                raise OutcomeError('OUTCOME_IDENTITY_CHANGED')
            connection.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,19))',
                               (identity['issuer'] + ':' + build_id,))
            recheck(connection, identity)
            previous = self.existing(connection, identity, build_id, request_sha256)
            if previous:
                recheck(connection, identity)
                return self.receipt(previous)
            connection.execute('INSERT INTO outcome_store.dataset_builds(build_id,request_sha256,version,manifest,signature) '
                               'VALUES(%s,%s,%s,%s,%s)', (build_id, request_sha256, version, data, signed))
            for name, payload in payloads.items():
                connection.execute('INSERT INTO outcome_store.dataset_parts(version,part,payload) VALUES(%s,%s,%s)',
                                   (version, name, payload))
            recheck(connection, identity)
        return {'mode': 'SYNTHETIC', 'build_id': build_id, 'version': version}

    def read(self, expected_version, part, public, use='TESTS'):
        if not isinstance(expected_version, str) or not re.fullmatch('[0-9a-f]{64}', expected_version) or part not in PARTS or use not in USES:
            raise OutcomeError('INVALID_DATASET_REQUEST')
        with connect(self.database_url) as connection:
            connection.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            identity = connection.execute('SELECT outcome_store.actor() AS actor').fetchone()['actor']
            row = connection.execute('SELECT b.manifest,b.signature,p.payload FROM outcome_store.dataset_builds b '
                                     'JOIN outcome_store.dataset_parts p USING(version) WHERE b.version=%s AND p.part=%s',
                                     (expected_version, part)).fetchone()
            recheck(connection, identity)
        if row is None:
            raise OutcomeError('DATASET_ACCESS_DENIED')
        data, payload = bytes(row['manifest']), bytes(row['payload'])
        if sha(data) != expected_version:
            raise OutcomeError('DATASET_VERSION_MISMATCH')
        signature('verify', data, public, row['signature'])
        manifest = json.loads(data)
        now = datetime.now(timezone.utc)
        if (manifest.get('schema_version') != SCHEMA or manifest.get('mode') != 'SYNTHETIC'
                or manifest.get('allowed_uses') != USES or manifest.get('feature_order') != list(FEATURES)
                or not timestamp(manifest['frozen_at']) <= timestamp(manifest['issued_at']) <= now < timestamp(manifest['expires_at'])
                or manifest['parts'][part] != {'sha256': sha(payload), 'bytes': len(payload)}):
            raise OutcomeError('DATASET_CONTENT_INVALID')
        result = json.loads(payload)
        # Signature verification may invoke an external process; check revocation again before output.
        with connect(self.database_url) as connection:
            connection.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            recheck(connection, identity)
        return {'version': expected_version, 'manifest': manifest, 'part': part, 'data': result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('build', 'read'))
    parser.add_argument('--database-env', default='LMPS_OUTCOMES_DATABASE_URL')
    parser.add_argument('--public', type=Path, required=True)
    parser.add_argument('--key', type=Path)
    parser.add_argument('--build-id')
    parser.add_argument('--schedule', type=Path)
    parser.add_argument('--version')
    parser.add_argument('--part', choices=PARTS)
    parser.add_argument('--use', choices=USES, default='TESTS')
    args = parser.parse_args()
    if not re.fullmatch(r'LMPS_OUTCOMES_[A-Z0-9_]*DATABASE_URL', args.database_env):
        parser.error('Use a dedicated LMPS_OUTCOMES_*DATABASE_URL environment variable')
    catalog = DatasetCatalog(os.environ.get(args.database_env, ''))
    try:
        if args.command == 'build':
            if args.key is None or args.schedule is None or args.schedule.is_symlink() or args.schedule.stat().st_size > 16384:
                raise OutcomeError('INVALID_DATASET_REQUEST')
            schedule = json.loads(args.schedule.read_bytes())
            if set(schedule) != {*CLOCKS, 'expires_at'}:
                raise OutcomeError('INVALID_DATASET_SCHEDULE')
            result = catalog.build(args.build_id, {name: timestamp(schedule[name]) for name in CLOCKS},
                                   timestamp(schedule['expires_at']), args.key, args.public)
        else:
            result = catalog.read(args.version, args.part, args.public, args.use)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    except (OutcomeError, psycopg.Error, ValueError, TypeError, KeyError, OSError, subprocess.TimeoutExpired) as error:
        code = str(error) if isinstance(error, OutcomeError) else {
            '42501': 'DATASET_ACCESS_DENIED', '23505': 'DATASET_BUILD_CONFLICT',
            '55P03': 'DATASET_BUSY', '57014': 'DATASET_BUSY'}.get(getattr(error, 'sqlstate', None),
                'DATASET_UNAVAILABLE' if isinstance(error, (psycopg.Error, OSError, subprocess.TimeoutExpired)) else 'INVALID_DATASET_REQUEST')
        print(json.dumps({'code': code}), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
