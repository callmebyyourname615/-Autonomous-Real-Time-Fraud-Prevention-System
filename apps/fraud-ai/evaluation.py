"""Evaluate one fixed signed synthetic rule candidate; no model selection or activation."""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic

import psycopg
from behavior import validate_behavior
from catalog import (
    FEATURES,
    DatasetCatalog,
    key_file,
    signature,
    validate_activity,
    validate_baseline,
    validate_profile,
)
from datasets import canonical
from intake import timestamp
from outcomes import OutcomeError, actor, connect, recheck

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts import case_audit, core_ops, core_review, release  # noqa: E402

SCHEMA = 'synthetic-rule-evaluation-v1'
COMPARISON_SCHEMA = 'synthetic-rule-comparison-v1'
ARCHIVE_LIMIT = 24 * 1024 * 1024
FILES = {'result.json', 'candidate.json', 'candidate.sig', 'candidate.pub', 'manifest.json', 'manifest.sig'}
LIMIT = 16 * 1024 * 1024
REQUEST_FIELDS = {'schemaVersion', 'runId', 'purpose', 'releaseBundle', 'releasePublicKey',
                  'releaseManifestSha256', 'datasetVersion', 'datasetPublicKey', 'candidate',
                  'candidateSignature', 'candidatePublicKey', 'resultPrivateKey', 'resultPublicKey', 'expiresAt'}


def require(condition, code='EVALUATION_INVALID'):
    if not condition:
        raise OutcomeError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit):
    path = Path(path).absolute()
    core_review.no_links(path)
    return case_audit.read(path, limit)


def authorize(database_url, purpose):
    require(purpose in ('VALIDATION', 'LOCKED_TEST'), 'INVALID_EVALUATION_PURPOSE')
    with connect(database_url) as connection:
        identity = actor(connection, 'TRAINER' if purpose == 'VALIDATION' else 'EVALUATOR')
        recheck(connection, identity)
    return identity


def replay_input(row):
    try:
        values = dict(zip(FEATURES, row['features'], strict=True))
        require(row['label'] in ('FRAUD', 'LEGITIMATE') and case_audit.identifier(row['request_id']))
        require(row['versions']['featureVersion'] == 'synthetic-velocity-v1'
                and row['versions']['modelVersion'] == 'synthetic-median-v1')
        observed = timestamp(row['decision_at'])
        require(observed <= timestamp(row['known_at']))
        for name in FEATURES[:2]:
            require(isinstance(values[name], str) and re.fullmatch('[0-9]{1,19}', values[name])
                    and 0 < int(values[name]) <= 9223372036854775807)
        for name in FEATURES[2:-1]:
            require(type(values[name]) is int)
        require(isinstance(values[FEATURES[-1]], str) and re.fullmatch('[0-9]{1,40}', values[FEATURES[-1]]))
        item = {'member': row['member'], 'service': row['service'], 'currency': row['currency'],
                'asOf': row['decision_at'], 'amountLak': int(values['amountLak']), 'medianLak': int(values['medianLak']),
                'attempts5m': values['attempts5m'], 'signals': {'version': 'synthetic-velocity-v1',
                    **{name: values[name] for name in FEATURES[3:]}},
                'profile30MedianLak': None, 'profile90MedianLak': None, 'recipientPriorAttempts': None,
                'ready': None, 'sending': None, 'unknown': None}
        context = row.get('context')
        if context is not None:
            require(isinstance(context, dict) and context.get('schemaVersion') == 'synthetic-risk-context-v1'
                    and set(context) <= {'schemaVersion', 'profile', 'activity', 'behavior'})
            if 'behavior' in context:
                validate_behavior(context['behavior'], observed, item['amountLak'])
                behavior = context['behavior']
                if behavior['flows']['status'] == 'AVAILABLE':
                    flow = behavior['flows']['windows'][0]
                    item['flowIncoming5mLak'] = flow['incomingLak']
                    item['flowTurnover5mBps'] = flow['projectedTurnoverBps']
                if behavior['analysisStatus'] == 'AVAILABLE':
                    snapshot = behavior['snapshot']
                    for profile in snapshot['profiles']:
                        if profile['days'] == 30 and profile['status'] == 'AVAILABLE':
                            item['behavior30P90Lak'] = profile['p90Lak']
                    graph = snapshot['graph']
                    if graph['status'] == 'AVAILABLE':
                        item.update(graphFanIn=graph['fanIn'], graphFanOut=graph['fanOut'], graphCyclesDepth3=graph['cyclesDepth3'])
            if 'profile' in context:
                validate_profile(context['profile'], observed, item['medianLak'])
                for window in context['profile']['windows'][1:]:
                    item[f"profile{window['days']}MedianLak"] = window['medianLak']
            if 'activity' in context:
                validate_activity(context['activity'], observed)
                item['recipientPriorAttempts'] = context['activity']['recipient']['priorAttempts']
                item.update({name: context['activity']['unresolved'][name] for name in ('ready', 'sending', 'unknown')})
        return item
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        raise OutcomeError('EVALUATION_FEATURE_UNAVAILABLE') from error


def score_batch(worker, stage, inputs, deadline):
    require(monotonic() < deadline, 'EVALUATION_DEADLINE')
    payload = canonical({'rows': inputs})
    require(len(payload) <= 1048576, 'EVALUATION_INPUT_LIMIT')
    environment = {k: v for k, v in os.environ.items() if k.upper() in ('PATH', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'LANG')}
    environment['LMPS_ENV'] = 'local'
    result = subprocess.run([str(worker), '--candidate-rules', str(stage / 'candidate.json'),
                             '--candidate-signature', str(stage / 'candidate.sig'),
                             '--candidate-public', str(stage / 'candidate.pub')], input=payload,
                            capture_output=True, env=environment, timeout=min(30, max(.1, deadline - monotonic())))
    require(result.returncode == 0, 'EVALUATION_SCORER_REJECTED')
    require(len(result.stdout) <= 4 * 1048576, 'EVALUATION_OUTPUT_LIMIT')
    rows = case_audit.decode(result.stdout)
    require(isinstance(rows, list) and len(rows) == len(inputs), 'EVALUATION_SCORER_INVALID')
    return rows


def ratio(numerator, denominator):
    return {'numerator': str(numerator), 'denominator': str(denominator),
            'bps': numerator * 10000 // denominator if denominator else None,
            'status': 'DEFINED' if denominator else 'UNDEFINED_DENOMINATOR'}


def metrics(rows):
    available = [r for r in rows if r['candidate']['status'] == 'COMPLETE']
    counts = {name: 0 for name in ('tp', 'fp', 'tn', 'fn')}
    values = counts.copy()
    for row in available:
        fraud, blocked = row['label'] == 'FRAUD', row['candidate']['wouldAction'] == 'BLOCK'
        name = ('tp' if fraud else 'fp') if blocked else ('fn' if fraud else 'tn')
        counts[name] += 1
        values[name] += int(row['amountLak'])
    return {'status': 'INSUFFICIENT_DATA' if (len(available) != len(rows) or counts['tp'] + counts['fn'] < 20
                                             or counts['fp'] + counts['tn'] < 20) else 'SYNTHETIC_DESCRIPTIVE_ONLY',
            'minimumPerClassForDescription': 20, 'totalRows': len(rows), 'evaluatedRows': len(available),
            'unavailableRows': len(rows) - len(available),
            'unavailableFraudRows': sum(r['label'] == 'FRAUD' and r['candidate']['status'] != 'COMPLETE' for r in rows),
            'unavailableLegitimateRows': sum(r['label'] == 'LEGITIMATE' and r['candidate']['status'] != 'COMPLETE' for r in rows),
            'conditionalOnAvailableInputs': True, 'confusion': counts,
            'confusionValueLak': {k: str(v) for k, v in values.items()},
            'coverage': ratio(len(available), len(rows)), 'precision': ratio(counts['tp'], counts['tp'] + counts['fp']),
            'recall': ratio(counts['tp'], counts['tp'] + counts['fn']),
            'valueRecall': ratio(values['tp'], values['tp'] + values['fn'])}


def comparison_metrics(rows):
    comparable = [r for r in rows if r['candidate']['status'] == 'COMPLETE' and r['baseline']['status'] == 'AVAILABLE']
    differences = [r['candidate']['score'] - r['baseline']['score'] for r in comparable]
    disagreements = sum(r['candidate']['wouldAction'] != r['baseline']['action'] for r in comparable)
    return {'status': 'AVAILABLE' if comparable else 'NO_COMPARABLE_ROWS', 'totalRows': len(rows),
            'comparableRows': len(comparable), 'baselineUnavailableRows': sum(r['baseline']['status'] != 'AVAILABLE' for r in rows),
            'candidateUnavailableRows': sum(r['candidate']['status'] != 'COMPLETE' for r in rows),
            'actionDisagreements': disagreements, 'scoreDisagreements': sum(n != 0 for n in differences),
            'candidateBlockBaselineAllow': sum(r['candidate']['wouldAction'] == 'BLOCK' and r['baseline']['action'] == 'ALLOW' for r in comparable),
            'actionAgreement': ratio(len(comparable) - disagreements, len(comparable)),
            'scoreDeltaSum': str(sum(differences)) if differences else None,
            'scoreDeltaMin': min(differences) if differences else None, 'scoreDeltaMax': max(differences) if differences else None,
            'baselineMeaning': 'RETAINED_EFFECTIVE_ACTION_AND_SCORE'}


def report(rows, candidates, dataset, document, timings=None):
    predictions = []
    for row, candidate in zip(rows, candidates, strict=True):
        require(candidate['schemaVersion'] == 'synthetic-candidate-rules-v1' and candidate['version'] == document['version']
                and timestamp(candidate['asOf']) == timestamp(row['decision_at']))
        complete = candidate['status'] == 'COMPLETE'
        require((complete and type(candidate['score']) is int and 0 <= candidate['score'] <= 100
                 and candidate['wouldAction'] in ('ALLOW', 'MONITOR', 'BLOCK'))
                or (candidate['status'] == 'INCOMPLETE' and candidate['score'] is None and candidate['wouldAction'] == 'UNAVAILABLE'))
        prediction = {'requestId': row['request_id'], 'member': row['member'], 'service': row['service'],
                            'currency': row['currency'], 'month': timestamp(row['occurred_at']).strftime('%Y-%m'),
                            'asOf': row['decision_at'], 'label': row['label'], 'amountLak': row['features'][0],
                      'candidate': {name: candidate[name] for name in ('status', 'score', 'knownScore', 'wouldAction')}}
        if timings is not None:
            baseline = row.get('baseline', {'schemaVersion': 'synthetic-retained-baseline-v1', 'status': 'UNAVAILABLE',
                                          'reason': 'NOT_RETAINED', 'score': None, 'action': None, 'policyMode': None, 'policyVersion': None})
            validate_baseline(baseline, row['versions']['policyVersion'])
            prediction['baseline'] = baseline
        predictions.append(prediction)
    cohorts = {}
    for row in predictions:
        key = (row['member'], row['service'], row['currency'], row['month'])
        cohorts.setdefault(key, []).append(row)
    result = {'schemaVersion': SCHEMA, 'mode': 'SYNTHETIC', 'datasetVersion': dataset['version'], 'part': dataset['part'],
            'candidateVersion': document['version'], 'selection': 'FIXED_EXTERNALLY_SIGNED_NO_AUTOMATED_SELECTION',
            'featureOrder': list(FEATURES), 'metrics': metrics(predictions),
            'cohorts': [{**dict(zip(('member', 'service', 'currency', 'month'), key)), 'metrics': metrics(value)}
                        for key, value in sorted(cohorts.items())], 'predictions': predictions,
            'independentCases': None, 'networkIndependence': 'NOT_ASSESSED', 'realReportingMaturity': 'NOT_ESTABLISHED',
            'calibration': 'NOT_ASSESSED', 'realQuality': 'NOT_ESTABLISHED', 'enforcementEnabled': False}
    if timings is not None:
        result['schemaVersion'] = COMPARISON_SCHEMA
        result['comparison'] = comparison_metrics(predictions)
        total = sum(t['wallTimeMicros'] for t in timings)
        result['latency'] = {'basis': 'LOCAL_BATCH_WALL_CLOCK_INCLUDING_PROCESS_AND_ARTIFACT_VERIFICATION',
                             'batches': timings, 'totalMicros': total,
                             'meanBatchMicrosPerRow': total // len(rows) if rows else None,
                             'productionSloAssessed': False}
        for cohort, (_, group) in zip(result['cohorts'], sorted(cohorts.items()), strict=True):
            cohort['comparison'] = comparison_metrics(group)
    return result


def result_path(path):
    path = Path(path).absolute()
    core_review.no_links(path)
    require(path.resolve().is_relative_to((Path.cwd() / 'artifacts').resolve()), 'INVALID_EVALUATION_OUTPUT')
    return path


def verify(output, public, witness):
    output = result_path(output)
    if output.is_file():
        return verify_comparison(output, public, witness)
    require(not Path(public).resolve().is_relative_to(output), 'EXTERNAL_EVALUATION_TRUST_REQUIRED')
    require(set(p.name for p in output.iterdir()) == FILES)
    raw = read(output / 'manifest.json', 65536)
    require(sha(raw) == witness, 'EVALUATION_WITNESS_MISMATCH')
    signature('verify', raw, public, read(output / 'manifest.sig', 1024).decode('ascii'))
    manifest = case_audit.decode(raw)
    case_audit.exact(manifest, ('schemaVersion', 'mode', 'runId', 'purpose', 'intentSha256', 'createdAt', 'expiresAt',
                               'datasetVersion', 'datasetPartSha256', 'datasetPublicKeySha256', 'releaseManifestSha256',
                               'sourceCommit', 'sourceDirty', 'workerSha256', 'candidateSha256', 'candidatePublicKeySha256',
                               'resultPublicKeySha256', 'resultSha256', 'files'))
    require(manifest['schemaVersion'] in (SCHEMA, COMPARISON_SCHEMA) and manifest['mode'] == 'SYNTHETIC'
            and timestamp(manifest['createdAt']) <= datetime.now(timezone.utc) < timestamp(manifest['expiresAt'])
            and manifest['resultPublicKeySha256'] == sha(read(public, 16384)))
    require(isinstance(manifest['files'], dict) and set(manifest['files']) == FILES - {'manifest.json', 'manifest.sig'})
    for name, digest in manifest['files'].items():
        require(sha(read(output / name, LIMIT if name == 'result.json' else 65536)) == digest)
    require(manifest['candidateSha256'] == manifest['files']['candidate.json']
            and manifest['candidatePublicKeySha256'] == manifest['files']['candidate.pub']
            and manifest['resultSha256'] == manifest['files']['result.json'])
    signature('verify', read(output / 'candidate.json', 65536), output / 'candidate.pub',
              read(output / 'candidate.sig', 1024).decode('ascii'))
    data = case_audit.decode(read(output / 'result.json', LIMIT))
    document = case_audit.decode(read(output / 'candidate.json', 65536))
    require(isinstance(document, dict) and isinstance(document.get('members'), dict))
    comparison = manifest['schemaVersion'] == COMPARISON_SCHEMA
    case_audit.exact(data, ('schemaVersion', 'mode', 'datasetVersion', 'part', 'candidateVersion', 'selection',
                            'featureOrder', 'metrics', 'cohorts', 'predictions', 'independentCases', 'networkIndependence',
                            'realReportingMaturity', 'calibration', 'realQuality', 'enforcementEnabled',
                            *(('comparison', 'latency') if comparison else ())))
    require(data['schemaVersion'] == manifest['schemaVersion'] and data['mode'] == 'SYNTHETIC' and data['enforcementEnabled'] is False
            and data['datasetVersion'] == manifest['datasetVersion'] and data['candidateVersion'] == document['version']
            and data['featureOrder'] == list(FEATURES)
            and data['part'] == ('VALIDATION' if manifest['purpose'] == 'VALIDATION' else 'TEST')
            and manifest['purpose'] in ('VALIDATION', 'LOCKED_TEST')
            and (not comparison or manifest['purpose'] == 'LOCKED_TEST')
            and timestamp(manifest['expiresAt']) <= timestamp(document['expiresAt']))
    predictions = data['predictions']
    require(isinstance(predictions, list) and len(predictions) <= 10000)
    seen, cohorts = set(), {}
    for row in predictions:
        case_audit.exact(row, ('requestId', 'member', 'service', 'currency', 'month', 'asOf', 'label', 'amountLak', 'candidate',
                              *(('baseline',) if comparison else ())))
        if comparison:
            validate_baseline(row['baseline'])
        require(case_audit.identifier(row['requestId']) and row['requestId'] not in seen
                and document['members'].get(row['member']) == row['service'] == 'SIM-TRANSFER' and row['currency'] == 'LAK'
                and row['label'] in ('FRAUD', 'LEGITIMATE') and isinstance(row['amountLak'], str)
                and re.fullmatch('[0-9]{1,19}', row['amountLak']) and 0 < int(row['amountLak']) <= 9223372036854775807
                and re.fullmatch('[0-9]{4}-(0[1-9]|1[0-2])', row['month'])
                and timestamp(row['asOf']) <= timestamp(manifest['createdAt']))
        seen.add(row['requestId'])
        candidate = row['candidate']
        case_audit.exact(candidate, ('status', 'score', 'knownScore', 'wouldAction'))
        require(type(candidate['knownScore']) is int and 0 <= candidate['knownScore'] <= 100)
        if candidate['status'] == 'COMPLETE':
            require(type(candidate['score']) is int and candidate['score'] == candidate['knownScore'])
            action = ('BLOCK' if candidate['score'] >= document['blockThreshold'] else
                      'MONITOR' if candidate['score'] >= document['monitorThreshold'] else 'ALLOW')
            require(candidate['wouldAction'] == action)
        else:
            require(candidate['status'] == 'INCOMPLETE' and candidate['score'] is None and candidate['wouldAction'] == 'UNAVAILABLE')
        key = (row['member'], row['service'], row['currency'], row['month'])
        cohorts.setdefault(key, []).append(row)
    expected_cohorts = []
    for key, rows in sorted(cohorts.items()):
        cohort = {**dict(zip(('member', 'service', 'currency', 'month'), key)), 'metrics': metrics(rows)}
        if comparison:
            cohort['comparison'] = comparison_metrics(rows)
        expected_cohorts.append(cohort)
    require(data['metrics'] == metrics(predictions) and data['cohorts'] == expected_cohorts)
    if comparison:
        require(data['comparison'] == comparison_metrics(predictions))
        latency = data['latency']
        case_audit.exact(latency, ('basis', 'batches', 'totalMicros', 'meanBatchMicrosPerRow', 'productionSloAssessed'))
        require(latency['basis'] == 'LOCAL_BATCH_WALL_CLOCK_INCLUDING_PROCESS_AND_ARTIFACT_VERIFICATION'
                and latency['productionSloAssessed'] is False and isinstance(latency['batches'], list)
                and len(latency['batches']) == (max(1, len(predictions)) + 255) // 256)
        for item in latency['batches']:
            case_audit.exact(item, ('rows', 'wallTimeMicros'))
            require(type(item['rows']) is int and 0 <= item['rows'] <= 256
                    and type(item['wallTimeMicros']) is int and 0 <= item['wallTimeMicros'] <= 120000000)
        total = sum(item['wallTimeMicros'] for item in latency['batches'])
        require(sum(item['rows'] for item in latency['batches']) == len(predictions)
                and type(latency['totalMicros']) is int and latency['totalMicros'] == total <= 120000000
                and (latency['meanBatchMicrosPerRow'] is None or type(latency['meanBatchMicrosPerRow']) is int)
                and latency['meanBatchMicrosPerRow'] == (total // len(predictions) if predictions else None))
    require(data['independentCases'] is None and data['networkIndependence'] == 'NOT_ASSESSED'
            and data['realQuality'] == 'NOT_ESTABLISHED' and data['calibration'] == 'NOT_ASSESSED'
            and data['realReportingMaturity'] == 'NOT_ESTABLISHED'
            and data['selection'] == 'FIXED_EXTERNALLY_SIGNED_NO_AUTOMATED_SELECTION')
    return {'mode': 'SYNTHETIC', 'runId': manifest['runId'], 'manifestSha256': witness,
            'resultSha256': manifest['resultSha256'], 'enforcementEnabled': False}


def comparison_archive(raw):
    packet = case_audit.decode(raw)
    case_audit.exact(packet, ('schemaVersion', 'files'))
    require(packet['schemaVersion'] == COMPARISON_SCHEMA and isinstance(packet['files'], dict) and set(packet['files']) == FILES)
    blobs = {}
    for name, encoded in packet['files'].items():
        limit = LIMIT if name == 'result.json' else 65536
        require(isinstance(encoded, str) and len(encoded) <= 4 * ((limit + 2) // 3))
        blob = base64.b64decode(encoded, validate=True)
        require(len(blob) <= limit)
        blobs[name] = blob
    return blobs


def verify_comparison(output, public, witness):
    raw = read(output, ARCHIVE_LIMIT)
    blobs = comparison_archive(raw)
    with tempfile.TemporaryDirectory(prefix='.comparison-verify-', dir=Path.cwd() / 'artifacts') as directory:
        stage = Path(directory)
        stage.chmod(0o700)
        for name, blob in blobs.items():
            core_ops.write_new(stage / name, blob)
        require(case_audit.decode(blobs['manifest.json'])['schemaVersion'] == COMPARISON_SCHEMA)
        receipt = verify(stage, public, witness)
    return {**receipt, 'artifactSha256': sha(raw)}


def run(request, database_url, output):
    case_audit.exact(request, REQUEST_FIELDS)
    schema = request['schemaVersion']
    comparison = schema == COMPARISON_SCHEMA
    require(schema in (SCHEMA, COMPARISON_SCHEMA) and case_audit.identifier(request['runId'])
            and (not comparison or request['purpose'] == 'LOCKED_TEST'))
    output = result_path(output)
    require(comparison or not output.exists(), 'EVALUATION_OUTPUT_EXISTS')
    identity = authorize(database_url, request['purpose'])
    bundle = Path(request['releaseBundle']).absolute()
    core_review.no_links(bundle)
    trusted = release.verify(bundle, key_file(request['releasePublicKey']),
                             expected_manifest_sha256=request['releaseManifestSha256'])
    require(Path(__file__).resolve() == (bundle / 'apps/fraud-ai/evaluation.py').resolve(),
            'PACKAGED_EVALUATION_REQUIRED')
    require(not output.resolve().is_relative_to(bundle.resolve()), 'INVALID_EVALUATION_OUTPUT')
    require(trusted['schema_version'] == 3 and release.RULE_CAPABILITY in trusted.get('core_capabilities', [])
            and release.EVALUATION_CAPABILITY in trusted.get('core_capabilities', []),
            'CANDIDATE_RULE_RELEASE_REQUIRED')
    require(not comparison or release.COMPARISON_CAPABILITY in trusted.get('core_capabilities', []), 'COMPARISON_RELEASE_REQUIRED')
    worker = bundle / 'bin' / ('worker.exe' if os.name == 'nt' else 'worker')
    catalog = DatasetCatalog(database_url)
    part = 'VALIDATION' if request['purpose'] == 'VALIDATION' else 'TEST'
    dataset = catalog.read(request['datasetVersion'], part, request['datasetPublicKey'], 'SYNTHETIC_REPLAY')
    rows = dataset['data']
    require(isinstance(rows, list) and len(rows) <= 10000, 'EVALUATION_ROW_LIMIT')
    blobs = {'candidate.json': read(request['candidate'], 65536), 'candidate.sig': read(request['candidateSignature'], 1024),
             'candidate.pub': read(request['candidatePublicKey'], 16384)}
    document = case_audit.decode(blobs['candidate.json'])
    require(isinstance(document, dict) and isinstance(document.get('members'), dict))
    require(all(document['members'].get(member) == 'SIM-TRANSFER' for member in dataset['manifest']['members']))
    expires = timestamp(request['expiresAt'])
    now = datetime.now(timezone.utc)
    require(now < expires <= min(now + timedelta(days=1), timestamp(document['expiresAt']),
                                timestamp(dataset['manifest']['expires_at']), timestamp(identity['expires_at'])))
    for name in ('resultPrivateKey', 'resultPublicKey'):
        read(request[name], 16384)
        require(not Path(request[name]).resolve().is_relative_to(output)
                and not Path(request[name]).resolve().is_relative_to(bundle.resolve()), 'EXTERNAL_EVALUATION_TRUST_REQUIRED')
    hashes = {name: sha(blob) for name, blob in blobs.items()}
    intent = {'schemaVersion': schema, 'runId': request['runId'], 'purpose': request['purpose'],
              'principal': identity,
              'datasetVersion': dataset['version'], 'datasetPartSha256': dataset['manifest']['parts'][part]['sha256'],
              'datasetPublicKeySha256': sha(read(request['datasetPublicKey'], 16384)),
              'releaseManifestSha256': request['releaseManifestSha256'], 'candidateFiles': dict(hashes),
              'resultPublicKeySha256': sha(read(request['resultPublicKey'], 16384)), 'expiresAt': request['expiresAt']}
    output.parent.mkdir(parents=True, exist_ok=True)
    deadline = monotonic() + 120
    with core_ops.operation(output.parent), tempfile.TemporaryDirectory(prefix='.evaluation-', dir=output.parent) as directory:
        if comparison and output.exists():
            raw = read(output, ARCHIVE_LIMIT)
            original = comparison_archive(raw)['manifest.json']
            receipt = verify(output, request['resultPublicKey'], sha(original))
            require(case_audit.decode(original)['intentSha256'] == sha(canonical(intent)), 'COMPARISON_INTENT_CONFLICT')
            require(authorize(database_url, request['purpose']) == identity, 'EVALUATION_AUTHORIZATION_CHANGED')
            return receipt
        require(not output.exists(), 'EVALUATION_OUTPUT_EXISTS')
        stage = Path(directory)
        stage.chmod(0o700)
        for name, blob in blobs.items():
            core_ops.write_new(stage / name, blob)
        candidates, timings = [], []
        for start in range(0, max(1, len(rows)), 256):
            batch = [replay_input(row) for row in rows[start:start + 256]]
            began = monotonic()
            candidates.extend(score_batch(worker, stage, batch, deadline))
            timings.append({'rows': len(batch), 'wallTimeMicros': int((monotonic() - began) * 1000000)})
        require(all(candidate['sha256'] == hashes['candidate.json'] for candidate in candidates))
        result = report(rows, candidates, dataset, document, timings if comparison else None)
        payload = canonical(result)
        require(len(payload) <= LIMIT, 'EVALUATION_RESULT_LIMIT')
        core_ops.write_new(stage / 'result.json', payload)
        hashes['result.json'] = sha(payload)
        manifest = {'schemaVersion': schema, 'mode': 'SYNTHETIC', 'runId': request['runId'], 'purpose': request['purpose'],
                    'intentSha256': sha(canonical(intent)), 'createdAt': datetime.now(timezone.utc).isoformat(),
                    'expiresAt': request['expiresAt'], 'datasetVersion': dataset['version'],
                    'datasetPartSha256': intent['datasetPartSha256'], 'datasetPublicKeySha256': intent['datasetPublicKeySha256'],
                    'releaseManifestSha256': request['releaseManifestSha256'], 'sourceCommit': trusted['commit'],
                    'sourceDirty': trusted['dirty'], 'workerSha256': release.digest(worker),
                    'candidateSha256': hashes['candidate.json'], 'candidatePublicKeySha256': hashes['candidate.pub'],
                    'resultPublicKeySha256': intent['resultPublicKeySha256'], 'resultSha256': hashes['result.json'], 'files': hashes}
        raw = canonical(manifest)
        core_ops.write_new(stage / 'manifest.json', raw)
        core_ops.write_new(stage / 'manifest.sig', signature('sign', raw, request['resultPrivateKey']).encode('ascii'))
        witness = sha(raw)
        receipt = verify(stage, request['resultPublicKey'], witness)
        latest = catalog.read(request['datasetVersion'], part, request['datasetPublicKey'], 'SYNTHETIC_REPLAY')
        require(latest == dataset and authorize(database_url, request['purpose']) == identity, 'EVALUATION_AUTHORIZATION_CHANGED')
        release.verify(bundle, key_file(request['releasePublicKey']), expected_manifest_sha256=request['releaseManifestSha256'])
        require(monotonic() < deadline, 'EVALUATION_DEADLINE')
        if comparison:
            packet = canonical({'schemaVersion': COMPARISON_SCHEMA,
                                'files': {name: base64.b64encode(read(stage / name, LIMIT)).decode('ascii') for name in sorted(FILES)}})
            require(len(packet) <= ARCHIVE_LIMIT, 'EVALUATION_RESULT_LIMIT')
            archive = stage / 'comparison.json'
            core_ops.write_new(archive, packet)
            receipt = verify_comparison(archive, request['resultPublicKey'], witness)
            require(authorize(database_url, request['purpose']) == identity and monotonic() < deadline,
                    'EVALUATION_AUTHORIZATION_CHANGED')
            os.link(archive, output)
            return receipt
        output.mkdir(mode=0o700, exist_ok=False)
        linked = []
        try:
            for name in ('candidate.json', 'candidate.sig', 'candidate.pub', 'result.json', 'manifest.json', 'manifest.sig'):
                os.link(stage / name, output / name)
                linked.append(name)
            verify(output, request['resultPublicKey'], witness)
        except BaseException:
            for name in linked:
                if (output / name).is_file() and (output / name).samefile(stage / name):
                    (output / name).unlink()
            if not any(output.iterdir()):
                output.rmdir()
            raise
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('run', 'compare', 'verify'))
    parser.add_argument('--request', type=Path)
    parser.add_argument('--database-env', default='LMPS_OUTCOMES_EVALUATOR_DATABASE_URL')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--public', type=Path)
    parser.add_argument('--expected-manifest-sha256')
    args = parser.parse_args()
    try:
        if args.command in ('run', 'compare'):
            require(re.fullmatch('LMPS_OUTCOMES_[A-Z0-9_]*DATABASE_URL', args.database_env))
            request = case_audit.decode(read(args.request, 16384))
            require(isinstance(request, dict) and request.get('schemaVersion') == (COMPARISON_SCHEMA if args.command == 'compare' else SCHEMA))
            result = run(request, os.environ.get(args.database_env, ''), args.output)
        else:
            require(args.public is not None and args.expected_manifest_sha256 is not None)
            result = verify(args.output, args.public, args.expected_manifest_sha256)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    except (OutcomeError, core_ops.OperationError, psycopg.Error, ValueError, TypeError, KeyError, AttributeError, RecursionError, OSError,
            OverflowError, subprocess.SubprocessError) as error:
        code = str(error) if isinstance(error, (OutcomeError, core_ops.OperationError)) else 'EVALUATION_UNAVAILABLE'
        print(json.dumps({'code': code}), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
