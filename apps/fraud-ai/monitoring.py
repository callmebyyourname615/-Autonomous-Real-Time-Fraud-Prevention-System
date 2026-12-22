"""Read-only cohort monitoring from retained decisions and cutoff-aware verified outcomes."""
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal

from behavior import validate_behavior
from intake import timestamp


def instant(value):
    result = value if isinstance(value, datetime) else timestamp(value)
    if result.tzinfo is None:
        raise ValueError('Monitoring clocks require offsets')
    return result


def ratio(numerator, denominator):
    return {'numerator': str(numerator), 'denominator': str(denominator),
            'bps': numerator*10000//denominator if denominator else None}


def population(rows):
    histograms = {'candidateScore': [0]*7, 'attempts5m': [0]*6, 'amountMedianRatio': [0]*5,
                  'flowTurnover5mBps': [0]*5, 'graphFanOut24h': [0]*5, 'behavior30P90Ratio': [0]*5}
    missing = {'candidate': 0, 'behavior': 0, 'flows': 0, 'analysis': 0, 'graph': 0, 'profile30P90': 0}
    eligible = labeled = fraud = legitimate = unavailable = 0
    tp = fp = fn = tn = actual_false = actual_unblocked = 0
    fraud_value = available_fraud_value = detected_value = false_value = delay_sum = 0
    for row in rows:
        candidate = row['candidate']
        if candidate is None:
            histograms['candidateScore'][6] += 1
            missing['candidate'] += 1
        else:
            score = candidate['score']
            histograms['candidateScore'][5 if score == 100 else score//20] += 1
        attempts, median = row['attempts'], row['median']
        histograms['attempts5m'][5 if attempts is None else
                                 0 if attempts == 1 else 1 if attempts < 5 else 2 if attempts < 20 else
                                 3 if attempts < 100 else 4] += 1
        histograms['amountMedianRatio'][4 if median is None else 0 if row['amount'] < median else
                                       1 if row['amount'] < 5*median else 2 if row['amount'] < 10*median else 3] += 1
        behavior = row['behavior']
        turnover = fanout = p90 = None
        if behavior is None:
            for name in ('behavior', 'flows', 'analysis', 'graph', 'profile30P90'):
                missing[name] += 1
        else:
            missing['flows'] += behavior['flows']['status'] != 'AVAILABLE'
            missing['analysis'] += behavior['analysisStatus'] != 'AVAILABLE'
            missing['graph'] += behavior['snapshot'] is None or behavior['snapshot']['graph']['status'] != 'AVAILABLE'
            if behavior['flows']['status'] == 'AVAILABLE':
                value = behavior['flows']['windows'][0]['projectedTurnoverBps']
                turnover = int(value) if value is not None else None
            if behavior['snapshot'] is not None:
                snapshot = behavior['snapshot']
                if snapshot['graph']['status'] == 'AVAILABLE':
                    fanout = snapshot['graph']['fanOut']
                profile = snapshot['profiles'][1]
                if profile['status'] == 'AVAILABLE':
                    p90 = profile['p90Lak']
            missing['profile30P90'] += p90 is None
        histograms['flowTurnover5mBps'][4 if turnover is None else 0 if turnover < 1000 else
                                      1 if turnover < 5000 else 2 if turnover < 10000 else 3] += 1
        histograms['graphFanOut24h'][4 if fanout is None else 0 if fanout == 0 else 1 if fanout < 5 else
                                   2 if fanout < 20 else 3] += 1
        histograms['behavior30P90Ratio'][4 if p90 is None else 0 if row['amount'] < p90 else
                                        1 if row['amount'] < 5*p90 else 2 if row['amount'] < 10*p90 else 3] += 1
        if not row['eligible']:
            continue
        eligible += 1
        if row['label'] is None:
            continue
        labeled += 1
        is_fraud = row['label'] == 'FRAUD'
        fraud += is_fraud
        legitimate += not is_fraud
        delay_sum += row['delay']
        actual_false += not is_fraud and row['action'] == 'BLOCK'
        actual_unblocked += is_fraud and row['action'] != 'BLOCK'
        if is_fraud:
            fraud_value += row['amount']
        if candidate is None:
            unavailable += 1
            continue
        if is_fraud:
            available_fraud_value += row['amount']
        blocked = candidate['wouldAction'] == 'BLOCK'
        tp += is_fraud and blocked
        fp += not is_fraud and blocked
        fn += is_fraud and not blocked
        tn += not is_fraud and not blocked
        if is_fraud and blocked:
            detected_value += row['amount']
        if not is_fraud and blocked:
            false_value += row['amount']
    return {'rows': len(rows), 'histograms': histograms, 'missing': missing,
            'eligibleAfterRequestedDelay': eligible, 'verifiedLabels': labeled, 'unknownOrUnreported': eligible-labeled,
            'notYetEligible': len(rows)-eligible, 'fraudLabels': fraud, 'legitimateLabels': legitimate,
            'feedbackCoverage': ratio(labeled, eligible), 'labeledCandidateUnavailable': unavailable,
            'meanReportedDelaySeconds': delay_sum//labeled if labeled else None,
            'candidateConfusion': {'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn},
            'candidatePrecision': ratio(tp, tp+fp), 'candidateRecall': ratio(tp, tp+fn),
            'candidateValueRecall': ratio(detected_value, available_fraud_value),
            'verifiedFraudValueLak': str(fraud_value), 'candidateUnavailableFraudValueLak': str(fraud_value-available_fraud_value),
            'candidateMetricsBasis': 'VERIFIED_ELIGIBLE_LABELS_WITH_AVAILABLE_CANDIDATE_ONLY',
            'candidateWouldFalseBlockValueLak': str(false_value),
            'effectiveFalseBlocks': actual_false, 'effectiveUnblockedVerifiedFraud': actual_unblocked,
            'status': 'INSUFFICIENT_DATA' if tp+fn < 20 or fp+tn < 20 or unavailable else 'SYNTHETIC_DESCRIPTIVE_ONLY'}


def drift(baseline, current):
    result = {}
    for name, before in baseline['histograms'].items():
        after = current['histograms'][name]
        a, b = sum(before), sum(after)
        result[name] = {'baselineRows': a, 'currentRows': b,
                        'totalVariationBps': sum(abs(x*b-y*a) for x, y in zip(before, after)) * 10000 // (2*a*b) if a and b else None,
                        'status': 'DESCRIPTIVE_ONLY' if a and b else 'EMPTY_PERIOD'}
    return result


def monitoring_report(intake, snapshot, start, split, until, cutoff, minimum_delay):
    start, split, until, cutoff = map(instant, (start, split, until, cutoff))
    if (not start < split < until <= cutoff <= instant(snapshot['captured_at'])
            or split-start != until-split or until-start > timedelta(days=60)
            or type(minimum_delay) is not int or not 0 <= minimum_delay <= 366*86400):
        raise ValueError('Invalid bounded monitoring windows or requested delay')
    dataset = intake.dataset(cutoff)
    labels = {row['request_id']: row for row in dataset['rows']}
    groups = defaultdict(lambda: [[], []])
    all_rows = [[], []]
    for transaction in snapshot['transactions']:
        observed = instant(transaction['decision_at'])
        if not start <= observed < until:
            continue
        decision = transaction['decision']
        if (not isinstance(decision, dict) or decision.get('mode') != 'SYNTHETIC'
                or decision.get('requestId') != transaction['request_id'] or instant(decision['decidedAt']) != observed
                or decision.get('action') not in ('ALLOW', 'MONITOR', 'BLOCK')):
            raise ValueError('Invalid retained monitoring decision')
        value = Decimal(str(transaction['amount']))
        if not value.is_finite() or value != value.to_integral_value() or not 0 < value <= 9223372036854775807:
            raise ValueError('Invalid monitoring amount')
        evidence = decision.get('evidence') or {}
        if not isinstance(evidence, dict):
            raise ValueError('Invalid monitoring evidence')
        if evidence and (type(evidence.get('amountLak')) is not int or evidence['amountLak'] != int(value)):
            raise ValueError('Monitoring evidence amount differs from transaction')
        candidate = evidence.get('candidate')
        if candidate is not None:
            if not isinstance(candidate, dict) or candidate.get('schemaVersion') != 'synthetic-candidate-rules-v1' or instant(candidate['asOf']) != observed:
                raise ValueError('Invalid retained monitoring candidate')
            if candidate.get('status') == 'INCOMPLETE':
                if candidate.get('score') is not None or candidate.get('wouldAction') != 'UNAVAILABLE':
                    raise ValueError('Invalid incomplete candidate')
                candidate = None
            else:
                score, monitor, block = candidate.get('score'), candidate.get('monitorThreshold'), candidate.get('blockThreshold')
                if (candidate.get('status') != 'COMPLETE' or type(score) is not int or not 0 <= score <= 100
                        or candidate.get('knownScore') != score or type(monitor) is not int or type(block) is not int
                        or not 1 <= monitor < block <= 100 or candidate.get('wouldAction') !=
                        ('BLOCK' if score >= block else 'MONITOR' if score >= monitor else 'ALLOW')):
                    raise ValueError('Invalid complete candidate')
        attempts = decision.get('attempts5m') if evidence.get('signals') is not None else None
        median = evidence.get('medianLak')
        if attempts is not None and (type(attempts) is not int or not 1 <= attempts <= 1_000_000_000):
            raise ValueError('Invalid monitoring count')
        if median is not None and (type(median) is not int or not 0 < median <= 9223372036854775807):
            raise ValueError('Invalid monitoring median')
        behavior = evidence.get('behavior')
        if behavior is not None:
            validate_behavior(behavior, observed, int(value))
        report = labels.get(transaction['request_id'])
        if report is not None and report['label'] not in ('FRAUD', 'LEGITIMATE'):
            raise ValueError('Invalid verified monitoring label')
        delay = (instant(report['known_at'])-observed)//timedelta(seconds=1) if report else 0
        if delay < 0:
            raise ValueError('Invalid monitoring knowledge time')
        row = {'candidate': candidate, 'attempts': attempts, 'median': median, 'amount': int(value),
               'behavior': behavior, 'eligible': observed <= cutoff-timedelta(seconds=minimum_delay),
               'label': report['label'] if report else None, 'delay': delay, 'action': decision['action']}
        period = int(observed >= split)
        key = (transaction['member'], transaction['service'], transaction['currency'])
        groups[key][period].append(row)
        all_rows[period].append(row)
    before, after = map(population, all_rows)
    cohorts = []
    for key, values in sorted(groups.items()):
        baseline, current = map(population, values)
        cohorts.append({**dict(zip(('member', 'service', 'currency'), key)), 'baseline': baseline, 'current': current,
                        'drift': drift(baseline, current)})
    return {'schemaVersion': 'synthetic-behavior-monitoring-v1', 'mode': 'SYNTHETIC',
            'from': start.isoformat(), 'split': split.isoformat(), 'until': until.isoformat(), 'cutoff': cutoff.isoformat(),
            'capturedAt': instant(snapshot['captured_at']).isoformat(), 'requestedMinimumDelaySeconds': minimum_delay,
            'unresolvedLabelConflicts': dataset['unresolved_conflicts'],
            'sourceLimits': {'transactions': 10000, 'reports': 10000, 'conflicts': 10000, 'truncated': False},
            'histogramBins': {'candidateScore': ['0-19', '20-39', '40-59', '60-79', '80-99', '100', 'UNAVAILABLE'],
                              'attempts5m': ['1', '2-4', '5-19', '20-99', '100+', 'UNAVAILABLE'],
                              'amountMedianRatio': ['<1', '1-<5', '5-<10', '10+', 'UNAVAILABLE'],
                              'flowTurnover5mBps': ['<1000', '1000-<5000', '5000-<10000', '10000+', 'UNAVAILABLE'],
                              'graphFanOut24h': ['0', '1-4', '5-19', '20+', 'UNAVAILABLE'],
                              'behavior30P90Ratio': ['<1', '1-<5', '5-<10', '10+', 'UNAVAILABLE']},
            'baseline': before, 'current': after, 'drift': drift(before, after), 'cohorts': cohorts,
            'coverageBasis': 'AUTHORIZED_RETAINED_LOCAL_SNAPSHOT', 'realReportingMaturity': 'NOT_ESTABLISHED',
            'realQuality': 'NOT_ESTABLISHED', 'calibration': 'NOT_ASSESSED', 'enforcementEnabled': False,
            'automaticSelectionOrRetraining': False, 'automaticBlocking': False}
