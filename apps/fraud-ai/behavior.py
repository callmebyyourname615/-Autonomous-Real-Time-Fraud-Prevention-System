"""Closed validation for immutable local behavior evidence; no model or policy selection."""
import re
from datetime import timedelta

from intake import timestamp


def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError('Invalid behavior fields')


def count(value, limit):
    return type(value) is int and 0 <= value <= limit


def decimal(value):
    if not isinstance(value, str) or not re.fullmatch(r'0|[1-9][0-9]{0,49}', value):
        raise ValueError('Invalid behavior amount')
    return int(value)


def validate_behavior(value, observed, amount=None):
    exact(value, ('schemaVersion', 'asOf', 'basis', 'flows', 'analysisStatus', 'analysisReason', 'snapshot'))
    if (value['schemaVersion'] not in ('synthetic-behavior-context-v1', 'synthetic-behavior-context-v2') or timestamp(value['asOf']) != observed
            or value['basis'] != 'LOCAL_RETAINED_OBSERVATIONS_NOT_ACCOUNT_BALANCES'):
        raise ValueError('Invalid behavior identity')
    flow = value['flows']
    exact(flow, ('status', 'reason', 'sourceLimit', 'latestKnownAt', 'windows'))
    limit = 10000 if value['schemaVersion'] == 'synthetic-behavior-context-v1' else 1_000_000_000
    if flow['sourceLimit'] != limit or type(flow['sourceLimit']) is not int or not isinstance(flow['windows'], list):
        raise ValueError('Invalid flow bounds')
    if flow['status'] == 'UNAVAILABLE':
        if flow['reason'] != 'SOURCE_LIMIT' or flow['windows'] or flow['latestKnownAt'] is not None:
            raise ValueError('Invalid unavailable flow')
    else:
        if flow['status'] != 'AVAILABLE' or flow['reason'] != 'LOCAL_SUCCESS_NOT_REVERSAL_ADJUSTED' or len(flow['windows']) != 3:
            raise ValueError('Invalid available flow')
        previous = (0, 0, 0, 0, 0)
        for minutes, window in zip((5, 60, 1440), flow['windows']):
            exact(window, ('minutes', 'incomingCount', 'outgoingCount', 'incomingSenders', 'incomingLak', 'outgoingLak',
                           'projectedOutgoingLak', 'projectedTurnoverBps'))
            if window['minutes'] != minutes or type(window['minutes']) is not int:
                raise ValueError('Invalid flow window')
            if (not all(count(window[key], limit) for key in ('incomingCount', 'outgoingCount', 'incomingSenders'))
                    or window['incomingSenders'] > window['incomingCount']
                    or (window['incomingSenders'] == 0) != (window['incomingCount'] == 0)):
                raise ValueError('Invalid flow counts')
            incoming, outgoing, projected = (decimal(window[key]) for key in ('incomingLak', 'outgoingLak', 'projectedOutgoingLak'))
            if (projected <= outgoing or (amount is not None and projected-outgoing != amount)
                    or (incoming == 0) != (window['incomingCount'] == 0)
                    or (outgoing == 0) != (window['outgoingCount'] == 0)):
                raise ValueError('Invalid flow values')
            expected = str(projected*10000//incoming) if incoming else None
            if window['projectedTurnoverBps'] != expected:
                raise ValueError('Invalid flow ratio')
            current = (window['incomingCount'], window['outgoingCount'], incoming, outgoing, window['incomingSenders'])
            if any(a < b for a, b in zip(current, previous)):
                raise ValueError('Nonmonotonic flow windows')
            previous = current
        active = previous[0]+previous[1] > 0
        if active != (flow['latestKnownAt'] is not None) or (active and timestamp(flow['latestKnownAt']) > observed):
            raise ValueError('Invalid flow knowledge clock')
    if value['analysisStatus'] == 'UNAVAILABLE':
        if value['analysisReason'] != 'MISSING_OR_STALE' or value['snapshot'] is not None:
            raise ValueError('Invalid missing analysis')
        return
    if value['analysisStatus'] != 'AVAILABLE' or value['analysisReason'] != 'LOCAL_OBSERVATIONS_ONLY':
        raise ValueError('Invalid analysis status')
    snapshot = value['snapshot']
    exact(snapshot, ('schemaVersion', 'calculatedAt', 'profiles', 'graph'))
    calculated = timestamp(snapshot['calculatedAt'])
    if (snapshot['schemaVersion'] != 'synthetic-analysis-snapshot-v1'
            or not calculated <= observed < calculated+timedelta(minutes=10)
            or not isinstance(snapshot['profiles'], list) or len(snapshot['profiles']) != 3):
        raise ValueError('Invalid snapshot clock/schema')
    nullable = ('sampleCount', 'observedDays', 'distinctRecipients', 'medianLak', 'p90Lak', 'p99Lak')
    for days, profile in zip((7, 30, 90), snapshot['profiles']):
        exact(profile, ('days', 'status', 'reason', *nullable, 'activeHoursUtc'))
        if profile['days'] != days or type(profile['days']) is not int or not isinstance(profile['activeHoursUtc'], list):
            raise ValueError('Invalid profile window')
        if profile['status'] == 'UNAVAILABLE':
            if profile['reason'] != 'SOURCE_LIMIT' or any(profile[key] is not None for key in nullable) or profile['activeHoursUtc']:
                raise ValueError('Invalid unavailable profile')
            continue
        n = profile['sampleCount']
        if (not count(n, 50000) or not count(profile['observedDays'], min(n, days))
                or not count(profile['distinctRecipients'], n) or len(profile['activeHoursUtc']) != 24
                or not all(count(k, n) for k in profile['activeHoursUtc']) or sum(profile['activeHoursUtc']) != n
                or (n > 0 and (profile['observedDays'] == 0 or profile['distinctRecipients'] == 0))):
            raise ValueError('Invalid profile sample')
        if profile['status'] == 'SHORT_HISTORY':
            if (profile['reason'] != 'FEWER_THAN_20_OBSERVATIONS' or n >= 20
                    or any(profile[key] is not None for key in ('medianLak', 'p90Lak', 'p99Lak'))):
                raise ValueError('Invalid short history')
        elif (profile['status'] != 'AVAILABLE' or profile['reason'] != 'LOCAL_OBSERVATIONS_ONLY' or n < 20
              or not all(type(profile[key]) is int for key in ('medianLak', 'p90Lak', 'p99Lak'))
              or not 0 < profile['medianLak'] <= profile['p90Lak'] <= profile['p99Lak'] <= 9223372036854775807):
            raise ValueError('Invalid profile amounts')
    graph = snapshot['graph']
    fields = ('edgeCount', 'fanIn', 'fanOut', 'reciprocalPeers', 'cyclesDepth3', 'turnoverBps')
    exact(graph, ('status', 'reason', 'windowHours', *fields))
    if graph['windowHours'] != 24 or type(graph['windowHours']) is not int:
        raise ValueError('Invalid graph window')
    if graph['status'] == 'UNAVAILABLE':
        if graph['reason'] != 'EDGE_OR_NEIGHBOR_LIMIT' or any(graph[key] is not None for key in fields):
            raise ValueError('Invalid unavailable graph')
    elif (graph['status'] != 'AVAILABLE' or graph['reason'] != 'LOCAL_NEIGHBORHOOD_ONLY'
          or not all(count(graph[key], 5000) for key in fields[:-1])
          or any(graph[key] > graph['edgeCount'] for key in ('fanIn', 'fanOut', 'cyclesDepth3'))
          or graph['reciprocalPeers'] > min(graph['fanIn'], graph['fanOut'])):
        raise ValueError('Invalid available graph')
    elif graph['turnoverBps'] is not None:
        decimal(graph['turnoverBps'])
