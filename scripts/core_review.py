"""Snapshot CR15–CR19 review declarations; never verify approvals or authorize operation."""
import hashlib
import re
from pathlib import Path, PurePosixPath

from scripts import case_audit

OWNERS = ('SWITCH', 'FRAUD_RISK', 'DATA', 'ML', 'SECURITY', 'SRE', 'MEMBER_BANKS',
          'INDEPENDENT_VALIDATOR', 'LAUNCH_AUTHORITY', 'STOP_AUTHORITY')
SCOPE = ('members', 'currencies', 'services', 'channels', 'routes')
REQUIREMENTS = {
    'CR15': ('ownership', 'scopeCoverage', 'memberProtocol', 'paymentIdentity', 'financialStates',
             'reconciliation', 'environmentIdentity'),
    'CR16': ('dataAuthorization', 'sourceInventory', 'tokenization', 'currencyTimeMapping',
             'sourceReconciliation', 'labelMaturity', 'datasetPermissions'),
    'CR17': ('evaluationRegistration', 'datasetVersions', 'independentCaseAssessment', 'baselineComparison',
             'thresholdSelection', 'lockedTestAssessment', 'independentReview'),
    'CR18': ('modelFeaturePolicyBinding', 'predictorParity', 'degradedBehavior', 'memberUat',
             'capacityRecovery', 'securityReview', 'receivingOwnerAcceptance'),
    'CR19': ('shadowAuthorization', 'passiveSource', 'cohortLimits', 'matureOutcomeAssessment',
             'stopConditions', 'releaseDecision', 'launchStopAuthority'),
}
MAX_PACKET = 65536
MAX_REFERENCE = 65536
MAX_TOTAL = 1048576


def exact(value, names):
    if not isinstance(value, dict) or set(value) != set(names):
        raise ValueError('Invalid core review fields')


def text(value):
    return isinstance(value, str) and 0 < len(value) <= 160 and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def no_links(path):
    for item in (path, *path.parents):
        if item.is_symlink() or item.is_junction():
            raise ValueError('Core review links are not allowed')


def snapshot(path):
    path = Path(path).absolute()
    if '..' in path.parts:
        raise ValueError('Invalid core review path')
    no_links(path)
    raw = case_audit.read(path, MAX_PACKET)
    packet = case_audit.decode(raw)
    exact(packet, ('schemaVersion', 'mode', 'owners', 'scope', 'phases'))
    if type(packet['schemaVersion']) is not int or packet['schemaVersion'] != 1 or packet['mode'] != 'REVIEW_ONLY':
        raise ValueError('Unsupported core review schema or mode')
    exact(packet['owners'], OWNERS)
    exact(packet['scope'], SCOPE)
    exact(packet['phases'], REQUIREMENTS)
    for value in packet['owners'].values():
        if value is not None and not text(value):
            raise ValueError('Invalid core review owner declaration')
    for values in packet['scope'].values():
        if (not isinstance(values, list) or len(values) > 100 or not all(text(item) for item in values)
                or len(set(values)) != len(values)):
            raise ValueError('Invalid core review scope declaration')
    root = path.parent.resolve()
    files, phases, total = {}, [], 0
    for index, (phase, requirements) in enumerate(REQUIREMENTS.items()):
        declarations = packet['phases'][phase]
        exact(declarations, requirements)
        missing, present = [], []
        for name, reference in declarations.items():
            if reference is None:
                missing.append(name)
                continue
            exact(reference, ('file', 'sha256'))
            filename, expected = reference['file'], reference['sha256']
            if (not isinstance(filename, str) or not re.fullmatch('[A-Za-z0-9_./-]{1,240}', filename)
                    or not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected)):
                raise ValueError('Invalid core review reference')
            relative = PurePosixPath(filename)
            if (relative.is_absolute() or '..' in relative.parts or relative.as_posix() != filename
                    or relative.suffix not in ('.md', '.json') or not relative.parts):
                raise ValueError('Invalid core review reference path')
            candidate = root / filename
            no_links(candidate)
            if not candidate.resolve().is_relative_to(root) or candidate.resolve() == path.resolve():
                raise ValueError('Core review reference escapes its packet')
            data = case_audit.read(candidate, MAX_REFERENCE)
            actual = hashlib.sha256(data).hexdigest()
            if actual != expected:
                raise ValueError('Core review reference digest mismatch')
            if filename not in files:
                total += len(data)
                if total > MAX_TOTAL:
                    raise ValueError('Core review reference budget exceeded')
                files[filename] = actual
            elif files[filename] != actual:
                raise ValueError('Core review reference changed')
            present.append(name)
        phases.append({'id': phase, 'status': 'BLOCKED', 'dependsOn': list(REQUIREMENTS)[:index],
                       'missingEvidence': sorted(missing), 'declaredEvidence': sorted(present),
                       'acceptance': 'NOT_VERIFIED'})
    if case_audit.read(path, MAX_PACKET) != raw:
        raise ValueError('Core review packet changed during inspection')
    return {'schemaVersion': 1, 'mode': 'REVIEW_ONLY', 'packetSha256': hashlib.sha256(raw).hexdigest(),
            'referenceSha256': files,
            'missingOwners': [name for name, value in packet['owners'].items() if value is None],
            'declaredOwnerRoles': [name for name, value in packet['owners'].items() if value is not None],
            'scopeCounts': {name: len(values) for name, values in packet['scope'].items()},
            'missingScope': [name for name, values in packet['scope'].items() if not values],
            'phases': phases, 'approvalVerification': 'NOT_IMPLEMENTED',
            'decision': 'NO_GO', 'enforcementEnabled': False}
