#!/usr/bin/env python3
"""Apply a recorded operations-only correction to a fresh verified bundle92."""
import hashlib
import json
from pathlib import Path
import sys

ARCHIVE_SHA = 'b9d20b83a0fee87a8d80c9360e94ad77deffcd9db1446e5fe10dedf3a3e60ee7'
MANIFEST_SHA = '50ee4f472046c2428e6c9e511a195ac1115a5abd1e66fbd87e794010ace1cf39'
OLD_TRAINER_SHA = '32e73a4c99d55e53b1b52e2487beb43223249bb416151d1402e95db37f62a718'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    root = Path(sys.argv[1])
    ops = Path(__file__).resolve().parent
    manifest = root / 'SHA256SUMS'
    trainer = root / 'trainer-hold.py'
    before = manifest.read_bytes()
    if sha(before) != MANIFEST_SHA or sha(trainer.read_bytes()) != OLD_TRAINER_SHA:
        raise RuntimeError('ORIGINAL92_OPERATIONS_INPUT_CHANGED')
    new_bytes = (ops / 'trainer-hold.py').read_bytes()
    new_sha = sha(new_bytes)
    old_line = OLD_TRAINER_SHA + '  trainer-hold.py'
    if before.decode().splitlines().count(old_line) != 1:
        raise RuntimeError('ORIGINAL92_TRAINER_MANIFEST_ENTRY_INVALID')
    note = {
        'contract': 'lmps-operations94-correction-v1',
        'original92ArchiveSha256': ARCHIVE_SHA,
        'oldTrainerSha256': OLD_TRAINER_SHA,
        'correctedTrainerSha256': new_sha,
        'workerAndBackendChanged': False,
        'sourceDelta': 'OPERATIONS94.patch',
        'scope': 'Hold only the verified idle sleep child; preserve its waiting Bash for rollback.',
    }
    patch = (ops / 'OPERATIONS94.patch').read_bytes()
    note_bytes = (json.dumps(note, indent=2) + '\n').encode()
    with (root / 'OPERATIONS_CORRECTION.json').open('xb') as output:
        output.write(note_bytes)
    with (root / 'OPERATIONS94.patch').open('xb') as output:
        output.write(patch)
    trainer.write_bytes(new_bytes)
    updated = before.decode().replace(old_line, new_sha + '  trainer-hold.py')
    if not updated.endswith('\n'):
        updated += '\n'
    updated += sha(note_bytes) + '  OPERATIONS_CORRECTION.json\n'
    updated += sha(patch) + '  OPERATIONS94.patch\n'
    manifest.write_text(updated)
    print('Fresh bundle92 operations corrected; original archive/Core/backend preserved.')


if __name__ == '__main__':
    main()
