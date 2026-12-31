#!/usr/bin/env python3
"""Hold an idle legacy trainer in memory so a rollout can resume the exact process."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def identity(pid):
    root = Path('/proc') / str(pid)
    fields = (root / 'stat').read_text().rsplit(') ', 1)[1].split()
    if root.stat().st_uid != 0:
        raise RuntimeError('ROOT_TRAINER_REQUIRED')
    return {'pid': int(pid), 'start': fields[19], 'state': fields[0],
            'parent': int(fields[1]), 'exe': os.readlink(root / 'exe').removesuffix(' (deleted)')}


def verify(saved):
    actual = identity(saved['pid'])
    if any(actual[key] != saved[key] for key in ('pid', 'start', 'parent', 'exe')):
        raise RuntimeError('TRAINER_PROCESS_CHANGED')
    return actual


def stop_verified(item):
    verify(item)
    os.kill(item['pid'], signal.SIGSTOP)
    for _ in range(100):
        if verify(item)['state'] in ('T', 't'):
            return
        time.sleep(0.01)
    raise RuntimeError('TRAINER_PAUSE_NOT_CONFIRMED')


def main():
    mode, record = sys.argv[1:]
    path = Path(record)

    def journal(document):
        pending = path.with_name(path.name + '.pending')
        pending.write_text(json.dumps(document))
        os.replace(pending, path)

    if mode == 'resume':
        if not path.exists():
            return
        saved = json.loads(path.read_text())
        if saved['status'] == 'RESUMED':
            return
        if 'parent' in saved:
            verify(saved['parent'])
        for item in saved['processes']:
            verify(item)
        for item in reversed(saved['processes']):
            os.kill(item['pid'], signal.SIGCONT)
        saved['status'] = 'RESUMED'
        journal(saved)
        return
    if mode not in ('hold', 'check') or (mode == 'hold' and path.exists()):
        raise RuntimeError('INVALID_TRAINER_HOLD_REQUEST')
    output = subprocess.check_output(['tmux', 'list-panes', '-a', '-F',
                                      '#{session_name}|#{pane_pid}|#{pane_dead}'], text=True)
    rows = [line.split('|') for line in output.splitlines() if line.startswith('ai-trainer|')]
    if len(rows) != 1 or rows[0][2] != '0':
        raise RuntimeError('ONE_LIVE_AI_TRAINER_REQUIRED')
    shell = identity(int(rows[0][1]))
    args = [os.fsdecode(arg) for arg in (Path('/proc') / str(shell['pid']) / 'cmdline').read_bytes().split(b'\0') if arg]
    if Path(shell['exe']).name != 'bash' or len(args) != 2 or \
            Path(args[1]).name != 'start-ai-trainer-24x7.sh' or shell['state'] in ('T', 't', 'Z'):
        raise RuntimeError('UNRECOGNIZED_OR_PAUSED_AI_TRAINER')
    held = []
    try:
        children_file = Path('/proc') / str(shell['pid']) / 'task' / str(shell['pid']) / 'children'
        children = [identity(int(pid)) for pid in children_file.read_text().split()]
        if len(children) != 1 or Path(children[0]['exe']).name != 'sleep' or children[0]['parent'] != shell['pid']:
            raise RuntimeError('AI_TRAINER_BUSY_RETRY_WHEN_IDLE')
        child = children[0]
        child_children = Path('/proc') / str(child['pid']) / 'task' / str(child['pid']) / 'children'
        if child_children.read_text().strip() or child['state'] in ('T', 't', 'Z'):
            raise RuntimeError('AI_TRAINER_NOT_IDLE')
        verify(child)
        if mode == 'hold':
            held.append(child)
            journal({'status': 'HOLDING', 'parent': shell, 'processes': held})
            # tmux resumes a stopped pane shell; its stopped sleep child keeps it waiting.
            stop_verified(child)
            time.sleep(0.2)
            if verify(child)['state'] not in ('T', 't'):
                raise RuntimeError('TRAINER_SLEEP_DID_NOT_REMAIN_HELD')
        current = verify(shell)
        if current['state'] != 'S' or children_file.read_text().split() != [str(child['pid'])]:
            raise RuntimeError('TRAINER_NOT_WAITING_ON_VERIFIED_SLEEP')
        if mode == 'hold':
            journal({'status': 'HELD', 'parent': shell, 'processes': held})
    except BaseException:
        resumed = True
        for item in reversed(held):
            try:
                verify(item)
                os.kill(item['pid'], signal.SIGCONT)
            except (OSError, RuntimeError):
                resumed = False
        if held and resumed:
            journal({'status': 'RESUMED', 'parent': shell, 'processes': held})
        raise
    print('Legacy ai-trainer idle check passed.' if mode == 'check' else
          'Legacy trainer sleep held; its waiting Bash and exact identities retained for rollback.')


if __name__ == '__main__':
    main()
