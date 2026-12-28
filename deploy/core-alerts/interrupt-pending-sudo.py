#!/usr/bin/env python3
"""Interrupt the verified password waiter through a Linux PID descriptor."""
import os
from pathlib import Path
import select
import signal
import sys


def main():
    pid, start = int(sys.argv[1]), sys.argv[2]
    if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        raise RuntimeError('SUDO_PID_DESCRIPTOR_UNAVAILABLE')
    fd = os.pidfd_open(pid)
    try:
        root = Path('/proc') / str(pid)
        fields = (root / 'stat').read_text().rsplit(') ', 1)[1].split()
        if fields[19] != start or fields[0] in ('T', 't', 'Z') or \
                os.readlink(root / 'exe') != '/usr/bin/sudo' or \
                (root / 'task' / str(pid) / 'children').read_text().strip():
            raise RuntimeError('PENDING_SUDO_CHANGED')
        # tmux continues stopped pane processes; cancel only this pinned sudo identity.
        signal.pidfd_send_signal(fd, signal.SIGINT)
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        if not any(mask & select.POLLIN for _, mask in poller.poll(5000)):
            raise RuntimeError('PENDING_SUDO_DID_NOT_EXIT')
        print('Verified pending sudo exited; no stop/continue signal was used.')
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        print('ERROR ' + (str(error) if isinstance(error, RuntimeError) else 'PENDING_SUDO_INTERRUPT_UNAVAILABLE'), file=sys.stderr)
        sys.exit(1)
