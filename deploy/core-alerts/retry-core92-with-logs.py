#!/usr/bin/env python3
"""Retry the original Core92 bundle with private failure logs on the already renewed scope."""
import hashlib
import json
import os
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARCHIVE = Path('/home/admin/lmps-core-alerts-complete-20261227.tar.gz')
ARCHIVE_SHA = 'b9d20b83a0fee87a8d80c9360e94ad77deffcd9db1446e5fe10dedf3a3e60ee7'
STATE = Path('/home/admin/lmps95-renewal.k7ie4897')
OLD_INSTALLER_SHA = '6085f00c86f9555f03d27ff6febdcba4a53eaf769c7beccc7c26dd48b7d76afc'
ENV = {key: os.environ[key] for key in ('HOME', 'LANG', 'TERM', 'PATH') if key in os.environ}
ENV.setdefault('PATH', '/usr/bin:/bin')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def private(path, owner):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o077
            and info.st_size < 1048576, 'RETRY_PRIVATE_INPUT_INVALID')
    return path.read_bytes()


def run(command, cwd=None):
    result = subprocess.run(command, cwd=cwd, env=ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
    require(result.returncode == 0, 'RETRY_PREPARATION_COMMAND_FAILED')


def main():
    require(os.geteuid() == 0 and os.uname().sysname == 'Linux' and os.uname().machine == 'x86_64',
            'RETRY_ROOT_LINUX_X86_64_REQUIRED')
    os.umask(0o077)
    require(not STATE.is_symlink() and STATE.stat().st_uid == 0 and not STATE.stat().st_mode & 0o077,
            'RETRY_RENEWAL_RECORD_INVALID')
    journal = json.loads(private(STATE / 'status.json', 0))
    require(all(journal.get(key) is True for key in ('published', 'shadowConfigured', 'servicesReady', 'workerReady', 'installerHandoff')),
            'RETRY_SUCCESSFUL_RENEWAL_HANDOFF_REQUIRED')
    config = Path(journal['configPath'])
    require(config.is_absolute() and str(config).startswith('/home/admin/'), 'RETRY_CONFIG_PATH_INVALID')
    current = private(config, 10001)
    require(current == private(STATE / 'selected-config.json', 0) and sha(current) == journal['selectedSha256'],
            'RETRY_RENEWED_SCOPE_CHANGED')
    expires = datetime.fromisoformat(json.loads(current)['expiresAt'].replace('Z', '+00:00'))
    require((expires - datetime.now(timezone.utc)).total_seconds() > 300, 'RETRY_RENEWED_SCOPE_EXPIRED_OR_TOO_SHORT')
    require(sha(ARCHIVE.read_bytes()) == ARCHIVE_SHA, 'RETRY_ORIGINAL_ARCHIVE_CHANGED')
    run(['sha256sum', '-c', 'SHA256SUMS'], HERE)
    release = HERE / 'core92'
    release.mkdir(mode=0o700)
    run(['tar', '--no-same-owner', '-C', str(release), '-xzf', str(ARCHIVE)])
    run(['sha256sum', '-c', 'SHA256SUMS'], release)
    run(['python3', str(HERE / 'correct-bundle-operations.py'), str(release)])
    installer = release / 'install-core-alerts.sh'
    require(sha(installer.read_bytes()) == OLD_INSTALLER_SHA, 'RETRY_ORIGINAL_INSTALLER_CHANGED')
    replacement = (HERE / 'install-core-alerts.sh').read_bytes()
    manifest = (release / 'SHA256SUMS').read_text()
    old = OLD_INSTALLER_SHA + '  install-core-alerts.sh'
    require(manifest.splitlines().count(old) == 1, 'RETRY_INSTALLER_MANIFEST_INVALID')
    installer.write_bytes(replacement)
    note = {'contract': 'lmps-operations96-correction-v1', 'originalArchiveSha256': ARCHIVE_SHA,
            'oldInstallerSha256': OLD_INSTALLER_SHA, 'correctedInstallerSha256': sha(replacement),
            'scopeRenewalRepeated': False, 'workerAndBackendChanged': False,
            'sourceDelta': 'OPERATIONS96.patch',
            'scope': 'Record deployment stages/exit line/code and private process logs before original guarded rollback.'}
    additions = {'OPERATIONS96.patch': (HERE / 'OPERATIONS96.patch').read_bytes(),
                 'OPERATIONS96.json': (json.dumps(note, indent=2) + '\n').encode()}
    manifest = manifest.replace(old, sha(replacement) + '  install-core-alerts.sh').rstrip('\n') + '\n'
    for name, data in additions.items():
        with (release / name).open('xb') as stream:
            stream.write(data)
        manifest += sha(data) + '  ' + name + '\n'
    (release / 'SHA256SUMS').write_text(manifest)
    run(['sha256sum', '-c', 'SHA256SUMS'], release)
    run(['bash', '-n', str(installer)])
    require(sha((release / 'fraud-worker-linux-amd64').read_bytes()) ==
            '30cc3e8ded7b0b280de27bbfd06bc3b12f02272b1393ea38a021c26ae7610896', 'RETRY_CORE_BINARY_CHANGED')
    print('Existing renewed scope retained; expires UTC: ' + expires.isoformat(), flush=True)
    print('Verified Core92 retry source: ' + str(release), flush=True)
    print('Private process logs and failure.json will be retained in the printed fresh release/.rollout.', flush=True)
    os.execvpe('bash', ['bash', str(installer), '--apply'], ENV)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print('ERROR ' + (str(error) if isinstance(error, RuntimeError) else 'RETRY_PREPARATION_FAILED_KEEP_OPERATIONS_DIRECTORY'))
        raise SystemExit(1) from None
