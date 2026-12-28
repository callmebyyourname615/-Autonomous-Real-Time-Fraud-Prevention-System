#!/usr/bin/env python3
"""Explicit seven-day same-scope renewal, source recovery and the verified Core92 rollout."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

HERE = Path(__file__).resolve().parent
OLD = Path('/home/admin/lmps-portal-core-app01-5c5fd690459b.deploy-v2.jlbEs1')
ARCHIVE = Path('/home/admin/lmps-core-alerts-complete-20261227.tar.gz')
ARCHIVE_SHA = 'b9d20b83a0fee87a8d80c9360e94ad77deffcd9db1446e5fe10dedf3a3e60ee7'
OLD_WORKER_SHA = '40a2f0c534bb2ae0d3ae18aeea83b2ca8b0557d2d9bec41cb446bae0f4b464af'
NEW_WORKER_SHA = '30cc3e8ded7b0b280de27bbfd06bc3b12f02272b1393ea38a021c26ae7610896'
CONTAINERS = {
    'lmps-observation-consumer': ('run', 'lmps-observation:budgetfair-20261221T052957Z'),
    'lmps-source-preparation': ('run-processing', 'lmps-observation:processing-20261220T140119Z'),
    'lmps-volume-evaluation': ('run-evaluation', 'lmps-observation:evaluation-20261221T004147Z'),
}
BASE_ENV = {key: os.environ[key] for key in ('HOME', 'TERM', 'LANG') if key in os.environ}
BASE_ENV['PATH'] = os.environ.get('PATH', '/usr/bin:/bin')
BASE_ENV.setdefault('LANG', 'C.UTF-8')
DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']
PROGRESS = None


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def closed(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'RENEWAL_DUPLICATE_JSON_FIELD')
        result[key] = value
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=closed)


def private_read(path, limit=65536, parent=False, owner=None):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o077 and before.st_size <= limit,
            'RENEWAL_PRIVATE_FILE_INVALID')
    require(owner is None or before.st_uid == owner, 'RENEWAL_FILE_OWNER_CHANGED')
    if parent:
        info = path.parent.stat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077, 'RENEWAL_PRIVATE_DIRECTORY_INVALID')
    with path.open('rb') as stream:
        after = os.fstat(stream.fileno())
        require((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino), 'RENEWAL_PRIVATE_FILE_CHANGED')
        data = stream.read(limit + 1)
    require(len(data) <= limit, 'RENEWAL_PRIVATE_FILE_TOO_LARGE')
    return data


def save(path, data):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=path.name + '.pending.', dir=path.parent)
    pending = Path(temporary)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(pending, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def save_json(path, data):
    save(path, (json.dumps(data, indent=2) + '\n').encode())


def environment_file(path):
    result = {}
    wanted = {'LMPS_ENV', 'LMPS_OBSERVATION_ADMIN_DATABASE_URL', 'LMPS_OBSERVATION_DATABASE_URL'}
    for line in private_read(path, owner=0).decode().splitlines():
        key, separator, value = line.partition('=')
        if key not in wanted:
            continue
        require(separator and key not in result, 'RENEWAL_ENV_FILE_INVALID')
        result[key] = value
    return result


def connection(uri, database, consumer=None, read_only=True):
    u = urlsplit(uri)
    pairs = parse_qsl(u.query, strict_parsing=True)
    require(u.scheme in ('postgres', 'postgresql') and u.hostname == '127.0.0.1' and u.port == 5432
            and u.path == '/' + database and u.username and not u.fragment
            and len(dict(pairs)) == len(pairs) and not set(dict(pairs)) - {'sslmode', 'sslrootcert'},
            'RENEWAL_DATABASE_ENDPOINT_INVALID')
    user = unquote(u.username)
    require(consumer is None or user == consumer, 'RENEWAL_RUNTIME_LOGIN_CHANGED')
    env = dict(BASE_ENV, PGHOST=u.hostname, PGPORT=str(u.port), PGDATABASE=database, PGUSER=user,
               PGPASSWORD=unquote(u.password or ''), PGPASSFILE='/dev/null', PGCONNECT_TIMEOUT='5',
               PGTARGETSESSIONATTRS='primary', PGAPPNAME='lmps-explicit-seven-day-renewal',
               PGOPTIONS='-c statement_timeout=30000 -c lock_timeout=2000' +
               (' -c default_transaction_read_only=on' if read_only else ''))
    for key, value in pairs:
        env[{'sslmode': 'PGSSLMODE', 'sslrootcert': 'PGSSLROOTCERT'}[key]] = value
    return env


def literal(value):
    require(isinstance(value, str) and '\0' not in value, 'RENEWAL_SQL_VALUE_INVALID')
    return "'" + value.replace("'", "''") + "'"


def execute(command, *, input=None, env=None, timeout=45, cwd=None):
    child = subprocess.Popen(command, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env=BASE_ENV if env is None else env, cwd=cwd)
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                out, error = child.communicate(input=input, timeout=min(10, remaining))
                return subprocess.CompletedProcess(command, child.returncode, out, error)
            except subprocess.TimeoutExpired:
                input = None
                stage_message('Waiting for the current bounded operation.')
    except BaseException:
        if child.poll() is None:
            child.terminate()
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()  # This is only the command child created above, never a service PID.
                child.communicate(timeout=5)
        raise


def sql(ctx, query, *, write=False, label='snapshot'):
    prefix = 'BEGIN; ' if write else 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; '
    result = execute(['psql', '-X', '-w', '-qAt', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=terse'],
                     input=prefix + "SET LOCAL TIME ZONE 'UTC';\n" + query + ('\nCOMMIT;' if write else '\nROLLBACK;'),
                     env=connection(ctx['admin_url'], ctx['cfg']['database'], read_only=not write), timeout=40)
    if ctx.get('state') and result.returncode:
        log = Path(tempfile.mkdtemp(prefix=label + '.', dir=ctx['state']))
        save(log / 'stderr.log', result.stderr.encode())
    if result.returncode:
        match = re.search(r'ERROR:\s+(RENEWAL_[A-Z0-9_]+)\b', result.stderr)
        raise RuntimeError(match.group(1) if match else 'RENEWAL_DATABASE_STAGE_FAILED')
    return decode(result.stdout)


def snapshot(ctx, configuration=None):
    consumer = literal(ctx['cfg']['consumer'])
    selected = 'c.id=p.configuration' if configuration is None else 'c.id=' + literal(configuration)
    return sql(ctx, f"""SELECT jsonb_build_object(
 'database',current_database(),'writer',NOT pg_is_in_recovery(),'dbUtc',clock_timestamp(),
 'principal',to_jsonb(p),'configuration',to_jsonb(c),
 'shadowBinding',to_jsonb(b),'shadowPolicy',to_jsonb(s),'shadowCursor',to_jsonb(cur),
 'shadowPolicyDigest',encode(sha256(convert_to(to_jsonb(s)::text,'UTF8')),'hex'),
 'wave2DocumentText',s.wave2_document::text,'wave3DocumentText',s.wave3_document::text,
 'oldBacklog',CASE WHEN cur.configuration IS NOT NULL THEN EXISTS(
  SELECT FROM fraud_ingest.observations o WHERE o.configuration=c.id AND o.observed_at>=cur.last_observed_at
  AND (o.observed_at,o.event_id)>(cur.last_observed_at,cur.last_event_id) LIMIT 1) END,
 'evaluationBinding',to_jsonb(eb),'evaluationCursor',to_jsonb(ec),'normalizationBinding',to_jsonb(nb))
FROM (SELECT 1) base LEFT JOIN fraud_ingest.principals p ON p.login={consumer}
LEFT JOIN fraud_ingest.configurations c ON {selected}
LEFT JOIN fraud_processing.shadow_rule_bindings b ON b.consumer=c.consumer
LEFT JOIN fraud_processing.shadow_rule_policies s ON s.id=b.policy_id
LEFT JOIN fraud_processing.shadow_rule_cursors cur ON cur.consumer=c.consumer AND cur.configuration=c.id
LEFT JOIN fraud_processing.evaluation_principals e ON e.consumer=c.consumer
LEFT JOIN fraud_processing.evaluation_bindings eb ON eb.id=e.binding
LEFT JOIN fraud_processing.evaluation_cursors ec ON ec.consumer=c.consumer AND ec.configuration=c.id
LEFT JOIN fraud_processing.normalization_principals n ON n.consumer=c.consumer
LEFT JOIN fraud_processing.normalization_bindings nb ON nb.id=n.binding;""")


def inspect_container(name):
    result = execute(DOCKER + ['inspect', name], timeout=10)
    require(result.returncode == 0, 'RENEWAL_CONTAINER_INSPECT_FAILED')
    return decode(result.stdout)[0]


def validate_containers(ctx, saved=None):
    records = {}
    for name, (action, image) in CONTAINERS.items():
        obj = inspect_container(name)
        conf, host = obj['Config'], obj['HostConfig']
        env = dict(line.split('=', 1) for line in conf.get('Env', []) if '=' in line)
        require(conf['Image'] == image and conf.get('Entrypoint') == ['/app/fraud-worker']
                and conf['Cmd'] == ['-observation-config', '/run/observer/' + ctx['config'].name, '-observation-action', action]
                and conf.get('User') == '10001:10001' and host.get('ReadonlyRootfs') is True
                and host.get('NetworkMode') == 'host'
                and any(m.get('Destination') == '/run/observer' and m.get('Source') == str(ctx['config'].parent)
                        and m.get('RW') is False for m in obj.get('Mounts', []))
                and env.get('LMPS_ENV') == 'observation-shadow' and not env.get('LMPS_OBSERVATION_ADMIN_DATABASE_URL')
                and env.get('LMPS_OBSERVATION_DATABASE_URL') == ctx['runtime_url'],
                'RENEWAL_CURRENT_CONTAINER_CONTEXT_CHANGED')
        require(saved is None or obj['Id'] == saved[name]['Id'], 'RENEWAL_CONTAINER_ID_CHANGED')
        records[name] = obj
    return records


def root_panes():
    result = execute(['tmux', 'list-panes', '-a', '-F', '#S|#{pane_pid}|#{pane_dead}'])
    require(result.returncode == 0, 'RENEWAL_ROOT_TMUX_UNAVAILABLE')
    return [line.split('|') for line in result.stdout.splitlines()]


def no_other_worker():
    result = execute(['pgrep', '-f', '--', '-observation-action(=|[[:space:]])run-shadow-rules'])
    require(result.returncode == 1, 'RENEWAL_EXISTING_OR_UNCHECKABLE_SHADOW_WORKER')
    require(not any(row[0] in ('shadow-worker', 'core-candidate-trainer') for row in root_panes()),
            'RENEWAL_EXISTING_SHADOW_OR_CANDIDATE_SESSION')


def loaded_settings():
    args = shlex.split(next(line for line in private_read(OLD / '.rollout/worker.new.sh', parent=True, owner=0).decode().splitlines()
                           if line.startswith('exec ')))
    config = Path(args[args.index('-observation-config') + 1])
    require(config.is_absolute(), 'RENEWAL_ABSOLUTE_CONFIG_REQUIRED')
    raw = private_read(config, parent=True)
    cfg = decode(raw)
    require(set(cfg) == {'mode', 'database', 'consumer', 'members', 'expiresAt', 'tokenContract', 'keys'}
            and cfg['mode'] == 'OBSERVATION_SHADOW' and cfg['database'] == 'lapnet_eslip_db'
            and cfg['tokenContract'] == 'lmps-exact-member-account-v1'
            and re.fullmatch(r'[a-z][a-z0-9_]{0,62}', cfg['consumer'])
            and isinstance(cfg['members'], list) and 1 <= len(cfg['members']) <= 100
            and len(set(cfg['members'])) == len(cfg['members'])
            and isinstance(cfg['keys'], list) and 1 <= len(cfg['keys']) <= 8, 'RENEWAL_CONFIG_SHAPE_INVALID')
    fingerprints = {}
    for item in cfg['keys']:
        require(set(item) == {'version', 'file'} and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,31}', item['version'])
                and isinstance(item['file'], str) and Path(item['file']).name == item['file']
                and item['file'] not in ('', '.', '..') and item['version'] not in fingerprints, 'RENEWAL_KEY_DECLARATION_INVALID')
        data = private_read(config.parent / item['file'], limit=32, parent=True)
        require(len(data) == 32 and sha(data) not in fingerprints.values(), 'RENEWAL_KEY_METADATA_INVALID')
        fingerprints[item['version']] = sha(data)
    admin = environment_file('/home/admin/fraud_observation/admin.env')
    runtime = environment_file('/home/admin/fraud_observation/runtime.env')
    require(runtime.get('LMPS_ENV') == 'observation-shadow' and not runtime.get('LMPS_OBSERVATION_ADMIN_DATABASE_URL'),
            'RENEWAL_RUNTIME_ENV_INVALID')
    ctx = {'cfg': cfg, 'raw': raw, 'config': config, 'fingerprints': fingerprints,
           'admin_url': admin['LMPS_OBSERVATION_ADMIN_DATABASE_URL'], 'runtime_url': runtime['LMPS_OBSERVATION_DATABASE_URL']}
    connection(ctx['admin_url'], cfg['database'])
    connection(ctx['runtime_url'], cfg['database'], cfg['consumer'])
    return ctx


def verify_scope(ctx, snap, *, initial):
    cfg, found = ctx['cfg'], snap['configuration']
    require(snap['writer'] and snap['database'] == cfg['database'] and found
            and found['consumer'] == cfg['consumer'] and found['mode'] == cfg['mode']
            and found['members'] == sorted(cfg['members']) and found['token_contract'] == cfg['tokenContract']
            and found['key_fingerprints'] == ctx['fingerprints'], 'RENEWAL_REGISTERED_SCOPE_CHANGED')
    if initial:
        require(snap['principal']['enabled'] and snap['principal']['configuration'] == found['id']
                and datetime.fromisoformat(found['expires_at']) == datetime.fromisoformat(cfg['expiresAt'].replace('Z', '+00:00'))
                and datetime.fromisoformat(found['expires_at']) <= datetime.now(timezone.utc), 'RENEWAL_EXPECTED_EXPIRED_SCOPE_REQUIRED')
        require(snap['shadowBinding'] and snap['shadowBinding']['configuration'] == found['id']
                and snap['shadowPolicy'] and snap['shadowPolicy']['configuration'] == found['id']
                and snap['shadowPolicy']['consumer'] == cfg['consumer'] and snap['shadowCursor']
                and snap['oldBacklog'] is False, 'RENEWAL_OLD_SHADOW_BACKLOG_OR_BINDING_REQUIRES_REVIEW')
        require(snap['evaluationBinding'] and snap['evaluationBinding']['configuration'] == found['id']
                and snap['evaluationBinding']['policy_digest'] is None and snap['normalizationBinding']
                and snap['normalizationBinding']['configuration'] == found['id']
                and snap['normalizationBinding']['mapping_digest'] is None, 'RENEWAL_DECLARED_POLICY_STATE_CHANGED')


def go_action(ctx, action, *, admin=True, config=None):
    env = dict(BASE_ENV, LMPS_ENV='observation-shadow')
    env['LMPS_OBSERVATION_ADMIN_DATABASE_URL' if admin else 'LMPS_OBSERVATION_DATABASE_URL'] = ctx['admin_url' if admin else 'runtime_url']
    result = execute([str(ctx['worker']), '-observation-config', str(config or ctx['candidate']), '-observation-action', action], env=env, timeout=110)
    attempt = Path(tempfile.mkdtemp(prefix=action + '.', dir=ctx['state']))
    save(attempt / 'stdout.json', result.stdout.encode())
    save(attempt / 'stderr.log', result.stderr.encode())
    try:
        report = decode(result.stdout)
    except ValueError:
        raise RuntimeError('RENEWAL_WORKER_ACTION_FAILED_' + action.upper().replace('-', '_')) from None
    require(result.returncode == 0 and report.get('code') == 'CHECKS_PASSED'
            and all(report.get(key, False) is False for key in ('scoringEnabled', 'dispatchEnabled', 'blockingEnabled', 'productionReady')),
            'RENEWAL_WORKER_ACTION_REJECTED_' + str(report.get('code', 'UNKNOWN')))
    return report


def bind_shadow(ctx, old, new_id):
    old_id = old['configuration']['id']
    require(re.fullmatch(r'[0-9a-f]{64}', new_id) and new_id != old_id, 'RENEWAL_NEW_ID_REQUIRED')
    old_json = literal(json.dumps(old['shadowCursor']))
    policy_digest = literal(old['shadowPolicyDigest'])
    query = f"""
SELECT pg_advisory_xact_lock(15701000);
SELECT pg_advisory_xact_lock(15707000);
DO $renew$
DECLARE prior fraud_ingest.configurations; fresh fraud_ingest.configurations;
 previous fraud_processing.shadow_rule_cursors; prior_policy fraud_processing.shadow_rule_policies;
 chosen fraud_processing.shadow_rule_policies; binding fraud_processing.shadow_rule_bindings;
 cursor_row fraud_processing.shadow_rule_cursors;
BEGIN
 SELECT * INTO STRICT prior FROM fraud_ingest.configurations WHERE id={literal(old_id)} FOR SHARE;
 SELECT * INTO STRICT fresh FROM fraud_ingest.configurations WHERE id={literal(new_id)} FOR SHARE;
 IF ROW(prior.consumer,prior.members,prior.mode,prior.key_fingerprints,prior.token_contract)
   IS DISTINCT FROM ROW(fresh.consumer,fresh.members,fresh.mode,fresh.key_fingerprints,fresh.token_contract)
   OR fresh.expires_at<=clock_timestamp() OR fresh.expires_at<>{literal(ctx['selected_expiry'])}::timestamptz
   OR NOT EXISTS(SELECT FROM fraud_ingest.principals WHERE login=fresh.consumer AND configuration=fresh.id AND enabled)
 THEN RAISE EXCEPTION 'RENEWAL_SCOPE_IDENTITY_CHANGED'; END IF;
 SELECT * INTO STRICT previous FROM fraud_processing.shadow_rule_cursors
 WHERE consumer=prior.consumer AND configuration=prior.id FOR UPDATE;
 IF to_jsonb(previous)<>{old_json}::jsonb THEN RAISE EXCEPTION 'RENEWAL_OLD_CHECKPOINT_CHANGED'; END IF;
 IF EXISTS(SELECT FROM fraud_ingest.observations o WHERE o.configuration=prior.id
  AND o.observed_at>=previous.last_observed_at
  AND (o.observed_at,o.event_id)>(previous.last_observed_at,previous.last_event_id) LIMIT 1)
 THEN RAISE EXCEPTION 'RENEWAL_OLD_BACKLOG_REQUIRES_REVIEW'; END IF;
 SELECT * INTO STRICT prior_policy FROM fraud_processing.shadow_rule_policies
 WHERE id={literal(old['shadowPolicy']['id'])}::uuid;
 IF encode(sha256(convert_to(to_jsonb(prior_policy)::text,'UTF8')),'hex')<>{policy_digest} OR prior_policy.configuration<>prior.id
 THEN RAISE EXCEPTION 'RENEWAL_APPROVED_POLICY_CHANGED'; END IF;
 SELECT * INTO STRICT binding FROM fraud_processing.shadow_rule_bindings WHERE consumer=prior.consumer FOR UPDATE;
 IF binding.configuration NOT IN(prior.id,fresh.id) OR (binding.configuration=prior.id
   AND binding.policy_id<>prior_policy.id)
 THEN RAISE EXCEPTION 'RENEWAL_SHADOW_BINDING_CHANGED'; END IF;
 INSERT INTO fraud_processing.shadow_rule_policies(consumer,configuration,version,wave2_sha256,wave3_sha256,
  wave2_document,wave3_document,total_rules)
 VALUES(fresh.consumer,fresh.id,prior_policy.version,prior_policy.wave2_sha256,prior_policy.wave3_sha256,
  prior_policy.wave2_document,prior_policy.wave3_document,prior_policy.total_rules)
 ON CONFLICT(consumer,configuration,wave2_sha256,wave3_sha256) DO NOTHING;
 SELECT * INTO STRICT chosen FROM fraud_processing.shadow_rule_policies
 WHERE consumer=fresh.consumer AND configuration=fresh.id AND wave2_sha256=prior_policy.wave2_sha256 AND wave3_sha256=prior_policy.wave3_sha256;
 IF ROW(chosen.version,chosen.wave2_document,chosen.wave3_document,chosen.total_rules)
  IS DISTINCT FROM ROW(prior_policy.version,prior_policy.wave2_document,prior_policy.wave3_document,prior_policy.total_rules)
 THEN RAISE EXCEPTION 'RENEWAL_NEW_POLICY_CONFLICT'; END IF;
 IF binding.configuration=fresh.id AND binding.policy_id<>chosen.id
 THEN RAISE EXCEPTION 'RENEWAL_NEW_BINDING_CONFLICT'; END IF;
 UPDATE fraud_processing.shadow_rule_bindings SET configuration=fresh.id,policy_id=chosen.id,bound_at=clock_timestamp()
 WHERE consumer=fresh.consumer AND configuration=prior.id AND policy_id=prior_policy.id;
 -- The old stream is drained and retained. New-scope admissions can carry older outbox timestamps.
 INSERT INTO fraud_processing.shadow_rule_cursors(consumer,configuration,last_observed_at,last_event_id)
 VALUES(fresh.consumer,fresh.id,'0001-01-01T00:00:00Z',0) ON CONFLICT DO NOTHING;
 SELECT * INTO STRICT cursor_row FROM fraud_processing.shadow_rule_cursors
 WHERE consumer=fresh.consumer AND configuration=fresh.id FOR UPDATE;
 IF cursor_row.last_observed_at<>'0001-01-01T00:00:00Z'::timestamptz OR cursor_row.last_event_id<>0
  OR cursor_row.evaluated_total<>0 OR cursor_row.alerts_total<>0 OR cursor_row.suppressed_total<>0
 THEN RAISE EXCEPTION 'RENEWAL_NEW_STREAM_ALREADY_ADVANCED'; END IF;
 IF EXISTS(SELECT FROM fraud_processing.evaluation_bindings b JOIN fraud_processing.evaluation_principals p ON p.binding=b.id
   WHERE p.consumer=fresh.consumer AND (b.configuration<>fresh.id OR b.policy_digest IS NOT NULL))
  OR NOT EXISTS(SELECT FROM fraud_processing.evaluation_bindings b JOIN fraud_processing.evaluation_principals p ON p.binding=b.id
   WHERE p.consumer=fresh.consumer AND b.configuration=fresh.id AND b.policy_digest IS NULL)
  OR NOT EXISTS(SELECT FROM fraud_processing.normalization_bindings b JOIN fraud_processing.normalization_principals p ON p.binding=b.id
   WHERE p.consumer=fresh.consumer AND b.configuration=fresh.id AND b.mapping_digest IS NULL)
 THEN RAISE EXCEPTION 'RENEWAL_DECLARATION_STATE_CONFLICT'; END IF;
END $renew$;
SELECT jsonb_build_object('code','CHECKS_PASSED','newConfiguration',{literal(new_id)},'oldCheckpointRetained',true,
 'newStreamStartsAtBeginning',true,'policyContentAndHashesPreserved',true);"""
    return sql(ctx, query, write=True, label='shadow-binding-cutover')


def stable_files(ctx, original, selected):
    require(private_read(ctx['config'], parent=True) in (original, selected), 'RENEWAL_CURRENT_CONFIG_DRIFT')
    if ctx.get('candidate'):
        require(sha(private_read(ctx['candidate'], parent=True)) == ctx['selected_sha'], 'RENEWAL_CANDIDATE_DRIFT')
    for item in ctx['cfg']['keys']:
        require(sha(private_read(ctx['config'].parent / item['file'], 32, parent=True)) == ctx['fingerprints'][item['version']],
                'RENEWAL_KEY_CHANGED_DURING_CUTOVER')


def stage_message(message):
    line = '[' + datetime.now(timezone.utc).isoformat() + '] ' + message
    print(line, flush=True)
    if PROGRESS is not None:
        with PROGRESS.open('a') as stream:
            stream.write(line + '\n')


def process_identity(pid):
    root = Path('/proc') / str(pid)
    require(root.stat().st_uid == 0, 'RENEWAL_ROOT_PROCESS_REQUIRED')
    fields = (root / 'stat').read_text().rsplit(') ', 1)[1].split()
    return str(pid) + ':' + fields[19]


def check_source_ready(ctx, name, action):
    deadline = time.monotonic() + 65
    while time.monotonic() < deadline:
        result = execute(DOCKER + ['exec', name, '/app/fraud-worker', '-observation-config', '/run/observer/' + ctx['config'].name,
                                  '-observation-action', action], timeout=15)
        save(ctx['state'] / (name + '-readiness.stdout.json'), result.stdout.encode())
        save(ctx['state'] / (name + '-readiness.stderr.log'), result.stderr.encode())
        try:
            doc = decode(result.stdout)
            safe = all(doc.get(key, False) is False for key in ('scoringEnabled', 'dispatchEnabled', 'blockingEnabled', 'productionReady'))
            if result.returncode == 0 and doc.get('code') == 'CHECKS_PASSED' and doc.get('configuration') == ctx['new_id'] and safe:
                stage_message(name + ' current-scope readiness passed.')
                return
        except ValueError:
            pass
        time.sleep(2)
    raise RuntimeError('RENEWAL_SOURCE_READINESS_FAILED')


def saved_serving_environment():
    entries = private_read(OLD / '.rollout/worker.new.env0', limit=2097152, parent=True, owner=0).split(b'\0')
    env = {}
    for entry in entries:
        if not entry:
            continue
        key, separator, value = entry.partition(b'=')
        require(separator and re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*', key)
                and key not in (b'UID', b'EUID', b'PPID', b'SHELLOPTS', b'BASHOPTS'), 'RENEWAL_SAVED_ENV_INVALID')
        env[key.decode()] = value.decode()
    baseline = Path(env.get('LMPS_SHADOW_BASELINE_FILE', ''))
    features = Path(env.get('LMPS_SHADOW_FEATURES_DIR', ''))
    require(baseline.is_absolute() and baseline.is_file() and features.is_absolute() and features.is_dir()
            and env.get('LMPS_SHADOW_ONCE') != 'true', 'RENEWAL_SAVED_SERVING_PATHS_INVALID')
    return env


def validate_portal_context(ctx):
    rows = [row for row in root_panes() if row[0] == 'portal-live' and row[2] == '0']
    require(len(rows) == 1, 'RENEWAL_ONE_LIVE_PORTAL_REQUIRED')
    pid = int(rows[0][1])
    process_identity(pid)
    root = Path('/proc') / str(pid)
    args = (root / 'cmdline').read_bytes().split(b'\0')
    env = dict(item.split(b'=', 1) for item in (root / 'environ').read_bytes().split(b'\0') if b'=' in item)
    require(Path(os.readlink(root / 'exe')).name in ('node', 'nodejs')
            and any(Path(os.fsdecode(arg)).name == 'portal-standalone-main.js' for arg in args if arg)
            and env.get(b'LMPS_OBSERVATION_CONFIG') == os.fsencode(ctx['config']), 'RENEWAL_PORTAL_CONFIG_CONTEXT_CHANGED')


def restore_worker(ctx, journal):
    state = ctx['state']
    rows = [row for row in root_panes() if row[0] == 'shadow-worker']
    if not rows:
        no_other_worker()
        env = saved_serving_environment()
        baseline = Path(env.get('LMPS_SHADOW_BASELINE_FILE', ''))
        require(baseline.is_absolute() and baseline.is_file() and Path(env.get('LMPS_SHADOW_FEATURES_DIR', '')).is_dir()
                and env.get('LMPS_SHADOW_ONCE') != 'true', 'RENEWAL_SAVED_SERVING_PATHS_INVALID')
        for key in ('LMPS_OBSERVATION_ADMIN_DATABASE_URL', 'LMPS_SHADOW_WAVE2_POLICY_FILE', 'LMPS_SHADOW_WAVE3_POLICY_FILE'):
            env.pop(key, None)
        env.update(LMPS_ENV='observation-shadow', LMPS_OBSERVATION_DATABASE_URL=ctx['runtime_url'],
                   LMPS_OBSERVATION_CONFIG=str(ctx['config']), LMPS_SCOPE95_RUN_ID=state.name,
                   LMPS_SHADOW_DECISION_FILE=str(baseline.parent / ('core-decision-' + ctx['new_id'] + '.json')))
        save(state / 'worker.env0', b''.join((key + '=' + value + '\0').encode() for key, value in env.items()))
        body = '#!/usr/bin/env bash\nset -euo pipefail\nwhile IFS= read -r -d "" entry; do export "$entry"; done < ' + shlex.quote(str(state / 'worker.env0')) + '\ncd ' + shlex.quote(str(OLD)) + '\nexec ' + shlex.join([str(OLD / 'fraud-worker-linux-amd64'), '-observation-config', str(ctx['config']), '-observation-action', 'run-shadow-rules']) + '\n'
        save(state / 'worker-live.sh', body.encode())
        journal['workerLaunchRequested'] = True
        save_json(state / 'status.json', journal)
        result = execute(['tmux', 'new-session', '-d', '-s', 'shadow-worker', '-c', str(OLD),
                          'exec bash ' + shlex.quote(str(state / 'worker-live.sh')) + ' >> ' + shlex.quote(str(state / 'worker.log')) + ' 2>&1'])
        require(result.returncode == 0, 'RENEWAL_SAVED_WORKER_LAUNCH_FAILED')
    require(journal.get('workerLaunchRequested'), 'RENEWAL_UNRECOGNIZED_SHADOW_WORKER')
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        rows = [row for row in root_panes() if row[0] == 'shadow-worker' and row[2] == '0']
        if len(rows) == 1:
            pid = int(rows[0][1])
            root = Path('/proc') / str(pid)
            try:
                if os.readlink(root / 'exe') == str(OLD / 'fraud-worker-linux-amd64'):
                    marker = ('LMPS_SCOPE95_RUN_ID=' + state.name).encode()
                    require(marker in (root / 'environ').read_bytes().split(b'\0'), 'RENEWAL_UNRECOGNIZED_WORKER_CONTEXT')
                    token = process_identity(pid)
                    time.sleep(2)
                    require(process_identity(pid) == token, 'RENEWAL_WORKER_IDENTITY_CHANGED')
                    journal['workerToken'] = token
                    live = sql(ctx, "SELECT jsonb_build_object('ready',EXISTS(SELECT FROM fraud_processing.shadow_worker_runtime WHERE consumer=" + literal(ctx['cfg']['consumer']) + " AND configuration=" + literal(ctx['new_id']) + " AND state='READY' AND observed_at>clock_timestamp()-interval '20 seconds'));", label='worker-heartbeat')
                    if not live['ready']:
                        stage_message('Waiting for the restored worker current-scope heartbeat.')
                        continue
                    go_action(ctx, 'check-shadow-rules', admin=False, config=ctx['config'])
                    result = execute(['curl', '--fail', '--silent', '--max-time', '12', 'http://175.3.1.35:8887/api/portal/v1/health'])
                    health = decode(result.stdout) if result.returncode == 0 else {}
                    require(health.get('contract') == 'lmps-portal-health-v1' and health.get('state') == 'AVAILABLE' and health.get('alertMode') == 'HIGH_RISK_ALERT_ONLY'
                            and health.get('shadowEngine', {}).get('state') == 'AVAILABLE'
                            and health.get('shadowEngine', {}).get('runtime', {}).get('ready') is True
                            and all(health.get(key) is False for key in ('scoringEnabled', 'dispatchEnabled', 'blockingEnabled', 'productionReady')),
                            'RENEWAL_PORTAL_HEALTH_NOT_READY')
                    save_json(state / 'pre-upgrade-health.json', health)
                    return
            except FileNotFoundError:
                pass
        time.sleep(0.4)
    raise RuntimeError('RENEWAL_SAVED_WORKER_NOT_STABLE_REVIEW_PRIVATE_LOG')


def run_cutover(ctx, old, journal, selected, locks):
    state = ctx['state']
    original = private_read(state / 'old-config.json', parent=True, owner=0)
    saved_containers = decode(private_read(state / 'containers.json', limit=2097152, parent=True, owner=0)) if (state / 'containers.json').exists() else None
    current = validate_containers(ctx, saved_containers)
    if saved_containers is None:
        save_json(state / 'containers.json', current)
        saved_containers = current
    stable_files(ctx, original, selected)
    if not journal.get('published'):
        no_other_worker()
        require(execute(['python3', str(ctx['source'] / 'trainer-hold.py'), 'check', str(state / 'trainer-preflight.json')]).returncode == 0,
                'RENEWAL_TRAINER_PREFLIGHT_FAILED')
        stage_message('Quiescing only the three verified source/evaluation containers.')
        for name in CONTAINERS:
            require(inspect_container(name)['Id'] == saved_containers[name]['Id'], 'RENEWAL_CONTAINER_CHANGED_BEFORE_STOP')
            result = execute(DOCKER + ['stop', '--time', '45', name], timeout=55)
            require(result.returncode == 0 and not inspect_container(name)['State']['Running'], 'RENEWAL_CONTAINER_DID_NOT_STOP')
        journal['containersQuiesced'] = True
        save_json(state / 'status.json', journal)
        latest = snapshot(ctx, old['configuration']['id'])
        verify_scope(ctx, latest, initial=False)
        require(latest['shadowCursor'] == old['shadowCursor'] and latest['oldBacklog'] is False,
                'RENEWAL_OLD_CURSOR_OR_BACKLOG_CHANGED')
        for action in ('configure', 'configure-processing', 'configure-normalization', 'configure-activity', 'configure-evaluation'):
            stable_files(ctx, original, selected)
            stage_message('Registering ' + action + ' under the same approved members and keys.')
            report = go_action(ctx, action)
            new_id = report['configuration']
            require(re.fullmatch(r'[0-9a-f]{64}', new_id) is not None and
                    (not journal.get('newConfiguration') or journal['newConfiguration'] == new_id), 'RENEWAL_NEW_ID_CHANGED')
            journal['newConfiguration'] = new_id
            if action not in journal['completedActions']:
                journal['completedActions'].append(action)
            save_json(state / 'status.json', journal)
        ctx['new_id'] = journal['newConfiguration']
        stage_message('Binding the unchanged shadow policy; retaining old checkpoints and opening the new stream.')
        if not journal.get('shadowConfigured'):
            response = bind_shadow(ctx, old, ctx['new_id'])
            save_json(state / 'shadow-cutover.json', response)
            journal['shadowConfigured'] = True
            save_json(state / 'status.json', journal)
        go_action(ctx, 'check-shadow-rules', admin=False)
        stable_files(ctx, original, selected)
        info = ctx['config'].stat()
        os.replace(ctx['candidate'], ctx['config'])
        require(ctx['config'].stat().st_uid == info.st_uid and stat.S_IMODE(ctx['config'].stat().st_mode) == stat.S_IMODE(info.st_mode),
                'RENEWAL_PUBLISHED_FILE_METADATA_CHANGED')
        directory = os.open(ctx['config'].parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        journal['published'] = True
        save_json(state / 'status.json', journal)
    ctx['new_id'] = journal['newConfiguration']
    require(private_read(ctx['config'], parent=True) == selected, 'RENEWAL_PUBLISHED_CONFIG_DRIFT')
    stage_message('Seven-day scope published; recovering existing containers with their original images.')
    for name, check in [('lmps-observation-consumer', 'check'), ('lmps-source-preparation', 'check-processing'), ('lmps-volume-evaluation', 'check-evaluation')]:
        require(inspect_container(name)['Id'] == saved_containers[name]['Id'], 'RENEWAL_CONTAINER_CHANGED_BEFORE_START')
        result = execute(DOCKER + ['start', name])
        require(result.returncode == 0, 'RENEWAL_CONTAINER_START_FAILED')
        check_source_ready(ctx, name, check)
    journal['servicesReady'] = True
    save_json(state / 'status.json', journal)
    stage_message('Restoring the saved root worker context under the renewed scope.')
    restore_worker(ctx, journal)
    journal['workerReady'] = True
    save_json(state / 'status.json', journal)
    stage_message('Scope/source recovery verified. Starting the original Core92 installer with corrected trainer operations.')
    journal['installerHandoff'] = True
    journal['installerCommand'] = ['sudo', 'bash', str(ctx['source'] / 'install-core-alerts.sh'), '--apply']
    save_json(state / 'status.json', journal)
    print('Installer retry after reviewing any failure: ' + shlex.join(journal['installerCommand']), flush=True)
    for lock in locks:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    os.execvpe('bash', ['bash', str(ctx['source'] / 'install-core-alerts.sh'), '--apply'], BASE_ENV)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--apply', action='store_true')
    group.add_argument('--resume', type=Path)
    args = parser.parse_args()
    require(os.geteuid() == 0 and os.uname().sysname == 'Linux' and os.uname().machine == 'x86_64', 'RENEWAL_ROOT_LINUX_X86_64_REQUIRED')
    os.umask(0o077)
    def interrupted(_number, _frame):
        raise RuntimeError('RENEWAL_INTERRUPTED')
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    for tool in ('psql', 'docker', 'tmux', 'node', 'curl', 'tar', 'sha256sum', 'pgrep', 'bash'):
        require(shutil.which(tool) is not None, 'RENEWAL_MISSING_COMMAND_' + tool.upper())
    locks = []
    for filename in ('/run/lock/lmps-core-alerts.lock', '/run/lock/lmps-whatsapp77.lock', '/home/admin/fraud_observation/evaluation-deploy.lock'):
        lock = open(filename, 'a')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locks.append(lock)
    require(sha(ARCHIVE.read_bytes()) == ARCHIVE_SHA and sha((OLD / 'fraud-worker-linux-amd64').read_bytes()) == OLD_WORKER_SHA,
            'RENEWAL_ORIGINAL_RELEASE_HASH_MISMATCH')
    require(execute(['sha256sum', '-c', 'SHA256SUMS'], env=BASE_ENV, input=None, cwd=HERE).returncode == 0,
            'RENEWAL_OPERATIONS_CHECKSUM_FAILED')
    ctx = loaded_settings()
    require(os.access(OLD / 'fraud-worker-linux-amd64', os.X_OK), 'RENEWAL_SAVED_WORKER_NOT_EXECUTABLE')
    saved_serving_environment()
    validate_portal_context(ctx)
    require(ctx['config'].stat().st_uid == 10001 and ctx['config'].parent.stat().st_uid == 10001
            and ctx['config'].stat().st_mode & 0o400
            and all((ctx['config'].parent / key['file']).stat().st_uid == 10001
                    and (ctx['config'].parent / key['file']).stat().st_mode & 0o400 for key in ctx['cfg']['keys']),
            'RENEWAL_EXISTING_CONTAINER_PRIVATE_ACCESS_UNVERIFIED')
    state = args.resume or Path(tempfile.mkdtemp(prefix='lmps95-renewal.', dir='/home/admin'))
    require(state.is_absolute() and state.parent == Path('/home/admin') and state.name.startswith('lmps95-renewal.')
            and not state.is_symlink() and state.is_dir() and state.stat().st_uid == 0 and not state.stat().st_mode & 0o077,
            'RENEWAL_PRIVATE_STATE_REQUIRED')
    ctx['state'] = state
    global PROGRESS
    PROGRESS = state / 'progress.log'
    stage_message('Protected renewal record: ' + str(state))
    print('Resume if interrupted before installer handoff: sudo python3 ' + shlex.quote(str(HERE / Path(__file__).name)) + ' --resume ' + shlex.quote(str(state)), flush=True)
    if args.resume:
        journal = decode(private_read(state / 'status.json', parent=True, owner=0))
        require(not journal.get('installerHandoff'), 'RENEWAL_INSTALLER_HANDOFF_ALREADY_RECORDED_REVIEW_OUTPUT')
        old = decode(private_read(state / 'old-snapshot.json', limit=2097152, parent=True, owner=0))
        original = private_read(state / 'old-config.json', parent=True, owner=0)
        selected = private_read(state / 'selected-config.json', parent=True, owner=0)
        require(ctx['raw'] in (original, selected), 'RENEWAL_CURRENT_CONFIG_CHANGED')
    else:
        no_other_worker()
        old = snapshot(ctx)
        verify_scope(ctx, old, initial=True)
        save_json(state / 'old-snapshot.json', old)
        original = ctx['raw']
        save(state / 'old-config.json', original)
        selected_at = datetime.now(timezone.utc)
        chosen = dict(ctx['cfg'], expiresAt=(selected_at + timedelta(days=7)).isoformat())
        selected = (json.dumps(chosen, indent=2) + '\n').encode()
        save(state / 'selected-config.json', selected)
        journal = {'contract': 'lmps-scope95-renewal-v1', 'oldConfiguration': old['configuration']['id'],
                   'configPath': str(ctx['config']), 'selectedSha256': sha(selected), 'selectedAtUtc': selected_at.isoformat(), 'completedActions': [],
                   'published': False, 'shadowConfigured': False, 'servicesReady': False, 'workerReady': False, 'installerHandoff': False}
        save_json(state / 'status.json', journal)
    require(journal['configPath'] == str(ctx['config']) and sha(selected) == journal['selectedSha256'], 'RENEWAL_SELECTED_CONFIG_CHANGED')
    chosen = decode(selected)
    require({k: v for k, v in chosen.items() if k != 'expiresAt'} == {k: v for k, v in decode(original).items() if k != 'expiresAt'}
            and datetime.fromisoformat(chosen['expiresAt']) > datetime.now(timezone.utc)
            and datetime.fromisoformat(chosen['expiresAt']) - datetime.fromisoformat(journal['selectedAtUtc']) == timedelta(days=7),
            'RENEWAL_PENDING_SCOPE_INVALID_OR_EXPIRED')
    ctx['selected_expiry'] = chosen['expiresAt']
    ctx['selected_sha'] = sha(selected)
    if ctx['raw'] == selected and not journal['published']:
        require(journal.get('shadowConfigured'), 'RENEWAL_UNEXPECTED_CONFIG_PUBLICATION')
        journal['published'] = True
        save_json(state / 'status.json', journal)
    ctx['candidate'] = ctx['config'] if journal['published'] else ctx['config'].parent / ('intake-core95-' + state.name.split('.')[-1] + '.json')
    if not journal['published']:
        if ctx['candidate'].exists():
            require(private_read(ctx['candidate'], parent=True) == selected, 'RENEWAL_CANDIDATE_CHANGED')
        else:
            info = ctx['config'].stat()
            fd = os.open(ctx['candidate'], os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IMODE(info.st_mode))
            with os.fdopen(fd, 'wb') as stream:
                os.fchown(stream.fileno(), info.st_uid, info.st_gid)
                stream.write(selected)
                stream.flush()
                os.fsync(stream.fileno())
            directory = os.open(ctx['candidate'].parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    if journal.get('sourceDirectory'):
        ctx['source'] = Path(journal['sourceDirectory'])
        require(ctx['source'].parent == state and not ctx['source'].is_symlink() and ctx['source'].is_dir(), 'RENEWAL_SOURCE_DIRECTORY_CHANGED')
    else:
        ctx['source'] = Path(tempfile.mkdtemp(prefix='core92.', dir=state))
        result = execute(['tar', '--no-same-owner', '-C', str(ctx['source']), '-xzf', str(ARCHIVE)])
        require(result.returncode == 0, 'RENEWAL_BUNDLE_EXTRACTION_FAILED')
        require(execute(['sha256sum', '-c', 'SHA256SUMS'], cwd=ctx['source']).returncode == 0,
                'RENEWAL_ORIGINAL_PAYLOAD_CHECKSUM_FAILED')
        result = execute(['python3', str(HERE / 'correct-bundle-operations.py'), str(ctx['source'])])
        require(result.returncode == 0, 'RENEWAL_BUNDLE_OPERATIONS_CORRECTION_FAILED')
        journal['sourceDirectory'] = str(ctx['source'])
        save_json(state / 'status.json', journal)
    require(execute(['sha256sum', '-c', 'SHA256SUMS'], cwd=ctx['source']).returncode == 0,
            'RENEWAL_CORRECTED_PAYLOAD_CHECKSUM_FAILED')
    ctx['worker'] = ctx['source'] / 'fraud-worker-linux-amd64'
    require(sha(ctx['worker'].read_bytes()) == NEW_WORKER_SHA and
            sha((ctx['source'] / 'trainer-hold.py').read_bytes()) == '00ab3c393a36de528423e77bad389388a247f6dfe46349f68d377b495c43934c',
            'RENEWAL_STAGED_EXECUTABLE_OR_TRAINER_CHANGED')
    # Stages below are defined separately so an uncertain DB commit can be rechecked on resume.
    try:
        run_cutover(ctx, old, journal, selected, locks)
    except BaseException:
        try:
            journal['lastFailureAtUtc'] = datetime.now(timezone.utc).isoformat()
            save_json(state / 'status.json', journal)
        except OSError:
            print('RENEWAL_JOURNAL_UPDATE_FAILED_KEEP_PRIVATE_RECORD', file=sys.stderr)
        print('RENEWAL_INCOMPLETE_KEEP_RECORD_AND_RESUME_WITH_THE_SAME_SELECTED_EXPIRY', file=sys.stderr)
        raise


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError, StopIteration, subprocess.SubprocessError) as error:
        print('ERROR ' + (str(error) if isinstance(error, RuntimeError) and re.fullmatch(r'RENEWAL_[A-Z0-9_]+', str(error)) else 'RENEWAL_STAGE_FAILED_KEEP_PRIVATE_RECORD'), file=sys.stderr)
        sys.exit(1)
