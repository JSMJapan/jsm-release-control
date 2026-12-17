#!/usr/bin/env python3
"""#2946 (jsm-storefront): one-shot install/uninstall of the READ-ONLY server inspector user jsm-inspect on PROD.

Owner decision 01.12.2026 (storefront #2946): separate read-only user, installed by one GitHub button through the
existing admin route, without a terminal. This file reuses the reviewed admin transport (bounded_ssh, private_file,
host pin, protected owner/main environment) of apache_admin_readonly_probe.py.

What crosses to the server: a fixed Python capsule plus five pinned files from ops/inspect-2946/ (copies of
jsm-storefront infra/inspect/* and scripts/prod-publish/approval.py at the SHA in SOURCE_SHA). The capsule writes them
into a private temporary folder under /root, checks the pins, runs install.sh (or uninstall.sh) and deletes the folder.
install.sh never touches site files, their permissions, .env, the DB, sshd_config, root keys or the deploy robot.

What comes back (public log): a closed JSON with fixed result codes and integers only — no paths, no file text.
Inputs: mode install|uninstall and the inspector's public SSH key (public by nature).
"""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import apache_admin_readonly_probe as transport  # noqa: E402
from hostinger_preflight import Api, EXPECTED_IP, GH_ENV, GH_REPO, GITHUB, REPO, policy_ready  # noqa: E402
from hostinger_preflight import Refused as PolicyRefused  # noqa: E402

VERSION = 'jsm-prod-inspect-install-v1'
WORKFLOW = '.github/workflows/prod-inspect-install-2946.yml'
SOURCE = 'JSMJapan/jsm-storefront PR #2948 (feat/2946-server-inspect); binding is the sha256 pins below'
OPS = Path(__file__).resolve().parents[1] / 'ops' / 'inspect-2946'
PINS = {
    'infra/inspect/jsm_inspect.py': ('jsm_inspect.py', '139a3209bc95810d9d7d4d840545753b76d96c404a1cd65997bc027eb7e17242'),
    'infra/inspect/jsm_patch.py': ('jsm_patch.py', '140f808ac3d668dc407b612f669b2bc5ca5b7db66f2dd17a67b6ebd48582c78e'),
    'infra/inspect/jsm-inspect': ('jsm-inspect', 'c506840cad6cabb5cbf7f7b2db3222ea4188c497a84a61746035f1ef92ba05c4'),
    'infra/inspect/install.sh': ('install.sh', '0883ca8deaff21cf8f533ebafa35678624c291e2b9cf9960c29b27e087b222da'),
    'infra/inspect/uninstall.sh': ('uninstall.sh', '3bdb6f2c94efde4b28f0060ef6f8997426f0671f8e2911af35d0d524b56a50fa'),
    'scripts/prod-publish/approval.py': ('approval.py', '6f118d408e777565e6479bf282bef06bbd83f6efa11d6034272870ad1d980493'),
}
PUBKEY = re.compile(r'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}( [A-Za-z0-9._@-]{1,64})?')
RESULTS = {'INSTALLED', 'UNINSTALLED', 'NOT_ROOT', 'BAD_PUBKEY', 'BAD_ARGUMENT', 'BAD_SITE_ROOT', 'NO_RELEASE_KEY',
           'NO_GIT', 'NO_TOOL', 'OLD_PYTHON', 'SSHD_ALLOWLIST', 'USER_READS_RELEASE_KEY', 'USER_HAS_SUDO', 'USER_WRITES_SITE',
           'UNINSTALL_INCOMPLETE', 'NO_RESULT', 'PIN_MISMATCH', 'TIMEOUT'}
SSH_SECONDS = 120


class Refused(Exception):
    """Only fixed safe reason codes cross the process boundary."""


def context_ready(env, workflow=WORKFLOW):
    expected = dict(GITHUB_REPOSITORY=REPO, GITHUB_ACTOR='JSMJapan', GITHUB_TRIGGERING_ACTOR='JSMJapan',
                    GITHUB_REF='refs/heads/main', GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1',
                    GITHUB_SERVER_URL='https://github.com', GITHUB_API_URL='https://api.github.com',
                    GITHUB_WORKFLOW_REF=REPO + '/' + workflow + '@refs/heads/main')
    if (any(env.get(name) != value for name, value in expected.items())
            or not re.fullmatch('[0-9a-f]{40}', env.get('GITHUB_SHA', ''))
            or env.get('GITHUB_WORKFLOW_SHA') != env.get('GITHUB_SHA')
            or not re.fullmatch('[0-9]{1,15}', env.get('GITHUB_RUN_ID', ''))):
        raise Refused('OWNER_MANUAL_MAIN_INSTALL_WORKFLOW_REQUIRED')


def inputs_ready(env):
    mode, pub = env.get('INSPECT_MODE'), env.get('INSPECT_PUBKEY', '')
    if mode not in ('install', 'uninstall'):
        raise Refused('MODE_INSTALL_OR_UNINSTALL_REQUIRED')
    if mode == 'install' and not PUBKEY.fullmatch(pub):
        raise Refused('ONE_LINE_ED25519_PUBLIC_KEY_REQUIRED')
    if mode == 'uninstall' and pub not in ('', '-'):
        raise Refused('UNINSTALL_TAKES_NO_KEY')
    return mode, pub if mode == 'install' else ''


def bundle():
    files = {}
    for target, (name, digest) in PINS.items():
        data = (OPS / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise Refused('LOCAL_PIN_MISMATCH')
        files[target] = base64.b64encode(data).decode('ascii')
    return files


CAPSULE = r'''import base64,hashlib,json,os,re,shutil,subprocess,tempfile
def answer(**fields):
    print(json.dumps(dict(version=VERSION,nonce=NONCE,euid=os.geteuid(),mode=MODE,**fields),sort_keys=True))
work=None
try:
    if os.geteuid()!=0:
        answer(result='NOT_ROOT',exit=1,readable_denied=None,user_present=None,key_line=None,writes_performed=False)
        raise SystemExit
    os.umask(0o077)
    work=tempfile.mkdtemp(prefix='jsm-inspect-install-',dir='/root')
    for target,(blob,digest) in FILES.items():
        data=base64.b64decode(blob)
        if hashlib.sha256(data).hexdigest()!=digest:
            answer(result='PIN_MISMATCH',exit=1,readable_denied=None,user_present=None,key_line=None,writes_performed=False)
            raise SystemExit
        path=os.path.join(work,*target.split('/'))
        os.makedirs(os.path.dirname(path),exist_ok=True)
        with open(path,'xb') as handle:
            handle.write(data)
    script=os.path.join(work,'infra','inspect','install.sh' if MODE=='install' else 'uninstall.sh')
    argv=['bash',script]+([PUB] if MODE=='install' else [])
    try:
        done=subprocess.run(argv,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                            timeout=100,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        lines=[l for l in done.stdout.decode('utf-8','replace').splitlines() if l.startswith('JSM_INSPECT_RESULT=')]
        code,exit_code=(lines[-1] if lines else 'JSM_INSPECT_RESULT=NO_RESULT'),done.returncode
    except subprocess.TimeoutExpired:
        code,exit_code='JSM_INSPECT_RESULT=TIMEOUT',124
    m=re.fullmatch(r'JSM_INSPECT_RESULT=([A-Z_]{2,40})(?: readable_denied=([0-9]{1,6}))?',code)
    result,readable=(m.group(1),int(m.group(2)) if m.group(2) else None) if m else ('NO_RESULT',None)
    key_line=None
    try:
        with open('/home/jsm-inspect/.ssh/authorized_keys',encoding='ascii') as handle:
            rows=[r for r in handle.read().splitlines() if r.strip()]
        key_line=len(rows)==1 and rows[0].startswith('command="/usr/bin/ionice -c3 /usr/bin/nice -n 19 /usr/bin/timeout -k 5 90 /usr/bin/python3 -I -B /usr/local/sbin/jsm-inspect",restrict ssh-ed25519 ')
    except OSError:
        key_line=False
    try:
        import pwd
        pwd.getpwnam('jsm-inspect');user_present=True
    except KeyError:
        user_present=False
    answer(result=result,exit=exit_code,readable_denied=readable,user_present=user_present,key_line=key_line,writes_performed=True)
finally:
    if work:
        shutil.rmtree(work,ignore_errors=True)
'''


def remote_program(nonce, mode, pub, files):
    if not re.fullmatch('[0-9a-f]{32}', nonce) or mode not in ('install', 'uninstall'):
        raise Refused('NONCE_AND_MODE_REQUIRED')
    if mode == 'install' and not PUBKEY.fullmatch(pub):
        raise Refused('ONE_LINE_ED25519_PUBLIC_KEY_REQUIRED')
    pinned = {target: (files[target], PINS[target][1]) for target in PINS}
    header = (f'VERSION={VERSION!r}\nNONCE={nonce!r}\nMODE={mode!r}\nPUB={pub!r}\n'
              f'FILES={json.dumps(pinned)}\n')
    return (header + CAPSULE).encode('ascii')


def project_remote(raw, nonce, mode):
    try:
        if type(raw) is not bytes or len(raw) > transport.MAX_OUTPUT:
            raise ValueError()

        def pairs(items):
            keys = [k for k, _ in items]
            if len(keys) != len(set(keys)):
                raise ValueError()
            return dict(items)
        value = json.loads(raw.decode('ascii'), object_pairs_hook=pairs)
        fields = {'version', 'nonce', 'euid', 'mode', 'result', 'exit', 'readable_denied', 'user_present', 'key_line',
                  'writes_performed'}
        if (type(value) is not dict or set(value) != fields or value['version'] != VERSION or value['nonce'] != nonce
                or value['mode'] != mode or value['euid'] != 0 or value['result'] not in RESULTS
                or type(value['exit']) is not int or type(value['writes_performed']) is not bool
                or not (value['readable_denied'] is None or (type(value['readable_denied']) is int and value['readable_denied'] >= 0))
                or any(value[k] is not None and type(value[k]) is not bool for k in ('user_present', 'key_line'))):
            raise ValueError()
    except Exception:
        raise Refused('REMOTE_SCHEMA_NONCE_OR_ROOT_REJECTED') from None
    ok = ((mode == 'install' and value['result'] == 'INSTALLED' and value['exit'] == 0 and value['user_present'] is True
           and value['key_line'] is True)
          or (mode == 'uninstall' and value['result'] == 'UNINSTALLED' and value['exit'] == 0 and value['user_present'] is False))
    return dict(status='INSTALLED' if ok and mode == 'install' else 'UNINSTALLED' if ok else 'BLOCKED',
                **{k: value[k] for k in ('result', 'exit', 'readable_denied', 'user_present', 'key_line', 'writes_performed')})


def admin_ssh(api, env, program, seconds):
    """Reviewed admin route shared with prod_inspect_verify_3584.py: owner/main environment policy, admin key, exact
    host pin, fixed ssh options, root@EXPECTED_IP, bounded output. Returns the raw remote stdout bytes."""
    repo = api.get_json(GITHUB, GH_REPO)
    environment = api.get_json(GITHUB, GH_ENV)
    branches = api.get_json(GITHUB, GH_ENV + '/deployment-branch-policies')
    try:
        policy_ready(repo, environment, branches)
    except PolicyRefused:
        raise Refused('PROTECTED_OWNER_MAIN_ENVIRONMENT_REQUIRED') from None
    key = env.get('APACHE_BOOTSTRAP_ADMIN_SSH_KEY')
    known = env.get('APACHE_BOOTSTRAP_KNOWN_HOSTS')
    if not isinstance(key, str) or not 0 < len(key) <= 16384 or '\x00' in key:
        raise Refused('ADMIN_SSH_KEY_NOT_CONFIGURED')
    if (not isinstance(known, str) or len(known) > 16384
            or hashlib.sha256(known.encode('utf-8')).hexdigest() != transport.PIN_SHA256):
        raise Refused('EXACT_TRUSTED_HOST_PIN_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='jsm-inspect-admin-') as folder:
        os.chmod(folder, 0o700)
        identity, hosts = Path(folder) / 'identity', Path(folder) / 'known_hosts'
        transport.private_file(identity, key.replace('\r\n', '\n').rstrip('\n') + '\n')
        transport.private_file(hosts, known)
        command = ['ssh', '-F', '/dev/null', '-T', '-i', str(identity), '-p', '17177',
                   '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', 'StrictHostKeyChecking=yes',
                   '-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey', '-o', 'PasswordAuthentication=no',
                   '-o', 'KbdInteractiveAuthentication=no', '-o', 'ClearAllForwardings=yes',
                   '-o', 'UserKnownHostsFile=' + str(hosts), '-o', 'GlobalKnownHostsFile=/dev/null',
                   '-o', 'ConnectTimeout=7', '-o', 'ConnectionAttempts=1', '-o', 'ServerAliveInterval=10',
                   '-o', 'ServerAliveCountMax=6', '-o', 'LogLevel=ERROR',
                   'root@' + EXPECTED_IP, '/usr/bin/python3', '-I', '-B', '-']
        transport.SSH_SECONDS = seconds  # more than the 15 s probe: useradd/copies, or bounded checks as jsm-inspect
        return transport.bounded_ssh(command, program)


def collect(api, env):
    context_ready(env)
    mode, pub = inputs_ready(env)
    files = bundle()
    nonce = secrets.token_hex(16)
    raw = admin_ssh(api, env, remote_program(nonce, mode, pub, files), SSH_SECONDS)
    result = project_remote(raw, nonce, mode)
    return dict(result, resource='hostinger:srv1687281', domain='jsmjapan.com', source=SOURCE,
                control_sha=env['GITHUB_SHA'], mode=mode,
                workflow_run_url='https://github.com/' + REPO + '/actions/runs/' + env['GITHUB_RUN_ID'])


def main():
    def expired(*_):
        raise Refused('OVERALL_DEADLINE')
    try:
        if len(sys.argv) != 1:
            raise Refused('NO_ARGUMENTS_ACCEPTED')
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, 180)
        result = collect(Api(), os.environ)
        result['verified_at_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
        print(json.dumps(result, sort_keys=True))
        return 0 if result['status'] in ('INSTALLED', 'UNINSTALLED') else 1
    except Exception as error:
        reason = str(error) if isinstance(error, (Refused, transport.Refused)) else 'INSTALL_REJECTED'
        print(json.dumps(dict(status='BLOCKED', reason=reason), sort_keys=True))
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == '__main__':
    raise SystemExit(main())
