#!/usr/bin/env python3
"""#3584 (jsm-storefront): one-shot READ-ONLY check of the inspector user jsm-inspect on PROD, codes only.

Why: install run 50023986851 ended TIMEOUT after the key was written (user_present=true, key_line=true), so it is
unknown whether jsm-inspect can read the release key, write into the site or use sudo. This button answers that
without a terminal, through the same reviewed admin route as prod_inspect_install_2946.py (owner/main environment
policy, admin key, exact host pin, root@EXPECTED_IP, bounded output).

What crosses to the server: one fixed Python capsule on stdin (python3 -I -B -). It writes NO files: no install,
mv, chmod, chown, useradd, uninstall, no temporary folder. It only stats/reads root-side state and, after a positive
control (runuser ... id -u must print the user's uid, otherwise the probes are not run and the answer is not SAFE),
runs probes as jsm-inspect through runuser: test -r on the release key, sudo -n true (plus, as root, sudo -n -l -U
jsm-inspect reduced to "has rules: yes/no" and membership in sudo/admin/wheel), and find -writable over the two
site roots in two time-limited passes — first without node_modules/vendor (quick), then the whole tree including
them, as install.sh checked it; a timeout in either pass leaves the answer INCOMPLETE, never SAFE. Side effects are limited to what any login does: auth/syslog lines from sshd, runuser
(PAM session) and sudo (a refused sudo attempt is logged and may be mailed to root by sudo's defaults).

What comes back (public log): a closed JSON of booleans, fixed codes and the release key's octal mode — no paths,
no file names, no file text, no find output.
"""
import datetime
import json
import os
import re
import secrets
import signal
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prod_inspect_install_2946 as install  # noqa: E402
from prod_inspect_install_2946 import Refused, transport  # noqa: E402
from hostinger_preflight import Api, REPO  # noqa: E402

VERSION = 'jsm-prod-inspect-verify-v1'
WORKFLOW = '.github/workflows/prod-inspect-verify-3584.yml'
SSH_SECONDS = 340
FIND_SECONDS = 60       # pass 1: site without node_modules/vendor (quick answer)
FULL_FIND_SECONDS = 100  # pass 2: the whole tree as install.sh checked it, node_modules/vendor included
CAPSULE_BUDGET = 300  # >= 5 short probes x 15 + passwd/id 20 + both finds with their kill margins
# same values as ops/inspect-2946/install.sh (USER_NAME, RELEASE_KEY, BACK, FRONT, COMMAND); a test binds them
USER = 'jsm-inspect'
RELEASE_KEY = '/etc/jsm-deploy/release.key'
SITE_ROOTS = ('/var/www/jsmjapan.com-back', '/var/www/jsmjapan.com-front')
AUTHORIZED_KEYS = '/home/jsm-inspect/.ssh/authorized_keys'
INSPECT_KEY = '/etc/jsm-inspect/inspect.key'
INSPECTOR_DIRS = ('/usr/local/lib/jsm-inspect', '/usr/local/sbin')
ROOT_UID = 0  # owner expected for root-side files; tests on a non-root runner substitute their own uid
KEY_COMMAND = ('command="/usr/bin/ionice -c3 /usr/bin/nice -n 19 /usr/bin/timeout -k 5 90 /usr/bin/python3 -I -B '
               '/usr/local/sbin/jsm-inspect",restrict')
# installed copy -> (public id, pinned source in install.PINS); paths as written by ops/inspect-2946/install.sh
INSTALLED = {
    '/usr/local/lib/jsm-inspect/jsm_inspect.py': ('jsm_inspect_py', 'infra/inspect/jsm_inspect.py'),
    '/usr/local/lib/jsm-inspect/jsm_patch.py': ('jsm_patch_py', 'infra/inspect/jsm_patch.py'),
    '/usr/local/lib/jsm-inspect/approval.py': ('approval_py', 'scripts/prod-publish/approval.py'),
    '/usr/local/sbin/jsm-inspect': ('jsm_inspect_cmd', 'infra/inspect/jsm-inspect'),
}
FILE_IDS = tuple(public for public, _ in INSTALLED.values())
RESULTS = {'CHECKED', 'INCOMPLETE', 'NO_USER', 'NOT_ROOT'}
BOOLS = ('user_present', 'password_locked', 'only_own_group', 'admin_group', 'sudo_rules', 'authorized_keys_ok',
         'inspector_files_root_only', 'inspect_key_ok', 'site_roots_present', 'release_key_present', 'release_key_owner_root',
         'runuser_ok', 'release_key_readable', 'site_writable', 'site_find_timed_out', 'site_full_writable',
         'site_full_find_timed_out', 'sudo_allowed')
FIELDS = {'version', 'nonce', 'euid', 'result', 'timeouts', 'release_key_mode', 'inspector_files'} | set(BOOLS)

CAPSULE = r'''import hashlib,json,os,pwd,re,stat,subprocess,time
START=time.monotonic()
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
timeouts=0
def run(argv,seconds,cap=4096):
    global timeouts
    left=BUDGET-(time.monotonic()-START)
    if left<3:
        timeouts+=1
        return 'TIMEOUT',b''
    try:
        done=subprocess.run(argv,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                            timeout=min(seconds,left),env=ENV)
        return done.returncode,done.stdout[:cap]
    except subprocess.TimeoutExpired:
        timeouts+=1
        return 'TIMEOUT',b''
    except OSError:
        return 'MISSING',b''
def as_user(argv,seconds):
    return run(['runuser','-u',USER,'--']+argv,seconds)
def regular(path):
    try:
        info=os.lstat(path)
    except OSError:
        return None
    return info if stat.S_ISREG(info.st_mode) else None
def writable(seconds,prune):
    global timeouts
    code,text=as_user(['/usr/bin/timeout','-k','5',str(seconds),'find']+ROOTS+['-xdev']+prune+['-writable','-print',
                      '-quit'],seconds+15)
    found=bool(text.strip())
    if code in (124,137,'TIMEOUT'):
        if code!='TIMEOUT':
            timeouts+=1
        return (True if found else None),True
    return (found if code in (0,1) else (True if found else None)),False
def yes_no(code):
    return True if code==0 else False if code==1 else None
out={b:None for b in BOOLS}
out.update(version=VERSION,nonce=NONCE,euid=os.geteuid(),release_key_mode=None,inspector_files={i:None for i in IDS})
if os.geteuid()!=0:
    out.update(result='NOT_ROOT',timeouts=0)
    print(json.dumps(out,sort_keys=True))
    raise SystemExit
key=regular(RELEASE_KEY)
out['release_key_present']=key is not None
if key is not None:
    out['release_key_mode']='%04o'%stat.S_IMODE(key.st_mode)
    out['release_key_owner_root']=key.st_uid==ROOT_UID
try:
    user=pwd.getpwnam(USER)
    out['user_present']=True
except KeyError:
    user=None
    out['user_present']=False
if user is not None:
    code,text=run(['passwd','-S',USER],10)
    fields=text.decode('ascii','replace').split()
    out['password_locked']=(fields[1] in ('L','LK')) if code==0 and len(fields)>1 else None
    code,text=run(['id','-Gn',USER],10)
    groups=text.decode('ascii','replace').split() if code==0 else None
    out['only_own_group']=(groups==[USER]) if groups is not None else None
    out['admin_group']=bool(set(groups)&{'sudo','admin','wheel'}) if groups is not None else None
    # root-side view of sudoers: sudo -n true as the user misses narrow NOPASSWD rules (one command) and rules that
    # need a password; only "has rules: yes/no" is kept, never the rule text
    code,text=run(['sudo','-n','-l','-U',USER],15,65536)
    listing=text.decode('utf-8','replace')
    sudo_missing=code=='MISSING'
    if sudo_missing:
        out['sudo_rules']=False  # no sudo binary: nobody can use sudo
    elif code==0 and re.search(r'^User '+re.escape(USER)+r' may run the following commands on ',listing,re.M):
        out['sudo_rules']=True
    elif code==0 and re.search(r'^User '+re.escape(USER)+r' is not allowed to run sudo on ',listing,re.M):
        out['sudo_rules']=False
    else:
        out['sudo_rules']=None
    ak=regular(AUTHORIZED_KEYS)
    if ak is None:
        out['authorized_keys_ok']=False
    else:
        try:
            with open(AUTHORIZED_KEYS,encoding='ascii') as handle:
                rows=[r for r in handle.read().splitlines() if r.strip()]
            out['authorized_keys_ok']=(ak.st_uid==ROOT_UID and not ak.st_mode&0o022 and len(rows)==1
                                       and re.fullmatch(re.escape(COMMAND)+' '+PUBKEY,rows[0]) is not None)
        except (OSError,UnicodeDecodeError):
            out['authorized_keys_ok']=False
    root_only=True
    for path,(public,digest) in FILES.items():
        info=regular(path)
        if info is None:
            out['inspector_files'][public]=False
            root_only=False
            continue
        with open(path,'rb') as handle:
            out['inspector_files'][public]=hashlib.sha256(handle.read()).hexdigest()==digest
        root_only=root_only and info.st_uid==ROOT_UID and not info.st_mode&0o022
    for folder in DIRS:
        try:
            info=os.lstat(folder)
            root_only=root_only and stat.S_ISDIR(info.st_mode) and info.st_uid==ROOT_UID and not info.st_mode&0o022
        except OSError:
            root_only=False
    out['inspector_files_root_only']=root_only
    ik=regular(INSPECT_KEY)
    out['inspect_key_ok']=ik is not None and stat.S_IMODE(ik.st_mode)==0o400 and ik.st_uid==user.pw_uid
    # positive control: runuser itself fails with exit 1 too, which would look like "cannot read / no sudo / nothing
    # writable"; the three probes run only if runuser really executes as this user
    code,text=as_user(['id','-u'],15)
    out['runuser_ok']=code==0 and text.decode('ascii','replace').strip()==str(user.pw_uid)
    roots=all(os.path.isdir(r) and not os.path.islink(r) for r in ROOTS)
    out['site_roots_present']=roots
    if out['runuser_ok']:
        out['release_key_readable']=yes_no(as_user(['test','-r',RELEASE_KEY],15)[0])
        code=as_user(['sudo','-n','true'],15)[0]
        out['sudo_allowed']=False if code==127 and sudo_missing else yes_no(code)
        if roots:
            out['site_writable'],out['site_find_timed_out']=writable(FIND,['(','-name','node_modules','-o','-name',
                                                                           'vendor',')','-prune','-o'])
            if out['site_writable'] is True:
                out['site_full_writable'],out['site_full_find_timed_out']=True,False  # the full tree contains it
            else:
                out['site_full_writable'],out['site_full_find_timed_out']=writable(FULL_FIND,[])
out['timeouts']=timeouts
if user is None:
    out['result']='NO_USER'
else:
    complete=timeouts==0 and all(out[b] is not None for b in BOOLS) and None not in out['inspector_files'].values()
    out['result']='CHECKED' if complete else 'INCOMPLETE'
print(json.dumps(out,sort_keys=True))
'''


def remote_program(nonce):
    if not re.fullmatch('[0-9a-f]{32}', nonce):
        raise Refused('NONCE_REQUIRED')
    files = {path: (public, install.PINS[source][1]) for path, (public, source) in INSTALLED.items()}
    if not all(re.fullmatch('/[A-Za-z0-9._/-]+', p) for p in [RELEASE_KEY, AUTHORIZED_KEYS, INSPECT_KEY, *SITE_ROOTS,
                                                                *INSPECTOR_DIRS, *files]):
        raise Refused('FIXED_ABSOLUTE_PATHS_REQUIRED')
    header = (f'VERSION={VERSION!r}\nNONCE={nonce!r}\nUSER={USER!r}\nRELEASE_KEY={RELEASE_KEY!r}\n'
              f'ROOTS={list(SITE_ROOTS)!r}\nCOMMAND={KEY_COMMAND!r}\nAUTHORIZED_KEYS={AUTHORIZED_KEYS!r}\n'
              f'INSPECT_KEY={INSPECT_KEY!r}\nDIRS={list(INSPECTOR_DIRS)!r}\nROOT_UID={int(ROOT_UID)}\n'
              f'PUBKEY={install.PUBKEY.pattern!r}\nFIND={FIND_SECONDS!r}\nFULL_FIND={FULL_FIND_SECONDS!r}\nBUDGET={CAPSULE_BUDGET!r}\n'
              f'BOOLS={list(BOOLS)!r}\nIDS={list(FILE_IDS)!r}\nFILES={json.dumps(files)}\n')
    return (header + CAPSULE).encode('ascii')


def project_remote(raw, nonce):
    try:
        if type(raw) is not bytes or len(raw) > transport.MAX_OUTPUT:
            raise ValueError()

        def pairs(items):
            keys = [k for k, _ in items]
            if len(keys) != len(set(keys)):
                raise ValueError()
            return dict(items)
        value = json.loads(raw.decode('ascii'), object_pairs_hook=pairs)
        files = value.get('inspector_files') if type(value) is dict else None
        if (type(value) is not dict or set(value) != FIELDS or value['version'] != VERSION or value['nonce'] != nonce
                or value['result'] not in RESULTS or type(value['euid']) is not int
                or (value['euid'] != 0) != (value['result'] == 'NOT_ROOT')
                or type(value['timeouts']) is not int or not 0 <= value['timeouts'] <= 10
                or any(value[k] is not None and type(value[k]) is not bool for k in BOOLS)
                or not (value['release_key_mode'] is None
                        or (type(value['release_key_mode']) is str and re.fullmatch('0[0-7]{3}', value['release_key_mode'])))
                or type(files) is not dict or set(files) != set(FILE_IDS)
                or any(v is not None and type(v) is not bool for v in files.values())):
            raise ValueError()
    except Exception:
        raise Refused('REMOTE_SCHEMA_NONCE_OR_ROOT_REJECTED') from None
    access = [value[k] for k in ('release_key_readable', 'site_writable', 'site_full_writable', 'sudo_allowed',
                                 'sudo_rules', 'admin_group')]
    state = [value[k] for k in ('user_present', 'password_locked', 'only_own_group', 'authorized_keys_ok',
                                'inspector_files_root_only', 'inspect_key_ok')] + list(files.values())
    if True in access or (value['result'] != 'NOT_ROOT' and False in state):
        status = 'ATTENTION'
    elif (value['result'] == 'CHECKED' and value['runuser_ok'] is True and access == [False] * 6
          and state == [True] * len(state)):
        status = 'SAFE'
    else:
        status = 'INCOMPLETE'
    return dict({k: value[k] for k in FIELDS - {'version', 'nonce', 'euid'}}, status=status)


def collect(api, env):
    install.context_ready(env, WORKFLOW)
    nonce = secrets.token_hex(16)
    result = project_remote(install.admin_ssh(api, env, remote_program(nonce), SSH_SECONDS), nonce)
    return dict(result, resource='hostinger:srv1687281', domain='jsmjapan.com', writes_performed=False,
                control_sha=env['GITHUB_SHA'],
                workflow_run_url='https://github.com/' + REPO + '/actions/runs/' + env['GITHUB_RUN_ID'])


def main():
    def expired(*_):
        raise Refused('OVERALL_DEADLINE')
    try:
        if len(sys.argv) != 1:
            raise Refused('NO_ARGUMENTS_ACCEPTED')
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, 400)
        result = collect(Api(), os.environ)
        result['verified_at_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
        print(json.dumps(result, sort_keys=True))
        return 0 if result['status'] == 'SAFE' else 1
    except Exception as error:
        reason = str(error) if isinstance(error, (Refused, transport.Refused)) else 'VERIFY_REJECTED'
        print(json.dumps(dict(status='BLOCKED', reason=reason, writes_performed=False), sort_keys=True))
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == '__main__':
    raise SystemExit(main())
