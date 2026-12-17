#!/usr/bin/env python3
"""#3584 (jsm-storefront): one-shot READ-ONLY root-side check that jsm-inspect cannot write into the PROD site.

Why: run 50037589156 of prod-inspect-verify-3584 answered INCOMPLETE: release key and sudo are closed, the install is
intact, but both find -writable passes run AS jsm-inspect hit their time limits on the large site tree. This button
answers the remaining question from the root side, without acting as the user, with a much larger time limit.

Same admin route as the other inspect buttons (owner/main environment policy, admin key, exact host pin,
root@EXPECTED_IP, bounded output; shared install.admin_ssh). One fixed Python capsule on stdin, which writes NO files.
Whole tree of both site roots, node_modules and vendor included, one file system (-xdev), at idle I/O and lowest CPU
priority, in two time-limited passes:

1. Permissions: find <back> <front> -xdev ! -type l ( -perm -0002 -o -uid <jsm-inspect uid> -o -gid <its primary
   gid> ) -print -quit (numeric ids from pwd, so find does no name lookups). Symlinks are skipped because their mode is always 0777 and says nothing about the target.
   Owner or group jsm-inspect counts as a finding even without a write bit (the owner can chmod).
2. ACL: a walk of the same trees reading the system.posix_acl_access extended attribute of every entry and decoding
   it; a named user entry for jsm-inspect's uid or a named group entry for its gid that carries the write bit is a
   finding (the ACL mask is ignored, which can only over-report). Chosen over getfacl so the answer does not depend on
   the acl package being installed and needs no text parsing; the same pass stays on one file system and does not
   follow symlinks.

Any timeout or error leaves that pass as null and the answer INCOMPLETE; a finding gives ATTENTION; only "both passes
finished, nothing found" gives SAFE. The public log carries booleans, codes and an entry count only — never paths.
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
from prod_inspect_verify_3584 import SITE_ROOTS, USER  # noqa: E402
from hostinger_preflight import Api, REPO  # noqa: E402

VERSION = 'jsm-prod-inspect-site-write-v1'
WORKFLOW = '.github/workflows/prod-inspect-site-write-3584.yml'
PERM_SECONDS = 420      # pass 1, find
ACL_SECONDS = 420       # pass 2, ACL walk
CAPSULE_BUDGET = 900    # both passes with margins
SSH_SECONDS = 930
OVERALL_SECONDS = 960   # job timeout in the workflow is 20 minutes
RESULTS = {'CHECKED', 'INCOMPLETE', 'NO_USER', 'NOT_ROOT'}
BOOLS = ('user_present', 'site_roots_present', 'perm_writable', 'perm_find_timed_out', 'acl_grants_write',
         'acl_scan_timed_out', 'acl_scan_errors')
FIELDS = {'version', 'nonce', 'euid', 'result', 'acl_entries_scanned'} | set(BOOLS)

CAPSULE = r'''import json,os,pwd,stat,struct,subprocess,time
START=time.monotonic()
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
out={b:None for b in BOOLS}
out.update(version=VERSION,nonce=NONCE,euid=os.geteuid(),acl_entries_scanned=0)
def finish(result):
    out['result']=result
    print(json.dumps(out,sort_keys=True))
    raise SystemExit
if os.geteuid()!=0:
    finish('NOT_ROOT')
try:
    user=pwd.getpwnam(USER)
    out['user_present']=True
except KeyError:
    out['user_present']=False
    finish('NO_USER')
roots=all(os.path.isdir(r) and not os.path.islink(r) for r in ROOTS)
out['site_roots_present']=roots
if not roots:
    finish('INCOMPLETE')
try:
    os.nice(19)
    subprocess.run(['ionice','-c3','-p',str(os.getpid())],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,timeout=10,env=ENV)
except (OSError,subprocess.SubprocessError):
    pass
# pass 1: permissions and ownership, whole tree, one file system
argv=['/usr/bin/timeout','-k','10',str(PERM),'find']+ROOTS+['-xdev','!','-type','l','(','-perm','-0002','-o','-uid',
      str(user.pw_uid),'-o','-gid',str(user.pw_gid),')','-print','-quit']
try:
    done=subprocess.run(argv,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                        timeout=PERM+20,env=ENV)
    code,found=done.returncode,bool(done.stdout.strip())
except subprocess.TimeoutExpired:
    code,found='TIMEOUT',False
except OSError:
    code,found='MISSING',False
out['perm_find_timed_out']=code in (124,137,'TIMEOUT')
out['perm_writable']=True if found else (False if code==0 else None)
# pass 2: POSIX access ACLs (system.posix_acl_access, version 2; tag ACL_USER=2, ACL_GROUP=8; perm write=2)
def grants(blob):
    if len(blob)<4 or (len(blob)-4)%8 or struct.unpack_from('<I',blob,0)[0]!=2:
        raise ValueError
    for at in range(4,len(blob),8):
        tag,perm,ident=struct.unpack_from('<HHI',blob,at)
        if perm&2 and ((tag==2 and ident==user.pw_uid) or (tag==8 and ident==user.pw_gid)):
            return True
    return False
deadline=START+min(BUDGET,(time.monotonic()-START)+ACL)
hit,errors,timed,count=False,False,False,0
def failed(_):
    global errors
    errors=True
for root in ROOTS:
    device=os.lstat(root).st_dev
    for folder,dirs,files in os.walk(root,onerror=failed):
        if time.monotonic()>deadline:
            timed=True
            break
        keep=[]
        for name in dirs:
            try:
                if os.lstat(os.path.join(folder,name)).st_dev==device:
                    keep.append(name)
            except OSError:
                errors=True
        dirs[:]=keep
        for name in ([''] if folder==root else [])+dirs+files:
            path=os.path.join(folder,name) if name else folder
            count+=1
            try:
                info=os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    continue
                blob=os.getxattr(path,'system.posix_acl_access',follow_symlinks=False)
            except OSError as error:
                if error.errno not in (61,95):  # ENODATA: no ACL; EOPNOTSUPP: file system without ACL
                    errors=True
                continue
            try:
                hit=hit or grants(blob)
            except (ValueError,struct.error):
                errors=True
        if hit:
            break
    if timed or hit:
        break
out['acl_entries_scanned']=count
out['acl_scan_timed_out']=timed
out['acl_scan_errors']=errors
out['acl_grants_write']=True if hit else (None if timed or errors else False)
complete=(out['perm_writable'] is not None and out['acl_grants_write'] is not None)
finish('CHECKED' if complete else 'INCOMPLETE')
'''


def remote_program(nonce):
    if not re.fullmatch('[0-9a-f]{32}', nonce):
        raise Refused('NONCE_REQUIRED')
    if not all(re.fullmatch('/[A-Za-z0-9._/-]+', p) for p in SITE_ROOTS) or not re.fullmatch('[a-z][a-z0-9-]{1,31}', USER):
        raise Refused('FIXED_ABSOLUTE_PATHS_REQUIRED')
    header = (f'VERSION={VERSION!r}\nNONCE={nonce!r}\nUSER={USER!r}\nROOTS={list(SITE_ROOTS)!r}\n'
              f'PERM={PERM_SECONDS!r}\nACL={ACL_SECONDS!r}\nBUDGET={CAPSULE_BUDGET!r}\nBOOLS={list(BOOLS)!r}\n')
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
        if (type(value) is not dict or set(value) != FIELDS or value['version'] != VERSION or value['nonce'] != nonce
                or value['result'] not in RESULTS or type(value['euid']) is not int
                or (value['euid'] != 0) != (value['result'] == 'NOT_ROOT')
                or type(value['acl_entries_scanned']) is not int or not 0 <= value['acl_entries_scanned'] < 10 ** 9
                or any(value[k] is not None and type(value[k]) is not bool for k in BOOLS)):
            raise ValueError()
    except Exception:
        raise Refused('REMOTE_SCHEMA_NONCE_OR_ROOT_REJECTED') from None
    if value['perm_writable'] is True or value['acl_grants_write'] is True or value['user_present'] is False:
        status = 'ATTENTION'
    elif value['result'] == 'CHECKED' and value['perm_writable'] is False and value['acl_grants_write'] is False:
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
        signal.setitimer(signal.ITIMER_REAL, OVERALL_SECONDS)
        result = collect(Api(), os.environ)
        result['verified_at_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
        print(json.dumps(result, sort_keys=True))
        return 0 if result['status'] == 'SAFE' else 1
    except Exception as error:
        reason = str(error) if isinstance(error, (Refused, transport.Refused)) else 'SITE_WRITE_CHECK_REJECTED'
        print(json.dumps(dict(status='BLOCKED', reason=reason, writes_performed=False), sort_keys=True))
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == '__main__':
    raise SystemExit(main())
