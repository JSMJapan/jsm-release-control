#!/usr/bin/env python3
"""#3584 (jsm-storefront): one-shot READ-ONLY summary of WHY the site write check said ATTENTION.

Run 50045598309 of prod-inspect-site-write-3584 answered ATTENTION with perm_writable=true only (ACL, parents,
symlink targets and mounts clean, no timeouts), but by design it prints no paths, so it is unknown which objects
match and by which rule. This separate button (the reviewed yes/no button stays unchanged) walks the same trees with
the same rules as its permission pass and prints COUNTS only, plus a breakdown by folder relative to the site root,
at most two levels deep and at most MAX_BUCKETS lines; no file names and nothing deeper is printed.

Same admin route and launch conditions as the other inspect buttons (owner/main environment policy, admin key, exact
host pin, root@EXPECTED_IP, bounded output; shared install.admin_ssh). One fixed Python capsule on stdin that writes
NO files; it only lstat()s entries of both site roots (whole tree, node_modules/vendor and mounts included, symlinks
neither followed nor counted), at idle I/O and lowest CPU priority. A match is the permission-pass rule of the
yes/no button: o+w, owner = jsm-inspect, primary group = jsm-inspect (with or without g+w), or a supplementary group
of jsm-inspect with g+w. A timeout or walk error gives INCOMPLETE (counts so far are still printed, marked partial).

Public log: integers, fixed codes and bucket labels "back:<dir>[/<dir>]" / "front:..." whose components are folder
names relative to the site root (not file names), limited to [A-Za-z0-9._-]{1,40}; any other name prints as "*".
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

VERSION = 'jsm-prod-inspect-site-write-summary-v1'
WORKFLOW = '.github/workflows/prod-inspect-site-write-summary-3584.yml'
WALK_SECONDS = 840
CAPSULE_BUDGET = 870
SSH_SECONDS = 900
OVERALL_SECONDS = 960   # job timeout in the workflow is 20 minutes
MAX_BUCKETS = 20
LABELS = ('back', 'front')  # SITE_ROOTS order: back, front
RESULTS = {'CHECKED', 'INCOMPLETE', 'NO_USER', 'NOT_ROOT'}
COUNTERS = ('scanned', 'matched', 'world_writable', 'owner_user', 'group_user', 'group_user_gw', 'supplementary_gw',
            'files', 'dirs', 'other_types', 'world_writable_dirs', 'world_writable_dirs_sticky', 'other_buckets',
            'other_buckets_objects')
OWNERS = ('root', 'www-data', 'jsm-inspect', 'other')
BOOLS = ('user_present', 'site_roots_present', 'timed_out', 'walk_errors')
FIELDS = {'version', 'nonce', 'euid', 'result', 'counts', 'buckets', 'ww_owner', 'ww_group'} | set(BOOLS)
BUCKET = re.compile(r'(back|front):(\*|[A-Za-z0-9._-]{1,40})?(/(\*|[A-Za-z0-9._-]{1,40}))?')

CAPSULE = r'''import json,os,pwd,grp,re,stat,subprocess,time
START=time.monotonic()
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
SAFE_NAME=re.compile(r'[A-Za-z0-9._-]{1,40}')
out={b:None for b in BOOLS}
out.update(version=VERSION,nonce=NONCE,euid=os.geteuid(),counts={c:0 for c in COUNTERS},buckets={},
           ww_owner={o:0 for o in OWNERS},ww_group={o:0 for o in OWNERS})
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
UID,GID=user.pw_uid,user.pw_gid
GIDS=set(os.getgrouplist(USER,GID))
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
names={}
def who(ident,lookup):
    if ident not in names:
        try:
            name=lookup(ident)
        except (KeyError,OverflowError):
            name=''
        names[ident]=name
    name=names[ident]
    return name if name in ('root','www-data','jsm-inspect') else 'other'
c=out['counts']
buckets={}
errors,timed=False,False
deadline=START+min(BUDGET,WALK)
def failed(error):
    global errors
    if error.errno!=2:  # ENOENT: a cache file vanished during the walk
        errors=True
def label(index,parts):
    shown=[p if SAFE_NAME.fullmatch(p) else '*' for p in parts[:2]]
    return LABELS[index]+':'+'/'.join(shown)
for index,root in enumerate(ROOTS):
    for folder,dirs,files in os.walk(root,onerror=failed):
        if time.monotonic()>deadline:
            timed=True
            break
        rel=os.path.relpath(folder,root)
        folder_parts=[] if rel=='.' else rel.split(os.sep)
        for name in ([''] if folder==root else [])+dirs+files:
            path=os.path.join(folder,name) if name else folder
            try:
                info=os.lstat(path)
            except OSError as error:
                failed(error)
                continue
            mode=info.st_mode
            if stat.S_ISLNK(mode):
                continue
            c['scanned']+=1
            ww=bool(mode&0o002)
            owner=info.st_uid==UID
            group=info.st_gid==GID
            supp=info.st_gid in GIDS and info.st_gid!=GID and bool(mode&0o020)
            if not (ww or owner or group or supp):
                continue
            c['matched']+=1
            c['world_writable']+=ww
            c['owner_user']+=owner
            c['group_user']+=group
            c['group_user_gw']+=group and bool(mode&0o020)
            c['supplementary_gw']+=supp
            is_dir=stat.S_ISDIR(mode)
            if is_dir:
                c['dirs']+=1
            elif stat.S_ISREG(mode):
                c['files']+=1
            else:
                c['other_types']+=1
            if ww:
                out['ww_owner'][who(info.st_uid,lambda i:pwd.getpwuid(i).pw_name)]+=1
                out['ww_group'][who(info.st_gid,lambda i:grp.getgrgid(i).gr_name)]+=1
                if is_dir:
                    c['world_writable_dirs']+=1
                    c['world_writable_dirs_sticky']+=bool(mode&stat.S_ISVTX)
            # folder names only: a directory is filed under itself, a file under its folder; never a file name
            parts=folder_parts+([name] if is_dir and name else [])
            key=label(index,parts)
            buckets[key]=buckets.get(key,0)+1
    if timed:
        break
top=sorted(buckets.items(),key=lambda kv:(-kv[1],kv[0]))
out['buckets']=dict(top[:MAX_BUCKETS])
c['other_buckets']=max(0,len(top)-MAX_BUCKETS)
c['other_buckets_objects']=sum(n for _,n in top[MAX_BUCKETS:])
out['timed_out']=timed
out['walk_errors']=errors
finish('INCOMPLETE' if timed or errors else 'CHECKED')
'''


def remote_program(nonce):
    if not re.fullmatch('[0-9a-f]{32}', nonce):
        raise Refused('NONCE_REQUIRED')
    if (len(SITE_ROOTS) != len(LABELS) or not all(re.fullmatch('/[A-Za-z0-9._/-]+', p) for p in SITE_ROOTS)
            or not re.fullmatch('[a-z][a-z0-9-]{1,31}', USER)):
        raise Refused('FIXED_ABSOLUTE_PATHS_REQUIRED')
    header = (f'VERSION={VERSION!r}\nNONCE={nonce!r}\nUSER={USER!r}\nROOTS={list(SITE_ROOTS)!r}\n'
              f'LABELS={list(LABELS)!r}\nWALK={WALK_SECONDS!r}\nBUDGET={CAPSULE_BUDGET!r}\n'
              f'MAX_BUCKETS={MAX_BUCKETS!r}\nBOOLS={list(BOOLS)!r}\nCOUNTERS={list(COUNTERS)!r}\n'
              f'OWNERS={list(OWNERS)!r}\n')
    return (header + CAPSULE).encode('ascii')


def counter_map(value, keys):
    return (type(value) is dict and set(value) == set(keys)
            and all(type(v) is int and 0 <= v < 10 ** 10 for v in value.values()))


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
        buckets = value.get('buckets') if type(value) is dict else None
        if (type(value) is not dict or set(value) != FIELDS or value['version'] != VERSION or value['nonce'] != nonce
                or value['result'] not in RESULTS or type(value['euid']) is not int
                or (value['euid'] != 0) != (value['result'] == 'NOT_ROOT')
                or any(value[k] is not None and type(value[k]) is not bool for k in BOOLS)
                or not counter_map(value['counts'], COUNTERS)
                or not counter_map(value['ww_owner'], OWNERS) or not counter_map(value['ww_group'], OWNERS)
                or type(buckets) is not dict or len(buckets) > MAX_BUCKETS
                or not all(type(k) is str and BUCKET.fullmatch(k) for k in buckets)
                or not all(type(v) is int and 0 < v < 10 ** 10 for v in buckets.values())):
            raise ValueError()
    except Exception:
        raise Refused('REMOTE_SCHEMA_NONCE_OR_ROOT_REJECTED') from None
    if value['result'] == 'CHECKED':
        status = 'FOUND' if value['counts']['matched'] else 'NONE_FOUND'
    else:
        status = 'INCOMPLETE'
    result = {k: value[k] for k in FIELDS - {'version', 'nonce', 'euid'}}
    result['partial'] = value['result'] != 'CHECKED'
    return dict(result, status=status)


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
        print(json.dumps(result, sort_keys=True, indent=1))
        return 0 if result['status'] != 'INCOMPLETE' else 1
    except Exception as error:
        reason = str(error) if isinstance(error, (Refused, transport.Refused)) else 'SUMMARY_REJECTED'
        print(json.dumps(dict(status='BLOCKED', reason=reason, writes_performed=False), sort_keys=True))
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == '__main__':
    raise SystemExit(main())
