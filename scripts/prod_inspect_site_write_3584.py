#!/usr/bin/env python3
"""#3584 (jsm-storefront): one-shot READ-ONLY root-side check that jsm-inspect cannot write into the PROD site.

Why: run 50037589156 of prod-inspect-verify-3584 answered INCOMPLETE: release key and sudo are closed, the install is
intact, but both find -writable passes run AS jsm-inspect hit their time limits on the large site tree. This button
answers the remaining question from the root side, without acting as the user, with a much larger time limit.

Same admin route as the other inspect buttons (owner/main environment policy, admin key, exact host pin,
root@EXPECTED_IP, bounded output; shared install.admin_ssh). One fixed Python capsule on stdin, which writes NO files.
Whole tree of both site roots, node_modules and vendor included, and file systems mounted inside them as well (no
-xdev; mount points are counted for the log), at idle I/O and lowest CPU priority. "jsm-inspect can write" is judged
with its uid and ALL its groups (os.getgrouplist): owner or primary group of an entry counts even without a write bit
(the owner can chmod; primary group kept strict), a supplementary group counts with g+w, anyone counts with o+w.

0. Parents of the roots up to /: same rule (a sticky directory only when owned by the user) plus their access ACL;
   writing there allows renaming a site root away.
1. Permissions: find <back> <front> ! -type l ( -perm -0002 -o -uid U -o -gid G0 [-o -gid Gn -perm -0020 ...] )
   -print -quit, numeric ids. Symlinks are skipped because their mode is always 0777. A non-zero exit counts as an
   error unless every message is "No such file or directory" (cache files vanishing on a live site).
2. ACL: a walk of the same trees decoding system.posix_acl_access of every entry and system.posix_acl_default of
   every directory (a default entry is inherited by every new file there); a named user entry for the uid or a named
   group entry for any of the groups with the write bit is a finding, and in a default ACL also other::w and, when
   the directory's group is one of the user's groups, group::w (they become the mode of new files); the ACL mask is
   ignored (can only over-report).
   Chosen over getfacl so the answer does not depend on the acl package and needs no text parsing.
3. Symlinks leaving the site: the walk does not follow symlinks, but collects every distinct target outside the roots
   (realpath). Each target is then checked by the same rules — permissions included, since find did not see it —
   a directory target with its whole tree (symlinks inside it are not followed again), plus every parent of every
   target up to /. A dangling target counts if its nearest existing parent lets the user add an entry (sticky or not). More than MAX_TARGETS targets, an error or a
   timeout gives external_writable null and INCOMPLETE; a finding gives ATTENTION.

Any timeout or error leaves that part as null and the answer INCOMPLETE; a finding gives ATTENTION; only "all parts
finished, nothing found" gives SAFE. The public log carries booleans, codes and counts only — never paths.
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

VERSION = 'jsm-prod-inspect-site-write-v3'
WORKFLOW = '.github/workflows/prod-inspect-site-write-3584.yml'
PERM_SECONDS = 420      # pass 1, find
ACL_SECONDS = 420       # pass 2, ACL walk
CAPSULE_BUDGET = 900    # both passes with margins
SSH_SECONDS = 930
OVERALL_SECONDS = 960   # job timeout in the workflow is 20 minutes
RESULTS = {'CHECKED', 'INCOMPLETE', 'NO_USER', 'NOT_ROOT'}
BOOLS = ('user_present', 'site_roots_present', 'perm_writable', 'perm_find_timed_out', 'acl_grants_write',
         'acl_default_grants_write', 'acl_scan_timed_out', 'acl_scan_errors', 'parents_writable',
         'symlinks_leave_site', 'external_writable', 'external_limit_hit')
COUNTS = ('acl_entries_scanned', 'groups', 'other_fs_dirs', 'external_targets')
MAX_TARGETS = 100  # distinct symlink targets outside the site that are checked; more gives INCOMPLETE
FIELDS = {'version', 'nonce', 'euid', 'result'} | set(BOOLS) | set(COUNTS)

CAPSULE = r'''import json,os,pwd,stat,struct,subprocess,time
START=time.monotonic()
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
GONE=(2,)  # ENOENT: an entry vanished while walking a live site (cache files); not a failure
out={b:None for b in BOOLS}
out.update({c:0 for c in COUNTS})
out.update(version=VERSION,nonce=NONCE,euid=os.geteuid())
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
UID=user.pw_uid
GIDS=sorted(set(os.getgrouplist(USER,user.pw_gid)))  # primary and every supplementary group
out['groups']=len(GIDS)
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
def mode_writable(info):
    # owner: always (an owner may change the mode); primary group: always (conservative); other groups: with g+w
    return bool(info.st_mode&0o002 or info.st_uid==UID or info.st_gid==user.pw_gid
                or (info.st_gid in GIDS and info.st_mode&0o020))
def grants(blob,default_gid=None):
    # system.posix_acl_* version 2: entries <tag u16, perm u16, id u32>; ACL_USER=2, ACL_GROUP=8, ACL_GROUP_OBJ=4,
    # ACL_OTHER=0x20; write=2. In a DEFAULT ACL (default_gid = the directory's group) other::w and, when the
    # directory's group is one of the user's groups, group::w are inherited by new files as mode bits that the
    # permission pass cannot see yet (a default other::rw- gives a new file 0646); in an access ACL they are the mode
    # bits themselves and pass 1 sees them.
    if len(blob)<4 or (len(blob)-4)%8 or struct.unpack_from('<I',blob,0)[0]!=2:
        raise ValueError
    for at in range(4,len(blob),8):
        tag,perm,ident=struct.unpack_from('<HHI',blob,at)
        if perm&2 and ((tag==2 and ident==UID) or (tag==8 and ident in GIDS)
                       or (default_gid is not None and (tag==0x20 or (tag==4 and default_gid in GIDS)))):
            return True
    return False
def acl(path,name,default_gid=None):
    try:
        return grants(os.getxattr(path,name,follow_symlinks=False),default_gid),False
    except OSError as error:
        return False,error.errno not in (61,95)+GONE  # ENODATA: no ACL; EOPNOTSUPP: file system without ACL
    except (ValueError,struct.error):
        return False,True
def chain(path):
    folders=[]
    folder=os.path.dirname(path)
    while True:
        folders.append(folder)
        if folder=='/':
            return folders
        folder=os.path.dirname(folder)
def parents_check(folders):
    # whoever can write into a parent can move the entry below it aside; a sticky directory (like /tmp) lets others
    # add entries, but not move entries they do not own
    hit,bad=False,False
    for folder in sorted(set(folders)):
        try:
            info=os.lstat(folder)
            hit=hit or info.st_uid==UID or (mode_writable(info) and not info.st_mode&stat.S_ISVTX)
        except OSError as error:
            bad=bad or error.errno not in GONE  # a missing folder above a dangling target: its parent decides
            continue
        found,problem=acl(folder,'system.posix_acl_access')
        hit,bad=hit or found,bad or problem
    return hit,bad
# parents of the roots up to /
hit,bad=parents_check([f for r in ROOTS for f in chain(r)])
out['parents_writable']=True if hit else (None if bad else False)
# pass 1: permissions and ownership with find, whole tree, other file systems inside the site included
expr=['(','-perm','-0002','-o','-uid',str(UID),'-o','-gid',str(user.pw_gid)]
for gid in GIDS:
    if gid!=user.pw_gid:
        expr+=['-o','-gid',str(gid),'-perm','-0020']
argv=['/usr/bin/timeout','-k','10',str(PERM),'find']+ROOTS+['!','-type','l']+expr+[')','-print','-quit']
try:
    done=subprocess.run(argv,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                        timeout=PERM+20,env=ENV)
    code,found=done.returncode,bool(done.stdout.strip())
    # find exits 1 also when a cache file vanished under it; only that kind of message is harmless
    lines=[line for line in done.stderr.splitlines() if line]
    vanished=code==1 and bool(lines) and all(line.endswith(b': No such file or directory') for line in lines)
except subprocess.TimeoutExpired:
    code,found,vanished='TIMEOUT',False,False
except OSError:
    code,found,vanished='MISSING',False,False
out['perm_find_timed_out']=code in (124,137,'TIMEOUT')
out['perm_writable']=True if found else (False if code==0 or vanished else None)
# pass 2: access ACLs on every entry and default ACLs on every directory; same trees, symlinks not followed.
# Symlinks whose target lies outside the site roots are collected; afterwards each target is checked with the same
# rules (and permissions, since find did not see it), a directory target with its whole tree, plus the target's
# parents up to /. Symlinks inside an outside tree are not followed again (one level). Too many targets: INCOMPLETE.
deadline=START+min(BUDGET,(time.monotonic()-START)+ACL)
errors,timed,count,other=False,False,0,0
targets=set()
inside=[os.path.realpath(r) for r in ROOTS]
def failed(error):
    global errors
    if error.errno not in GONE:
        errors=True
def check_entry(path,info,modes,sink):
    if modes and mode_writable(info):
        sink['mode']=True
    found,bad=acl(path,'system.posix_acl_access')
    sink['acl']=sink['acl'] or found
    if stat.S_ISDIR(info.st_mode):
        found,more=acl(path,'system.posix_acl_default',info.st_gid)
        sink['default'],bad=sink['default'] or found,bad or more
    if bad:
        failed(OSError(5,'acl'))
def walk(root,modes,collect,sink):
    global timed,count,other
    for folder,dirs,files in os.walk(root,onerror=failed):
        if time.monotonic()>deadline:
            timed=True
            return
        try:
            device=os.lstat(folder).st_dev
        except OSError as error:
            failed(error)
            continue
        for name in ([''] if folder==root else [])+dirs+files:
            path=os.path.join(folder,name) if name else folder
            count+=1
            try:
                info=os.lstat(path)
            except OSError as error:
                failed(error)
                continue
            if stat.S_ISLNK(info.st_mode):
                if collect:
                    target=os.path.realpath(path)
                    if not any(target==r or target.startswith(r+'/') for r in inside):
                        targets.add(target)
                continue
            if stat.S_ISDIR(info.st_mode) and info.st_dev!=device:
                other+=1  # a mount point: walked as well, counted for the log
            check_entry(path,info,modes,sink)
        if any(sink.values()):
            return
site={'mode':False,'acl':False,'default':False}
for root in ROOTS:
    walk(root,False,True,site)
    if timed or any(site.values()):
        break
out['symlinks_leave_site']=bool(targets)
out['external_targets']=min(len(targets),10**6)
out['external_limit_hit']=len(targets)>MAX_TARGETS
outer={'mode':False,'acl':False,'default':False}
outer_bad=out['external_limit_hit']
if targets and not outer_bad and not timed and not any(site.values()):
    hit,bad=parents_check([f for t in targets for f in chain(t)])
    outer['mode'],outer_bad=hit,bad
    for target in sorted(targets):
        if any(outer.values()) or timed:
            break
        try:
            info=os.lstat(target)
        except OSError as error:
            if error.errno not in GONE:
                outer_bad=True
                continue
            # dangling: whoever can add an entry to its nearest existing parent can create it; a sticky directory
            # does not prevent creating a new entry, so the sticky exception does not apply here
            folder=os.path.dirname(target)
            while not os.path.isdir(folder):
                folder=os.path.dirname(folder)
            try:
                found=mode_writable(os.lstat(folder))
            except OSError:
                found,outer_bad=False,True
            more,problem=acl(folder,'system.posix_acl_access')
            outer['mode'],outer_bad=outer['mode'] or found or more,outer_bad or problem
            continue
        if stat.S_ISDIR(info.st_mode):
            walk(target,True,False,outer)
        else:
            check_entry(target,info,True,outer)
out['acl_entries_scanned']=count
out['other_fs_dirs']=other
out['acl_scan_timed_out']=timed
out['acl_scan_errors']=errors
unknown=timed or errors
out['acl_grants_write']=True if site['acl'] else (None if unknown else False)
out['acl_default_grants_write']=True if site['default'] else (None if unknown else False)
out['external_writable']=(True if any(outer.values()) else
                          None if (outer_bad or unknown) and targets else False)
complete=all(out[k] is not None for k in ('perm_writable','acl_grants_write','acl_default_grants_write',
                                           'parents_writable','external_writable'))
finish('CHECKED' if complete else 'INCOMPLETE')
'''


def remote_program(nonce):
    if not re.fullmatch('[0-9a-f]{32}', nonce):
        raise Refused('NONCE_REQUIRED')
    if not all(re.fullmatch('/[A-Za-z0-9._/-]+', p) for p in SITE_ROOTS) or not re.fullmatch('[a-z][a-z0-9-]{1,31}', USER):
        raise Refused('FIXED_ABSOLUTE_PATHS_REQUIRED')
    header = (f'VERSION={VERSION!r}\nNONCE={nonce!r}\nUSER={USER!r}\nROOTS={list(SITE_ROOTS)!r}\n'
              f'PERM={PERM_SECONDS!r}\nACL={ACL_SECONDS!r}\nBUDGET={CAPSULE_BUDGET!r}\nBOOLS={list(BOOLS)!r}\n'
              f'COUNTS={list(COUNTS)!r}\nMAX_TARGETS={MAX_TARGETS!r}\n')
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
                or any(type(value[k]) is not int or not 0 <= value[k] < 10 ** 9 for k in COUNTS)
                or any(value[k] is not None and type(value[k]) is not bool for k in BOOLS)):
            raise ValueError()
    except Exception:
        raise Refused('REMOTE_SCHEMA_NONCE_OR_ROOT_REJECTED') from None
    findings = [value[k] for k in ('perm_writable', 'acl_grants_write', 'acl_default_grants_write', 'parents_writable',
                                   'external_writable')]
    if True in findings or value['user_present'] is False:
        status = 'ATTENTION'
    elif value['result'] == 'CHECKED' and findings == [False] * 5:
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
