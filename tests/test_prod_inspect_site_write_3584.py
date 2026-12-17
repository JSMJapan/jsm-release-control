import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/prod_inspect_site_write_3584.py'
NONCE = 'e' * 32
KNOWN = 'test-only-host-pin\n'
FAKE_UID, FAKE_GID = 4242, 4243  # ids nobody owns in the test tree


def acl(*entries):
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', tag, perm, ident) for tag, perm, ident in entries)


BASE = [(1, 6, 0xFFFFFFFF), (4, 4, 0xFFFFFFFF), (0x20, 4, 0xFFFFFFFF)]  # user::rw- group::r-- other::r--


class SiteWriteTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        spec = importlib.util.spec_from_file_location('prod_inspect_site_write_3584', SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def context(self, **extra):
        env = dict(GITHUB_REPOSITORY='JSMJapan/jsm-release-control', GITHUB_ACTOR='JSMJapan',
                   GITHUB_TRIGGERING_ACTOR='JSMJapan', GITHUB_REF='refs/heads/main',
                   GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1',
                   GITHUB_SERVER_URL='https://github.com', GITHUB_API_URL='https://api.github.com',
                   GITHUB_SHA='a' * 40, GITHUB_WORKFLOW_SHA='a' * 40, GITHUB_RUN_ID='123',
                   GITHUB_WORKFLOW_REF='JSMJapan/jsm-release-control/.github/workflows/prod-inspect-site-write-3584.yml@refs/heads/main',
                   APACHE_BOOTSTRAP_ADMIN_SSH_KEY='dummy-key', APACHE_BOOTSTRAP_KNOWN_HOSTS=KNOWN)
        env.update(extra)
        return env

    def api(self, protected=True):
        fixtures = [dict(full_name='JSMJapan/jsm-release-control', private=False),
                    dict(can_admins_bypass=False, protection_rules=[dict(type='required_reviewers',
                         prevent_self_review=False, reviewers=[dict(type='User', reviewer=dict(login='JSMJapan'))])] if protected else [],
                         deployment_branch_policy=dict(protected_branches=False, custom_branch_policies=True)),
                    dict(total_count=1, branch_policies=[dict(name='main', type='branch')])]
        calls = []

        class Api:
            def get_json(inner, host, path, token=None):
                calls.append((host, path, token))
                return fixtures[len(calls) - 1]
        return Api(), calls

    # ---------- static guarantees

    def test_no_new_server_address_literal(self):
        self.assertNotRegex(SCRIPT.read_text(), r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')

    def test_same_user_and_roots_as_installer(self):
        text = (ROOT / 'ops/inspect-2946/install.sh').read_text()
        value = lambda name: re.search('^' + name + "=(.*)$", text, re.M).group(1)
        self.assertEqual(value('USER_NAME'), self.module.USER)
        self.assertEqual((value('BACK'), value('FRONT')), self.module.SITE_ROOTS)

    def test_capsule_has_no_write_operations(self):
        capsule = self.module.CAPSULE
        for word in ('install', "'mv'", 'chmod', 'chown', 'unlink', 'remove', 'rename', 'mkdir', 'mkdtemp', 'rmtree',
                     'useradd', 'usermod', 'uninstall', 'open(', 'write(', 'tempfile', 'setxattr', 'removexattr',
                     'setfacl', 'runuser', 'sudo', '-delete', '-exec', '-fprint', '-prune'):
            self.assertNotIn(word, capsule, word)

    def test_budgets(self):
        m = self.module
        self.assertLessEqual(m.PERM_SECONDS + 20 + m.ACL_SECONDS + 10 + 10, m.CAPSULE_BUDGET)
        self.assertLess(m.CAPSULE_BUDGET, m.SSH_SECONDS)
        self.assertLess(m.SSH_SECONDS, m.OVERALL_SECONDS)
        workflow = json.loads((ROOT / m.WORKFLOW).read_text())
        self.assertGreater(workflow['jobs']['site_write']['timeout-minutes'] * 60, m.OVERALL_SECONDS)
        self.assertEqual(workflow['jobs']['site_write']['steps'][1]['run'],
                         'python3 -I -B scripts/prod_inspect_site_write_3584.py')

    # ---------- the capsule against a real temporary tree

    def tree(self, folder):
        base = Path(folder)
        roots = []
        for name in ('back', 'front'):
            r = base / name
            for sub in ('src', 'vendor/pkg', 'node_modules/pkg'):
                (r / sub).mkdir(parents=True)
                (r / sub / 'f.txt').write_text('x')
                (r / sub / 'f.txt').chmod(0o644)
            for d in [r] + [p for p in r.rglob('*') if p.is_dir()]:
                d.chmod(0o755)
            (r / 'src/link').symlink_to('f.txt')  # mode 0777, must not count
            roots.append(str(r))
        return base, tuple(roots)

    def run_capsule(self, change=None, euid=0, user=True, xattrs=None, find_answer=None, acl_seconds=None,
                    uid=FAKE_UID, gid=FAKE_GID, extra_groups=(), devices=None):
        seen = []
        real_run = subprocess.run
        with tempfile.TemporaryDirectory() as folder:
            base, roots = self.tree(folder)
            if change:
                change(base)

            def fake_run(argv, **kw):
                seen.append(argv)
                if argv[0] == 'ionice':
                    return subprocess.CompletedProcess(argv, 0, b'', b'')
                if find_answer is not None:
                    if find_answer == 'TIMEOUT':
                        raise subprocess.TimeoutExpired(argv, kw['timeout'])
                    code, out, err = (tuple(find_answer) + (b'',))[:3]
                    return subprocess.CompletedProcess(argv, code, out, err)
                return real_run(argv, **kw)

            def fake_user(name):
                if not user or name != self.module.USER:
                    raise KeyError(name)
                return types.SimpleNamespace(pw_uid=uid, pw_gid=gid)
            real_getxattr, real_lstat = os.getxattr, os.lstat

            def fake_getxattr(path, attr, follow_symlinks=True):
                self.assertFalse(follow_symlinks)
                self.assertIn(attr, ('system.posix_acl_access', 'system.posix_acl_default'))
                for key, blob in (xattrs or {}).items():
                    suffix, name = key if isinstance(key, tuple) else (key, 'system.posix_acl_access')
                    if str(path).endswith(suffix) and attr == name:
                        if isinstance(blob, OSError):
                            raise blob
                        return blob
                try:
                    return real_getxattr(path, attr, follow_symlinks=False)
                except OSError as error:
                    raise OSError(61, 'no data') from error

            def fake_lstat(path, *a, **kw):
                info = real_lstat(path, *a, **kw)
                for part, device in (devices or {}).items():
                    if part in str(path):
                        values = list(info[:10])
                        values[2] = device
                        return os.stat_result(values)
                return info
            before = sorted((str(p), p.lstat().st_mode) for p in base.rglob('*'))
            out = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(self.module, 'SITE_ROOTS', roots))
                if acl_seconds is not None:
                    stack.enter_context(patch.object(self.module, 'ACL_SECONDS', acl_seconds))
                program = self.module.remote_program(NONCE)
                stack.enter_context(patch.object(os, 'geteuid', return_value=euid))
                stack.enter_context(patch.object(os, 'nice', return_value=19))
                stack.enter_context(patch.object(os, 'getxattr', side_effect=fake_getxattr))
                stack.enter_context(patch.object(os, 'getgrouplist', return_value=[gid, *extra_groups]))
                if devices:
                    stack.enter_context(patch.object(os, 'lstat', side_effect=fake_lstat))
                stack.enter_context(patch.object(subprocess, 'run', side_effect=fake_run))
                stack.enter_context(patch.object(pwd, 'getpwnam', side_effect=fake_user))
                stack.enter_context(contextlib.redirect_stdout(out))
                try:
                    exec(compile(program, '<capsule>', 'exec'), {'__name__': 'capsule'})
                except SystemExit:
                    pass
            self.assertEqual(sorted((str(p), p.lstat().st_mode) for p in base.rglob('*')), before)  # nothing changed
        return out.getvalue(), seen

    def status(self, raw):
        return self.module.project_remote(raw.encode(), NONCE)['status']

    def test_clean_tree_is_safe_and_whole_tree_is_scanned(self):
        raw, seen = self.run_capsule()
        value = json.loads(raw)
        self.assertEqual((value['result'], value['perm_writable'], value['acl_grants_write']), ('CHECKED', False, False))
        self.assertEqual((value['perm_find_timed_out'], value['acl_scan_timed_out'], value['acl_scan_errors']),
                         (False, False, False))
        self.assertEqual((value['acl_default_grants_write'], value['parents_writable'], value['symlinks_leave_site']),
                         (False, False, False))
        self.assertEqual((value['external_writable'], value['external_limit_hit'], value['external_targets']),
                         (False, False, 0))
        self.assertEqual((value['groups'], value['other_fs_dirs']), (1, 0))
        self.assertEqual(value['acl_entries_scanned'], 2 * (1 + 5 + 3 + 1))  # roots, dirs, files, symlinks
        self.assertEqual(self.status(raw), 'SAFE')
        self.assertNotIn('/', raw)
        find = [a for a in seen if a[0] == '/usr/bin/timeout'][0]
        self.assertEqual(find[:5], ['/usr/bin/timeout', '-k', '10', str(self.module.PERM_SECONDS), 'find'])
        self.assertEqual(find[7:], ['!', '-type', 'l', '(', '-perm', '-0002', '-o', '-uid', str(FAKE_UID), '-o',
                                    '-gid', str(FAKE_GID), ')', '-print', '-quit'])
        self.assertNotIn('-prune', find)  # vendor and node_modules included
        self.assertNotIn('-xdev', find)  # file systems mounted inside the site included
        self.assertEqual(seen[0][:3], ['ionice', '-c3', '-p'])

    def test_world_writable_anywhere_including_vendor(self):
        for where in ('back/src/f.txt', 'front/vendor/pkg/f.txt', 'back/node_modules/pkg', 'front'):
            with self.subTest(where=where):
                raw, _ = self.run_capsule(change=lambda base: (base / where).chmod(0o777 if (base / where).is_dir() else 0o666))
                value = json.loads(raw)
                self.assertIs(value['perm_writable'], True)
                self.assertEqual(self.status(raw), 'ATTENTION')
                self.assertNotIn('vendor', raw)

    def test_owner_or_group_counts(self):
        mine = os.getuid(), os.getgid()  # the test tree belongs to the runner: pretend jsm-inspect is the runner
        raw, _ = self.run_capsule(uid=mine[0])
        self.assertIs(json.loads(raw)['perm_writable'], True)
        raw, _ = self.run_capsule(gid=mine[1])
        self.assertIs(json.loads(raw)['perm_writable'], True)
        self.assertEqual(self.status(raw), 'ATTENTION')

    def test_find_timeout_or_error_is_incomplete(self):
        for answer in ('TIMEOUT', (124, b''), (137, b''), (1, b''), (2, b'')):
            with self.subTest(answer=answer):
                raw, _ = self.run_capsule(find_answer=answer)
                value = json.loads(raw)
                self.assertIsNone(value['perm_writable'])
                self.assertEqual(value['perm_find_timed_out'], answer in ('TIMEOUT', (124, b''), (137, b'')))
                self.assertEqual((value['result'], self.status(raw)), ('INCOMPLETE', 'INCOMPLETE'))
        raw, _ = self.run_capsule(find_answer=(1, b'', b"find: '/s/cache/a': No such file or directory\n"))
        self.assertEqual((json.loads(raw)['perm_writable'], self.status(raw)), (False, 'SAFE'))  # vanished cache file
        raw, _ = self.run_capsule(find_answer=(1, b'', b"find: '/s/cache/a': No such file or directory\n"
                                                       b"find: '/s/x': Permission denied\n"))
        self.assertIsNone(json.loads(raw)['perm_writable'])
        raw, _ = self.run_capsule(find_answer=(124, b'/var/www/x\n'))
        self.assertEqual((json.loads(raw)['perm_writable'], self.status(raw)), (True, 'ATTENTION'))

    def test_acl_named_user_or_group_with_write(self):
        cases = {
            'user write': (acl(*BASE[:1], (2, 6, FAKE_UID), *BASE[1:], (0x10, 6, 0xFFFFFFFF)), True),
            'group write': (acl(*BASE, (8, 2, FAKE_GID), (0x10, 6, 0xFFFFFFFF)), True),
            'user read only': (acl(*BASE[:1], (2, 4, FAKE_UID), *BASE[1:], (0x10, 6, 0xFFFFFFFF)), False),
            'other user write': (acl(*BASE[:1], (2, 6, 7), *BASE[1:], (0x10, 6, 0xFFFFFFFF)), False),
        }
        for name, (blob, expected) in cases.items():
            with self.subTest(name=name):
                raw, _ = self.run_capsule(xattrs={'front/vendor/pkg/f.txt': blob})
                value = json.loads(raw)
                self.assertIs(value['acl_grants_write'], expected)
                self.assertEqual(self.status(raw), 'ATTENTION' if expected else 'SAFE')
        raw, _ = self.run_capsule(xattrs={'back/node_modules': acl(*BASE, (8, 7, FAKE_GID))})
        self.assertIs(json.loads(raw)['acl_grants_write'], True)  # a directory's ACL counts too

    def test_acl_errors_and_timeout_are_incomplete(self):
        for name, xattrs in (('garbage', {'back/src/f.txt': b'\x01\x02\x03'}), ('version', {'back/src/f.txt': acl()[:0] + struct.pack('<I', 1)}),
                             ('io error', {'back/src/f.txt': OSError(5, 'io')})):
            with self.subTest(name=name):
                raw, _ = self.run_capsule(xattrs=xattrs)
                value = json.loads(raw)
                self.assertEqual((value['acl_scan_errors'], value['acl_grants_write']), (True, None))
                self.assertEqual(self.status(raw), 'INCOMPLETE')
        raw, _ = self.run_capsule(xattrs={'back/src/f.txt': OSError(2, 'vanished')})
        self.assertEqual(self.status(raw), 'SAFE')  # a cache file disappearing during the walk is not an error
        raw, _ = self.run_capsule(xattrs={'back/src/f.txt': OSError(95, 'not supported')})
        self.assertEqual(self.status(raw), 'SAFE')  # file system without ACL support: nothing to grant
        raw, _ = self.run_capsule(acl_seconds=-1)
        value = json.loads(raw)
        self.assertEqual((value['acl_scan_timed_out'], value['acl_grants_write'], self.status(raw)), (True, None, 'INCOMPLETE'))

    def test_supplementary_groups_count(self):
        runner_gid = os.getgid()  # the test tree's group; pretend jsm-inspect is in it as a supplementary group
        raw, _ = self.run_capsule(extra_groups=(runner_gid,))
        value = json.loads(raw)
        self.assertEqual((value['groups'], value['perm_writable'], self.status(raw)), (2, False, 'SAFE'))  # no g+w
        raw, seen = self.run_capsule(extra_groups=(runner_gid,), change=lambda b: (b / 'front/vendor/pkg/f.txt').chmod(0o664))
        self.assertEqual((json.loads(raw)['perm_writable'], self.status(raw)), (True, 'ATTENTION'))
        find = [a for a in seen if a[0] == '/usr/bin/timeout'][0]
        self.assertIn(['-gid', str(runner_gid), '-perm', '-0020'], [find[i:i + 4] for i in range(len(find))])
        raw, _ = self.run_capsule(extra_groups=(777,), xattrs={'back/src/f.txt': acl(*BASE, (8, 2, 777))})
        self.assertEqual((json.loads(raw)['acl_grants_write'], self.status(raw)), (True, 'ATTENTION'))

    def test_default_acl_on_directory(self):
        raw, _ = self.run_capsule(xattrs={('back/vendor', 'system.posix_acl_default'): acl(*BASE, (2, 7, FAKE_UID))})
        value = json.loads(raw)
        self.assertEqual((value['acl_default_grants_write'], value['acl_grants_write']), (True, False))
        self.assertEqual(self.status(raw), 'ATTENTION')
        raw, _ = self.run_capsule(xattrs={('back/vendor', 'system.posix_acl_default'): acl(*BASE, (8, 4, FAKE_GID))})
        self.assertEqual(self.status(raw), 'SAFE')  # read only

    def test_default_acl_other_and_group_obj_write(self):
        # default other::rw- makes every new file 0646 (checked on the kernel by review 2): ATTENTION
        other_rw = acl((1, 6, 0xFFFFFFFF), (4, 4, 0xFFFFFFFF), (0x20, 6, 0xFFFFFFFF))
        raw, _ = self.run_capsule(xattrs={('back/vendor', 'system.posix_acl_default'): other_rw})
        value = json.loads(raw)
        self.assertEqual((value['acl_default_grants_write'], self.status(raw)), (True, 'ATTENTION'))
        # the same entries in an ACCESS acl are the mode bits pass 1 already sees: not an ACL finding
        raw, _ = self.run_capsule(xattrs={'back/vendor': other_rw})
        self.assertIs(json.loads(raw)['acl_grants_write'], False)
        group_rw = acl((1, 6, 0xFFFFFFFF), (4, 6, 0xFFFFFFFF), (0x20, 4, 0xFFFFFFFF))
        runner_gid = os.getgid()  # the folder's group in the test tree
        raw, _ = self.run_capsule(extra_groups=(runner_gid,),
                                  xattrs={('back/vendor', 'system.posix_acl_default'): group_rw})
        self.assertEqual((json.loads(raw)['acl_default_grants_write'], self.status(raw)), (True, 'ATTENTION'))
        raw, _ = self.run_capsule(xattrs={('back/vendor', 'system.posix_acl_default'): group_rw})
        self.assertEqual((json.loads(raw)['acl_default_grants_write'], self.status(raw)), (False, 'SAFE'))  # not his group
        read_only = acl((1, 6, 0xFFFFFFFF), (4, 4, 0xFFFFFFFF), (0x20, 4, 0xFFFFFFFF))
        raw, _ = self.run_capsule(extra_groups=(runner_gid,),
                                  xattrs={('back/vendor', 'system.posix_acl_default'): read_only})
        self.assertEqual(self.status(raw), 'SAFE')
        raw, _ = self.run_capsule(change=lambda b: self.shared(b),
                                  xattrs={('outside/shared', 'system.posix_acl_default'): other_rw})
        self.assertEqual((json.loads(raw)['external_writable'], self.status(raw)), (True, 'ATTENTION'))

    def test_other_file_system_inside_site_is_walked_and_counted(self):
        raw, _ = self.run_capsule(devices={'back/vendor': 987654},
                                  xattrs={'back/vendor/pkg/f.txt': acl(*BASE, (2, 2, FAKE_UID))})
        value = json.loads(raw)
        self.assertEqual((value['other_fs_dirs'], value['acl_grants_write'], self.status(raw)), (1, True, 'ATTENTION'))
        raw, _ = self.run_capsule(devices={'back/vendor': 987654})
        value = json.loads(raw)
        self.assertEqual((value['other_fs_dirs'], self.status(raw)), (1, 'SAFE'))
        self.assertEqual(value['acl_entries_scanned'], 20)  # the mounted part was walked, not skipped

    def test_parents_of_roots(self):
        raw, _ = self.run_capsule(uid=os.getuid())  # the temporary parent belongs to the runner = "jsm-inspect"
        self.assertIs(json.loads(raw)['parents_writable'], True)
        raw, _ = self.run_capsule(change=lambda b: b.chmod(0o777))
        self.assertEqual((json.loads(raw)['parents_writable'], self.status(raw)), (True, 'ATTENTION'))
        raw, _ = self.run_capsule(change=lambda b: b.chmod(0o1777))  # sticky like /tmp: cannot rename the roots
        self.assertEqual((json.loads(raw)['parents_writable'], self.status(raw)), (False, 'SAFE'))

    def shared(self, base, mode=0o755, files=(('a.txt', 0o644),)):
        out = base / 'outside/shared'
        out.mkdir(parents=True)
        for name, fmode in files:
            (out / name).write_text('x')
            (out / name).chmod(fmode)
        out.chmod(mode)
        (base / 'outside').chmod(0o755)
        (base / 'back/src/uploads').symlink_to(out)
        return out

    def test_symlink_targets_outside_site_are_checked(self):
        raw, _ = self.run_capsule(change=lambda b: self.shared(b))
        value = json.loads(raw)
        self.assertEqual((value['symlinks_leave_site'], value['external_targets'], value['external_writable']),
                         (True, 1, False))
        self.assertEqual(value['acl_entries_scanned'], 21 + 2)  # the link, then the outside folder and its file
        self.assertEqual(self.status(raw), 'SAFE')
        for name, change in (
                ('o+w file in target', lambda b: self.shared(b, files=(('a.txt', 0o666),))),
                ('o+w target dir', lambda b: self.shared(b, mode=0o777)),
                ('o+w parent of target', lambda b: (self.shared(b), (b / 'outside').chmod(0o777))),
                ('file target', lambda b: ((b / 'f').write_text('x'), (b / 'f').chmod(0o666),
                                           (b / 'front/src/one').symlink_to(b / 'f')))):
            with self.subTest(name=name):
                raw, _ = self.run_capsule(change=change)
                value = json.loads(raw)
                self.assertIs(value['external_writable'], True)
                self.assertEqual(self.status(raw), 'ATTENTION')
        raw, _ = self.run_capsule(change=lambda b: self.shared(b),
                                  xattrs={('outside/shared', 'system.posix_acl_default'): acl(*BASE, (2, 7, FAKE_UID))})
        self.assertEqual((json.loads(raw)['external_writable'], self.status(raw)), (True, 'ATTENTION'))
        raw, _ = self.run_capsule(change=lambda b: self.shared(b),
                                  xattrs={'outside/shared/a.txt': acl(*BASE, (8, 2, FAKE_GID))})
        self.assertEqual((json.loads(raw)['external_writable'], self.status(raw)), (True, 'ATTENTION'))
        raw, _ = self.run_capsule(change=lambda b: self.shared(b), xattrs={'outside/shared/a.txt': OSError(5, 'io')})
        self.assertEqual((json.loads(raw)['external_writable'], self.status(raw)), (None, 'INCOMPLETE'))

    def test_symlinks_inside_outside_tree_are_not_followed(self):
        def change(b):
            out = self.shared(b)
            (out / 'etc').symlink_to('/etc')
        raw, _ = self.run_capsule(change=change)
        value = json.loads(raw)
        self.assertEqual((value['acl_entries_scanned'], value['external_targets'], self.status(raw)), (21 + 3, 1, 'SAFE'))

    def test_dangling_target_counts_by_its_parent(self):
        def dangling(mode):
            def change(b):
                (b / 'outside').mkdir()
                (b / 'outside').chmod(mode)
                (b / 'back/src/cache').symlink_to(b / 'outside/missing/deeper')
            return change
        raw, _ = self.run_capsule(change=dangling(0o755))
        self.assertEqual((json.loads(raw)['external_writable'], self.status(raw)), (False, 'SAFE'))
        raw, _ = self.run_capsule(change=dangling(0o1777))  # sticky does not stop creating a new entry
        self.assertEqual((json.loads(raw)['external_writable'], self.status(raw)), (True, 'ATTENTION'))

    def test_too_many_targets_is_incomplete(self):
        def change(b):
            for i in range(3):
                (b / f'o{i}').mkdir()
                (b / f'o{i}').chmod(0o755)
                (b / f'front/src/l{i}').symlink_to(b / f'o{i}')
        with patch.object(self.module, 'MAX_TARGETS', 2):
            raw, _ = self.run_capsule(change=change)
        value = json.loads(raw)
        self.assertEqual((value['external_targets'], value['external_limit_hit'], value['external_writable']),
                         (3, True, None))
        self.assertEqual(self.status(raw), 'INCOMPLETE')

    def test_no_user_not_root_missing_roots(self):
        raw, seen = self.run_capsule(user=False)
        self.assertEqual((json.loads(raw)['result'], seen), ('NO_USER', []))
        self.assertEqual(self.status(raw), 'ATTENTION')
        raw, seen = self.run_capsule(euid=1000)
        self.assertEqual((json.loads(raw)['result'], seen), ('NOT_ROOT', []))
        self.assertEqual(self.status(raw), 'INCOMPLETE')
        with patch.object(self.module, 'SITE_ROOTS', ('/nonexistent-a', '/nonexistent-b')), \
                patch.object(os, 'geteuid', return_value=0), \
                patch.object(pwd, 'getpwnam', return_value=types.SimpleNamespace(pw_uid=1, pw_gid=1)), \
                patch.object(os, 'getgrouplist', return_value=[1]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                try:
                    exec(compile(self.module.remote_program(NONCE), '<capsule>', 'exec'), {'__name__': 'capsule'})
                except SystemExit:
                    pass
        value = json.loads(out.getvalue())
        self.assertEqual((value['site_roots_present'], value['result']), (False, 'INCOMPLETE'))

    # ---------- public projection and route

    def answer(self, **fields):
        raw, _ = self.run_capsule()
        value = json.loads(raw)
        value.update(fields)
        return json.dumps(value).encode()

    def test_project_remote_closed_schema(self):
        good = self.answer()
        self.assertEqual(self.module.project_remote(good, NONCE)['status'], 'SAFE')
        self.assertEqual(self.module.project_remote(self.answer(result='INCOMPLETE'), NONCE)['status'], 'INCOMPLETE')
        for raw in (self.answer(nonce='c' * 32), self.answer(euid=1), self.answer(result='/etc/passwd'),
                    self.answer(extra='PRIVATE'), self.answer(perm_writable='PRIVATE'), self.answer(acl_entries_scanned=-1),
                    self.answer(acl_entries_scanned='PRIVATE'), self.answer(groups=True), self.answer(other_fs_dirs=-2), self.answer(external_writable=0),
                    self.answer(parents_writable='PRIVATE'), b'PRIVATE\n' + good,
                    good.replace(b'"euid": 0', b'"euid": 1, "euid": 0'), b'x' * 5000):
            with self.subTest(raw=raw[:60]), self.assertRaises(self.module.Refused) as error:
                self.module.project_remote(raw, NONCE)
            self.assertNotIn('PRIVATE', str(error.exception))

    def test_collect_uses_reviewed_transport_and_policy(self):
        api, calls = self.api()
        programs = []
        good = json.loads(self.answer())

        def fake_ssh(command, program):
            programs.append((command, program))
            nonce = program.decode().split("NONCE='")[1][:32]
            return json.dumps(dict(good, nonce=nonce)).encode()
        pin = hashlib.sha256(KNOWN.encode()).hexdigest()
        with patch.object(self.module.transport, 'bounded_ssh', side_effect=fake_ssh), \
                patch.object(self.module.transport, 'PIN_SHA256', pin):
            result = self.module.collect(api, self.context())
        self.assertEqual((result['status'], result['writes_performed']), ('SAFE', False))
        self.assertEqual(self.module.transport.SSH_SECONDS, self.module.SSH_SECONDS)
        self.assertEqual(len(calls), 3)
        command, _ = programs[0]
        self.assertIn('root@' + self.module.install.EXPECTED_IP, command)
        self.assertIn('StrictHostKeyChecking=yes', command)
        for name, value in (('GITHUB_WORKFLOW_REF', 'JSMJapan/jsm-release-control/.github/workflows/'
                                                    'prod-inspect-verify-3584.yml@refs/heads/main'),
                            ('GITHUB_ACTOR', 'other'), ('GITHUB_RUN_ATTEMPT', '2')):
            with self.subTest(name=name), self.assertRaises(self.module.Refused):
                self.module.collect(self.api()[0], self.context(**{name: value}))
        api, _ = self.api(protected=False)
        with patch.object(self.module.transport, 'PIN_SHA256', pin), self.assertRaises(self.module.Refused):
            self.module.collect(api, self.context())
        api, _ = self.api()
        with self.assertRaises(self.module.Refused):
            self.module.collect(api, self.context())  # wrong host pin

    def test_main_prints_codes_only_on_refusal(self):
        out = io.StringIO()
        with patch.object(sys, 'argv', ['x']), patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(out):
            self.assertEqual(self.module.main(), 1)
        self.assertEqual(json.loads(out.getvalue()), dict(status='BLOCKED', reason='OWNER_MANUAL_MAIN_INSTALL_WORKFLOW_REQUIRED',
                                                          writes_performed=False))


if __name__ == '__main__':
    unittest.main()
