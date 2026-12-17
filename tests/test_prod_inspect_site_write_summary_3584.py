import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/prod_inspect_site_write_summary_3584.py'
NONCE = 'f' * 32
KNOWN = 'test-only-host-pin\n'
FAKE_UID, FAKE_GID = 4242, 4243  # ids nobody owns in the test tree


class SiteWriteSummaryTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        spec = importlib.util.spec_from_file_location('prod_inspect_site_write_summary_3584', SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def context(self, **extra):
        env = dict(GITHUB_REPOSITORY='JSMJapan/jsm-release-control', GITHUB_ACTOR='JSMJapan',
                   GITHUB_TRIGGERING_ACTOR='JSMJapan', GITHUB_REF='refs/heads/main',
                   GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1',
                   GITHUB_SERVER_URL='https://github.com', GITHUB_API_URL='https://api.github.com',
                   GITHUB_SHA='a' * 40, GITHUB_WORKFLOW_SHA='a' * 40, GITHUB_RUN_ID='123',
                   GITHUB_WORKFLOW_REF='JSMJapan/jsm-release-control/.github/workflows/'
                                       'prod-inspect-site-write-summary-3584.yml@refs/heads/main',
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

    def test_same_user_roots_and_label_order_as_installer(self):
        text = (ROOT / 'ops/inspect-2946/install.sh').read_text()
        value = lambda name: re.search('^' + name + "=(.*)$", text, re.M).group(1)
        self.assertEqual(value('USER_NAME'), self.module.USER)
        self.assertEqual((value('BACK'), value('FRONT')), self.module.SITE_ROOTS)
        self.assertEqual(self.module.LABELS, ('back', 'front'))

    def test_capsule_has_no_write_operations(self):
        capsule = self.module.CAPSULE
        for word in ('install', "'mv'", 'chmod', 'chown', 'unlink', 'remove', 'rename', 'mkdir', 'mkdtemp', 'rmtree',
                     'useradd', 'usermod', 'uninstall', 'open(', 'write(', 'tempfile', 'setxattr', 'removexattr',
                     'setfacl', 'runuser', 'sudo', 'find', 'readlink', 'realpath'):
            self.assertNotIn(word, capsule, word)

    def test_budgets_and_workflow(self):
        m = self.module
        self.assertLess(m.WALK_SECONDS + 10, m.CAPSULE_BUDGET + 1)
        self.assertLess(m.CAPSULE_BUDGET, m.SSH_SECONDS)
        self.assertLess(m.SSH_SECONDS, m.OVERALL_SECONDS)
        workflow = json.loads((ROOT / m.WORKFLOW).read_text())
        job = workflow['jobs']['summary']
        self.assertGreater(job['timeout-minutes'] * 60, m.OVERALL_SECONDS)
        self.assertEqual(job['steps'][1]['run'], 'python3 -I -B scripts/prod_inspect_site_write_summary_3584.py')
        reviewed = json.loads((ROOT / '.github/workflows/prod-inspect-site-write-3584.yml').read_text())['jobs']['site_write']
        for key in ('if', 'environment', 'needs'):
            self.assertEqual(job[key], reviewed[key], key)
        self.assertEqual(job['steps'][1]['env'], reviewed['steps'][1]['env'])

    # ---------- the capsule against a real temporary tree

    def tree(self, folder):
        base = Path(folder)
        roots = []
        for name in ('back', 'front'):
            r = base / name
            for sub in ('src', 'backend/runtime/cache', 'web/assets/x1'):
                (r / sub).mkdir(parents=True)
                (r / sub / 'secret-name.txt').write_text('x')
                (r / sub / 'secret-name.txt').chmod(0o644)
            for d in [r] + [p for p in r.rglob('*') if p.is_dir()]:
                d.chmod(0o755)
            (r / 'src/link').symlink_to('secret-name.txt')  # mode 0777, must not count
            roots.append(str(r))
        return base, tuple(roots)

    def run_capsule(self, change=None, euid=0, user=True, uid=FAKE_UID, gid=FAKE_GID, extra_groups=(), walk=None,
                    lstat_error=None):
        with tempfile.TemporaryDirectory() as folder:
            base, roots = self.tree(folder)
            if change:
                change(base)

            def fake_user(name):
                if not user or name != self.module.USER:
                    raise KeyError(name)
                return types.SimpleNamespace(pw_uid=uid, pw_gid=gid)
            real_lstat = os.lstat

            def fake_lstat(path, *a, **kw):
                if lstat_error and str(path).endswith(lstat_error[0]):
                    raise lstat_error[1]
                return real_lstat(path, *a, **kw)
            real_run = subprocess.run

            def fake_run(argv, **kw):
                self.assertEqual(argv[0], 'ionice')
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            before = sorted((str(p), p.lstat().st_mode) for p in base.rglob('*'))
            out = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(self.module, 'SITE_ROOTS', roots))
                if walk is not None:
                    stack.enter_context(patch.object(self.module, 'WALK_SECONDS', walk))
                program = self.module.remote_program(NONCE)
                stack.enter_context(patch.object(os, 'geteuid', return_value=euid))
                stack.enter_context(patch.object(os, 'nice', return_value=19))
                stack.enter_context(patch.object(os, 'getgrouplist', return_value=[gid, *extra_groups]))
                stack.enter_context(patch.object(os, 'lstat', side_effect=fake_lstat))
                stack.enter_context(patch.object(subprocess, 'run', side_effect=fake_run))
                stack.enter_context(patch.object(pwd, 'getpwnam', side_effect=fake_user))
                stack.enter_context(contextlib.redirect_stdout(out))
                try:
                    exec(compile(program, '<capsule>', 'exec'), {'__name__': 'capsule'})
                except SystemExit:
                    pass
            self.assertIs(subprocess.run, real_run)
            self.assertEqual(sorted((str(p), p.lstat().st_mode) for p in base.rglob('*')), before)  # nothing changed
        return out.getvalue()

    def project(self, raw):
        return self.module.project_remote(raw.encode(), NONCE)

    def test_clean_tree(self):
        raw = self.run_capsule()
        value = json.loads(raw)
        self.assertEqual(value['result'], 'CHECKED')
        self.assertEqual(value['counts']['scanned'], 2 * (1 + 7 + 3))  # roots, dirs, files; symlinks not counted
        self.assertEqual(value['counts']['matched'], 0)
        self.assertEqual(value['buckets'], {})
        self.assertEqual(self.project(raw)['status'], 'NONE_FOUND')

    def test_world_writable_breakdown_without_file_names(self):
        def change(b):
            (b / 'back/backend/runtime').chmod(0o777)
            (b / 'back/backend/runtime/cache').chmod(0o1777)
            (b / 'back/backend/runtime/cache/secret-name.txt').chmod(0o666)
            (b / 'front/web/assets/x1').chmod(0o777)
            (b / 'front/src/secret-name.txt').chmod(0o666)
        raw = self.run_capsule(change=change)
        value = json.loads(raw)
        c = value['counts']
        self.assertEqual((c['matched'], c['world_writable'], c['files'], c['dirs']), (5, 5, 2, 3))
        self.assertEqual((c['world_writable_dirs'], c['world_writable_dirs_sticky']), (3, 1))
        self.assertEqual(value['buckets'], {'back:backend/runtime': 3, 'front:web/assets': 1, 'front:src': 1})
        self.assertNotIn('secret-name', raw)
        self.assertNotIn('cache', raw)  # deeper than two levels is folded into its second-level folder
        self.assertNotIn('x1', raw)
        me = pwd.getpwuid(os.getuid()).pw_name
        expected_owner = me if me in ('root', 'www-data', 'jsm-inspect') else 'other'
        self.assertEqual(value['ww_owner'][expected_owner], 5)
        self.assertEqual(sum(value['ww_group'].values()), 5)
        projected = self.project(raw)
        self.assertEqual((projected['status'], projected['partial']), ('FOUND', False))

    def test_owner_group_and_supplementary(self):
        raw = self.run_capsule(uid=os.getuid())  # every entry belongs to the runner = "jsm-inspect"
        c = json.loads(raw)['counts']
        self.assertEqual((c['owner_user'], c['matched'], c['world_writable']), (c['scanned'], c['scanned'], 0))
        raw = self.run_capsule(gid=os.getgid(), change=lambda b: (b / 'back/src/secret-name.txt').chmod(0o664))
        c = json.loads(raw)['counts']
        self.assertEqual((c['group_user'], c['group_user_gw']), (c['scanned'], 1))
        raw = self.run_capsule(extra_groups=(os.getgid(),))
        self.assertEqual(json.loads(raw)['counts']['matched'], 0)  # supplementary group without g+w
        raw = self.run_capsule(extra_groups=(os.getgid(),), change=lambda b: (b / 'front/src/secret-name.txt').chmod(0o664))
        value = json.loads(raw)
        self.assertEqual((value['counts']['supplementary_gw'], value['buckets']), (1, {'front:src': 1}))

    def test_root_level_and_unprintable_names(self):
        def change(b):
            (b / 'back/top.txt').write_text('x')
            (b / 'back/top.txt').chmod(0o666)
            (b / 'front/bad name;rm').mkdir()
            (b / 'front/bad name;rm').chmod(0o777)
            (b / ('front/' + 'l' * 41)).mkdir()
            (b / ('front/' + 'l' * 41)).chmod(0o777)
        raw = self.run_capsule(change=change)
        value = json.loads(raw)
        self.assertEqual(value['buckets'], {'back:': 1, 'front:*': 2})
        self.assertNotIn('top.txt', raw)
        self.assertNotIn('rm', raw.replace('front', ''))

    def test_bucket_limit(self):
        def change(b):
            for i in range(self.module.MAX_BUCKETS + 3):
                (b / f'back/d{i:02d}').mkdir()
                (b / f'back/d{i:02d}').chmod(0o777)
            (b / 'back/d00/inner').mkdir()
            (b / 'back/d00/inner').chmod(0o777)
        raw = self.run_capsule(change=change)
        value = json.loads(raw)
        self.assertEqual(len(value['buckets']), self.module.MAX_BUCKETS)
        self.assertEqual((value['counts']['other_buckets'], value['counts']['other_buckets_objects']), (4, 4))
        self.assertEqual(value['buckets']['back:d00/inner'], 1)
        self.project(raw)

    def test_timeout_and_errors_are_incomplete(self):
        raw = self.run_capsule(walk=-1)
        value = json.loads(raw)
        self.assertEqual((value['timed_out'], value['result']), (True, 'INCOMPLETE'))
        projected = self.project(raw)
        self.assertEqual((projected['status'], projected['partial']), ('INCOMPLETE', True))
        raw = self.run_capsule(lstat_error=('back/src/secret-name.txt', OSError(5, 'io')))
        value = json.loads(raw)
        self.assertEqual((value['walk_errors'], value['result'], self.project(raw)['status']), (True, 'INCOMPLETE', 'INCOMPLETE'))
        raw = self.run_capsule(lstat_error=('back/src/secret-name.txt', OSError(2, 'gone')))
        self.assertEqual(self.project(raw)['status'], 'NONE_FOUND')  # a vanished cache file is not an error

    def test_no_user_not_root(self):
        raw = self.run_capsule(user=False)
        self.assertEqual(json.loads(raw)['result'], 'NO_USER')
        self.assertEqual(self.project(raw)['status'], 'INCOMPLETE')
        raw = self.run_capsule(euid=1000)
        self.assertEqual(json.loads(raw)['result'], 'NOT_ROOT')
        self.assertEqual(self.project(raw)['status'], 'INCOMPLETE')

    # ---------- public projection and route

    def answer(self, **fields):
        value = json.loads(self.run_capsule())
        value.update(fields)
        return json.dumps(value).encode()

    def test_worst_case_output_fits_transport_limit(self):
        value = json.loads(self.run_capsule())
        value['counts'] = {k: 10 ** 10 - 1 for k in self.module.COUNTERS}
        value['ww_owner'] = value['ww_group'] = {k: 10 ** 10 - 1 for k in self.module.OWNERS}
        value['buckets'] = {f'front:{i:02d}' + 'a' * 38 + '/' + 'b' * 40: 10 ** 10 - 1 for i in range(20)}
        raw = json.dumps(value, sort_keys=True).encode()
        self.assertLessEqual(len(raw), self.module.transport.MAX_OUTPUT)
        self.module.project_remote(raw, NONCE)

    def test_project_remote_closed_schema(self):
        good = self.answer()
        self.assertEqual(self.module.project_remote(good, NONCE)['status'], 'NONE_FOUND')
        for raw in (self.answer(nonce='c' * 32), self.answer(euid=1), self.answer(result='/etc/passwd'),
                    self.answer(extra='PRIVATE'), self.answer(buckets={'back:src/a/PRIVATE': 1}),
                    self.answer(buckets={'/var/www/PRIVATE': 1}), self.answer(buckets={'back:sr c': 1}),
                    self.answer(buckets={'back:src': 0}), self.answer(buckets={f'back:d{i}': 1 for i in range(21)}),
                    self.answer(counts={'scanned': 1}), self.answer(ww_owner={'PRIVATE': 1}),
                    self.answer(timed_out='PRIVATE'), b'PRIVATE\n' + good,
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
        self.assertEqual((result['status'], result['writes_performed']), ('NONE_FOUND', False))
        self.assertEqual(self.module.transport.SSH_SECONDS, self.module.SSH_SECONDS)
        self.assertEqual(len(calls), 3)
        command, _ = programs[0]
        self.assertIn('root@' + self.module.install.EXPECTED_IP, command)
        self.assertIn('StrictHostKeyChecking=yes', command)
        for name, value in (('GITHUB_WORKFLOW_REF', 'JSMJapan/jsm-release-control/.github/workflows/'
                                                    'prod-inspect-site-write-3584.yml@refs/heads/main'),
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
