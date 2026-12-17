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
SCRIPT = ROOT / 'scripts/prod_inspect_verify_3584.py'
NONCE = 'd' * 32
KNOWN = 'test-only-host-pin\n'
PUB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5' + 'A' * 48 + ' server-inspect'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InspectVerifyTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        self.module = load('prod_inspect_verify_3584', SCRIPT)

    def context(self, **extra):
        env = dict(GITHUB_REPOSITORY='JSMJapan/jsm-release-control', GITHUB_ACTOR='JSMJapan',
                   GITHUB_TRIGGERING_ACTOR='JSMJapan', GITHUB_REF='refs/heads/main',
                   GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1',
                   GITHUB_SERVER_URL='https://github.com', GITHUB_API_URL='https://api.github.com',
                   GITHUB_SHA='a' * 40, GITHUB_WORKFLOW_SHA='a' * 40, GITHUB_RUN_ID='123',
                   GITHUB_WORKFLOW_REF='JSMJapan/jsm-release-control/.github/workflows/prod-inspect-verify-3584.yml@refs/heads/main',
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

    # ---------- binding to the installer and to the reviewed route

    def test_no_new_server_address_literal(self):
        self.assertNotRegex(SCRIPT.read_text(), r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')

    def test_constants_match_installer(self):
        text = (ROOT / 'ops/inspect-2946/install.sh').read_text()
        value = lambda name: re.search('^' + name + "=(.*)$", text, re.M).group(1)
        self.assertEqual(value('USER_NAME'), self.module.USER)
        self.assertEqual(value('RELEASE_KEY'), self.module.RELEASE_KEY)
        self.assertEqual((value('BACK'), value('FRONT')), self.module.SITE_ROOTS)
        self.assertEqual(value('COMMAND'), "'" + self.module.KEY_COMMAND + "'")
        for path in list(self.module.INSTALLED) + [self.module.INSPECT_KEY]:
            self.assertIn(path, text)
        self.assertIn('/home/$USER_NAME/.ssh/authorized_keys', text)
        for path, (_, source) in self.module.INSTALLED.items():
            self.assertIn(source, self.module.install.PINS)
            self.assertIn(Path(path).name if not path.endswith('/jsm-inspect') else 'jsm-inspect', text)

    def test_context_requires_this_workflow(self):
        self.module.install.context_ready(self.context(), self.module.WORKFLOW)
        for name, value in (('GITHUB_ACTOR', 'other'), ('GITHUB_REF', 'refs/heads/x'), ('GITHUB_RUN_ATTEMPT', '2'),
                            ('GITHUB_WORKFLOW_SHA', 'c' * 40),
                            ('GITHUB_WORKFLOW_REF', 'JSMJapan/jsm-release-control/.github/workflows/'
                                                    'prod-inspect-install-2946.yml@refs/heads/main')):
            with self.subTest(name=name), self.assertRaises(self.module.Refused):
                self.module.collect(self.api()[0], self.context(**{name: value}))

    def test_production_expects_root_owner(self):
        self.assertEqual(self.module.ROOT_UID, 0)
        self.assertIn('\nROOT_UID=0\n', self.module.remote_program(NONCE).decode())

    def test_capsule_has_no_write_operations(self):
        capsule = self.module.CAPSULE
        for word in ('install', "'mv'", 'chmod', 'chown', 'unlink', 'remove', 'rename', 'mkdir', 'mkdtemp', 'rmtree',
                     'useradd', 'usermod', 'userdel', 'uninstall', "'w'", "'wb'", "'x'", "'a'", 'write(', 'tempfile'):
            self.assertNotIn(word, capsule, word)
        self.assertEqual(len(re.findall(r'\bopen\(', capsule)), 2)  # authorized_keys (text) and pinned files ('rb')

    # ---------- the capsule itself, against a fake server tree

    def tree(self, folder, release_mode=0o600, ak_line=None, tamper=False):
        base = Path(folder)
        paths = {}
        rk = base / 'etc/jsm-deploy/release.key'
        rk.parent.mkdir(parents=True)
        rk.write_text('secret-not-forwarded\n')
        rk.chmod(release_mode)
        ak = base / 'home/jsm-inspect/.ssh/authorized_keys'
        ak.parent.mkdir(parents=True)
        ak.write_text((ak_line if ak_line is not None else self.module.KEY_COMMAND + ' ' + PUB) + '\n')
        ak.chmod(0o640)
        ik = base / 'etc/jsm-inspect/inspect.key'
        ik.parent.mkdir(parents=True)
        ik.write_text('derived\n')
        ik.chmod(0o400)
        installed = {}
        for path, (public, source) in self.module.INSTALLED.items():
            target = base / path.lstrip('/')
            target.parent.mkdir(parents=True, exist_ok=True)
            name = self.module.install.PINS[source][0]
            data = (ROOT / 'ops/inspect-2946' / name).read_bytes()
            target.write_bytes(data + (b'#tampered' if tamper and public == 'approval_py' else b''))
            target.chmod(0o644)
            installed[str(target)] = (public, source)
        for d in self.module.INSPECTOR_DIRS:
            (base / d.lstrip('/')).chmod(0o755)
        for r in self.module.SITE_ROOTS:
            (base / r.lstrip('/')).mkdir(parents=True)
        paths.update(RELEASE_KEY=str(rk), AUTHORIZED_KEYS=str(ak), INSPECT_KEY=str(ik),
                     SITE_ROOTS=tuple(str(base / r.lstrip('/')) for r in self.module.SITE_ROOTS),
                     INSPECTOR_DIRS=tuple(str(base / d.lstrip('/')) for d in self.module.INSPECTOR_DIRS),
                     INSTALLED=installed, ROOT_UID=os.getuid())
        return paths

    def snapshot(self, folder):
        return sorted((str(p), p.stat().st_mode, p.read_bytes() if p.is_file() else b'') for p in Path(folder).rglob('*'))

    def run_capsule(self, euid=0, user=True, answers=None, timeouts=(), **tree_args):
        answers = dict({'passwd': (0, b'jsm-inspect L 12/17/2026 -1 -1 -1 -1\n'), 'id': (0, b'jsm-inspect\n'),
                        'test': (1, b''), 'find': (1, b''), 'findall': (1, b''), 'sudo': (1, b''),
                        'id-u': (0, None), 'sudo-l': (0, b'User jsm-inspect is not allowed to run sudo on vm.\n')},
                       **(answers or {}))
        seen = []
        with tempfile.TemporaryDirectory() as folder:
            paths = self.tree(folder, **tree_args)

            def fake_run(argv, **kw):
                seen.append((argv, kw['cwd'], kw['env'], kw['stdin']))
                tool = argv[4] if argv[0] == 'runuser' else argv[0]
                if tool == '/usr/bin/timeout':
                    tool = 'find' if '-prune' in argv else 'findall'
                if argv[0] == 'runuser' and tool == 'id':
                    tool = 'id-u'
                if argv[0] == 'sudo':
                    self.assertEqual(argv, ['sudo', '-n', '-l', '-U', 'jsm-inspect'])
                    tool = 'sudo-l'
                if answers.get(tool) == 'MISSING':
                    raise FileNotFoundError(tool)
                if tool in timeouts:
                    raise subprocess.TimeoutExpired(argv, kw['timeout'])
                code, out = answers[tool]
                if out is None:
                    out = b'%d\n' % os.lstat(paths['INSPECT_KEY']).st_uid
                return subprocess.CompletedProcess(argv, code, out, b'')

            def fake_user(name):
                if not user or name != 'jsm-inspect':
                    raise KeyError(name)
                return types.SimpleNamespace(pw_uid=os.lstat(paths['INSPECT_KEY']).st_uid)
            before = self.snapshot(folder)
            with contextlib.ExitStack() as stack:
                for name, value in paths.items():
                    stack.enter_context(patch.object(self.module, name, value))
                program = self.module.remote_program(NONCE)
                stack.enter_context(patch.object(os, 'geteuid', return_value=euid))
                stack.enter_context(patch.object(subprocess, 'run', side_effect=fake_run))
                stack.enter_context(patch.object(pwd, 'getpwnam', side_effect=fake_user))
                out = io.StringIO()
                stack.enter_context(contextlib.redirect_stdout(out))
                try:
                    exec(compile(program, '<capsule>', 'exec'), {'__name__': 'capsule'})
                except SystemExit:
                    pass
            self.assertEqual(self.snapshot(folder), before)  # the capsule changed nothing on disk
        return out.getvalue(), seen

    def test_capsule_clean_install_reads_only(self):
        raw, seen = self.run_capsule()
        value = json.loads(raw)
        self.assertEqual(value['result'], 'CHECKED')
        self.assertEqual(value['release_key_mode'], '0600')
        self.assertEqual(value['inspector_files'], dict.fromkeys(self.module.FILE_IDS, True))
        for key in ('user_present', 'password_locked', 'only_own_group', 'authorized_keys_ok', 'inspect_key_ok',
                    'inspector_files_root_only', 'release_key_present', 'release_key_owner_root', 'site_roots_present',
                    'runuser_ok'):
            self.assertIs(value[key], True, key)
        self.assertIs(value['admin_group'], False)
        self.assertIs(value['sudo_rules'], False)
        for key in ('release_key_readable', 'site_writable', 'site_find_timed_out', 'site_full_writable',
                    'site_full_find_timed_out', 'sudo_allowed'):
            self.assertIs(value[key], False, key)
        self.assertNotIn('secret-not-forwarded', raw)
        self.assertNotIn('/', raw)  # no paths in the answer
        projected = self.module.project_remote(raw.encode(), NONCE)
        self.assertEqual(projected['status'], 'SAFE')
        tools = [argv for argv, *_ in seen]
        self.assertEqual([a[0] for a in tools], ['passwd', 'id', 'sudo'] + ['runuser'] * 5)
        tools = tools[1:]  # positions below count the user probes after the root-side sudo -l
        for argv in tools[2:]:
            self.assertEqual(argv[:4], ['runuser', '-u', 'jsm-inspect', '--'])
        self.assertEqual(tools[2][4:], ['id', '-u'])  # positive control first
        find = tools[5]
        self.assertEqual(find[4:8], ['/usr/bin/timeout', '-k', '5', str(self.module.FIND_SECONDS)])
        self.assertEqual(find[8], 'find')
        self.assertEqual(find[11:], ['-xdev', '(', '-name', 'node_modules', '-o', '-name', 'vendor', ')', '-prune',
                                     '-o', '-writable', '-print', '-quit'])
        full = tools[6]
        self.assertEqual(full[4:8], ['/usr/bin/timeout', '-k', '5', str(self.module.FULL_FIND_SECONDS)])
        self.assertEqual(full[11:], ['-xdev', '-writable', '-print', '-quit'])  # no prune: node_modules/vendor included
        self.assertEqual(tools[4][4:], ['sudo', '-n', 'true'])
        self.assertEqual(tools[3][4:6], ['test', '-r'])
        for _, cwd, env, stdin in seen:
            self.assertEqual((cwd, env['LC_ALL'], stdin), ('/', 'C', subprocess.DEVNULL))

    def test_find_expression_runs_with_real_find(self):
        _, seen = self.run_capsule()
        expression = seen[6][0][11:]
        with tempfile.TemporaryDirectory() as folder:
            for sub in ('node_modules/pkg', 'vendor/lib', 'src'):
                (Path(folder) / sub).mkdir(parents=True)
            (Path(folder) / 'node_modules/pkg/w.js').write_text('x')
            (Path(folder) / 'vendor/lib/w.php').write_text('x')
            done = subprocess.run(['find', folder] + expression, capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.strip(), folder)  # pruned trees skipped; first writable entry, then quit
            pruned = subprocess.run(['find', folder + '/node_modules', folder + '/vendor'] + expression,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(pruned.stdout, '')

    def test_capsule_reports_access_without_paths(self):
        raw, _ = self.run_capsule(answers={'test': (0, b''), 'find': (0, b'/var/www/site/writable.php\n'),
                                           'sudo': (0, b'')}, release_mode=0o644)
        value = json.loads(raw)
        self.assertEqual((value['release_key_readable'], value['site_writable'], value['sudo_allowed']), (True, True, True))
        self.assertEqual(value['release_key_mode'], '0644')
        self.assertNotIn('writable.php', raw)
        self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'ATTENTION')

    def test_capsule_find_timeout_is_a_code(self):
        raw, _ = self.run_capsule(answers={'find': (124, b'')})
        value = json.loads(raw)
        self.assertEqual((value['site_find_timed_out'], value['site_writable'], value['result'], value['timeouts']),
                         (True, None, 'INCOMPLETE', 1))
        self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'INCOMPLETE')
        raw, _ = self.run_capsule(timeouts=('find',))
        value = json.loads(raw)
        self.assertEqual((value['site_find_timed_out'], value['site_writable'], value['result']), (True, None, 'INCOMPLETE'))
        raw, _ = self.run_capsule(answers={'find': (124, b'/x\n')})
        self.assertIs(json.loads(raw)['site_writable'], True)  # found before the limit: still a finding

    def test_runuser_failure_is_never_safe(self):
        # runuser itself failing returns 1, like "cannot read / no sudo / nothing found": must not become SAFE
        for control in ((1, b''), (0, b'4294967294\n'), (0, b''), (127, b'')):
            with self.subTest(control=control):
                raw, seen = self.run_capsule(answers={'id-u': control})
                value = json.loads(raw)
                self.assertIs(value['runuser_ok'], False)
                for key in ('release_key_readable', 'site_writable', 'site_full_writable', 'sudo_allowed'):
                    self.assertIsNone(value[key], key)
                self.assertEqual(value['result'], 'INCOMPLETE')
                self.assertEqual(len([a for a, *_ in seen if a[0] == 'runuser']), 1)  # probes not run
                self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'INCOMPLETE')
        good = json.loads(self.answer())
        forged = json.dumps(dict(good, runuser_ok=None)).encode()
        self.assertNotEqual(self.module.project_remote(forged, NONCE)['status'], 'SAFE')

    def test_full_tree_pass_covers_node_modules_and_vendor(self):
        raw, _ = self.run_capsule(answers={'findall': (0, b'/site/vendor/pkg/w.php\n')})
        value = json.loads(raw)
        self.assertEqual((value['site_writable'], value['site_full_writable']), (False, True))
        self.assertNotIn('vendor', raw)
        self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'ATTENTION')
        for case in ({'answers': {'findall': (124, b'')}}, {'timeouts': ('findall',)}):
            with self.subTest(case=case):
                raw, _ = self.run_capsule(**case)
                value = json.loads(raw)
                self.assertEqual((value['site_writable'], value['site_full_writable'], value['site_full_find_timed_out'],
                                  value['result']), (False, None, True, 'INCOMPLETE'))
                self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'INCOMPLETE')
        raw, seen = self.run_capsule(answers={'find': (0, b'/site/src/w.php\n')})
        value = json.loads(raw)
        self.assertEqual((value['site_full_writable'], value['site_full_find_timed_out']), (True, False))
        self.assertFalse(any('-prune' not in a and '/usr/bin/timeout' in a for a, *_ in seen))  # pass 2 skipped

    def test_sudo_seen_from_root_side(self):
        # sudo -n true as the user misses a narrow NOPASSWD rule; root-side sudo -l -U and the groups catch it
        rule = (b'Matching Defaults entries for jsm-inspect on vm:\n    env_reset\n\n'
                b'User jsm-inspect may run the following commands on vm:\n    (root) NOPASSWD: /usr/bin/secret-tool\n')
        raw, _ = self.run_capsule(answers={'sudo-l': (0, rule)})
        value = json.loads(raw)
        self.assertEqual((value['sudo_rules'], value['sudo_allowed']), (True, False))
        self.assertNotIn('secret-tool', raw)
        self.assertNotIn('NOPASSWD', raw)
        self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'ATTENTION')
        for group in ('sudo', 'admin', 'wheel'):
            with self.subTest(group=group):
                raw, _ = self.run_capsule(answers={'id': (0, b'jsm-inspect ' + group.encode() + b'\n')})
                value = json.loads(raw)
                self.assertEqual((value['admin_group'], value['only_own_group']), (True, False))
                self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'ATTENTION')
        for answer in ((1, b''), (0, b'unexpected\n'), (0, b'User other may run the following commands on vm:\n')):
            with self.subTest(answer=answer):
                raw, _ = self.run_capsule(answers={'sudo-l': answer})
                value = json.loads(raw)
                self.assertEqual((value['sudo_rules'], value['result']), (None, 'INCOMPLETE'))
                self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'INCOMPLETE')
        raw, _ = self.run_capsule(answers={'sudo-l': 'MISSING', 'sudo': (127, b'')})
        value = json.loads(raw)
        self.assertEqual((value['sudo_rules'], value['sudo_allowed'], value['result']), (False, False, 'CHECKED'))

    def test_capsule_install_state_failures(self):
        raw, _ = self.run_capsule(tamper=True, ak_line='ssh-ed25519 ' + PUB.split(' ', 1)[1],
                                  answers={'passwd': (0, b'jsm-inspect P 12/17/2026\n'), 'id': (0, b'jsm-inspect www-data\n')})
        value = json.loads(raw)
        self.assertEqual(value['inspector_files']['approval_py'], False)
        self.assertEqual((value['authorized_keys_ok'], value['password_locked'], value['only_own_group']), (False, False, False))
        self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'ATTENTION')

    def test_capsule_no_user_and_not_root(self):
        raw, seen = self.run_capsule(user=False)
        value = json.loads(raw)
        self.assertEqual((value['result'], value['user_present'], seen), ('NO_USER', False, []))
        self.assertEqual(value['release_key_mode'], '0600')
        self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'ATTENTION')
        raw, seen = self.run_capsule(euid=1000)
        value = json.loads(raw)
        self.assertEqual((value['result'], seen), ('NOT_ROOT', []))
        self.assertEqual(self.module.project_remote(raw.encode(), NONCE)['status'], 'INCOMPLETE')

    # ---------- public projection and route

    def answer(self, **fields):
        raw, _ = self.run_capsule()
        value = json.loads(raw)
        value.update(fields)
        return json.dumps(value).encode()

    def test_project_remote_closed_schema(self):
        good = self.answer()
        self.assertEqual(self.module.project_remote(good, NONCE)['status'], 'SAFE')
        for raw in (self.answer(nonce='c' * 32), self.answer(euid=1), self.answer(result='/etc/passwd'),
                    self.answer(extra='PRIVATE'), self.answer(release_key_mode='/var/www'), self.answer(site_writable='PRIVATE'),
                    self.answer(inspector_files={'jsm_inspect_py': True}), self.answer(timeouts=-1),
                    b'PRIVATE\n' + good, good.replace(b'"euid": 0', b'"euid": 1, "euid": 0'), b'x' * 5000):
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
        command, program = programs[0]
        self.assertIn('root@' + self.module.install.EXPECTED_IP, command)
        self.assertIn('StrictHostKeyChecking=yes', command)
        self.assertEqual(command[-4:], ['/usr/bin/python3', '-I', '-B', '-'])
        self.assertLessEqual(self.module.FIND_SECONDS + 15 + self.module.FULL_FIND_SECONDS + 15 + 5 * 15 + 2 * 10,
                             self.module.CAPSULE_BUDGET)
        self.assertLess(self.module.CAPSULE_BUDGET, self.module.SSH_SECONDS)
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
