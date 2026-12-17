import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/prod_inspect_install_2946.py'
NONCE = 'b' * 32
KNOWN = 'test-only-host-pin\n'
PUB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5' + 'A' * 48 + ' server-inspect'


class InspectInstallTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        spec = importlib.util.spec_from_file_location('prod_inspect_install_2946', SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def context(self, **extra):
        env = dict(GITHUB_REPOSITORY='JSMJapan/jsm-release-control', GITHUB_ACTOR='JSMJapan',
                   GITHUB_TRIGGERING_ACTOR='JSMJapan', GITHUB_REF='refs/heads/main',
                   GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1',
                   GITHUB_SERVER_URL='https://github.com', GITHUB_API_URL='https://api.github.com',
                   GITHUB_SHA='a' * 40, GITHUB_WORKFLOW_SHA='a' * 40, GITHUB_RUN_ID='123',
                   GITHUB_WORKFLOW_REF='JSMJapan/jsm-release-control/.github/workflows/prod-inspect-install-2946.yml@refs/heads/main',
                   APACHE_BOOTSTRAP_ADMIN_SSH_KEY='dummy-key', APACHE_BOOTSTRAP_KNOWN_HOSTS=KNOWN,
                   INSPECT_MODE='install', INSPECT_PUBKEY=PUB)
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

    def answer(self, **fields):
        value = dict(version=self.module.VERSION, nonce=NONCE, euid=0, mode='install', result='INSTALLED', exit=0,
                     readable_denied=2, user_present=True, key_line=True, writes_performed=True)
        value.update(fields)
        return json.dumps(value).encode()

    def test_no_new_server_address_literal(self):
        self.assertNotRegex(SCRIPT.read_text(), r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')

    def test_pins_match_ops_copies(self):
        for target, (name, digest) in self.module.PINS.items():
            self.assertEqual(hashlib.sha256((ROOT / 'ops/inspect-2946' / name).read_bytes()).hexdigest(), digest, target)
        self.assertEqual(set(self.module.bundle()), set(self.module.PINS))

    def test_context_and_inputs(self):
        self.module.context_ready(self.context())
        for name, value in (('GITHUB_ACTOR', 'other'), ('GITHUB_REF', 'refs/heads/x'), ('GITHUB_RUN_ATTEMPT', '2'),
                            ('GITHUB_WORKFLOW_SHA', 'c' * 40), ('GITHUB_WORKFLOW_REF', 'x')):
            with self.subTest(name=name), self.assertRaises(self.module.Refused):
                self.module.context_ready(self.context(**{name: value}))
        self.assertEqual(self.module.inputs_ready(self.context()), ('install', PUB))
        self.assertEqual(self.module.inputs_ready(self.context(INSPECT_MODE='uninstall', INSPECT_PUBKEY='-')), ('uninstall', ''))
        for mode, pub in (('install', '-'), ('install', PUB + '\nssh-rsa AAAA'), ('install', 'ssh-rsa AAAA x'),
                          ('install', 'command="sh" ' + PUB), ('uninstall', PUB), ('shell', '-'), (None, '-')):
            with self.subTest(mode=mode, pub=pub), self.assertRaises(self.module.Refused):
                self.module.inputs_ready(self.context(INSPECT_MODE=mode, INSPECT_PUBKEY=pub))

    def run_capsule(self, mode='install', euid=0, tamper=False, stdout=b'x\nJSM_INSPECT_RESULT=INSTALLED readable_denied=3\n'):
        files = self.module.bundle()
        program = self.module.remote_program(NONCE, mode, PUB if mode == 'install' else '', files)
        if tamper:
            program = program.replace(files['infra/inspect/install.sh'].encode()[:40], b'Z' * 40, 1)
        seen = []
        with tempfile.TemporaryDirectory() as folder:
            real_mkdtemp = tempfile.mkdtemp

            def fake_run(argv, **kw):
                seen.append((argv, sorted(str(p.relative_to(kw['cwd'])) for p in Path(kw['cwd']).rglob('*') if p.is_file())))
                return subprocess.CompletedProcess(argv, 0, stdout, b'')
            out = io.StringIO()
            with patch.object(os, 'geteuid', return_value=euid), patch.object(subprocess, 'run', side_effect=fake_run), \
                    patch.object(tempfile, 'mkdtemp', side_effect=lambda prefix, dir: real_mkdtemp(prefix=prefix, dir=folder)), \
                    contextlib.redirect_stdout(out):
                saved = os.umask(0o022)  # the capsule sets umask 077 for itself; restore it for other tests
                os.umask(saved)
                try:
                    exec(compile(program, '<capsule>', 'exec'), {'__name__': 'capsule'})
                except SystemExit:
                    pass
                finally:
                    os.umask(saved)
            left = os.listdir(folder)
        return json.loads(out.getvalue()), seen, left

    def test_capsule_installs_pinned_files_and_cleans_up(self):
        value, seen, left = self.run_capsule()
        self.assertEqual(value['result'], 'INSTALLED')
        self.assertEqual(value['readable_denied'], 3)
        self.assertEqual(value['nonce'], NONCE)
        argv, files = seen[0]
        self.assertEqual(argv[0], 'bash')
        self.assertTrue(argv[1].endswith('infra/inspect/install.sh'))
        self.assertEqual(argv[2], PUB)
        self.assertEqual(files, sorted(self.module.PINS))
        self.assertEqual(left, [])  # temporary folder removed
        self.assertNotIn('x', json.dumps(value).replace('exit', ''))  # installer free text is not forwarded

    def test_capsule_uninstall_and_refusals(self):
        value, seen, _ = self.run_capsule(mode='uninstall', stdout=b'JSM_INSPECT_RESULT=UNINSTALLED\n')
        self.assertEqual(value['result'], 'UNINSTALLED')
        self.assertTrue(seen[0][0][1].endswith('uninstall.sh'))
        self.assertEqual(len(seen[0][0]), 2)
        value, seen, _ = self.run_capsule(euid=1000)
        self.assertEqual((value['result'], seen), ('NOT_ROOT', []))
        value, seen, left = self.run_capsule(tamper=True)
        self.assertEqual((value['result'], seen, left), ('PIN_MISMATCH', [], []))
        value, _, _ = self.run_capsule(stdout=b'/var/www/jsmjapan.com-back/.env\n')
        self.assertEqual(value['result'], 'NO_RESULT')

    def test_project_remote_closed_schema(self):
        self.assertEqual(self.module.project_remote(self.answer(), NONCE, 'install')['status'], 'INSTALLED')
        blocked = self.module.project_remote(self.answer(result='SSHD_ALLOWLIST', exit=1, user_present=False, key_line=False),
                                             NONCE, 'install')
        self.assertEqual(blocked['status'], 'BLOCKED')
        for raw in (self.answer(nonce='c' * 32), self.answer(euid=1), self.answer(result='/etc/passwd'),
                    self.answer(mode='uninstall'), self.answer(extra='PRIVATE'), b'PRIVATE\n' + self.answer(),
                    self.answer().replace(b'"euid": 0', b'"euid": 1, "euid": 0'), b'x' * 5000):
            with self.subTest(raw=raw[:60]), self.assertRaises(self.module.Refused) as error:
                self.module.project_remote(raw, NONCE, 'install')
            self.assertNotIn('PRIVATE', str(error.exception))

    def test_collect_uses_reviewed_transport_and_policy(self):
        api, calls = self.api()
        programs = []

        def fake_ssh(command, program):
            programs.append((command, program))
            nonce = program.decode().split("NONCE='")[1][:32]
            return self.answer(nonce=nonce)
        pin = hashlib.sha256(KNOWN.encode()).hexdigest()
        with patch.object(self.module.transport, 'bounded_ssh', side_effect=fake_ssh), \
                patch.object(self.module.transport, 'PIN_SHA256', pin):
            result = self.module.collect(api, self.context())
        self.assertEqual(result['status'], 'INSTALLED')
        self.assertEqual(len(calls), 3)
        command, program = programs[0]
        self.assertIn('root@' + self.module.EXPECTED_IP, command)
        self.assertIn('StrictHostKeyChecking=yes', command)
        self.assertIn(PUB.encode(), program)
        api, _ = self.api(protected=False)
        with patch.object(self.module.transport, 'PIN_SHA256', pin), self.assertRaises(self.module.Refused):
            self.module.collect(api, self.context())
        api, _ = self.api()
        with self.assertRaises(self.module.Refused):
            self.module.collect(api, self.context())  # wrong host pin


if __name__ == '__main__':
    unittest.main()
