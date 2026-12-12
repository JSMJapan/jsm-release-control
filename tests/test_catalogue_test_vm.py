import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalogue_test_vm as vm


SHA = "f" * 40
REQUEST = {"version": 1, "control_sha": SHA, "run_id": "1234", "expires_at": 1800}
BINDING = {"control_sha": SHA, "expires_at": 1900, "pack_sha256": vm.pack.PACK_SHA256}
PASS = vm.pack.canonical(vm.pack.PASS) + b"\n"


class Admission(unittest.TestCase):
    def test_only_exact_request_with_live_short_expiry(self):
        wire = vm.pack.canonical(REQUEST) + b"\n"
        self.assertEqual(vm.header(wire, 1000), REQUEST)
        for fields in ({"expires_at": 1000}, {"expires_at": 1901}, {"version": True},
                       {"run_id": "02"}, {"control_sha": "branch"}, {"extra": ""}):
            with self.subTest(fields=fields), self.assertRaises(vm.Refused):
                vm.header(vm.pack.canonical(dict(REQUEST, **fields)) + b"\n", 1000)
        for bad in (wire[:-1], wire + b"\n", wire.replace(b'"version":1', b'"version":1,"version":1')):
            with self.assertRaises(vm.Refused):
                vm.header(bad, 1000)

    def test_image_must_already_exist_by_exact_id(self):
        with patch.object(vm.pack, "receiver_arguments", return_value=vm.DOCKER + ("run",)), \
                patch.object(vm, "docker", return_value=subprocess.CompletedProcess([], 1, b"")) as client:
            with self.assertRaises(vm.Refused):
                vm.image_arguments(b"profile", b"manifest")
            self.assertTrue(all(call.args[0][2:4] == ("image", "inspect") for call in client.call_args_list))


class Consumption(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.fd = os.open(folder.name, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.binding = BINDING.copy()
        self.manifest = b"verified manifest fixture"
        def registered(directory, name, limit):
            return self.manifest if name == "oci-manifest.json" else json.dumps(self.binding).encode()
        self.patch("registered_file", side_effect=registered)
        self.patch("image_arguments", return_value=vm.DOCKER + ("run", "--rm", "fixed-image"))
        self.absent = self.patch("no_container")
        self.run_docker = self.patch("docker", return_value=subprocess.CompletedProcess([], 0, PASS))

    def patch(self, name, **opts):
        handle = patch.object(vm, name, **opts)
        self.addCleanup(handle.stop)
        return handle.start()

    def invoke(self, data=REQUEST, now=1000):
        return vm.execute(self.fd, data, b"profile", now=lambda: now)

    def test_receipt_after_removal_and_global_replay_rejection(self):
        result = self.invoke()
        self.assertEqual(result, dict(vm.pack.PASS, run_id="1234", control_sha=SHA,
                                     container_removed=True, pack_sha256=vm.pack.PACK_SHA256))
        self.assertEqual(self.absent.call_count, 2)
        argv = self.run_docker.call_args.args[0]
        self.assertEqual(argv[argv.index("--name") + 1], vm.NAME)
        with self.assertRaises(FileExistsError):
            self.invoke(dict(REQUEST, run_id="1235"))
        self.run_docker.assert_called_once()

    def test_refuses_mismatched_registration_and_expired_request_before_consumption(self):
        for key, bad in (("control_sha", "b" * 40), ("expires_at", 1799), ("pack_sha256", "b" * 64)):
            self.binding = dict(BINDING, **{key: bad})
            with self.assertRaises(vm.Refused):
                self.invoke()
        self.binding = BINDING.copy()
        with self.assertRaises(vm.Refused):
            self.invoke(now=1800)
        self.assertEqual(os.listdir(self.fd), [])
        self.run_docker.assert_not_called()

    def test_bad_receipt_or_unconfirmed_cleanup_never_records_success(self):
        self.absent.side_effect = [None, vm.Refused()]
        with self.assertRaises(vm.Refused):
            self.invoke()
        self.assertEqual(os.listdir(self.fd), [vm.USED])

    def test_failure_after_consumption_cannot_retry(self):
        self.run_docker.return_value = subprocess.CompletedProcess([], 0, PASS + b"noise")
        with self.assertRaises(vm.Refused):
            self.invoke()
        with self.assertRaises(FileExistsError):
            self.invoke()
        self.assertEqual(os.listdir(self.fd), [vm.USED])
        self.run_docker.assert_called_once()
