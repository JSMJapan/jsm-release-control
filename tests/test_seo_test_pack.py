import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import seo_test_pack as receiver


def encoded(parts):
    return receiver.canonical({"version": 1, "files": {
        role: base64.b64encode(data).decode("ascii") for role, data in parts.items()}})


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(driver=b"pass"):
    parts = {role: ("synthetic " + role).encode() for role in receiver.ROLES}
    parts["acceptance"] = driver
    return parts


class AdmissionTests(unittest.TestCase):
    def test_unregistered_public_component_stops_before_reading_input(self):
        import contextlib
        import io
        self.assertIsNone(receiver.PACK_SHA256)
        with self.assertRaisesRegex(receiver.Refused, "PACK_PIN"):
            receiver.receiver_arguments(b"synthetic")
        with patch.object(receiver, "verify_runtime") as runtime, contextlib.redirect_stdout(io.StringIO()) as result:
            self.assertEqual(receiver.main(), 1)
        runtime.assert_not_called()
        self.assertEqual(result.getvalue(), '{"status":"BLOCKED"}\n')

    def test_only_exact_bytes_and_exact_roles_are_admitted(self):
        parts = fixture()
        raw = encoded(parts)
        self.assertEqual(parts, receiver.admit_pack(raw, digest(raw)))
        for bad in (raw + b"\n", encoded(dict(parts, extra=b"extra")),
                    encoded({k: v for k, v in parts.items() if k != "fixture"}),
                    encoded(dict(parts, candidate=b"")), raw.replace(b'"version":1', b'"version":true'),
                    raw.replace(b'"version":1', b'"version":1,"version":1'),
                    raw.replace(b'"baseline":"', b'"baseline":"!'), b" " * (receiver.MAX_PACK_BYTES + 1)):
            with self.subTest(variant=bad[:15]), self.assertRaises(receiver.Refused):
                receiver.admit_pack(bad, digest(bad))
        for pin in (None, "0" * 64, digest(raw).upper()):
            with self.assertRaises(receiver.Refused):
                receiver.admit_pack(raw, pin)

    def test_profile_has_no_transport_when_pack_or_runtime_pin_is_missing(self):
        raw = encoded(fixture())
        with patch.object(receiver, "PACK_SHA256", None), self.assertRaisesRegex(receiver.Refused, "PACK_PIN"):
            receiver.receiver_arguments(raw)
        with patch.object(receiver, "PACK_SHA256", digest(raw)), patch.object(receiver, "IMAGE_ID", None):
            with self.assertRaisesRegex(receiver.Refused, "IMAGE_PIN"):
                receiver.receiver_arguments(raw)
        with patch.object(receiver, "PACK_SHA256", digest(raw)), patch.object(receiver, "IMAGE_ID", "sha256:" + "0" * 64):
            args = receiver.receiver_arguments(raw)
        self.assertIn("--network=none", args)
        self.assertIn("--read-only", args)
        self.assertIn("--rm", args)
        self.assertIn("--user=65534:65534", args)
        self.assertIn("--pull=never", args)
        self.assertNotIn(raw.decode(), " ".join(args))

    def test_containerd_address_is_an_exact_manifest_of_the_same_config(self):
        raw = encoded(fixture())
        config = "sha256:" + "7" * 64
        manifest = receiver.canonical({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config}})
        manifest_id = "sha256:" + digest(manifest)
        with patch.object(receiver, "PACK_SHA256", digest(raw)), patch.object(receiver, "IMAGE_ID", config):
            with patch.object(receiver, "IMAGE_MANIFEST", manifest_id):
                classic = receiver.receiver_arguments(raw)
                oci = receiver.receiver_arguments(raw, oci_manifest=manifest)
                self.assertEqual(classic.index(config), oci.index(manifest_id))
                self.assertEqual([manifest_id if field == config else field for field in classic], list(oci))
                with self.assertRaisesRegex(receiver.Refused, "MANIFEST_DIGEST"):
                    receiver.receiver_arguments(raw, oci_manifest=manifest + b" ")
                with patch.object(receiver, "IMAGE_ID", "sha256:" + "0" * 64):
                    with self.assertRaisesRegex(receiver.Refused, "CONFIG_LINK"):
                        receiver.receiver_arguments(raw, oci_manifest=manifest)

    def test_local_child_exposes_only_the_closed_typed_receipt(self):
        expected = receiver.canonical(receiver.PASS)
        good = b"import sys\nprint('synthetic private diagnostic',file=sys.stderr)\nprint(" + repr(expected.decode()).encode() + b")"
        self.assertEqual(receiver.PASS, receiver.run_acceptance(fixture(good)))
        for output in (expected.replace(b"true", b"1"),
                       expected.replace(b'"roots":12', b'"roots":12,"roots":12'),
                       expected.replace(b'"roots":12', b'"roots":11'),
                       b'{"status":"PASS"}', b"secret" * 100, expected + b"\nunexpected"):
            with self.subTest(variant=output[:26]), self.assertRaises(receiver.Refused):
                receiver.run_acceptance(fixture(b"print(" + repr(output.decode()).encode() + b")"))
        with self.assertRaises(receiver.Refused):
            receiver.run_acceptance(fixture(b"raise SystemExit(1)"))


@unittest.skipUnless(os.environ.get("SYNTHETIC_CATALOGUE_IMAGE"), "requires disposable CI Docker image")
class DisposableDockerTests(unittest.TestCase):
    def execute(self, driver, *, deadline=None):
        # Rewrite only the synthetic worker copy embedded in this throwaway
        # runner's invocation. Shipped pack/image pins and files stay untouched.
        raw = encoded(fixture(driver))
        image = os.environ["SYNTHETIC_CATALOGUE_IMAGE"]
        source = Path(receiver.__file__).read_text()
        prefix, main_entry = source.rsplit('if __name__ == "__main__":', 1)
        source = prefix + "\nPACK_SHA256 = " + repr(digest(raw)) + "\n"
        if deadline:
            # Keep the internal process timeout longer than the tested hard lease.
            source += "LEASE_SECONDS = 60\n"
        source += 'if __name__ == "__main__":' + main_entry
        args = list(receiver.container_arguments(image, source))
        if deadline:
            args[args.index("--signal=KILL") + 1] = str(deadline)
        with tempfile.TemporaryDirectory() as temp:
            cid = Path(temp) / "container.id"
            args.insert(args.index("--rm") + 1, "--cidfile=" + str(cid))
            run = subprocess.run(args, input=raw, capture_output=True, timeout=40, check=False)
            self.assertTrue(cid.exists(), "disposable fixture container was never created")
            found = subprocess.check_output(
                ["docker", "ps", "-aq", "--no-trunc", "--filter", "id=" + cid.read_text().strip()])
            self.assertEqual(b"", found, "disposable fixture still present")
        return run

    def test_real_apache_configtest_in_finite_private_filesystem(self):
        source = b"""import json, pathlib, subprocess
root = pathlib.Path.cwd()
assert all((root / name).is_file() for name in ('acceptance','baseline','candidate','fixture','pages'))
conf = root / 'httpd.conf'
conf.write_text('ServerRoot "' + str(root) + '"\\nServerName localhost\\nListen 127.0.0.1:32178\\n'
                'LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so\\n'
                'ErrorLog "' + str(root / 'error.log') + '"\\n')
subprocess.run(['/usr/sbin/apache2', '-t', '-f', str(conf)], check=True)
print('synthetic-only diagnostic', file=__import__('sys').stderr)
"""
        driver = source + b"print(" + repr(receiver.canonical(receiver.PASS).decode()).encode() + b")"
        result = self.execute(driver)
        self.assertEqual(0, result.returncode, "isolated synthetic driver was blocked")
        self.assertEqual(receiver.canonical(receiver.PASS) + b"\n", result.stdout)
        self.assertNotIn(b"synthetic-only diagnostic", result.stderr)

    def test_lease_destroys_disposable_container_even_with_sleeping_child(self):
        driver = b"import time,subprocess\nsubprocess.Popen(['/bin/sleep','60'],start_new_session=True)\ntime.sleep(60)"
        result = self.execute(driver, deadline=3)
        self.assertNotEqual(0, result.returncode)
        self.assertNotIn(b'"status":"PASS"', result.stdout)
