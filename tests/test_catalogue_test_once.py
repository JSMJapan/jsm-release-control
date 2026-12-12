import hashlib
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from test_catalogue_test_admission import DEDICATED_ENVIRONMENT_ID, invocation
import catalogue_test_once as action


class CatalogueOnceTests(unittest.TestCase):
    def test_existing_environment_id_and_policy_before_the_environment_job(self):
        env, evidence = invocation()
        with patch.object(action, "_GitHubGet") as api:
            api.return_value.get_json.side_effect = evidence.__getitem__
            self.assertEqual(action.registration(env), DEDICATED_ENVIRONMENT_ID)
            with self.assertRaises(action.admission.Refused):
                action.registration(dict(env, REGISTERED_ENVIRONMENT_ID=""))
            path = action.admission.control_paths("7")[1]
            evidence[path]["name"] = "test-api-readonly-access"
            with self.assertRaises(action.admission.Refused):
                action.registration(env)

    def test_two_distinct_verdicts_matched_to_the_source_pr(self):
        candidate = action.PRIVATE_PR
        repo, number, sha = candidate
        path = f"/repos/{repo}/pulls/{number}"
        notes = ("Complete source review A", "Complete source review B on " + sha)
        pins = tuple(action.Verdict(kind, idx, 17, hashlib.sha256(body.encode()).hexdigest())
                     for kind, idx, body in zip(("review", "comment"), (3, 5), notes))
        review = {"id": 3, "user": {"id": 17}, "commit_id": sha, "state": "COMMENTED", "body": notes[0],
                  "pull_request_url": "https://api.github.com" + path}
        comment = {"id": 5, "user": {"id": 17}, "body": notes[1],
                   "issue_url": f"https://api.github.com/repos/{repo}/issues/{number}"}
        pr = {"number": number, "head": {"sha": sha, "repo": {"full_name": repo}}}
        evidence = {path: pr, path + "/reviews/3": review, f"/repos/{repo}/issues/comments/5": comment}
        with patch.object(action, "_GitHubGet") as api:
            api.return_value.get_json.side_effect = evidence.__getitem__
            action.verify_verdicts(candidate, pins, "fixture")
            for insufficient in ((), pins[:1], pins[:1] * 2):
                with self.assertRaises(action.admission.Refused):
                    action.verify_verdicts(candidate, insufficient, "fixture")
            for record, delta in ((review, {"state": "DISMISSED"}), (review, {"commit_id": "d" * 40}),
                                  (comment, {"body": "edited"}), (comment, {"issue_url": "different"}),
                                  (pr, {"number": number + 1})):
                with self.subTest(delta=delta), patch.dict(record, delta), self.assertRaises(action.admission.Refused):
                    action.verify_verdicts(candidate, pins, "fixture")

    def test_package_archive_digest_unique_member_and_inner_validation(self):
        from dataclasses import replace
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "package.zip"
            for members, accepted in (({"profile.json": b"fixture"}, True),
                                      ({"profile.json": b"fixture", "other": b"extra"}, False),
                                      ({"another.json": b"fixture"}, False)):
                archive = BytesIO()
                with ZipFile(archive, "w") as zipped:
                    for key, value in members.items():
                        zipped.writestr(key, value)
                raw = archive.getvalue()
                dest.write_bytes(raw)
                new_pin = replace(action.admission.PACKAGE, zip_size=len(raw),
                                  zip_sha256=hashlib.sha256(raw).hexdigest())
                with patch.object(action.admission, "PACKAGE", new_pin), patch.object(action, "admit_pack") as admit:
                    if accepted:
                        self.assertEqual(action.profile_from_zip(dest), b"fixture")
                        admit.assert_called_once_with(b"fixture", action.PACK_SHA256)
                    else:
                        with self.assertRaises(action.admission.Refused):
                            action.profile_from_zip(dest)
                        admit.assert_not_called()
                    dest.write_bytes(raw + b"changed")
                    with self.assertRaises(action.admission.Refused):
                        action.profile_from_zip(dest)

    def test_wire_protocol_has_fixed_target_bound_deadline_and_exact_receipt(self):
        from datetime import datetime, timezone
        report = dict(expires_at=datetime.fromtimestamp(4100, timezone.utc).isoformat(),
                      run_id="12", control_sha="f" * 40)
        receipt = dict(action.PASS, run_id="12", control_sha="f" * 40, pack_sha256=action.PACK_SHA256,
                       container_removed=True)
        command = action.ssh_command("key", "pin")
        self.assertEqual(command[-2:], ("jsm-catalogue-test@34.104.157.63", "jsm-catalogue-test-once-v1"))
        self.assertIn("StrictHostKeyChecking=yes", command)
        envelope = action.canonical(dict(version=1, expires_at=4100, run_id="12", control_sha="f" * 40))
        def transfer(args, *, data, limit, timeout):
            self.assertEqual(args, command)
            self.assertEqual(data, envelope + b"\nfixture")
            self.assertEqual((limit, timeout), (1024, 100))
            return 0, action.canonical(receipt) + b"\n"
        self.assertEqual(action.send(command, b"fixture", report, run=transfer, clock=lambda: 4000), receipt)
        for now in (3199, 4100, 4200):
            with self.assertRaises(action.admission.Refused):
                action.send(command, b"x", report, run=lambda *a, **kw: self.fail("transfer"), clock=lambda: now)
        for output in (b"{}", action.canonical(dict(receipt, rollback=1)) + b"\n",
                       action.canonical(dict(receipt, extra=True)) + b"\n"):
            with self.assertRaises(action.admission.Refused):
                action.send(command, b"x", report, run=lambda *a, **kw: (0, output), clock=lambda: 4000)

    def test_absent_reviews_block_before_credentials_or_transfer(self):
        with patch.object(action.admission, "collect", return_value={}), patch.object(action, "REVIEW_PINS",
                {action.PUBLIC_PR: (), action.PRIVATE_PR: ()}), patch.object(action, "write_credentials") as keys:
            with self.assertRaises(action.admission.Refused):
                action.execute({})
            keys.assert_not_called()
