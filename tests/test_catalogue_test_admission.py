import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalogue_test_admission as admission


NOW = datetime(2026, 12, 12, 14, tzinfo=timezone.utc)
SHA = "a" * 40
USER = {"login": "JSMJapan", "id": 327623967}
DEDICATED_ENVIRONMENT_ID = 30527267963


def repository(pin):
    return {"full_name": pin.repository, "id": pin.repo_id, "private": pin.private, "owner": USER.copy()}


def build_evidence(pin):
    repo = repository(pin)
    run = {"id": pin.run_id, "workflow_id": pin.workflow_id, "event": "pull_request", "run_attempt": 1,
           "status": "completed", "conclusion": "success", "head_sha": pin.sha,
           "repository": repo, "head_repository": repo}
    artifact = {"id": pin.artifact_id, "expired": False, "expires_at": "2026-12-12T14:03:00Z",
                "digest": "sha256:" + pin.zip_sha256, "size_in_bytes": pin.zip_size,
                "workflow_run": {"id": pin.run_id, "head_sha": pin.sha, "repository_id": pin.repo_id,
                                 "head_repository_id": pin.repo_id}}
    return dict(zip(admission.build_paths(pin), (repo, run, artifact)))


def invocation():
    pin = admission.RUNTIME
    repo = repository(pin)
    env_record = {"id": DEDICATED_ENVIRONMENT_ID, "name": admission.ENVIRONMENT, "can_admins_bypass": False,
                  "protection_rules": [{"type": "required_reviewers", "prevent_self_review": False,
                                        "reviewers": [{"type": "User", "reviewer": USER.copy()}]}],
                  "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
    run = {"id": 7, "run_attempt": 1, "head_sha": SHA, "head_branch": "main", "path": admission.WORKFLOW,
           "workflow_id": 8, "event": "workflow_dispatch", "status": "in_progress", "actor": USER,
           "triggering_actor": USER, "repository": repo, "head_repository": repo, "created_at": "2026-12-12T14:00:00Z"}
    approvals = [{"state": "approved", "user": USER, "environments": [env_record]}]
    data = dict(zip(admission.control_paths("7"), (
        repo, env_record, {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]},
        {"name": "main", "protected": True, "commit": {"sha": SHA}},
        {"id": 8, "state": "active", "path": admission.WORKFLOW}, run, approvals)))
    env = {"GITHUB_SHA": SHA, "GITHUB_RUN_ID": "7", "GITHUB_REPOSITORY": admission.REPO,
           "GITHUB_SERVER_URL": "https://github.com", "GITHUB_API_URL": "https://api.github.com",
           "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
           "GITHUB_ACTOR": "JSMJapan", "GITHUB_TRIGGERING_ACTOR": "JSMJapan", "GITHUB_JOB": "catalogue",
           "GITHUB_WORKFLOW_REF": admission.REPO + "/" + admission.WORKFLOW + "@refs/heads/main",
           "GITHUB_WORKFLOW_SHA": SHA, "APPROVED_SHA": SHA, "APPROVED_SCOPE": admission.OPERATION,
           "REGISTERED_ENVIRONMENT_ID": str(DEDICATED_ENVIRONMENT_ID)}
    return env, data


class AdmissionTests(unittest.TestCase):
    def test_approved_ci_results_require_complete_github_job_provenance(self):
        for ci in (admission.PRIVATE_CI, *admission.PUBLIC_CI, admission.BASELINE):
            ref = repository(ci.source)
            run = {"id": ci.run_id, "workflow_id": ci.workflow_id, "path": ".github/workflows/" + ci.workflow,
                   "event": ci.event, "head_branch": ci.branch, "head_sha": ci.sha, "run_attempt": ci.attempt,
                   "repository": ref, "head_repository": ref, "status": "completed", "conclusion": "success"}
            rows = [{"run_id": ci.run_id, "head_sha": ci.sha, "name": name, "status": "completed",
                     "conclusion": result, "run_attempt": ids[0][0], "id": ids[0][1]} for name, result, ids in ci.jobs]
            def listing(rows):
                return {"total_count": len(rows), "jobs": copy.deepcopy(rows)}
            paths = admission.ci_paths(ci)
            records = dict(zip(paths, (run, listing(rows), listing(rows))))
            admission.verify_ci(records.__getitem__, ci)
            for idx, key, value in ((0, "head_sha", "a"*40), (0, "run_attempt", 7), (0, "conclusion", "cancelled"),
                                    (1, "total_count", 0), (1, "jobs", rows + rows)):
                changed = copy.deepcopy(records)
                changed[paths[idx]][key] = value
                with self.subTest(ci=ci.run_id, key=key), self.assertRaises(admission.Refused):
                    admission.verify_ci(changed.__getitem__, ci)
            for key, value in (("id", 7), ("head_sha", "a"*40), ("conclusion", "cancelled")):
                changed = copy.deepcopy(records)
                changed[paths[1]]["jobs"][0][key] = value
                with self.assertRaises(admission.Refused):
                    admission.verify_ci(changed.__getitem__, ci)
            if ci is admission.BASELINE:
                # Rerun-only jobs can omit successes carried by GitHub's latest index.
                effective = copy.deepcopy(rows)
                for row, (_, _, ids) in zip(effective[1:], ci.jobs[1:]):
                    row["run_attempt"], row["id"] = ids[1]
                records[paths[1]], records[paths[2]] = listing(rows[:1]), listing(effective)
                admission.verify_ci(records.__getitem__, ci)
                records[paths[2]] = listing(rows)
                with self.assertRaises(admission.Refused):
                    admission.verify_ci(records.__getitem__, ci)

    def test_only_the_exact_successful_same_repository_build_and_artifact(self):
        for pin in (admission.RUNTIME, admission.PACKAGE):
            evidence = build_evidence(pin)
            admission.verify_build(evidence.__getitem__, pin, NOW)
            repo, run, artifact = admission.build_paths(pin)
            for endpoint, key, value in ((run, "run_attempt", 2), (run, "head_sha", "0"*40),
                                         (run, "conclusion", "skipped"), (run, "workflow_id", 9),
                                         (run, "head_repository", {"id": 2}), (repo, "id", 2),
                                         (artifact, "id", 7), (artifact, "size_in_bytes", 0),
                                         (artifact, "digest", "sha256:" + "7"*64), (artifact, "expired", True),
                                         (artifact, "workflow_run", {}), (artifact, "expires_at", "2026-12-12T14:00:00Z")):
                changed = copy.deepcopy(evidence)
                changed[endpoint][key] = value
                with self.subTest(key=key), self.assertRaises(admission.Refused):
                    admission.verify_build(changed.__getitem__, pin, NOW)

    def test_only_a_fresh_first_approved_request_for_this_specific_operation(self):
        env, data = invocation()
        self.assertEqual(NOW + admission.MAX_RUN_AGE, admission.verify_invocation(data.__getitem__, env, NOW))
        for key, value in (("APPROVED_SCOPE", "STAGE"), ("GITHUB_RUN_ATTEMPT", "2"),
                           ("APPROVED_SHA", "7"*40), ("GITHUB_EVENT_NAME", "push"),
                           ("GITHUB_JOB", "install"), ("GITHUB_REF", "refs/heads/fixture"),
                           ("REGISTERED_ENVIRONMENT_ID", "17724")):
            with self.subTest(key=key), self.assertRaises(admission.Refused):
                admission.verify_invocation(data.__getitem__, dict(env, **{key: value}), NOW)
        for now in (NOW - timedelta(seconds=1), NOW + admission.MAX_RUN_AGE):
            with self.assertRaises(admission.Refused):
                admission.verify_invocation(data.__getitem__, env, now)
        paths = admission.control_paths("7")
        for idx, fields in ((3, {"protected": False}), (4, {"path": "another-workflow"}),
                            (5, {"actor": {"id": 99}}), (5, {"head_repository": {}})):
            changed = copy.deepcopy(data)
            changed[paths[idx]].update(fields)
            with self.assertRaises(admission.Refused):
                admission.verify_invocation(changed.__getitem__, env, NOW)
        for approvals in ([], [{"state": "approved", "user": USER, "environments": []}],
                          [{"state": "rejected", "user": USER}], [data[paths[6]][0]]*2):
            changed = dict(data)
            changed[paths[6]] = approvals
            with self.assertRaises(admission.Refused):
                admission.verify_invocation(changed.__getitem__, env, NOW)
